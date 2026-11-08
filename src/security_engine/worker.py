# 进程内索引worker只用显式管理回调，暂存结果不是进程退出、提交成功或生产能力激活。
"""In-process index task. No CLI, process creation, filesystem, DB or provider I/O."""

from dataclasses import dataclass
from collections import defaultdict

import engine_protocol as ep

from .boundary import RawInputs, Launch, admit, read_previous
from .limits import Budget, Interrupted
from .source import SourceReader, prepare_owned
from .frontends.base import select
from .ir.syntax import Builder, Issue
from .index.project import index_project
from .index.dependencies import (
    CacheContext, PrivateCache, eligible, implementation_key, make_cache, stamp,
)
from .artifacts import Writer, project_rows, make_header
from .versions import ENGINE_ID, ENGINE_VERSION


@dataclass(frozen=True)
class Result:
    envelope: ep.ValidatedRecord
    envelope_artifact: ep.ValidatedRecord
    private_cache: PrivateCache | None
    reused_files: tuple[str, ...]
    invalidated_files: tuple[str, ...]
    stage: str = "staged_bytes_only_not_process_exit_commit_or_production_admission"


class Events:
    def __init__(self, accepted, plan, budget, sink):
        self.accepted, self.plan, self.budget, self.sink = accepted, plan, budget, sink
        self.binding = accepted.job.as_dict()
        self.seq = 0
        self.stream = ep.EventStream(self.binding, accepted.launch.stream_id,
                                     plan=plan, artifacts=accepted.launch.artifacts)

    # 规范事件先核控制字节预算及同流顺序再调用sink，序号只在成功发送后推进。
    def emit(self, kind, payload, refs):
        value = {
            "schema": "se.worker_event/1", "protocol_version": ep.PROTOCOL_VERSION,
            **ep.binding_dict(self.binding), "stream_id": self.accepted.launch.stream_id,
            "seq": self.seq + 1, "event": kind, "payload": payload, "artifact_refs": refs,
        }
        data = ep.encode_event(value)
        self.budget.control(len(data))
        self.stream.accept_line(data)
        self.sink(data)
        self.seq += 1

    # 终结事件与结果封套互核，失败事件仍保留错误码；不把终结事件当独立OS观察。
    def finish(self, envelope, reference, *, error_code=None):
        payload = {"result_ref": ep.make_object_ref(envelope, "result_envelope"),
                   "processing_state": envelope["processing_state"],
                   "termination_reason": envelope["termination_reason"]}
        if envelope["processing_state"] == "failed":
            payload["error_code"] = error_code or ep.ErrorCode.INPUT_UNAVAILABLE.value
        self.emit("failure" if envelope["processing_state"] == "failed" else "finished", payload, [reference])
        self.stream.finish_eof()
        self.stream.verify_terminal_result(envelope)


# 覆盖先固定所有计划单位，included从not_run起步，排除／不支持保留各自disposition。
def _initial(plan):
    return {
        key: {
            "unit_id": key, "population_id": spec.population_id,
            "disposition": spec.disposition,
            "processing_state": "not_run" if spec.disposition == "included" else None,
            "reason_code": "NOT_STARTED" if spec.disposition == "included" else spec.reason_code,
            "artifact_refs": [],
        } for key, spec in plan.units.items()
    }


def _set(records, kind, key, state, reason=None):
    row = records.get(ep.unit_id(kind, key))
    if row is not None and row["disposition"] == "included":
        row["processing_state"] = state
        row["reason_code"] = None if state == "complete" else (reason or "INCOMPLETE")


# 能力格只从同语言／阶段的实际单位状态聚合，没有适用单位不补成complete。
def _cells(plan, records):
    for key, spec in plan.units.items():
        if spec.capability_id is None or spec.disposition != "included":
            continue
        states = [records[uid]["processing_state"] for uid, other in plan.units.items()
                  if other.source_path is not None and other.language == spec.language
                  and other.phase == spec.phase and other.disposition == "included"]
        value = "complete" if states and all(x == "complete" for x in states) else (
            "not_run" if not states or all(x == "not_run" for x in states) else (
                "failed" if all(x == "failed" for x in states) else "partial"))
        records[key]["processing_state"] = value
        records[key]["reason_code"] = None if value == "complete" else "APPLICABLE_UNITS_INCOMPLETE"


# 每个未完整或不支持单位保留对应缺口，覆盖分母来自原声明总体。
def _coverage(job, manifest, plan, records, diagnostics):
    _cells(plan, records)
    rows = [records[key] for key in sorted(records)]
    grouped = defaultdict(list)
    for row in rows:
        if (row["disposition"] == "included" and row["processing_state"] != "complete") or row["disposition"] == "unsupported":
            grouped[(row["reason_code"] or "NOT_SUPPORTED", row["population_id"])].append(row["unit_id"])
    gaps = [{"code": code, "unit_refs": ids,
             "detail": "Declared population retained; no security conclusion for these units"}
            for (code, _population), ids in sorted(grouped.items())]
    value = {
        "schema": "se.coverage/1", "protocol_version": ep.PROTOCOL_VERSION,
        **ep.binding_dict(job), "populations": ep.population_documents(job, manifest),
        "unit_records": rows, "gaps": gaps, "diagnostic_refs": list(diagnostics),
    }
    ep.validate_coverage(value, plan)
    return value


# 记录已收尾／待处理单位和最新暂存引用；checkpoint不自行授权恢复业务或释放资源。
def _checkpoint(writer, job, plan, records, request, name):
    closed = sorted(key for key, row in records.items()
                    if row["disposition"] != "included" or row["processing_state"] in ("complete", "partial", "failed"))
    value = {
        "schema": "se.checkpoint/1", "protocol_version": ep.PROTOCOL_VERSION,
        **ep.binding_dict(job), "completed_unit_refs": closed,
        "pending_unit_refs": sorted(set(plan.units) - set(closed)),
        "last_artifact_refs": [writer.references[key] for key in sorted(writer.references)],
        "cancel_request_ref": ep.make_object_ref(request, "cancel_request") if request is not None else None,
    }
    ep.validate_checkpoint(value, job, plan, cancel_request=request)
    return writer.document(name, "checkpoint", "se.checkpoint/1", value)


# 先准入及固定覆盖总体，再授权读源／解析／索引；缓存必须有前序闭包和独立私有许可，全部输出仍按管理端边界核验。
def run_index(raw: RawInputs, launch: Launch, *, source_reader, artifact_reader,
              stage, event_sink, control_reader, clock=None,
              previous_cache: PrivateCache | None = None, cache_context: CacheContext | None = None) -> Result:
    """All callbacks are trusted M dependencies, not commands supplied by a project.

    control_reader returns (bounded canonical control bytes or None, trusted UTC).
    Source/cache reads are reference-based. Stage must be exclusive/immutable.
    Unrecoverable output/channel errors propagate: M retains fragments/exit duty,
    not an invented success, retry, cleanup or terminal event.
    """
    accepted = admit(raw, launch)
    job, manifest = accepted.job.as_dict(), accepted.manifest.as_dict()
    inventory, capability = accepted.inventory.as_dict(), accepted.capability.as_dict()
    frontends = [x.as_dict() for x in accepted.frontends]
    plan = ep.index_coverage_plan(job, manifest, inventory, capability)
    records = _initial(plan)
    latch = ep.CancellationLatch(job)
    holder = []

    def cancelled():
        data, now_utc = control_reader()
        state = latch.observe(data, now_utc=now_utc)
        if state and holder:
            holder[0].stream.note_cancel(latch.request)
        return state

    budget = Budget(accepted.limits, clock=clock, cancelled=cancelled)
    events = Events(accepted, plan, budget, event_sink)
    holder.append(events)
    events.emit("started", {"engine_id": ENGINE_ID, "engine_version": ENGINE_VERSION, "task_kind": "index"}, [])
    writer = Writer(launch.artifacts, stage, budget, events.emit)
    sources = SourceReader(job, manifest, launch.admission.read, source_reader, budget)
    decoded, raw_sources, units = {}, {}, []
    input_issues = defaultdict(list)
    reuse, invalidated = [], []
    project = None
    reason, error_code = "normal", None
    key = implementation_key(frontends, dict(launch.artifacts.analyzer_ref),
                             launch.artifacts.dependency_refs, accepted.options.include_declarations)
    try:
        prior_header = read_previous(job, launch.admission.read, artifact_reader, budget)
        if previous_cache is not None and prior_header is None:
            raise ep.ProtocolError(ep.ErrorCode.REFERENCE_UNAUTHORIZED, "$cache", "private cache was not requested")
        available = {}
        if previous_cache is not None:
            available, invalidation = eligible(
                previous_cache, job=job, header=prior_header,
                context=cache_context or CacheContext(), read_context=launch.admission.read,
                current=stamp(manifest, key), budget=budget,
            )
            invalidated = list(invalidation.invalidated)
        for file in manifest["files"]:
            path = file["path"]
            budget.poll(force=True)
            try:
                data = sources.fetch(path)
                raw_sources[path] = data
                decoded[path] = prepare_owned(manifest, path, data)
                _set(records, "decode", path, "complete")
                _set(records, "file", path, "partial", "DOWNSTREAM_NOT_STARTED")
            except Interrupted:
                raise
            except ep.ProtocolError as error:
                _set(records, "decode", path, "failed", error.code.value)
                _set(records, "file", path, "failed", error.code.value)
                input_issues[path].append(Issue(error.code.value, "decode", "Input decode/identity/read failed", severity="error"))
        for file in manifest["files"]:
            path = file["path"]
            if path not in decoded:
                continue
            budget.poll(force=True)
            source = decoded[path]
            if plan.units[ep.unit_id("parse", path)].disposition != "included":
                b = Builder(source, budget, "none", "0", "unsupported")
                from dataclasses import replace
                units.append(replace(b.finish(state="not_run"), items=(b.items[0],), scopes=()))
                _set(records, "file", path, "partial", "SOURCE_LANGUAGE_UNSUPPORTED")
                continue
            try:
                if path in available:
                    old = available[path]
                    unit = old.rebind(source)
                    for _ in unit.items:
                        budget.node()
                    reuse.append(path)
                else:
                    unit = select(source.language).parse(source, budget, accepted.options)
                units.append(unit)
                _set(records, "parse", path, unit.parse_state,
                     unit.issues[0].code if unit.issues else "PARSE_INCOMPLETE")
            except Interrupted:
                raise
            except ep.ProtocolError as error:
                b = Builder(source, budget, "failed", "0", "unavailable")
                b.issues.append(Issue(error.code.value, "parse", "Frontend unavailable or input kind unsupported", severity="error"))
                units.append(b.finish(state="failed"))
                _set(records, "parse", path, "failed", error.code.value)
            events.emit("progress", {"phase": "parse", "unit_id": ep.unit_id("parse", path),
                        "completed_units": sum(x["disposition"] != "included" or x["processing_state"] in ("complete", "partial", "failed") for x in records.values()),
                        "total_units": len(records)}, [])
        project = index_project(tuple(units), budget)
        for unit in project.units:
            path = unit.source.path
            _set(records, "index", path, project.states[path],
                 "INDEX_UNRESOLVED" if project.reasons[path] else "UPSTREAM_INCOMPLETE")
            phases = [records[ep.unit_id(p, path)]["processing_state"] for p in ("decode", "parse", "index")]
            _set(records, "file", path, "complete" if phases == ["complete"] * 3 else "partial", "PHASES_INCOMPLETE")
        budget.poll(force=True)
    except Interrupted as error:
        reason = "cancel" if error.reason == "cancel" else ("deadline" if error.reason == "deadline" else "error")
        error_code = error.code.value
        project = None  # No falsely closed partial graph after a global budget stop.
    except ep.ProtocolError as error:
        reason, error_code, project = "error", error.code.value, None

    if reason != "normal":
        for row in records.values():
            if row["disposition"] == "included" and row["processing_state"] == "not_run":
                row["reason_code"] = error_code or "STOPPED"
    budget.enter_finalization(reason)
    _cells(plan, records)
    # This last consistent checkpoint is useful even if later staging is interrupted.
    _checkpoint(writer, job, plan, records, latch.request, "checkpoint.initial.json")
    projection = project_rows(project, manifest, plan, dict(launch.artifacts.analyzer_ref),
                              input_issues=input_issues) if project is not None and set(raw_sources) == {x["path"] for x in manifest["files"]} else None
    diagnostics = projection.diagnostic_refs if projection is not None else ()
    coverage = _coverage(job, manifest, plan, records, diagnostics)
    if projection is None and not coverage["gaps"]:
        # Honest output-production failure, not a completed empty factset.
        included = [key for key, spec in plan.units.items() if spec.disposition == "included"]
        if not included:
            raise ep.ProtocolError(ep.ErrorCode.ARTIFACT_INTEGRITY, "$result", "no factset or explainable affected units")
        coverage["gaps"].append({"code": "FACTSET_UNAVAILABLE", "unit_refs": included, "detail": "No closed factset produced"})
    coverage_ref = writer.document("coverage.json", "coverage", "se.coverage/1", coverage)
    factset_ref = None
    if projection is not None:
        factset_ref, _ = make_header(writer, projection, coverage_ref, job)
    # A stop arriving during output must not produce normal success. If staging
    # cannot finish, propagate and let M preserve the incomplete attempt.
    budget.poll(force=True)
    reason = budget.final_reason
    checkpoint = _checkpoint(writer, job, plan, records, latch.request, "checkpoint.final.json")
    state = "complete" if reason == "normal" and factset_ref is not None and all(
        row["disposition"] != "included" or row["processing_state"] == "complete" for row in records.values()
    ) else ("failed" if reason == "error" else "partial")
    envelope = {
        "schema": "se.result_envelope/1", "protocol_version": ep.PROTOCOL_VERSION,
        **ep.binding_dict(job), "processing_state": state, "termination_reason": reason,
        "factset_ref": factset_ref, "observations": [], "coverage_ref": coverage_ref,
        "artifacts": [writer.references[key] for key in sorted(writer.references)],
        "diagnostics": list(diagnostics), "proposals": [],
    }
    ep.validate_envelope(envelope, coverage, plan)
    # Structural producer validation, not independent parser or runtime acceptance.
    ep.verify_index_bundle(
        envelope, job=job, manifest=manifest, sources=raw_sources, plan=plan,
        reader=stage.read, collected_paths=frozenset(writer.references), context=launch.artifacts,
        cancel_request=latch.request,
    )
    envelope_artifact = writer.document("result.json", "result_envelope", "se.result_envelope/1", envelope, event=False)
    events.finish(envelope, envelope_artifact, error_code=error_code)
    private = make_cache(project, manifest, job, factset_ref, key) if factset_ref is not None else None
    return Result(ep.validate("se.result_envelope/1", envelope), ep.validate("se.artifact_ref/1", envelope_artifact),
                  private, tuple(sorted(reuse)), tuple(sorted(invalidated)))
