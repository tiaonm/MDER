# 显式可信管理bootstrap的语义worker库；字节输出、原始异常与OS退出／提交授权分开，不接收stdin自授权限。
"""Explicit M-bootstrap worker library. No CLI, stdin authority, registration or I/O."""

from dataclasses import replace

import engine_protocol as b1
import engine_protocol.semantic_revision1 as ep
from engine_protocol.semantic.records import canonical
from engine_protocol.semantic.errors import fail, SemanticErrorCode as E
from security_engine.semantics.bridge_types import BridgeInputs, WorkerOutcome
from security_engine.semantics.bridge_versions import COMPONENT_ID, COMPONENT_VERSION
from security_engine.semantics.boundary import admit, current_context, read_source, source_permit
from security_engine.semantics.closeout import initial_population, object_ref, coverage, checkpoint, counters
from security_engine.semantics.artifacts import Projection, package, wire
from security_engine.semantics.ir import Program, SemanticError
from security_engine.semantics.limits import Budget, BudgetStop
from security_engine.semantics.summaries_e2b_v1 import Engine


class EventWriter:
    def __init__(self, inputs):
        self.inputs, self.seq, self.bytes = inputs, 0, 0
        self.terminal = False
        self.stream = ep.SemanticEventStream(binding=dict(inputs.material.job["binding"]),
                                             stream_id=inputs.stream_id)

    # 事件序号／字节预算和终结顺序经公共流核对，finished之后拒绝继续发事件。
    def emit(self, kind, **body):
        if self.terminal:
            fail(E.STATE_INVALID, "$event", "post-terminal event forbidden")
        event = wire("se.semantic_worker_event/1", binding=dict(self.inputs.material.job["binding"]),
                     stream_id=self.inputs.stream_id, seq=self.seq + 1, kind=kind,
                     timestamp=self.inputs.now_utc(), body=body)
        raw = ep.encode_event(event)
        limit = self.inputs.material.budget.as_dict()["transport_caps"]["control_stream_bytes"]
        if self.bytes + len(raw) > limit:
            fail(E.BUDGET_LIMIT, "$event", "aggregate event bytes")
        self.stream.feed(raw)
        self.inputs.event_sink(raw)
        self.bytes += len(raw)
        self.seq += 1
        self.terminal = kind == "finished"
        return ep.validate(event["schema"], event)


class OutputWriter:
    def __init__(self, inputs, events):
        self.inputs, self.events = inputs, events
        self.paths, self.bytes, self.members = set(), 0, 0

    # 核引用字节、大小写归一化路径及累计输出预算后排他写sink，再记录artifact事件；写入不等于提交。
    def store(self, ref, raw):
        ep.verify_ref_bytes(ref, raw)
        key = b1.path_key(ref["relative_path"])
        caps = self.inputs.material.budget.as_dict()["transport_caps"]
        if key in self.paths:
            fail(E.ARTIFACT_INTEGRITY, "$sink", "duplicate output path")
        if self.members + 1 > caps["members"] or self.bytes + len(raw) > caps["evidence_bytes"]:
            fail(E.BUDGET_LIMIT, "$sink", "actual output member/byte limit; no truncation")
        self.inputs.sink.create(ref, raw)
        self.paths.add(key)
        self.bytes += len(raw)
        self.members += 1
        self.events.emit("artifact", artifact_ref=ep.wrap_ref(ref))
        return ep.wrap_ref(ref)

    def document(self, path, record, kind):
        raw = canonical(record.as_dict())
        ref = ep.make_artifact_ref(binding=dict(self.inputs.material.job["binding"]), kind=kind,
                                   relative_path=path, data=raw, artifact_schema=record.schema_id,
                                   producer=dict(self.inputs.producer))
        return self.store(ref, raw)


# 停止后只把已处理文件记partial、其余记not_run并保留未知，不再读源或恢复求解。
def stopped_population(population, processed):
    """Metadata only; no constructors, source reads, models or core resume."""
    units = tuple(replace(u, processing_state="partial" if u.source_path in processed else "not_run",
                          semantic_unknown=True) for u in population.units if u.dimension == "files")
    return replace(population, units=units)


# 初始总体先于准入／构造存在；权限读源、求解、投影和封包都在原异常捕获内，出错不重试。
def run(inputs):
    """Run only when M explicitly supplies this typed, current trusted bootstrap.

    No production activation; M records the returned original_error, OS exit and
    cleanup independently. Never treat this function return as commit approval.
    """
    if type(inputs) is not BridgeInputs:
        raise SemanticError("explicit_M_bootstrap_required")
    events, output, population, admitted = None, None, None, None
    private, bundle, budget, error, stop = None, None, None, None, None
    processed = set()
    latch = ep.SemanticCancellationLatch(binding=dict(inputs.material.job["binding"]))
    try:
        # F04: full input file population exists BEFORE admission/core construction.
        population = initial_population(inputs)
        admitted = admit(inputs)
        events = EventWriter(inputs)
        output = OutputWriter(inputs, events)
        events.emit("accepted", job_ref=object_ref(admitted.job, dict(inputs.producer)))
        output.document("meta/input-population.json", population.document, "population")

        def cancelled():
            request = inputs.cancel_reader()
            if request is not None:
                latch.observe(request, now_utc=inputs.now_utc())
            return latch.latched

        budget = Budget(admitted.bounds, clock=inputs.monotonic, cancelled=cancelled)
        budget.poll(force=True)
        # Source reads are current-granted, byte-bounded, never target execution.
        sources = []
        for entry in admitted.source_entries:
            budget.poll(force=True)
            source = read_source(admitted, entry)
            sources.append(source)
        permit = source_permit(admitted, tuple(sources))
        units = []
        for source in sources:
            budget.poll(force=True)
            # Native gates remain in the ORIGINAL lowerers; pure R1 never calls here.
            if source.language == "python":
                from security_engine.semantics.lowering.python import lower
            else:
                from security_engine.semantics.lowering.javascript import lower
            units.append(lower(source, permit, budget))
            processed.add(source.path)
        program = Program(tuple(units))
        projection = Projection(admitted, population, program, budget)
        # Entire constructor/context/run path is inside the outer typed closeout.
        engine = Engine(program, permit, budget, admitted.registry,
                        identity_inputs=admitted.identity_inputs)
        private = engine.run()
        stop = engine.stop_reason
        if stop is not None:
            error = getattr(engine, "original_stop", None)
            population = stopped_population(population, processed)
        else:
            budget.poll(force=True)
            population, cov, records = projection.project(private, engine)
            bundle = package(admitted, projection, population, cov, records)
            for ref, raw in bundle.artifacts:
                budget.poll()
                output.store(ref, raw)
    except BudgetStop as caught:
        error, stop = caught, caught.reason
        if population is not None:
            population = stopped_population(population, processed)
        bundle = None
    except Exception as caught:
        # Never resume or retry. Preserve the ORIGINAL exception object for M;
        # the fallback is a failed/unknown metadata result, not a success mock.
        error = caught
        stop = caught.code.value.lower() if isinstance(caught, ep.SemanticProtocolError) else "bridge_exception"
        if population is not None:
            population = stopped_population(population, processed)
        bundle = None
    if admitted is None or output is None or population is None:
        return WorkerOutcome(None, None, None, population, None, private, error, stop)
    try:
        # From here only bounded metadata and owned writes. NO poll/core/source/
        # model/summary work after a control latch or original exception.
        factset = bundle.header["factset_id"] if bundle else population.document["factset_id"]
        state = bundle.coverage["processing_state"] if bundle else "partial" if stop in (
            "cancelled", "job_deadline") else "failed"
        cov = bundle.coverage if bundle else coverage(population, factset_id=factset,
                                                     producer=dict(inputs.producer), state=state)
        if bundle is None:
            output.document("meta/stopped-coverage.json", cov, "coverage")
        observations = counters(budget) if budget is not None else ()
        point = checkpoint(population, producer=dict(inputs.producer), latch=latch, stop_reason=stop,
                           last_event_seq=events.seq, observations=observations)
        cpref = output.document("meta/checkpoint.json", point, "checkpoint")
        events.emit("checkpoint", checkpoint_ref=cpref)
        result = ep.validate("se.semantic_result_envelope/1",
                             wire("se.semantic_result_envelope/1", binding=dict(admitted.job["binding"]),
                                  id="result." + factset, processing_state=state,
                                  header_ref=object_ref(bundle.header, dict(inputs.producer)) if bundle else None,
                                  coverage_ref=object_ref(cov, dict(inputs.producer)),
                                  checkpoint_ref=object_ref(point, dict(inputs.producer)),
                                  diagnostic_refs=sorted((ep.validate("se.semantic_record_ref/1",
                                      wire("se.semantic_record_ref/1", variant="local",
                                           target={"factset_id": factset, "record_kind": "diagnostic",
                                                   "record_id": r["id"]})).as_dict()
                                      for r in bundle.records if r.schema_id == "se.semantic_diagnostic_record/1"),
                                      key=canonical) if bundle else [],
                                  static_only=True, security_confirmation=False,
                                  worker_ended_at=inputs.now_utc(), stop_reason=stop))
        rref = output.document("meta/result.json", result, "result")
        events.emit("finished", result_ref=rref, checkpoint_ref=cpref,
                    processing_state=state, stop_reason=stop)
        return WorkerOutcome(result, point, cov, population, bundle, private, error, stop)
    except Exception as closeout_error:
        # If a transport/closure limit prevents a legal terminal, return no fake
        # root. M retains original failure/bytes and observes actual exit itself.
        if error is not None:
            closeout_error.__cause__ = error
        return WorkerOutcome(None, None, None, population, None, private, closeout_error,
                             stop or "closeout_failed")
