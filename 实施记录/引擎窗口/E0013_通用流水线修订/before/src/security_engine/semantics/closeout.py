# 先登记population，再进行有界元数据收尾；覆盖、checkpoint和finished都不能代替OS退出或提交事实。
"""Population before construction and finite metadata closeout; never OS facts."""

import engine_protocol.semantic_revision1 as ep
from engine_protocol.semantic.records import canonical
from security_engine.semantics.bridge_types import BridgeInputs
from security_engine.semantics.ir import SemanticError

DIMENSIONS = ("files", "functions", "regions", "cfg_blocks", "operations",
              "contexts", "call_sites", "model_sites", "witness_queries")


def object_ref(record, producer):
    data = record.as_dict()
    scope = {"kind": "attempt", "binding": data["binding"]} if "binding" in data else {
        "kind": "snapshot", "snapshot": data["snapshot"]}
    return ep.wrap_ref(ep.make_object_ref(record, scope=scope, producer=dict(producer)))


# 启动前从included清单建立未运行总体，内嵌字节和外部材料仍沿原可信绑定保留。
def initial_population(inputs):
    if type(inputs) is not BridgeInputs:
        raise SemanticError("explicit_M_bootstrap_required")
    m = inputs.material
    document = ep.population_plan(binding=dict(m.job["binding"]), manifest=m.manifest,
                                  source_inventory=m.source_inventory.as_dict())
    units = tuple(ep.PopulationUnit("files", row["path"], row["path"], "not_run", True, None)
                  for row in m.source_inventory.as_dict()["entries"] if row["disposition"] == "included")
    return ep.PopulationMaterial(document, m.source_inventory.as_dict(), units,
                                 inputs.source_entries,
                                 tuple((e.path, e.raw_bytes) for e in inputs.source_entries if e.raw_bytes is not None),
                                 expected_producer=dict(inputs.producer),
                                 external_records=m.external_materials + m.e1_inputs,
                                 external_source_entries=m.external_source_entries)


# 未知用None且known=false，不把未知计数补成零。
def counter(name, used, limit, mode="attempt_total"):
    return {"name": name, "used": used, "limit": limit, "mode": mode, "known": used is not None}


def counters(budget):
    rows = [counter("nodes_shared", budget.nodes, budget.bounds.nodes, "cumulative_reservation"),
            counter("edges_shared", budget.edges, budget.bounds.edges, "cumulative_reservation"),
            counter("parse_work_bytes", budget.parse_bytes, budget.bounds.parse_work_bytes),
            counter("transfers", budget.transfer_count, budget.bounds.transfers)]
    return tuple(rows)


def function_counters(budget, fid):
    return [counter("state_publications", budget.publications[fid], budget.bounds.state_publications, "per_function"),
            counter("recursive_started_rounds", budget.started_rounds[fid],
                    budget.bounds.recursive_started_rounds, "per_function")]


# 文件未完整分析时其他维度总量保持未知，只报告已知子集和不带分母的比例依据。
def coverage(population, *, factset_id, producer, state, losses=()):
    pref = object_ref(population.document, producer)
    unknown_files = any(u.dimension == "files" and (u.semantic_unknown or u.processing_state != "complete")
                        for u in population.units)
    dimensions = []
    for name in DIMENSIONS:
        units = [u for u in population.units if u.dimension == name]
        unknown = unknown_files and name != "files"
        dimensions.append({"kind": name, "population_ref": pref,
                           "known_total": None if unknown else len(units),
                           "unknown_sources": [pref] if unknown else [],
                           **{s: sum(u.processing_state == s for u in units)
                              for s in ("complete", "partial", "failed", "not_run")},
                           "semantic_unknown": sum(u.semantic_unknown for u in units),
                           "ratio_basis": "no_denominator" if not units else "known_subset" if unknown else "whole_known"})
    return ep.validate("se.semantic_coverage/1", {
        "schema": "se.semantic_coverage/1", "protocol_version": "1.1.0-rc1",
        "binding": dict(population.document["binding"]), "id": "coverage." + factset_id,
        "factset_id": factset_id, "population_ref": pref, "dimensions": dimensions,
        "loss_refs": list(losses), "processing_state": state})


# 仅收集真实population记录ID到各状态组，取消／期限及最后事件序号独立核对，不凭数量补完成。
def checkpoint(population, *, producer, latch, stop_reason, last_event_seq, observations):
    groups = {s: [] for s in ("complete", "partial", "failed", "not_run")}
    seen = set()
    for unit in population.units:
        if unit.record_id is not None and unit.record_id not in seen:
            kind, rid = unit.record_id.split(".", 1)[0], unit.record_id
            groups[unit.processing_state].append({
                "schema": "se.semantic_record_ref/1", "protocol_version": "1.1.0-rc1",
                "variant": "local", "target": {"factset_id": population.document["factset_id"],
                                              "record_kind": kind, "record_id": rid}})
            seen.add(rid)
    pref = object_ref(population.document, producer)
    row = {"schema": "se.semantic_checkpoint/1", "protocol_version": "1.1.0-rc1",
           "binding": dict(population.document["binding"]), "id": "checkpoint." + population.document["factset_id"],
           "population_ref": pref, "stop_reason": stop_reason, "cancel_observed": latch.latched,
           "deadline_observed": stop_reason in ("job_deadline", "supervisor_deadline"),
           "last_event_seq": last_event_seq, "counter_snapshot": list(observations),
           "original_failure_refs": []}
    for key, state in (("completed_refs", "complete"), ("partial_refs", "partial"),
                       ("failed_refs", "failed"), ("not_run_refs", "not_run")):
        row[key] = sorted(groups[state], key=canonical)
    result = ep.validate("se.semantic_checkpoint/1", row)
    return ep.validate_checkpoint(result, population=population, latch=latch, counters=observations)
