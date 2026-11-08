# 语义分母先于处理固定；解析失败导致未知总量时不能补零，也不能把空分母说成完全覆盖。
"""Approved populations precede processing; unknown is not an empty denominator."""

from dataclasses import dataclass
from .records import Attempt, RecordLike, checked, digest, binding_equal
from .references import verify_record_ref
from .errors import SemanticErrorCode as E, fail
from .versions import PROTOCOL_VERSION
from ..sources import validate_inventory
from ..errors import ProtocolError as B1ProtocolError
from .errors import from_b1


@dataclass(frozen=True)
class PopulationUnit:
    dimension: str
    key: str
    source_path: str
    processing_state: str
    semantic_unknown: bool = False
    record_id: str | None = None


# 带上完整分母版本链、源描述和原字节的管理侧材料，不是wire携带的任意解析回调。
@dataclass(frozen=True)
class PopulationMaterial:
    document: RecordLike
    source_inventory: dict
    units: tuple[PopulationUnit, ...]
    # Raw source entry descriptors are M inputs, not wire callbacks.
    source_entries: tuple = ()
    source_bytes: tuple[tuple[str, bytes], ...] = ()
    previous_documents: tuple[RecordLike, ...] = ()
    external_records: tuple = ()
    external_source_entries: tuple = ()
    expected_producer: dict | None = None


# 从清单及原inventory生成第0版输入分母身份，尚未观察输出，不虚构事实集。
def population_plan(*, binding: Attempt, manifest: RecordLike, source_inventory: dict):
    from .schema_registry import validate
    m = checked(manifest, "se.semantic_manifest/1").as_dict()
    binding_equal(m["snapshot"], binding, snapshot=True)
    if digest(m) != binding["manifest_sha256"]:
        fail(E.ARTIFACT_INTEGRITY, "$population", "manifest identity differs")
    try:
        validate_inventory(source_inventory)
    except B1ProtocolError as error:
        raise from_b1(error) from error
    verify_record_ref(m["source_inventory_ref"], source_inventory)
    # A distinct, final input-population identity, not a fabricated output factset.
    pid = "population." + digest({"binding": dict(binding), "inventory_ref": m["source_inventory_ref"]})
    return validate("se.semantic_population_revision/1", {
        "schema": "se.semantic_population_revision/1", "protocol_version": PROTOCOL_VERSION,
        "binding": dict(binding), "id": pid, "factset_id": pid, "revision": 0,
        "previous_revision_ref": None, "source_inventory_ref": m["source_inventory_ref"],
        "entries_ref": m["source_inventory_ref"], "parent_population_ref": None,
        "added_record_refs": [], "unresolved_source_refs": [m["source_inventory_ref"]]})


# 核原始文件分母、连续修订链及已知语义记录集合，失败／未执行输入不能从分母删除。
def _population(material: PopulationMaterial, records: tuple[RecordLike, ...]) -> dict:
    if not isinstance(material, PopulationMaterial):
        fail(E.SCHEMA_INVALID, "$population", "typed complete population material required")
    doc = checked(material.document, "se.semantic_population_revision/1").as_dict()
    verify_record_ref(doc["source_inventory_ref"], material.source_inventory)
    by_path = {e["path"]: e for e in material.source_inventory["entries"] if e["disposition"] == "included"}
    keys = set()
    for unit in material.units:
        if not isinstance(unit, PopulationUnit) or unit.source_path not in by_path or unit.processing_state not in ("complete", "partial", "failed", "not_run"):
            fail(E.STATE_INVALID, "$population", "unit outside approved inventory/state")
        pair = unit.dimension, unit.key
        if pair in keys:
            fail(E.STATE_INVALID, "$population", "duplicate population unit")
        keys.add(pair)
    files = [u for u in material.units if u.dimension == "files"]
    if len(files) != len(by_path) or {u.key for u in files} != set(by_path) or any(u.key != u.source_path for u in files):
        fail(E.STATE_INVALID, "$population", "not-run/failed input files removed from denominator")
    prior = None
    for raw in material.previous_documents + (material.document,):
        row = checked(raw, "se.semantic_population_revision/1").as_dict()
        binding_equal(row["binding"], doc["binding"])
        if row["source_inventory_ref"] != doc["source_inventory_ref"]:
            fail(E.SCOPE_MISMATCH, "$population", "population inventory drift")
        if prior is None:
            if row["revision"] != 0 or row["previous_revision_ref"] is not None:
                fail(E.STATE_INVALID, "$population", "missing initial population revision")
        else:
            if row["revision"] != prior["revision"] + 1 or row["previous_revision_ref"] is None:
                fail(E.STATE_INVALID, "$population", "revision sequence gap")
            verify_record_ref(row["previous_revision_ref"], prior)
        prior = row
    all_rows = [checked(r).as_dict() for r in records]
    for row in all_rows:
        if "binding" in row:
            binding_equal(row["binding"], doc["binding"])
    by_id = {r["id"]: r for r in all_rows if "identity_seed" in r}
    for unit in material.units:
        if unit.dimension == "files":
            continue
        row = by_id.get(unit.record_id)
        if row is None or row["processing_state"] != unit.processing_state:
            fail(E.STATE_INVALID, "$population", "enumerated semantic unit absent/state differs")
    known_function_ids = {r["id"] for r in all_rows if r["schema"] == "se.semantic_unit_record/1"}
    function_units = [u for u in material.units if u.dimension == "functions"]
    if {u.record_id for u in function_units} != known_function_ids:
        fail(E.STATE_INVALID, "$population", "known functions/modules silently removed")
    selectors = {
        "cfg_blocks": lambda r: r["schema"] == "se.semantic_cfg_block_record/1",
        "operations": lambda r: r["schema"] == "se.semantic_operation_record/1",
        "contexts": lambda r: r["schema"] == "se.semantic_summary_record/1",
        "call_sites": lambda r: r["schema"] == "se.semantic_operation_record/1" and r["op"] == "call",
        "model_sites": lambda r: r["schema"] == "se.semantic_effect_record/1" and r["model_ref"] is not None,
        "witness_queries": lambda r: r["schema"] == "se.semantic_witness_query_record/1",
        "regions": lambda r: r["schema"] == "se.semantic_operation_record/1" and r["op"] in ("opaque", "suspend"),
    }
    for dimension, selector in selectors.items():
        if {u.record_id for u in material.units if u.dimension == dimension} != {r["id"] for r in all_rows if selector(r)}:
            fail(E.STATE_INVALID, "$population", "known dimension units silently removed")
    context_slots = {}
    for row in all_rows:
        if row["schema"] == "se.semantic_summary_record/1":
            key = digest(row["unit_ref"])
            slots = context_slots.setdefault(key, set())
            slots.add(tuple(row["context_key"]))
            if len(slots) > 8 or len(slots - {("overflow",)}) > 7:
                fail(E.BUDGET_LIMIT, "$contexts", "overflow exceeds eight total slots")
    for row in all_rows:
        if row["schema"] == "se.semantic_dependency_record/1" and row["relation"] == "call_target":
            same_site = [x for x in all_rows if x["schema"] == row["schema"] and x["relation"] == "call_target" and x["from_ref"] == row["from_ref"]]
            if len({digest(x["to_ref"]) for x in same_site}) > 128:
                fail(E.BUDGET_LIMIT, "$call_targets", "UnknownCallee must fit in 128 total")
    return doc


# 九个维度的处理分区、unknown计数和ratio_basis须与已核分母一致；完整结果不能掩盖未处理单元。
def validate_coverage(coverage: RecordLike, *, population: PopulationMaterial,
                      records: tuple[RecordLike, ...]):
    rec = checked(coverage, "se.semantic_coverage/1")
    row = rec.as_dict()
    pop = _population(population, records)
    binding_equal(row["binding"], pop["binding"])
    verify_record_ref(row["population_ref"], pop)
    dimensions = {d["kind"]: d for d in row["dimensions"]}
    expected_names = {"files", "functions", "regions", "cfg_blocks", "operations", "contexts", "call_sites", "model_sites", "witness_queries"}
    if len(dimensions) != len(row["dimensions"]) or set(dimensions) != expected_names:
        fail(E.STATE_INVALID, "$coverage", "complete distinct dimension table required")
    for name, dim in dimensions.items():
        units = [u for u in population.units if u.dimension == name]
        if dim["population_ref"] != row["population_ref"]:
            fail(E.STATE_INVALID, "$coverage", "population revision differs")
        for state in ("complete", "partial", "failed", "not_run"):
            if dim[state] != sum(u.processing_state == state for u in units):
                fail(E.STATE_INVALID, "$coverage", "processing partition differs from population")
        if dim["semantic_unknown"] != sum(u.semantic_unknown for u in units):
            fail(E.STATE_INVALID, "$coverage", "unknown dimension differs")
        unknown = bool(dim["unknown_sources"])
        if dim["known_total"] is None:
            if not unknown or dim["ratio_basis"] not in ("known_subset", "no_denominator"):
                fail(E.STATE_INVALID, "$coverage", "unknown whole total must stay unknown")
        elif dim["known_total"] != len(units) or unknown:
            fail(E.STATE_INVALID, "$coverage", "known/unknown denominator mismatch")
        if not units and dim["ratio_basis"] != "no_denominator":
            fail(E.STATE_INVALID, "$coverage", "empty denominator cannot claim full coverage")
        if name == "functions" and any(u.dimension == "files" and u.processing_state in ("failed", "not_run") for u in population.units):
            if dim["known_total"] is not None:
                fail(E.STATE_INVALID, "$coverage", "failed parse function count cannot become zero")
    if row["processing_state"] == "complete" and any(u.processing_state != "complete" for u in population.units):
        fail(E.STATE_INVALID, "$coverage", "complete despite unprocessed population")
    return rec
