# 覆盖统计的分母来自固定输入清单和能力格；完成率只表示处理覆盖，不能作为安全评分。
"""Versioned populations and unit accounting; no source/label-derived security score."""

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping, TypedDict

from .bindings import JobBinding, ValidatedRecord, assert_binding, binding_dict
from .canonical import object_digest
from .errors import ErrorCode as E, fail
from .schema_registry import validate
from .references import ObjectRef, ArtifactRef, LocalRecordRef, verify_object_ref
from .sources import validate_manifest


class CoveragePopulation(TypedDict):
    id: str
    unit_kind: str
    scope_key: str
    definition_ref: ObjectRef


class CoverageUnit(TypedDict):
    unit_id: str
    population_id: str
    disposition: str
    processing_state: str | None
    reason_code: str | None
    artifact_refs: list[ArtifactRef]


class CoverageGap(TypedDict):
    code: str
    unit_refs: list[str]
    detail: str


class CoverageDocument(JobBinding):
    schema: str
    protocol_version: str
    populations: list[CoveragePopulation]
    unit_records: list[CoverageUnit]
    gaps: list[CoverageGap]
    diagnostic_refs: list[LocalRecordRef]


@dataclass(frozen=True)
class UnitSpec:
    population_id: str
    disposition: str
    reason_code: str | None
    source_path: str | None = None
    phase: str | None = None
    capability_id: str | None = None
    language: str | None = None


# 保存任务绑定、分母定义摘要和逐单元规格的只读映射，观察结果不能重新定义覆盖范围。
@dataclass(frozen=True)
class CoveragePlan:
    binding: Mapping[str, str]
    population_digests: Mapping[str, str]
    units: Mapping[str, UnitSpec]


@dataclass(frozen=True)
class PopulationCounts:
    total: int
    planned: int
    attempted: int
    complete: int
    partial: int
    failed: int
    not_run: int
    excluded: int
    unsupported: int

    # 没有planned单元时返回None，避免把无适用输入解释为零覆盖或全部完成。
    @property
    def completion_fraction(self) -> tuple[int, int] | None:
        return (self.complete, self.planned) if self.planned else None


def unit_id(kind: str, key: str) -> str:
    return "u." + object_digest({"kind": kind, "key": key})


# 从清单、inventory与能力发布定义文件／阶段／能力格分母，不以输出行数倒推应做的工作。
def index_coverage_plan(job: dict[str, Any], manifest: dict[str, Any], inventory: dict[str, Any], capability: dict[str, Any]) -> CoveragePlan:
    """Derive the immutable denominator from M-pinned inputs, not observed output.

    This only defines populations; it does not authorize a job or verify that
    the parser actually executed. Admission/real processing evidence is separate.
    """
    validate("se.engine_job_index/1", job)
    validate_manifest(manifest, inventory)
    validate("se.capability_release_view/1", capability)
    assert_binding(job, manifest, job=False)
    verify_object_ref(job["capability_release_ref"], capability, kind="capability_release_view")
    populations: dict[str, dict[str, Any]] = {
        "files": {"id": "files", "unit_kind": "file", "scope_key": job["snapshot_id"], "definition_ref": manifest["source_inventory_ref"]},
    }
    for phase in ("decode", "parse", "index"):
        pid = "phase." + phase
        populations[pid] = {"id": pid, "unit_kind": "phase", "scope_key": phase, "definition_ref": job["capability_release_ref"]}
    populations["capabilities"] = {"id": "capabilities", "unit_kind": "capability_cell", "scope_key": job["snapshot_id"], "definition_ref": job["capability_release_ref"]}
    units: dict[str, UnitSpec] = {}
    languages = {frontend["language"] for frontend in manifest["language_frontends"]}
    files = {item["path"]: item for item in manifest["files"]}
    for entry in inventory["entries"]:
        path = entry["path"]
        units[unit_id("file", path)] = UnitSpec("files", entry["disposition"], entry["reason_code"], path)
        if entry["disposition"] != "included":
            continue
        for phase in ("decode", "parse", "index"):
            unsupported = phase != "decode" and files[path]["language_hint"] not in languages
            units[unit_id(phase, path)] = UnitSpec(
                "phase." + phase, "unsupported" if unsupported else "included",
                "SOURCE_LANGUAGE_UNSUPPORTED" if unsupported else None, path, phase,
                language=files[path]["language_hint"],
            )
    for cell in capability["cells"]:
        if cell["language"] in languages:
            applicable = any(item["language_hint"] == cell["language"] for item in manifest["files"])
            units[unit_id("capability", cell["id"])] = UnitSpec(
                "capabilities", "included" if applicable else "excluded",
                None if applicable else "NO_APPLICABLE_UNITS", phase=cell["method_id"],
                capability_id=cell["id"], language=cell["language"],
            )
    return CoveragePlan(
        MappingProxyType(binding_dict(job)),
        MappingProxyType({key: object_digest(value) for key, value in populations.items()}),
        MappingProxyType(units),
    )


# 提供生产者使用的固定分母文本；消费侧仍应独立推导plan再核对，不能反信生产者声明。
def population_documents(job: dict[str, Any], manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """Canonical population literals for producers; consumers still derive their own plan."""
    result = [{"id": "files", "unit_kind": "file", "scope_key": job["snapshot_id"], "definition_ref": manifest["source_inventory_ref"]}]
    result += [{"id": "phase." + phase, "unit_kind": "phase", "scope_key": phase, "definition_ref": job["capability_release_ref"]} for phase in ("decode", "parse", "index")]
    result.append({"id": "capabilities", "unit_kind": "capability_cell", "scope_key": job["snapshot_id"], "definition_ref": job["capability_release_ref"]})
    return result


# 核精确分母、原disposition、原因与阶段先后；失败后下游执行或缺阶段的complete都拒绝。
def validate_coverage(value: dict[str, Any], plan: CoveragePlan) -> ValidatedRecord:
    record = validate("se.coverage/1", value)
    value = record.as_dict()
    assert_binding(value, plan.binding)
    pops = value["populations"]
    if len({item["id"] for item in pops}) != len(pops) or {item["id"]: object_digest(item) for item in pops} != dict(plan.population_digests):
        fail(E.ARTIFACT_INTEGRITY, "$coverage.populations", "population definitions differ")
    units = value["unit_records"]
    if len({item["unit_id"] for item in units}) != len(units) or {item["unit_id"] for item in units} != set(plan.units):
        fail(E.ARTIFACT_INTEGRITY, "$coverage.unit_records", "unit denominator differs")
    states: dict[str, dict[str, Any]] = {}
    for item in units:
        spec = plan.units[item["unit_id"]]
        if item["population_id"] != spec.population_id or item["disposition"] != spec.disposition:
            fail(E.ARTIFACT_INTEGRITY, "$coverage.unit_records", "unit reclassified")
        state = item["processing_state"]
        if spec.disposition != "included":
            if state is not None or item["reason_code"] != spec.reason_code:
                fail(E.SCHEMA_INVALID, "$coverage.unit_records", "non-included state/reason differs")
        elif state not in ("complete", "partial", "failed", "not_run") or (state != "complete" and item["reason_code"] is None):
            fail(E.SCHEMA_INVALID, "$coverage.unit_records", "included processing state/reason")
        for artifact in item["artifact_refs"]:
            assert_binding(artifact, plan.binding)
        states[item["unit_id"]] = item
    for gap in value["gaps"]:
        if not gap["unit_refs"] or not set(gap["unit_refs"]) <= set(plan.units):
            fail(E.SCHEMA_INVALID, "$coverage.gaps", "gap lacks affected units or has unknown unit")
    paths = {spec.source_path for spec in plan.units.values() if spec.phase == "decode"}
    for path in paths:
        file_state = states[unit_id("file", path)]["processing_state"]
        phase_records = [states[unit_id(phase, path)] for phase in ("decode", "parse", "index")]
        phase_states = [item["processing_state"] for item in phase_records]
        if file_state == "complete" and phase_states != ["complete"] * 3:
            fail(E.ARTIFACT_INTEGRITY, "$coverage", "complete file has incomplete phases")
        for i, state in enumerate(phase_states[:-1]):
            if state in ("failed", "not_run") and any(s not in ("not_run", None) for s in phase_states[i + 1:]):
                fail(E.ARTIFACT_INTEGRITY, "$coverage", "downstream phase fabricated after failure/not_run")
        if file_state == "not_run" and any(s not in ("not_run", None) for s in phase_states):
            fail(E.ARTIFACT_INTEGRITY, "$coverage", "file marked not_run despite phase attempts")
    for uid, spec in plan.units.items():
        if spec.capability_id is not None and spec.disposition == "included":
            phases = [states[key]["processing_state"] for key, unit in plan.units.items() if unit.source_path is not None and unit.phase == spec.phase and unit.language == spec.language and unit.disposition == "included"]
            cell_state = states[uid]["processing_state"]
            if cell_state == "complete" and (not phases or any(state != "complete" for state in phases)):
                fail(E.ARTIFACT_INTEGRITY, "$coverage", "capability complete despite incomplete applicable phases")
            if cell_state == "not_run" and any(state != "not_run" for state in phases):
                fail(E.ARTIFACT_INTEGRITY, "$coverage", "capability not_run despite applicable attempts")
    return record


# 先完整验证覆盖文档，再按各自population统计；excluded与unsupported不混进planned分母。
def counts(value: dict[str, Any], plan: CoveragePlan) -> dict[str, PopulationCounts]:
    validate_coverage(value, plan)
    result = {}
    for pid in plan.population_digests:
        rows = [item for item in value["unit_records"] if item["population_id"] == pid]
        counter = {name: 0 for name in ("complete", "partial", "failed", "not_run", "excluded", "unsupported")}
        for row in rows:
            counter[row["processing_state"] if row["disposition"] == "included" else row["disposition"]] += 1
        planned = sum(counter[name] for name in ("complete", "partial", "failed", "not_run"))
        result[pid] = PopulationCounts(len(rows), planned, planned - counter["not_run"], **counter)
    return result
