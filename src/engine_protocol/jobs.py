# 索引任务准入的封闭契约；真实批准、当前就绪及读取授权由管理侧上下文提供，不由Worker自行宣称。
"""Closed index-job admission checks. All real approval/readiness facts come from M."""

from dataclasses import dataclass
from typing import Any, TypedDict

from .bindings import SnapshotBinding, JobBinding, ValidatedRecord, assert_binding
from .canonical import object_digest
from .errors import ErrorCode as E, fail
from .references import (
    ObjectRef, ArtifactRef, ReadGrant, ReadContext, check_grant, require_read,
    verify_object_ref,
)
from .schema_registry import validate
from .sources import validate_manifest
from .versions import ENABLED_TASKS


class IndexOptions(TypedDict):
    frontend_refs: list[ObjectRef]
    previous_factset_ref: ObjectRef | None
    include_declarations: bool


class CancelChannel(TypedDict):
    kind: str
    logical_root: str
    relative_path: str
    request_schema: str
    poll_interval_ms: int


class EngineJobIndex(JobBinding):
    schema: str
    protocol_version: str
    id: str
    manifest_ref: ObjectRef
    plan_ref: None
    task_kind: str
    input_artifacts: list[ArtifactRef]
    capability_release_ref: ObjectRef
    policy_ref: ObjectRef
    budget_ref: ObjectRef
    read_grants: list[ReadGrant]
    cancel_channel: CancelChannel
    index_options: IndexOptions


class PolicyView(SnapshotBinding):
    schema: str
    protocol_version: str
    id: str
    mode: str
    allowed_task_kinds: list[str]
    allowed_capability_cells: list[str]
    source_inventory_ref: ObjectRef
    allowed_artifact_schemas: list[str]
    external_io: str
    holdout_access: bool


class BudgetView(SnapshotBinding):
    schema: str
    protocol_version: str
    id: str
    memory_bytes: int
    cpu_millis: int
    wall_time_ms: int
    parse_time_ms: int
    cancel_poll_ms: int
    max_files: int
    max_file_bytes: int
    max_source_bytes: int
    max_nodes: int
    max_edges: int
    max_members: int
    max_evidence_bytes: int
    max_stderr_bytes: int
    model_requests: int
    network_requests: int
    automatic_retries: int


class CapabilityCell(TypedDict):
    id: str
    language: str
    framework: None
    api: None
    method_id: str
    semantic_depth: str
    registered: bool
    implemented: bool
    acceptance_refs: list[ObjectRef]


class CapabilityReleaseView(SnapshotBinding):
    schema: str
    protocol_version: str
    id: str
    version: str
    state: str
    implementation_refs: list[ObjectRef]
    dependency_refs: list[ObjectRef]
    cells: list[CapabilityCell]
    acceptance_refs: list[ObjectRef]
    approval_ref: ObjectRef | None
    license_refs: list[ObjectRef]


# 受信上下文固定获准摘要、当前能力格和读取环境；实验模式还需显式开启。
@dataclass(frozen=True)
class AdmissionContext:
    read: ReadContext
    approved_policy_digests: frozenset[str]
    approved_budget_digests: frozenset[str]
    approved_release_digests: frozenset[str]
    ready_capability_cells: frozenset[str]
    allow_experimental: bool = False


# 对象规范摘要必须命中管理侧获准集合，同名策略或版本标签不能替代批准事实。
def _approved(value: dict[str, Any], allowed: frozenset[str], path: str) -> None:
    if object_digest(value) not in allowed:
        fail(E.CAPABILITY_NOT_ADMITTED, path, "no trusted M approval fact")


# 按固定任务类型、清单／策略／预算／发布引用、能力格和源授权精确集合逐层准入。
# 生产模式还需批准发布与对应验收引用；这属于资料准入，不独立证明执行器当前运行行为。
def validate_index_job(
    job: dict[str, Any], *, manifest: dict[str, Any], inventory: dict[str, Any],
    policy: dict[str, Any], budget: dict[str, Any], capability: dict[str, Any],
    frontends: list[dict[str, Any]], context: AdmissionContext,
) -> ValidatedRecord:
    if type(job) is not dict or job.get("task_kind") not in ENABLED_TASKS:
        fail(E.TASK_NOT_ENABLED, "$.task_kind", "task has no B1 enabled schema")
    record = validate("se.engine_job_index/1", job)
    job = record.as_dict()
    manifest = validate_manifest(manifest, inventory).as_dict()
    policy = verify_object_ref(job["policy_ref"], policy, kind="policy_view").as_dict()
    budget = verify_object_ref(job["budget_ref"], budget, kind="budget_view").as_dict()
    capability = verify_object_ref(job["capability_release_ref"], capability, kind="capability_release_view").as_dict()
    verify_object_ref(job["manifest_ref"], manifest, kind="analysis_manifest")
    if job["id"] != job["job_id"] or job["manifest_sha256"] != object_digest(manifest):
        fail(E.ARTIFACT_INTEGRITY, "$job", "job/manifest identity differs")
    for value in (manifest, policy, budget, capability):
        assert_binding(value, job, job=False)
    if manifest["policy_ref"] != job["policy_ref"] or manifest["budget_ref"] != job["budget_ref"]:
        fail(E.SCOPE_MISMATCH, "$job", "manifest profiles differ")
    if policy["source_inventory_ref"] != manifest["source_inventory_ref"]:
        fail(E.SCOPE_MISMATCH, "$policy", "source inventory differs")
    _approved(policy, context.approved_policy_digests, "$policy")
    _approved(budget, context.approved_budget_digests, "$budget")
    _approved(capability, context.approved_release_digests, "$capability")
    if capability["state"] == "withdrawn":
        fail(E.CAPABILITY_NOT_ADMITTED, "$capability", "release withdrawn")
    if policy["mode"] == "production":
        if capability["state"] != "approved" or capability["approval_ref"] is None or not capability["acceptance_refs"]:
            fail(E.CAPABILITY_NOT_ADMITTED, "$capability", "production needs accepted approved release")
    elif not context.allow_experimental:
        fail(E.CAPABILITY_NOT_ADMITTED, "$policy.mode", "experimental/calibration mode not approved")
    if len(inventory["entries"]) > budget["max_files"] or sum(x["bytes"] for x in manifest["files"]) > budget["max_source_bytes"]:
        fail(E.BUDGET_LIMIT, "$manifest", "source population exceeds job budget")
    if any(x["bytes"] > budget["max_file_bytes"] for x in manifest["files"]):
        fail(E.BUDGET_LIMIT, "$manifest.files", "individual source exceeds job budget")
    if job["cancel_channel"]["poll_interval_ms"] != budget["cancel_poll_ms"]:
        fail(E.SCHEMA_INVALID, "$cancel_channel", "poll limit differs from budget")
    requirements = manifest["language_frontends"]
    frontend_refs = job["index_options"]["frontend_refs"]
    if len(requirements) != len(frontends) or len(frontends) != len(frontend_refs):
        fail(E.ARTIFACT_INTEGRITY, "$frontends", "frontend set differs")
    seen_languages: set[str] = set()
    for requirement, reference, frontend in zip(requirements, frontend_refs, frontends):
        verify_object_ref(reference, frontend, kind="frontend_descriptor")
        assert_binding(frontend, job, job=False)
        if any(frontend[k] != requirement[k] for k in requirement):
            fail(E.ARTIFACT_INTEGRITY, "$frontends", "frontend requirement differs")
        if frontend["language"] in seen_languages:
            fail(E.SCHEMA_INVALID, "$frontends", "duplicate language")
        seen_languages.add(frontend["language"])
    cells = capability["cells"]
    if len({cell["id"] for cell in cells}) != len(cells):
        fail(E.SCHEMA_INVALID, "$capability.cells", "duplicate capability cell")
    selected = [cell for cell in cells if cell["language"] in seen_languages]
    expected = {(language, method) for language in seen_languages for method in ("parse", "index")}
    if {(cell["language"], cell["method_id"]) for cell in selected} != expected or len(selected) != len(expected):
        fail(E.CAPABILITY_NOT_ADMITTED, "$capability.cells", "missing/ambiguous parse-index grid")
    for cell in selected:
        if not cell["registered"] or not cell["implemented"] or cell["id"] not in policy["allowed_capability_cells"] or cell["id"] not in context.ready_capability_cells:
            fail(E.CAPABILITY_NOT_ADMITTED, "$capability.cells", "cell not implemented/allowed/currently ready")
        if cell["semantic_depth"] != ("syntax" if cell["method_id"] == "parse" else "index"):
            fail(E.SCHEMA_INVALID, "$capability.cells", "method/depth mismatch")
        if policy["mode"] == "production" and not cell["acceptance_refs"]:
            fail(E.CAPABILITY_NOT_ADMITTED, "$capability.cells", "cell lacks scoped acceptance")
    grants = job["read_grants"]
    grant_ids = [grant["id"] for grant in grants]
    if len(grant_ids) != len(set(grant_ids)):
        fail(E.SCHEMA_INVALID, "$read_grants", "duplicate grant id")
    for grant in grants:
        check_grant(grant, job, context.read)
    sources = {object_digest(item["content_ref"]) for item in manifest["files"]}
    granted_sources = {object_digest(item) for grant in grants for item in grant["source_refs"]}
    if sources != granted_sources:
        fail(E.REFERENCE_UNAUTHORIZED, "$read_grants", "source grants do not exactly match manifest")
    for item in manifest["files"]:
        require_read(item["content_ref"], grants, job, context.read)
    inputs = job["input_artifacts"]
    if {object_digest(item) for item in inputs} != {object_digest(item) for grant in grants for item in grant["artifact_refs"]}:
        fail(E.REFERENCE_UNAUTHORIZED, "$input_artifacts", "cache inputs/grants differ")
    previous = job["index_options"]["previous_factset_ref"]
    if previous is None:
        if inputs or any(grant["purpose"] == "incremental_cache" for grant in grants):
            fail(E.REFERENCE_UNAUTHORIZED, "$input_artifacts", "cache not requested")
    else:
        roots = [item for item in inputs if item["kind"] == "factset_header" and item["artifact_schema"] == previous["object_schema"] and item["sha256"] == previous["sha256"] and item["bytes"] == previous["bytes"]]
        if len(roots) != 1:
            fail(E.ARTIFACT_INTEGRITY, "$previous_factset_ref", "cache root not unique/in inputs")
        assert_binding(roots[0], previous, job=False)
        for item in inputs:
            require_read(item, grants, job, context.read)
    return record


# 只验证明确申请且已授权的缓存根及所需成员，复用／失效与跨快照重映射仍由引擎负责。
def verify_previous_factset(job: dict[str, Any], header: dict[str, Any], context: ReadContext) -> ValidatedRecord:
    """Verify the explicit cache root after M supplies its granted bytes.

    This does not reuse nodes or declare cache hits. E must still invalidate by
    source/frontend/analyzer/dependency identity and remap to the new snapshot.
    """
    validate("se.engine_job_index/1", job)
    reference = job["index_options"]["previous_factset_ref"]
    if reference is None:
        fail(E.REFERENCE_UNAUTHORIZED, "$cache", "cache not requested")
    record = verify_object_ref(reference, header, kind="factset_header")
    roots = [item for item in job["input_artifacts"] if item["kind"] == "factset_header" and item["sha256"] == reference["sha256"] and item["bytes"] == reference["bytes"]]
    if len(roots) != 1:
        fail(E.ARTIFACT_INTEGRITY, "$cache", "cache root not unique")
    assert_binding(roots[0], header)
    require_read(roots[0], job["read_grants"], job, context)
    inputs = {object_digest(item) for item in job["input_artifacts"]}
    for field in ("node_directory_ref", "edge_directory_ref", "index_directory_ref", "diagnostics_directory_ref", "coverage_ref"):
        artifact = header[field]
        if object_digest(artifact) not in inputs:
            fail(E.REFERENCE_UNAUTHORIZED, "$cache", "cache member not in exact job inputs")
        require_read(artifact, job["read_grants"], job, context)
    return record
