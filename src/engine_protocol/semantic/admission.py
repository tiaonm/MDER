# 语义任务准入核当前管理事实和精确输入闭合，不把摘要相等当作授权。
"""Semantic admission requires current host facts and exact approved inputs."""

from .records import RecordLike, checked, binding_equal, digest
from .references import (TrustedAdmissionContext, require_read, verify_record_ref,
                         reference, ref_key)
from .manifests import validate_manifest, validate_source_scope
from .models import ModelInputs, validate_model_bundle
from .legacy_b1 import LegacyFactsetMaterial, validate_legacy_factset
from .errors import SemanticErrorCode as E, fail


# 递归枚举显式family/object引用，发现引用后仍须按当前grants逐项准入。
def _refs(value: object):
    if type(value) is dict:
        if set(value) == {"family", "object"}:
            yield reference(value)
        else:
            for child in value.values():
                yield from _refs(child)
    elif type(value) is list:
        for child in value:
            yield from _refs(child)


# 任务、计划、策略、预算、发布和实现必须同版绑定，获准能力及当前读取许可分别核对。
# 生产模式要求集成验收，工程预算例外需具名批准；模型与旧B1材料也不得绕过固定输入集合。
def validate_semantic_job(job: RecordLike, *, manifest: RecordLike, source_inventory: dict,
                          e1_inputs: tuple[LegacyFactsetMaterial, ...], plan: RecordLike,
                          expectation_sources: tuple[RecordLike, ...], policy: RecordLike,
                          budget: RecordLike, release: RecordLike, frontends: tuple[RecordLike, ...],
                          implementation: RecordLike, model_bundle: RecordLike,
                          model_descriptors: ModelInputs, grants: tuple[RecordLike, ...],
                          context: TrustedAdmissionContext):
    jrec = checked(job, "se.engine_job_semantic/1")
    j = jrec.as_dict()
    binding_equal(j["binding"], context.current_binding)
    rows = {}
    for key, value, sid in (
        ("manifest", manifest, "se.semantic_manifest/1"), ("plan", plan, "se.semantic_plan/1"),
        ("policy", policy, "se.semantic_policy_view/1"), ("budget", budget, "se.semantic_budget_view/1"),
        ("capability_release", release, "se.semantic_capability_release/1"),
        ("implementation", implementation, "se.semantic_implementation_view/1"),
        ("model_bundle", model_bundle, "se.semantic_model_bundle/1")):
        rec = checked(value, sid)
        row = rec.as_dict()
        binding_equal(row["snapshot"], j["binding"], snapshot=True)
        verify_record_ref(j[key + "_ref"], rec)
        rows[key] = row
    m, p, pol, b, rel, impl = (rows[k] for k in ("manifest", "plan", "policy", "budget", "capability_release", "implementation"))
    if digest(m) != j["binding"]["manifest_sha256"]:
        fail(E.ARTIFACT_INTEGRITY, "$manifest", "binding manifest digest differs")
    if digest(p) not in context.trusted_plan_digests:
        fail(E.PLAN_NOT_APPROVED, "$plan", "plan not approved by current M")
    if digest(rel) not in context.trusted_capability_digests or rel["status"] == "withdrawn":
        fail(E.CAPABILITY_NOT_ADMITTED, "$release", "release not admitted for this attempt")
    if p["purpose"] != pol["purpose"]:
        fail(E.SCOPE_MISMATCH, "$purpose", "plan and policy differ")
    if p["purpose"] == "production" and (rel["status"] != "admitted" or not rel["accepted_engineering_refs"] or not rel["accepted_integration_refs"]):
        fail(E.CAPABILITY_NOT_ADMITTED, "$release", "production requires accepted integration")
    if not set(p["capability_cells"]) <= set(rel["capability_cells"]) & set(pol["allowed_cells"]):
        fail(E.CAPABILITY_NOT_ADMITTED, "$cells", "unadmitted capability cell")
    for key in ("policy_ref", "budget_ref", "implementation_ref", "model_bundle_ref"):
        if j[key] != m[key] or j[key] != p[key]:
            fail(E.SCOPE_MISMATCH, "$inputs", "plan/manifest/job input revision differs")
    if p["source_manifest_ref"] != j["manifest_ref"]:
        fail(E.SCOPE_MISMATCH, "$plan", "plan targets another manifest")
    if j["source_inventory_ref"] != m["source_inventory_ref"] or j["source_inventory_ref"] != pol["allowed_source_inventory_ref"]:
        fail(E.SCOPE_MISMATCH, "$inventory", "source inventory differs")
    if (j["e1_factset_refs"] != m["e1_factset_refs"] or j["frontend_refs"] != m["frontend_refs"]
            or j["expectation_source_refs"] != p["expectation_source_refs"]):
        fail(E.SCOPE_MISMATCH, "$inputs", "reference collections differ")
    if rel["component_ref"] != j["implementation_ref"] or rel["dependency_refs"] != impl["dependency_refs"]:
        fail(E.CAPABILITY_NOT_ADMITTED, "$release", "implementation/dependency pins differ")
    mode = b["graph_accounting"]
    if mode != impl["graph_accounting"] or mode not in rel["allowed_budget_accounting"]:
        fail(E.CAPABILITY_NOT_ADMITTED, "$budget", "accounting mode not implemented/admitted")
    if mode == "cumulative_reservation_shared":
        deviation = b["deviation_ref"]
        if (p["purpose"] != "engineering" or deviation is None
                or ref_key(deviation) not in context.trusted_deviation_digests
                or deviation not in p["deviation_refs"]):
            fail(E.CAPABILITY_NOT_ADMITTED, "$budget", "cumulative engineering deviation not approved")
    elif b["deviation_ref"] is not None:
        fail(E.SCOPE_MISMATCH, "$budget", "unneeded accounting deviation")
    if {digest(checked(g).as_dict()) for g in grants} != {digest(g) for g in j["read_grants"]}:
        fail(E.REFERENCE_UNAUTHORIZED, "$grants", "M supplied grant set differs from job")
    if p["purpose"] == "production" and any(checked(g)["purpose"] != "semantic_analyze" for g in grants):
        fail(E.REFERENCE_UNAUTHORIZED, "$grants", "engineering grants cannot authorize production")
    for key in ("manifest_ref", "plan_ref", "capability_release_ref", "policy_ref", "budget_ref",
                "implementation_ref", "model_bundle_ref", "source_inventory_ref"):
        require_read(j[key], grants=grants, context=context)
    validate_manifest(manifest, source_inventory=source_inventory, grants=grants, context=context)
    validate_source_scope(plan, source_inventory, grants=grants, context=context)
    expect = {checked(x, "se.semantic_expectation_source/1").sha256: checked(x).as_dict() for x in expectation_sources}
    if len(expect) != len(expectation_sources) or set(expect) != {r["object"]["sha256"] for r in p["expectation_source_refs"]}:
        fail(E.PLAN_NOT_APPROVED, "$expectations", "expectation source set differs")
    for ref in p["expectation_source_refs"]:
        row = expect[ref["object"]["sha256"]]
        verify_record_ref(ref, row)
        if p["purpose"] == "production" and row["visibility"] != "customer_visible":
            fail(E.PLAN_NOT_APPROVED, "$expectations", "engineering-only expectation cannot enter production")
        if not set(p["capability_cells"]) <= set(row["applicable_cells"]):
            fail(E.PLAN_NOT_APPROVED, "$expectations", "expected scope not applicable")
    frontend_rows = {checked(f, "se.semantic_frontend_view/1").sha256: checked(f).as_dict() for f in frontends}
    if len(frontend_rows) != len(frontends) or set(frontend_rows) != {r["object"]["sha256"] for r in j["frontend_refs"]}:
        fail(E.INPUT_UNAVAILABLE, "$frontends", "frontend inputs differ")
    for ref in j["frontend_refs"]:
        verify_record_ref(ref, frontend_rows[ref["object"]["sha256"]])
    licensing_rows = [impl, rel, *frontend_rows.values()]
    if any(not row["license_refs"] for row in licensing_rows):
        fail(E.CAPABILITY_NOT_ADMITTED, "$license", "component/frontend license evidence absent")
    if any(ref_key(r) not in context.trusted_license_digests for row in licensing_rows for r in row["license_refs"]):
        fail(E.CAPABILITY_NOT_ADMITTED, "$license", "license evidence not approved")
    all_inputs = [m, p, pol, b, rel, impl, rows["model_bundle"], *expect.values(), *frontend_rows.values()]
    if not isinstance(model_descriptors, ModelInputs):
        fail(E.MODEL_NOT_ALLOWED, "$models", "explicit typed ModelInputs required")
    all_inputs += [checked(v).as_dict() for v in model_descriptors.descriptors + model_descriptors.effects]
    for row in all_inputs:
        for ref in _refs(row):
            require_read(ref, grants=grants, context=context)
    validate_model_bundle(model_bundle, descriptors=model_descriptors.descriptors,
                          effects=model_descriptors.effects, policy=policy, release=release, context=context)
    legacy = [validate_legacy_factset(x, grants=grants, context=context) for x in e1_inputs]
    if {digest(x.header_ref) for x in legacy} != {digest(x) for x in j["e1_factset_refs"]} or len(legacy) != len(j["e1_factset_refs"]):
        fail(E.ARTIFACT_INTEGRITY, "$e1", "E1 material set differs")
    declared_inputs = {digest(x["header_ref"]): x for x in j["e1_inputs"]}
    if len(declared_inputs) != len(j["e1_inputs"]) or set(declared_inputs) != {digest(x.header_ref) for x in legacy}:
        fail(E.ARTIFACT_INTEGRITY, "$e1", "E1 transport declarations differ")
    for receipt in legacy:
        if {digest(r) for r in receipt.artifact_refs} != {digest(r) for r in declared_inputs[digest(receipt.header_ref)]["artifact_refs"]}:
            fail(E.ARTIFACT_INTEGRITY, "$e1", "E1 original artifact identity differs")
    included = [x for x in source_inventory["entries"] if x["disposition"] == "included"]
    caps = b["algorithm_caps"]
    if (len(included) > caps["files"] or sum(x["bytes"] for x in included) > caps["inventory_bytes"]
            or any(x["bytes"] > caps["file_bytes"] for x in included)):
        fail(E.BUDGET_LIMIT, "$sources", "source population exceeds approved budget")
    return jrec
