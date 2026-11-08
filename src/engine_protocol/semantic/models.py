# 声明式模型效果只作为受限输入；模型是否允许、是否撤回与真实模型执行分别处理。
"""Declarative effect inputs and current permission/withdrawal checks only."""

from dataclasses import dataclass
from .records import RecordLike, checked, digest, binding_equal
from .references import TrustedAdmissionContext, verify_record_ref, require_read, ref_key
from .errors import SemanticErrorCode as E, fail


# 描述符和效果均由调用方显式提供，缺输入不能自动抓取或按名称猜版本。
@dataclass(frozen=True)
class ModelInputs:
    descriptors: tuple[RecordLike, ...] = ()
    effects: tuple[RecordLike, ...] = ()


# 描述符集合须与策略精确一致，逐项核允许／撤回、许可及效果引用；空模型包也必须有明确原因。
def validate_model_bundle(bundle: RecordLike, *, descriptors: tuple[RecordLike, ...],
                          effects: tuple[RecordLike, ...], policy: RecordLike,
                          release: RecordLike, context: TrustedAdmissionContext):
    record = checked(bundle, "se.semantic_model_bundle/1")
    value = record.as_dict()
    policy_data = checked(policy, "se.semantic_policy_view/1").as_dict()
    release_data = checked(release, "se.semantic_capability_release/1").as_dict()
    binding_equal(value["snapshot"], context.current_binding, snapshot=True)
    if release_data["status"] == "withdrawn":
        fail(E.CAPABILITY_NOT_ADMITTED, "$release", "release withdrawn")
    by_hash = {checked(x, "se.semantic_model_descriptor/1").sha256: checked(x).as_dict() for x in descriptors}
    effect_rows = {checked(x, "se.semantic_model_effect/1").sha256: checked(x).as_dict() for x in effects}
    if len(by_hash) != len(descriptors) or len(effect_rows) != len(effects):
        fail(E.MODEL_NOT_ALLOWED, "$models", "duplicate model/effect input")
    wanted = {ref["object"]["sha256"] for ref in value["descriptor_refs"]}
    if wanted != set(by_hash):
        fail(E.MODEL_NOT_ALLOWED, "$models", "descriptor set drift")
    if {digest(r) for r in value["descriptor_refs"]} != {digest(r) for r in policy_data["allowed_model_refs"]}:
        fail(E.MODEL_NOT_ALLOWED, "$models", "model set differs from policy")
    if not wanted:
        if effects or value["empty_reason"] != "explicit_no_external_models":
            fail(E.MODEL_NOT_ALLOWED, "$models", "frozen empty bundle required")
        return record
    used_effects = set()
    for ref in value["descriptor_refs"]:
        model_hash = ref["object"]["sha256"]
        if model_hash in context.withdrawn_model_digests:
            fail(E.MODEL_WITHDRAWN, "$models", "model revision currently withdrawn")
        if model_hash not in context.allowed_model_digests:
            fail(E.MODEL_NOT_ALLOWED, "$models", "model revision not currently allowed")
        model = by_hash[model_hash]
        verify_record_ref(ref, model)
        binding_equal(model["snapshot"], value["snapshot"], snapshot=True)
        if not model["license_refs"] or not model["provenance_refs"]:
            fail(E.MODEL_NOT_ALLOWED, "$models", "license/provenance absent")
        if any(ref_key(x) not in context.trusted_license_digests for x in model["license_refs"]):
            fail(E.MODEL_NOT_ALLOWED, "$models", "license not approved")
        for effect_ref in model["effect_refs"]:
            eh = effect_ref["object"]["sha256"]
            effect = effect_rows.get(eh)
            if effect is None:
                fail(E.MODEL_NOT_ALLOWED, "$effect", "effect bytes absent")
            verify_record_ref(effect_ref, effect)
            if effect["selector"]["language"] != model["language"]:
                fail(E.MODEL_NOT_ALLOWED, "$effect", "effect language mismatch")
            if any(ref_key(x) not in context.trusted_license_digests for x in effect["license_refs"]):
                fail(E.MODEL_NOT_ALLOWED, "$effect", "effect license not approved")
            used_effects.add(eh)
    if used_effects != set(effect_rows):
        fail(E.MODEL_NOT_ALLOWED, "$models", "undeclared effect input")
    return record
