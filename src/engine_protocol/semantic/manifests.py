# 语义清单绑定原inventory，不重写索引任务；源集合包含重复内容文件的原始成员次数。
"""Semantic manifest binds the original inventory, not a rewritten index job."""

from ..sources import validate_inventory
from ..errors import ProtocolError as B1ProtocolError
from .records import RecordLike, checked, payload, binding_equal, digest
from .references import verify_record_ref, require_read, TrustedAdmissionContext
from .errors import SemanticErrorCode as E, fail, from_b1


# 核同快照与原inventory引用，所有前端／实现／模型及许可引用逐项要求当前读取授权。
def validate_manifest(manifest: RecordLike, *, source_inventory: dict,
                      grants: tuple[RecordLike, ...], context: TrustedAdmissionContext):
    record = checked(manifest, "se.semantic_manifest/1")
    data = record.as_dict()
    binding_equal(data["snapshot"], context.current_binding, snapshot=True)
    try:
        validate_inventory(source_inventory)
    except B1ProtocolError as error:
        raise from_b1(error) from error
    binding_equal(source_inventory, data["snapshot"], snapshot=True)
    verify_record_ref(data["source_inventory_ref"], source_inventory)
    for ref in [data["source_inventory_ref"], data["policy_ref"], data["budget_ref"],
                data["implementation_ref"], data["model_bundle_ref"], *data["frontend_refs"],
                *data["license_refs"], *data["e1_factset_refs"]]:
        require_read(ref, grants=grants, context=context)
    if not data["frontend_refs"]:
        fail(E.INPUT_UNAVAILABLE, "$manifest", "frontend identity absent")
    return record


# scope引用须覆盖全部included成员并保留大小摘要的多重性，不能用相同内容去重缩小分母。
def validate_source_scope(plan: RecordLike, inventory: dict, *, grants: tuple,
                           context: TrustedAdmissionContext) -> None:
    data = checked(plan, "se.semantic_plan/1").as_dict()
    refs = data["scope_source_refs"]
    entries = [x for x in inventory["entries"] if x["disposition"] == "included"]
    if len(refs) != len(entries):
        fail(E.SCOPE_MISMATCH, "$plan", "approved source set is not full included inventory")
    if len({x["object"]["content_id"] for x in refs}) != len(refs):
        fail(E.SCOPE_MISMATCH, "$plan", "source content identities not unique")
    # Repeated equal-content files remain distinct inventory members, never deduplicated away.
    expected = sorted((x["bytes"], x["sha256"]) for x in entries)
    actual = sorted((x["object"]["bytes"], x["object"]["sha256"]) for x in refs)
    if actual != expected:
        fail(E.ARTIFACT_INTEGRITY, "$source", "source bytes do not match inventory multiplicity")
    for ref in refs:
        binding_equal(ref["object"], inventory, snapshot=True)
        require_read(ref, grants=grants, context=context)
