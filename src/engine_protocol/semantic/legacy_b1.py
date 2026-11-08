# 固定B1适配保留原正文、版本、生产者及原attempt，不靠转换覆盖旧事实。
"""Pinned B1 adapter; original bodies/version/producer/attempt stay intact."""

from dataclasses import dataclass
from pathlib import PurePosixPath
from ..schema_registry import validate as b1_validate
from ..canonical import loads_canonical as b1_loads
from ..artifacts import ArtifactContext, verify_directory as b1_directory, record_id as b1_record_id
from ..versions import RECORD_SCHEMAS as B1_RECORD_SCHEMAS
from ..errors import ProtocolError as B1ProtocolError
from .records import RefValue, JSONValue, canonical, digest, binding_equal
from .references import (TrustedAdmissionContext, reference, require_read,
                         verify_ref_bytes, verify_record_ref)
from .errors import SemanticErrorCode as E, fail, from_b1
from .versions import MAX_MEMBERS, MAX_EVIDENCE_BYTES


@dataclass(frozen=True)
class LegacyFactsetMaterial:
    header_ref: RefValue
    header_bytes: bytes
    # Exact granted wrapper plus bytes, no arbitrary resolver or path scan.
    artifacts: tuple[tuple[RefValue, bytes], ...]


@dataclass(frozen=True)
class LegacyFactsetReceipt:
    header_ref: RefValue
    header: dict[str, JSONValue]
    records: tuple[tuple[str, str, dict[str, JSONValue]], ...]
    artifact_refs: tuple[RefValue, ...]


# 显式B1族引用先核当前授权与原字节，再走固定B1 schema；对象身份和旧wire版本不能重写。
def validate_legacy_ref(wrapper: RefValue, *, data: bytes, grants: tuple,
                        context: TrustedAdmissionContext):
    ref = reference(wrapper)
    if not ref["family"].startswith("b1_"):
        fail(E.VERSION_UNSUPPORTED, "$legacy", "explicit B1 family required")
    require_read(ref, grants=grants, context=context)
    verify_ref_bytes(ref, data)
    obj = ref["object"]
    try:
        if ref["family"] == "b1_content":
            return b1_validate("se.content_ref/1", obj)
        sid = obj.get("object_schema", obj.get("artifact_schema"))
        body = b1_loads(data, max_bytes=16_777_216)
        record = b1_validate(sid, body)
    except B1ProtocolError as error:
        raise from_b1(error) from error
    if ref["family"] == "b1_object":
        verify_record_ref(ref, body)
    elif body.get("protocol_version") != "1.0.0-rc1":
        fail(E.VERSION_UNSUPPORTED, "$legacy", "old body wire not retained")
    if all(k in body for k in ("run_id", "job_id", "attempt_id", "manifest_sha256")):
        if ref["family"] == "b1_artifact":
            binding_equal(body, obj)
    return record


# 仅接收完整typed旧index材料，原根必须有唯一传输产物，所有成员同生产者／attempt并在精确闭包中。
def validate_legacy_factset(material: LegacyFactsetMaterial, *, grants: tuple,
                            context: TrustedAdmissionContext) -> LegacyFactsetReceipt:
    if not isinstance(material, LegacyFactsetMaterial):
        fail(E.SCHEMA_INVALID, "$legacy", "typed factset material required")
    header = validate_legacy_ref(material.header_ref, data=material.header_bytes,
                                 grants=grants, context=context).as_dict()
    if header["schema"] != "se.factset_header/1" or header["analysis_stage"] != "index":
        fail(E.VERSION_UNSUPPORTED, "$legacy", "only frozen B1 index facts accepted")
    if len(material.artifacts) > MAX_MEMBERS or sum(len(raw) for _, raw in material.artifacts) > MAX_EVIDENCE_BYTES:
        fail(E.BUDGET_LIMIT, "$legacy", "legacy input material bound")
    by_path = {}
    by_key = {}
    for wrapper, raw in material.artifacts:
        ref = reference(wrapper)
        if ref["family"] != "b1_artifact":
            fail(E.SCHEMA_INVALID, "$legacy", "B1 ArtifactRef required")
        obj = ref["object"]
        binding_equal(obj, header)
        require_read(ref, grants=grants, context=context)
        verify_ref_bytes(ref, raw)
        path = obj["relative_path"]
        if path.casefold() in {p.casefold() for p in by_path} or digest(ref) in by_key:
            fail(E.ARTIFACT_INTEGRITY, "$legacy", "duplicate transport artifact")
        by_path[path] = raw
        by_key[digest(ref)] = (ref, raw)
    roots = [(ref, raw) for ref, raw in by_key.values()
             if ref["object"]["artifact_schema"] == "se.factset_header/1"
             and raw == material.header_bytes]
    if len(roots) != 1:
        fail(E.ARTIFACT_INTEGRITY, "$legacy", "header object lacks unique original job artifact")
    transport = roots[0][0]["object"]
    producer = (transport["producer_id"], transport["producer_version"])
    if any((ref["object"]["producer_id"], ref["object"]["producer_version"]) != producer for ref, _ in by_key.values()):
        fail(E.ARTIFACT_INTEGRITY, "$legacy", "producer changed within B1 factset")
    prefix = str(PurePosixPath(transport["relative_path"]).parent) + "/"
    artifact_context = ArtifactContext(
        binding=header, output_prefix=prefix,
        allowed_schemas=frozenset({"se.factset_header/1", "se.directory_index/1", "se.coverage/1", *B1_RECORD_SCHEMAS.values()}),
        producer_id=producer[0], producer_version=producer[1],
        analyzer_ref=header["analyzer_ref"], dependency_refs=tuple(header["dependency_refs"]),
        max_total_bytes=MAX_EVIDENCE_BYTES, max_members=MAX_MEMBERS)

    # 只读管理侧已提供的精确成员字节，不扫描目录寻找同名替代品。
    def read(path: str, limit: int) -> bytes:
        raw = by_path.get(path)
        if raw is None or len(raw) > limit:
            fail(E.ARTIFACT_INTEGRITY, "$legacy", "missing/oversize declared member")
        return raw

    rows = []
    required = []
    for kind, field in (("node", "node_directory_ref"), ("edge", "edge_directory_ref"),
                        ("index", "index_directory_ref"), ("diagnostic", "diagnostics_directory_ref")):
        wrapper = {"family": "b1_artifact", "object": header[field]}
        required.append(digest(wrapper))
        if digest(wrapper) not in by_key:
            fail(E.ARTIFACT_INTEGRITY, "$legacy", "header directory missing")
        raw = by_key[digest(wrapper)][1]
        try:
            directory = b1_loads(raw, max_bytes=16_777_216)
            if directory["factset_id"] != header["id"] or directory["record_kind"] != kind:
                fail(E.ARTIFACT_INTEGRITY, "$legacy", "directory factset/kind differs")
            for member in directory["members"]:
                matching = [ref for ref, data in by_key.values() if ref["object"]["relative_path"] == member["path"]
                            and ref["object"]["artifact_schema"] == B1_RECORD_SCHEMAS[kind]
                            and ref["object"]["bytes"] == member["bytes"] and ref["object"]["sha256"] == member["sha256"]]
                if len(matching) != 1:
                    fail(E.ARTIFACT_INTEGRITY, "$legacy", "page lacks exact committed transport")
                required.append(digest(matching[0]))
            b1_directory(directory, read, artifact_context,
                         consume=lambda row, k=kind: rows.append((k, b1_record_id(k, row), row)))
        except B1ProtocolError as error:
            raise from_b1(error) from error
    coverage_wrapper = {"family": "b1_artifact", "object": header["coverage_ref"]}
    if digest(coverage_wrapper) not in by_key:
        fail(E.ARTIFACT_INTEGRITY, "$legacy", "original coverage absent")
    validate_legacy_ref(coverage_wrapper, data=by_key[digest(coverage_wrapper)][1], grants=grants, context=context)
    required += [digest(coverage_wrapper), digest(roots[0][0])]
    if set(required) != set(by_key):
        fail(E.ARTIFACT_INTEGRITY, "$legacy", "undeclared B1 material outside header closure")
    return LegacyFactsetReceipt(material.header_ref, header, tuple(rows),
                                tuple(ref for ref, _ in sorted(by_key.values(), key=lambda x: digest(x[0]))))
