# 索引产物的有界字节与引用闭合校验；读取回调由管理侧注入，校验回执不代表进程退出、提交或清理。
"""Bounded, content-checked artifact handling without opening target paths.

The M caller supplies a bounded reader over its collected attempt-local set.
Callbacks are Python API dependencies, never wire-specified plugins/commands.
Receipts prove the checks performed here, not runtime exit, commit or cleanup.
"""

from dataclasses import dataclass
from typing import Any, Callable, Mapping, TypedDict, Never

from .bindings import JobBinding, ValidatedRecord, assert_binding, binding_dict
from .canonical import canonical_bytes, loads_canonical, object_digest, sha256_bytes
from .coverage import CoveragePlan, counts, validate_coverage
from .errors import ErrorCode as E, fail
from .references import ObjectRef, LocalRecordRef, ArtifactRef, verify_object_ref, verify_ref_bytes
from .schema_registry import decode, validate
from .sources import path_key, validate_path
from .versions import (
    MAX_EVIDENCE_BYTES, MAX_LINE_BYTES, MAX_MANIFEST_BYTES, MAX_MEMBERS,
    MAX_PAGE_BYTES, MAX_PAGE_RECORDS, PROTOCOL_VERSION, RECORD_SCHEMAS,
)

MemberReader = Callable[[str, int], bytes]
RecordConsumer = Callable[[dict[str, Any]], None]


class DirectoryMember(TypedDict):
    ordinal: int
    path: str
    bytes: int
    sha256: str
    record_schema: str
    records: int
    first_key: str | None
    last_key: str | None


class DirectoryIndex(JobBinding):
    schema: str
    protocol_version: str
    factset_id: str
    record_kind: str
    member_count: int
    record_count: int
    members: list[DirectoryMember]


class ResultEnvelope(JobBinding):
    schema: str
    protocol_version: str
    processing_state: str
    termination_reason: str
    factset_ref: ObjectRef | None
    observations: list[Never]
    coverage_ref: ArtifactRef
    artifacts: list[ArtifactRef]
    diagnostics: list[LocalRecordRef]
    proposals: list[Never]


# 固定本次任务绑定、输出前缀、可用schema及生产者身份，不能由单个产物自行扩大读取集合。
@dataclass(frozen=True)
class ArtifactContext:
    binding: Mapping[str, str]
    output_prefix: str
    allowed_schemas: frozenset[str]
    producer_id: str
    producer_version: str
    analyzer_ref: Mapping[str, Any]
    dependency_refs: tuple[Mapping[str, Any], ...] = ()
    max_total_bytes: int = MAX_EVIDENCE_BYTES
    max_members: int = MAX_MEMBERS


@dataclass(frozen=True)
class DirectoryReceipt:
    record_kind: str
    observed_pages: int
    observed_records: int
    observed_bytes: int


@dataclass(frozen=True)
class IndexResultReceipt:
    envelope_sha256: str
    processing_state: str
    observed_artifacts: int
    observed_records: int
    stage: str = "checked_bytes_and_projection_not_runtime_commit"


def record_key(kind: str, row: dict[str, Any]) -> str:
    return row["kind"] + ":" + row["key"] if kind == "index" else row["id"]


def record_id(kind: str, row: dict[str, Any]) -> str:
    return "i." + object_digest({"kind": row["kind"], "key": row["key"]}) if kind == "index" else row["id"]


# 逐记录验证后按UTF-8键严格递增编码JSONL；单行、记录数与整页字节预算分别受限。
def encode_page(kind: str, records: list[dict[str, Any]]) -> bytes:
    if kind not in RECORD_SCHEMAS:
        fail(E.VERSION_UNSUPPORTED, "$page", "record kind not enabled")
    if len(records) > MAX_PAGE_RECORDS:
        fail(E.BUDGET_LIMIT, "$page", "page record limit")
    chunks = []
    previous: bytes | None = None
    size = 0
    for row in records:
        validate(RECORD_SCHEMAS[kind], row)
        key = record_key(kind, row).encode("utf-8")
        if previous is not None and key <= previous:
            fail(E.ARTIFACT_INTEGRITY, "$page", "records not strictly ordered")
        previous = key
        line = canonical_bytes(row) + b"\n"
        if len(line) > MAX_LINE_BYTES:
            fail(E.BUDGET_LIMIT, "$page", "record line limit includes LF")
        size += len(line)
        if size > MAX_PAGE_BYTES:
            fail(E.BUDGET_LIMIT, "$page", "page byte limit")
        chunks.append(line)
    return b"".join(chunks)


# 先核页大小、摘要、schema和真实记录数，再解析规范字节及首尾键，不信清单自报条数。
def _page_rows(member: dict[str, Any], raw: bytes, kind: str):
    validate("se.directory_member/1", member)
    if member["record_schema"] != RECORD_SCHEMAS[kind] or type(raw) is not bytes or len(raw) != member["bytes"] or sha256_bytes(raw) != member["sha256"]:
        fail(E.ARTIFACT_INTEGRITY, "$page", "page schema/bytes/hash differs")
    if len(raw) > MAX_PAGE_BYTES or (raw and not raw.endswith(b"\n")):
        fail(E.ARTIFACT_INTEGRITY, "$page", "page size or truncated final record")
    parts = raw.split(b"\n")[:-1] if raw else []
    if len(parts) > MAX_PAGE_RECORDS or len(parts) != member["records"]:
        fail(E.ARTIFACT_INTEGRITY, "$page", "actual record count differs")
    rows = []
    for part in parts:
        if len(part) + 1 > MAX_LINE_BYTES:
            fail(E.BUDGET_LIMIT, "$page", "record line limit includes LF")
        row = loads_canonical(part, max_bytes=MAX_LINE_BYTES - 1)
        validate(RECORD_SCHEMAS[kind], row)
        rows.append(row)
    first = record_key(kind, rows[0]) if rows else None
    last = record_key(kind, rows[-1]) if rows else None
    if first != member["first_key"] or last != member["last_key"]:
        fail(E.ARTIFACT_INTEGRITY, "$page", "actual first/last key differs")
    yield from rows


# 全目录按固定序号与跨页严格键序遍历，消费回调应只暂存，不能在后续页尚未校验时提交。
def verify_directory(directory: dict[str, Any], reader: MemberReader, context: ArtifactContext, *, consume: RecordConsumer | None = None) -> DirectoryReceipt:
    """Return only after all declared pages/records are read and checked.

    consume must be side-effect-free staging; it must not commit while this
    function is still checking later pages. No lazy success receipt is returned.
    """
    validate("se.directory_index/1", directory)
    assert_binding(directory, context.binding)
    if not context.output_prefix.endswith("/"):
        fail(E.SCHEMA_INVALID, "$artifact_context", "output prefix must end with slash")
    validate_path(context.output_prefix[:-1])
    members = directory["members"]
    if len(members) != directory["member_count"] or len(members) > context.max_members:
        fail(E.ARTIFACT_INTEGRITY, "$directory", "member count differs")
    observed = 0
    size = 0
    previous: bytes | None = None
    paths: set[str] = set()
    for ordinal, member in enumerate(members):
        validate_path(member["path"])
        if not member["path"].startswith(context.output_prefix) or path_key(member["path"]) in paths or member["ordinal"] != ordinal:
            fail(E.ARTIFACT_INTEGRITY, "$directory", "path/ordinal collision")
        paths.add(path_key(member["path"]))
        raw = reader(member["path"], min(member["bytes"], MAX_PAGE_BYTES))
        size += len(raw)
        if size > context.max_total_bytes:
            fail(E.BUDGET_LIMIT, "$directory", "directory byte total")
        for row in _page_rows(member, raw, directory["record_kind"]):
            key = record_key(directory["record_kind"], row).encode("utf-8")
            if previous is not None and key <= previous:
                fail(E.ARTIFACT_INTEGRITY, "$directory", "global key order/uniqueness differs")
            previous = key
            observed += 1
            if consume is not None:
                consume(row)
    if observed != directory["record_count"]:
        fail(E.ARTIFACT_INTEGRITY, "$directory", "processed records differ from declaration")
    return DirectoryReceipt(directory["record_kind"], len(members), observed, size)


# 核路径前缀、允许schema及管理侧固定生产者；这里只核引用，不读取引用所指真实字节。
def validate_artifact_ref(reference: dict[str, Any], context: ArtifactContext) -> ValidatedRecord:
    record = validate("se.artifact_ref/1", reference)
    assert_binding(reference, context.binding)
    validate_path(reference["relative_path"])
    prefix = context.output_prefix
    if not prefix.endswith("/"):
        fail(E.SCHEMA_INVALID, "$artifact_context", "output prefix must end with slash")
    validate_path(prefix[:-1])
    if not reference["relative_path"].startswith(prefix) or reference["artifact_schema"] not in context.allowed_schemas:
        fail(E.REFERENCE_UNAUTHORIZED, "$artifact", "path or schema not allowed")
    if (reference["producer_id"], reference["producer_version"]) != (context.producer_id, context.producer_version):
        fail(E.ARTIFACT_INTEGRITY, "$artifact", "producer differs from M launch identity")
    return record


# 用实际data计算字节数和摘要构造引用，不接受外部声明替代内容摘要。
def make_artifact_ref(binding: Mapping[str, str], *, path: str, kind: str, schema: str, data: bytes, producer_id: str, producer_version: str) -> ArtifactRef:
    validate_path(path)
    result = {
        "schema": "se.artifact_ref/1", "protocol_version": PROTOCOL_VERSION,
        **binding_dict(binding), "kind": kind, "relative_path": path,
        "bytes": len(data), "sha256": sha256_bytes(data), "artifact_schema": schema,
        "producer_id": producer_id, "producer_version": producer_version,
    }
    validate("se.artifact_ref/1", result)
    return result


# 完整状态必须是正常原因且含事实集，各included覆盖单元也须完整；取消或期限不能包装成正常完成。
def validate_envelope(envelope: dict[str, Any], coverage: dict[str, Any], plan: CoveragePlan) -> ValidatedRecord:
    record = validate("se.result_envelope/1", envelope)
    assert_binding(envelope, plan.binding)
    validate_coverage(coverage, plan)
    assert_binding(envelope["coverage_ref"], plan.binding)
    if envelope["coverage_ref"]["artifact_schema"] != "se.coverage/1":
        fail(E.ARTIFACT_INTEGRITY, "$result.coverage_ref", "wrong coverage schema")
    verify_ref_bytes(envelope["coverage_ref"], canonical_bytes(coverage))
    state, reason = envelope["processing_state"], envelope["termination_reason"]
    if state == "complete":
        if reason != "normal" or envelope["factset_ref"] is None:
            fail(E.ARTIFACT_INTEGRITY, "$result", "complete requires normal reason and factset")
        if any(row["disposition"] == "included" and row["processing_state"] != "complete" for row in coverage["unit_records"]):
            fail(E.ARTIFACT_INTEGRITY, "$result", "complete despite incomplete included units")
    elif state == "failed" and reason == "normal":
        fail(E.SCHEMA_INVALID, "$result", "failed with normal reason")
    if reason in ("cancel", "deadline") and state == "complete":
        fail(E.ARTIFACT_INTEGRITY, "$result", "stop cannot be normal success")
    if envelope["factset_ref"] is None and not coverage["gaps"]:
        fail(E.ARTIFACT_INTEGRITY, "$result", "missing factset without gap")
    return record


# 封存成员集合必须与清单精确相等，随后核覆盖、事实页、检查点及所有可达引用；任何多余成员拒绝。
def verify_index_bundle(
    envelope: dict[str, Any], *, job: dict[str, Any], manifest: dict[str, Any],
    sources: Mapping[str, bytes], plan: CoveragePlan, reader: MemberReader,
    collected_paths: frozenset[str], context: ArtifactContext,
    cancel_request: dict[str, Any] | None = None,
) -> IndexResultReceipt:
    """Check a collected index projection. Never writes, commits, resumes or kills.

    Actual scope approval, immutable filesystem collection and physical resource
    observations remain M runtime responsibilities. These inputs are not proof
    of independent program-analysis correctness or current engine readiness.
    """
    from .facts import verify_fact_projection
    from .cancellation import validate_checkpoint

    validate("se.result_envelope/1", envelope)
    validate("se.engine_job_index/1", job)
    verify_object_ref(job["manifest_ref"], manifest, kind="analysis_manifest")
    assert_binding(envelope, job)
    assert_binding(envelope, context.binding)
    references = envelope["artifacts"]
    if len(references) > context.max_members:
        fail(E.BUDGET_LIMIT, "$artifacts", "artifact count limit")
    catalog: dict[str, dict[str, Any]] = {}
    collision: set[str] = set()
    for reference in references:
        validate_artifact_ref(reference, context)
        path = reference["relative_path"]
        if path_key(path) in collision or reference["artifact_schema"] == "se.result_envelope/1":
            fail(E.ARTIFACT_INTEGRITY, "$artifacts", "duplicate path or self-result reference")
        catalog[path] = reference
        collision.add(path_key(path))
    if set(catalog) != set(collected_paths):
        fail(E.ARTIFACT_INTEGRITY, "$artifacts", "collected/declared members differ")
    if sum(x["bytes"] for x in references) + len(canonical_bytes(envelope)) > context.max_total_bytes:
        fail(E.BUDGET_LIMIT, "$artifacts", "artifact total byte limit")
    used: set[str] = set()

    # 仅从本次精确catalog读取同引用的指定schema，有界读取后核原字节并记录已解释成员。
    def read_ref(reference: dict[str, Any], expected_schema: str) -> dict[str, Any]:
        validate_artifact_ref(reference, context)
        path = reference["relative_path"]
        if path not in catalog or catalog[path] != reference or reference["artifact_schema"] != expected_schema:
            fail(E.ARTIFACT_INTEGRITY, "$artifact", "undeclared/mismatched reference")
        raw = reader(path, min(reference["bytes"], MAX_MANIFEST_BYTES))
        verify_ref_bytes(reference, raw)
        result = decode(expected_schema, raw, max_bytes=MAX_MANIFEST_BYTES).as_dict()
        assert_binding(result, job)
        used.add(path)
        return result

    coverage = read_ref(envelope["coverage_ref"], "se.coverage/1")
    validate_envelope(envelope, coverage, plan)
    for row in coverage["unit_records"]:
        for reference in row["artifact_refs"]:
            if catalog.get(reference["relative_path"]) != reference:
                fail(E.ARTIFACT_INTEGRITY, "$coverage.artifact_refs", "unit evidence not in exact catalog")
    headers = []
    header_ref = envelope["factset_ref"]
    if header_ref is not None:
        headers = [x for x in references if x["kind"] == "factset_header" and x["artifact_schema"] == header_ref["object_schema"] and x["bytes"] == header_ref["bytes"] and x["sha256"] == header_ref["sha256"]]
        if len(headers) != 1:
            fail(E.ARTIFACT_INTEGRITY, "$factset", "header root absent/ambiguous")
        header = read_ref(headers[0], "se.factset_header/1")
        verify_object_ref(header_ref, header, kind="factset_header")
        if header["frontends"] != job["index_options"]["frontend_refs"] or header["analyzer_ref"] != dict(context.analyzer_ref) or header["dependency_refs"] != [dict(item) for item in context.dependency_refs]:
            fail(E.ARTIFACT_INTEGRITY, "$factset", "frontend/analyzer/dependency identity differs from M launch")
        for item in header["frontends"] + [header["analyzer_ref"]] + header["dependency_refs"]:
            assert_binding(item, header, job=False)
        if header["coverage_ref"] != envelope["coverage_ref"]:
            fail(E.ARTIFACT_INTEGRITY, "$factset.coverage_ref", "coverage reference differs")
        directories: dict[str, dict[str, Any]] = {}
        fields = {"node": "node_directory_ref", "edge": "edge_directory_ref", "index": "index_directory_ref", "diagnostic": "diagnostics_directory_ref"}
        for kind, field in fields.items():
            directory = read_ref(header[field], "se.directory_index/1")
            if directory["record_kind"] != kind or directory["factset_id"] != header["id"]:
                fail(E.ARTIFACT_INTEGRITY, "$directory", "directory kind/factset differs")
            directories[kind] = directory
            for member in directory["members"]:
                path = member["path"]
                artifact = catalog.get(path)
                if artifact is None or artifact["kind"] != kind + "_page" or artifact["artifact_schema"] != RECORD_SCHEMAS[kind] or any(artifact[key] != member[key] for key in ("bytes", "sha256")):
                    fail(E.ARTIFACT_INTEGRITY, "$directory", "page not in exact artifact catalog")
                used.add(path)
        reports = verify_fact_projection(header, directories, reader, context, manifest=manifest, sources=sources, coverage=coverage, plan=plan, result_diagnostics=envelope["diagnostics"])
        observed = sum(report.observed_records for report in reports)
    else:
        if envelope["diagnostics"]:
            fail(E.ARTIFACT_INTEGRITY, "$result.diagnostics", "diagnostics lack a factset namespace")
        observed = 0
    checkpoints = [x for x in references if x["kind"] == "checkpoint"]
    for reference in checkpoints:
        cp = read_ref(reference, "se.checkpoint/1")
        validate_checkpoint(cp, job, plan, cancel_request=cancel_request, coverage=coverage)
        for item in cp["last_artifact_refs"]:
            if catalog.get(item["relative_path"]) != item or item["relative_path"] == reference["relative_path"]:
                fail(E.ARTIFACT_INTEGRITY, "$checkpoint", "checkpoint references absent/self artifact")
    if envelope["termination_reason"] == "cancel" and (cancel_request is None or not checkpoints):
        fail(E.ARTIFACT_INTEGRITY, "$result", "cancel result lacks M request/checkpoint")
    if envelope["termination_reason"] == "cancel" and not any(read_ref(item, "se.checkpoint/1")["cancel_request_ref"] is not None for item in checkpoints):
        fail(E.ARTIFACT_INTEGRITY, "$result", "no checkpoint acknowledges the cancellation")
    if used != set(catalog):
        fail(E.ARTIFACT_INTEGRITY, "$artifacts", "unreferenced/unexplained members")
    # Check every artifact identity even if it was reached more than once. Page
    # bytes were already fully traversed by verify_fact_projection, not skipped.
    return IndexResultReceipt(object_digest(envelope), envelope["processing_state"], len(catalog), observed)
