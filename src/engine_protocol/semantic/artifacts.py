# 管理侧提供有界读取回调，目录核验处理原字节而不按不受信路径自行扫描宿主。
"""Bounded directory/page verification over M callbacks, never target paths."""

from .records import (RecordLike, BoundedReader, checked, canonical, digest, binding_equal,
                      canonical_record_id, scope_seed_digest, sha256_bytes)
from .schema_registry import decode, validate, validate_support
from .references import (reference, verify_ref_bytes, verify_record_ref, require_read,
                         make_artifact_ref, TrustedAdmissionContext)
from .versions import (MAX_LINE_BYTES, MAX_PAGE_BYTES, MAX_PAGE_RECORDS, MAX_EVIDENCE_BYTES,
                       MAX_MEMBERS, RECORD_SCHEMAS)
from .errors import SemanticErrorCode as E, fail
from ..sources import path_key


# 只把已验证事实记录按严格ID顺序编码JSONL，行／页／条数预算逐层限制。
def encode_page(records: tuple[RecordLike, ...], *, max_bytes: int = MAX_PAGE_BYTES) -> bytes:
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_PAGE_BYTES or len(records) > MAX_PAGE_RECORDS:
        fail(E.BUDGET_LIMIT, "$page", "page budget")
    chunks = []
    previous = None
    for item in records:
        record = checked(item)
        row = record.as_dict()
        if row["schema"] not in RECORD_SCHEMAS.values():
            fail(E.SCHEMA_INVALID, "$page", "only fact records may be paged")
        key = row["id"].encode("utf-8")
        if previous is not None and key <= previous:
            fail(E.ARTIFACT_INTEGRITY, "$page", "duplicate/disordered record IDs")
        previous = key
        line = canonical(row) + b"\n"
        if len(line) > MAX_LINE_BYTES:
            fail(E.BUDGET_LIMIT, "$page", "line includes one terminating LF")
        chunks.append(line)
        if sum(map(len, chunks)) > max_bytes:
            fail(E.BUDGET_LIMIT, "$page", "page byte budget")
    return b"".join(chunks)


# 按固定成员顺序、内容摘要和canonical身份读取全目录；跨attempt材料另核读取许可，重复ID或未闭合页元数据拒绝。
def verify_directory(index: RecordLike, *, member_bytes: BoundedReader,
                      context: TrustedAdmissionContext, grants: tuple[RecordLike, ...]):
    directory = checked(index, "se.semantic_directory_index/1").as_dict()
    owner = directory["binding"]
    binding_equal(owner, context.current_binding, snapshot=True)
    members = directory["members"]
    if len(members) != directory["member_count"] or len(members) > MAX_MEMBERS:
        fail(E.ARTIFACT_INTEGRITY, "$directory", "member count differs")
    previous = None
    paths = set()
    ids = set()
    rows = []
    size = 0
    local = all(owner[k] == context.current_binding[k] for k in owner)
    for member in members:
        checked(member, "se.semantic_directory_member/1")
        path = member["relative_path"]
        key = path.encode("utf-8")
        if path_key(path) in paths or (previous is not None and key <= previous):
            fail(E.ARTIFACT_INTEGRITY, "$directory", "path collision/disorder")
        previous = key
        paths.add(path_key(path))
        if member["artifact_schema"] in ("se.semantic_factset_header/1", "se.semantic_result_envelope/1", "se.semantic_directory_index/1"):
            fail(E.PROVENANCE_UNCLOSED, "$directory", "self/final-root member is forbidden")
        ref = validate("se.semantic_artifact_ref/1", {
            "schema": "se.semantic_artifact_ref/1", "protocol_version": "1.1.0-rc1",
            "binding": owner, "kind": member["record_kind"], "relative_path": path,
            "bytes": member["bytes"], "sha256": member["sha256"],
            "artifact_schema": member["artifact_schema"], "producer": member["producer"]})
        if not local:
            require_read(ref, grants=grants, context=context)
        raw = member_bytes(ref, min(member["bytes"], MAX_PAGE_BYTES))
        verify_ref_bytes(ref, raw)
        size += len(raw)
        if size > MAX_EVIDENCE_BYTES:
            fail(E.BUDGET_LIMIT, "$directory", "shared evidence bytes exceeded")
        if member["encoding"] == "canonical_json":
            rec = decode(member["artifact_schema"], raw)
            body = rec.as_dict()
            if "binding" in body:
                binding_equal(body["binding"], owner)
            rows.append(rec)
            continue
        if member["artifact_schema"] != RECORD_SCHEMAS.get(member["record_kind"]):
            fail(E.VERSION_UNSUPPORTED, "$page", "record kind/schema mismatch")
        if raw and (not raw.endswith(b"\n") or b"\r" in raw):
            fail(E.SCHEMA_INVALID, "$page", "strict LF JSONL framing")
        lines = raw.split(b"\n")[:-1] if raw else []
        if len(lines) != member["records"] or len(lines) > MAX_PAGE_RECORDS:
            fail(E.ARTIFACT_INTEGRITY, "$page", "record count differs")
        observed = []
        for line in lines:
            if not line or len(line) + 1 > MAX_LINE_BYTES:
                fail(E.BUDGET_LIMIT, "$page", "line bound")
            rec = decode(member["artifact_schema"], line)
            body = rec.as_dict()
            binding_equal(body["binding"], owner)
            seed = body["identity_seed"]
            binding_equal(seed["binding"], owner)
            if (body["factset_id"] != directory["factset_id"] or seed["factset_id"] != body["factset_id"]
                    or seed["record_kind"] != member["record_kind"] or canonical_record_id(seed) != body["id"]):
                fail(E.ARTIFACT_INTEGRITY, "$identity", "canonical source/attempt record identity differs")
            rid = body["id"]
            if rid in ids or (observed and rid.encode("utf-8") <= observed[-1].encode("utf-8")):
                fail(E.ARTIFACT_INTEGRITY, "$page", "duplicate/disordered record identity")
            ids.add(rid)
            observed.append(rid)
            rows.append(rec)
        if (observed[0] if observed else None) != member["first_id"] or (observed[-1] if observed else None) != member["last_id"]:
            fail(E.ARTIFACT_INTEGRITY, "$page", "record range differs")
    if size != directory["evidence_bytes"]:
        fail(E.ARTIFACT_INTEGRITY, "$directory", "declared evidence byte total differs")
    return tuple(rows)


# 从固定scope seed、计划、模型与当前发布准入闭合全部语义产物；覆盖、来源、生产者和预算分开核。
def verify_semantic_bundle(header: RecordLike, *, directory: RecordLike, reader: BoundedReader,
                           manifest: RecordLike, populations, coverage: RecordLike,
                           context: TrustedAdmissionContext, grants: tuple[RecordLike, ...]):
    from .coverage import PopulationMaterial, validate_coverage
    from .evidence import validate_evidence_closure
    hrec = checked(header, "se.semantic_factset_header/1")
    h = hrec.as_dict()
    binding_equal(h["binding"], context.current_binding)
    m = checked(manifest, "se.semantic_manifest/1").as_dict()
    if not isinstance(populations, PopulationMaterial):
        fail(E.SCHEMA_INVALID, "$population", "typed population material required")
    verify_record_ref(h["source_manifest_ref"], m)
    if digest(m) != h["binding"]["manifest_sha256"]:
        fail(E.ARTIFACT_INTEGRITY, "$bundle", "manifest differs")
    verify_record_ref(h["directory_ref"], directory)
    for key in ("implementation_ref", "budget_ref", "frontend_refs", "model_bundle_ref", "e1_factset_refs"):
        if h[key] != m[key]:
            fail(E.SCOPE_MISMATCH, "$header", "manifest inputs differ")
    # 非本次暂存根必须先获准读取，再按实际字节、schema和对象引用核验；不由结果声明代替原件。
    def load(ref, sid, *, staged=False):
        if not staged:
            require_read(ref, grants=grants, context=context)
        obj = reference(ref)["object"]
        raw = reader(ref, min(obj["bytes"], 1_048_576))
        verify_ref_bytes(ref, raw)
        doc = decode(sid, raw)
        verify_record_ref(ref, doc)
        return doc
    seed = load(h["scope_seed_ref"], "se.semantic_scope_seed/1", staged=True)
    binding_equal(seed["binding"], h["binding"])
    if h["factset_id"] != "semantic." + scope_seed_digest(seed) or seed["factset_id"] != h["factset_id"]:
        fail(E.PROVENANCE_UNCLOSED, "$header", "noncanonical factset scope identity")
    for key in ("source_manifest_ref", "plan_ref", "expectation_source_refs", "implementation_ref", "budget_ref", "frontend_refs", "model_bundle_ref", "e1_factset_refs"):
        if seed.as_dict()[key] != h[key]:
            fail(E.SCOPE_MISMATCH, "$seed", "scope seed/header input differs")
    plan = load(h["plan_ref"], "se.semantic_plan/1")
    if plan.sha256 not in context.trusted_plan_digests or plan["source_manifest_ref"] != h["source_manifest_ref"]:
        fail(E.PLAN_NOT_APPROVED, "$bundle", "current approved plan absent")
    for name in ("implementation_ref", "budget_ref", "model_bundle_ref", "expectation_source_refs"):
        if plan.as_dict()[name] != h[name]:
            fail(E.SCOPE_MISMATCH, "$plan", "header differs from approved plan")
    if seed["policy_ref"] != m["policy_ref"]:
        fail(E.SCOPE_MISMATCH, "$policy", "scope policy differs")
    policy = load(m["policy_ref"], "se.semantic_policy_view/1").as_dict()
    release = load(seed.as_dict()["release_ref"], "se.semantic_capability_release/1")
    if release.sha256 not in context.trusted_capability_digests or release["status"] == "withdrawn":
        fail(E.CAPABILITY_NOT_ADMITTED, "$bundle", "release not currently approved")
    if plan["purpose"] == "production" and (release["status"] != "admitted" or not release["accepted_integration_refs"]):
        fail(E.CAPABILITY_NOT_ADMITTED, "$bundle", "production integration not admitted")
    budget = load(h["budget_ref"], "se.semantic_budget_view/1").as_dict()
    model = load(h["model_bundle_ref"], "se.semantic_model_bundle/1")
    if populations.expected_producer is None:
        fail(E.INPUT_UNAVAILABLE, "$producer", "M launch producer identity required")
    validate_support("Producer", populations.expected_producer)
    for member in checked(directory).as_dict()["members"]:
        if member["producer"] != populations.expected_producer:
            fail(E.ARTIFACT_INTEGRITY, "$producer", "member producer differs from M launch")
        if member["artifact_schema"] not in policy["allowed_artifact_schemas"]:
            fail(E.CAPABILITY_NOT_ADMITTED, "$artifact_schema", "schema not allowed by policy")
    rows = verify_directory(directory, member_bytes=reader, context=context, grants=grants)
    if directory["factset_id"] != h["factset_id"]:
        fail(E.SCOPE_MISMATCH, "$bundle", "directory factset differs")
    verify_record_ref(h["population_ref"], populations.document)
    verify_record_ref(h["coverage_ref"], coverage)
    validate_coverage(coverage, population=populations, records=rows)
    included = {x["path"]: x for x in populations.source_inventory["entries"] if x["disposition"] == "included"}
    if {x.path for x in populations.source_entries} != set(included):
        fail(E.ORIGIN_INVALID, "$bundle", "source descriptor population differs")
    for entry in populations.source_entries:
        actual = included[entry.path]
        if (entry.inventory_entry_ref["source_inventory_ref"] != m["source_inventory_ref"]["object"]
                or any(entry.inventory_entry_ref[k] != actual[k] for k in ("path", "bytes", "sha256"))):
            fail(E.ORIGIN_INVALID, "$bundle", "source descriptor not in fixed inventory")
    total = (directory["evidence_bytes"] + len(canonical(h)) + len(canonical(checked(directory).as_dict()))
             + sum(reference(x)["object"]["bytes"] for x in (h["scope_seed_ref"], h["population_ref"], h["coverage_ref"])))
    if total > budget["transport_caps"]["evidence_bytes"] or directory["member_count"] + 2 > budget["transport_caps"]["members"]:
        fail(E.BUDGET_LIMIT, "$bundle", "root and collected member evidence budget")
    facts = tuple(r for r in rows if r.schema_id in RECORD_SCHEMAS.values())
    caps = budget["algorithm_caps"]
    if sum(r.schema_id == "se.semantic_unit_record/1" for r in facts) > caps["functions"]:
        fail(E.BUDGET_LIMIT, "$functions", "projected function population exceeds budget")
    per_unit = {}
    for rec in facts:
        row = rec.as_dict()
        if row["schema"] in ("se.semantic_operation_record/1", "se.semantic_cfg_block_record/1"):
            key = (row["schema"], digest(row["unit_ref"]))
            per_unit[key] = per_unit.get(key, 0) + 1
            bound = caps["operations_per_function"] if row["schema"] == "se.semantic_operation_record/1" else caps["blocks_per_function"]
            if per_unit[key] > bound:
                fail(E.BUDGET_LIMIT, "$function", "per-function projection bound exceeded")
        for counter in row.get("counter_snapshot", ()):
            limits = {"state_publications": caps["state_publications"], "recursive_started_rounds": caps["recursive_started_rounds"]}
            if counter["name"] in limits and counter["limit"] > limits[counter["name"]]:
                fail(E.BUDGET_LIMIT, "$counter", "declared ledger limit exceeds frozen budget")
    algorithms = {digest(h["implementation_ref"]), *(digest(r) for r in h["frontend_refs"])}
    for raw in facts:
        row = raw.as_dict()
        if row["origin"]["kind"] == "derived" and digest(row["origin"]["value"]["algorithm_ref"]) not in algorithms:
            fail(E.PROVENANCE_UNCLOSED, "$origin", "algorithm not in frozen implementation set")
    validate_evidence_closure(facts, external_records=populations.external_records,
                              source_entries=populations.source_entries + populations.external_source_entries,
                              source_bytes=dict(populations.source_bytes), model_bundle=model,
                              context=context, grants=grants)
    if h["processing_state"] == "complete" and (coverage["processing_state"] != "complete" or h["stop_reason"] is not None):
        fail(E.STATE_INVALID, "$header", "complete despite incomplete coverage/stop")
    return hrec
