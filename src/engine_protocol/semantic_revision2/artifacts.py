# 第2版语义包校验入口：复用既定目录／wire／覆盖门，证据闭合显式使用本修订。
"""Revision1 bundle verifier; unchanged directory/wire/coverage guards reused."""
from engine_protocol.semantic.records import RecordLike, BoundedReader, checked, digest, binding_equal, canonical, scope_seed_digest
from engine_protocol.semantic.schema_registry import decode, validate_support
from engine_protocol.semantic.references import reference, verify_ref_bytes, verify_record_ref, require_read, TrustedAdmissionContext
from engine_protocol.semantic.versions import RECORD_SCHEMAS
from engine_protocol.semantic.errors import SemanticErrorCode as E, fail
from engine_protocol.semantic.artifacts import encode_page, verify_directory

# 清单、scope seed、当前获准计划／发布及输入引用必须精确闭合，再核生产者、原件与两层预算。
# 读取材料与给出校验结果不代表执行器已退出、数据库已提交或安全结论成立。
def verify_semantic_bundle(header: RecordLike, *, directory: RecordLike, reader: BoundedReader,
                           manifest: RecordLike, populations, coverage: RecordLike,
                           context: TrustedAdmissionContext, grants: tuple[RecordLike, ...]):
    from engine_protocol.semantic.coverage import PopulationMaterial, validate_coverage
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
    # 只有明确的暂存根免当前读取grant，所有实际字节仍核引用、schema及对象身份。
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
    # 这里调用本修订证据门，不能因复用原目录校验而跳过来源域和逐步路径约束。
    validate_evidence_closure(facts, external_records=populations.external_records,
                              source_entries=populations.source_entries + populations.external_source_entries,
                              source_bytes=dict(populations.source_bytes), model_bundle=model,
                              context=context, grants=grants)
    if h["processing_state"] == "complete" and (coverage["processing_state"] != "complete" or h["stop_reason"] is not None):
        fail(E.STATE_INVALID, "$header", "complete despite incomplete coverage/stop")
    return hrec
