# 语义桥准入只接受当前可信管理上下文及明确原始字节；材料描述不是权限来源，也不提供宿主路径解析器。
"""Actual B2 admission and current, explicit original bytes. No path resolver."""

from hashlib import sha256

import engine_protocol as b1
import engine_protocol.semantic_revision1 as ep
from engine_protocol.semantic.records import checked, digest, canonical
from engine_protocol.semantic.errors import fail, SemanticErrorCode as E
from security_engine.source import prepare_owned
from security_engine.semantics.ir import SourcePermit, SemanticError
from security_engine.semantics.limits import Bounds
from security_engine.semantics.models import Registry, ModelPermit, Model
from security_engine.semantics.bridge_types import BridgeInputs, Admitted
from security_engine.semantics.bridge_versions import ACCOUNTING, COMPONENT_VERSION, CORE_VERSION

PINNED_JS_WHEELS = frozenset((
    "b43a9e4c89d4d0839de27cd4d6902d33396de700e9ff4c5ab7631f277a85ead9",
    "9dc04ba91fc8583344e57c1f1ed5b2c97ecaaf47480011b92fbeab8dda96db75",
))


# 每次从管理回调取得当前精确类型上下文并核任务绑定，不复用已过期的上下文描述。
def current_context(inputs):
    if type(inputs) is not BridgeInputs:
        raise SemanticError("explicit_M_bootstrap_required")
    context = inputs.context_provider()
    if type(context) is not ep.TrustedAdmissionContext:
        raise SemanticError("current_M_context_required")
    from engine_protocol.semantic.records import binding_equal
    binding_equal(context.current_binding, inputs.material.job["binding"])
    return context


# 公共算法预算显式映射私有字段名，边界模型只接受原预算允许的上限。
def private_bounds(public_budget):
    caps = public_budget.as_dict()["algorithm_caps"]
    names = {"call_targets": "call_targets_including_unknown", "contexts": "contexts_including_overflow",
             "nodes": "nodes_shared", "edges": "edges_shared", "file_ms": "file_parse_and_lower_ms"}
    from dataclasses import fields
    return Bounds(**{f.name: caps[names.get(f.name, f.name)] for f in fields(Bounds)})


# 只支持无前置／保证的纯传播效果，丰富或未知模型拒绝；声明模型不按源码拼写自动绑定。
def model_registry(material):
    """Only fully understood pure propagation effects; no implicit SDK/default."""
    effects = {r.sha256: r.as_dict() for r in material.models.effects}
    models = []
    for descriptor in material.models.descriptors:
        row = descriptor.as_dict()
        for ref in row["effect_refs"]:
            effect = effects[ref["object"]["sha256"]]
            # Rich effects/preconditions require another reviewed adapter, never
            # silently interpreted as a sanitizer or an unconditional overwrite.
            if (effect["effect_kind"] != "propagate" or effect["preconditions"] or effect["guarantees"]
                    or effect["output_positions"] != [0] or row["precondition_refs"]):
                fail(E.MODEL_NOT_ALLOWED, "$bridge.models", "effect outside this explicit propagation adapter")
            selector = effect["selector"]
            target = "model." + descriptor.sha256 + "." + ref["object"]["sha256"]
            models.append(Model(target, descriptor.sha256, row["language"],
                                "explicit M-bound selector; unknown unless exact lexical binding supplied",
                                digest(row["license_refs"]), returns_from=tuple(effect["input_positions"])))
    # No spelling-based binding. Without an explicit lexical M binding, these
    # declarations cannot attach to arbitrary source functions of the same name.
    return Registry(tuple(models), ModelPermit(frozenset(m.revision for m in models)))


# 公共准入后再核engineering用途、实现／计账身份和完整SourceEntry集合及固定JS依赖；生产激活不在本组合内。
def admit(inputs):
    context = current_context(inputs)
    m = inputs.material
    job = ep.validate_semantic_job(
        m.job, manifest=m.manifest, source_inventory=m.source_inventory.as_dict(),
        e1_inputs=m.e1_inputs, plan=m.plan, expectation_sources=m.expectation_sources,
        policy=m.policy, budget=m.budget, release=m.release, frontends=m.frontends,
        implementation=m.implementation, model_bundle=m.model_bundle,
        model_descriptors=m.models, grants=m.grants, context=context)
    impl = m.implementation.as_dict()
    if m.plan["purpose"] != "engineering":
        fail(E.CAPABILITY_NOT_ADMITTED, "$bridge", "this composition has no production activation")
    if (m.implementation.sha256 != inputs.expected_implementation_sha256 or
            impl["component_version"] != COMPONENT_VERSION or impl["graph_accounting"] != ACCOUNTING or
            m.budget["graph_accounting"] != ACCOUNTING):
        fail(E.CAPABILITY_NOT_ADMITTED, "$bridge.implementation", "M launch implementation/accounting differs")
    # Public admission already verifies current deviation, exact plan/release,
    # source multiplicity, licenses, grants and commit facts.
    inventory = m.source_inventory.as_dict()
    included = {r["path"]: r for r in inventory["entries"] if r["disposition"] == "included"}
    entries = inputs.source_entries
    if len(entries) != len(included) or {e.path for e in entries} != set(included):
        fail(E.SCOPE_MISMATCH, "$sources", "complete distinct SourceEntry population required")
    by_language = {r["language"]: r for r in (f.as_dict() for f in m.frontends)}
    if len(by_language) != len(m.frontends):
        fail(E.INPUT_UNAVAILABLE, "$frontends", "ambiguous language frontend")
    approved_refs = m.plan.as_dict()["scope_source_refs"]
    for entry in entries:
        if type(entry) is not ep.SourceEntry or entry.language not in by_language:
            fail(E.INPUT_UNAVAILABLE, "$sources", "typed source or pinned frontend missing")
        item = included[entry.path]
        if (entry.inventory_entry_ref["source_inventory_ref"] != m.manifest.as_dict()["source_inventory_ref"]["object"]
                or any(entry.inventory_entry_ref[k] != item[k] for k in ("path", "bytes", "sha256"))
                or entry.content_ref not in approved_refs):
            fail(E.SCOPE_MISMATCH, "$sources", "source descriptor differs from inventory/current plan")
        if entry.language == "javascript":
            refs = by_language["javascript"]["distribution_refs"] + impl["dependency_refs"]
            if not PINNED_JS_WHEELS <= {r["object"]["sha256"] for r in refs} or by_language["javascript"]["abi"] != "15":
                fail(E.VERSION_UNSUPPORTED, "$frontends", "exact D58 JS wheels and ABI15 required")
    identity = (CORE_VERSION, m.implementation.sha256, m.budget.sha256, m.model_bundle.sha256,
                tuple(sorted((e.path, e.content_ref["object"]["sha256"], e.language) for e in entries)),
                tuple(sorted(dict(job["binding"]).items())))
    return Admitted(inputs, job, private_bounds(m.budget), entries, model_registry(m), identity)


# 读取时重新核当前读授权和清单授权，再核有界原字节；内嵌raw也不能绕过权限检查。
def read_source(admitted, entry):
    inputs = admitted.inputs
    context = current_context(inputs)
    ep.require_read(entry.content_ref, grants=inputs.material.grants, context=context)
    ep.require_read(inputs.material.manifest.as_dict()["source_inventory_ref"],
                    grants=inputs.material.grants, context=context)
    limit = admitted.bounds.file_bytes
    raw = entry.raw_bytes if entry.raw_bytes is not None else inputs.reader(entry.content_ref, limit)
    if type(raw) is not bytes or len(raw) > limit:
        fail(E.BUDGET_LIMIT, "$source", "bounded original bytes required")
    ep.verify_ref_bytes(entry.content_ref, raw)
    ref = entry.content_ref["object"]
    snap = {k: ref[k] for k in ("workspace_id", "project_id", "snapshot_id")}
    # Narrow argument for existing B1 byte preparation, NOT a forged index Job
    # or a claimed complete AnalysisManifest.
    table = {**snap, "files": [{"path": entry.path, "language_hint": entry.language, "content_ref": ref}]}
    return prepare_owned(table, entry.path, raw)


# 仅对已核SourceUnit生成同快照的私有内存许可，不伪造公共索引任务或用户认证。
def source_permit(admitted, sources):
    job = admitted.job.as_dict()
    snap = tuple(sorted((k, job["binding"][k]) for k in ("workspace_id", "project_id", "snapshot_id")))
    return SourcePermit(snap, frozenset((s.path, s.sha256, s.language) for s in sources),
                        "M.current." + admitted.inputs.material.plan.sha256)
