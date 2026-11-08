# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Future E-only tests: explicit benign M simulation, never production authority.

No import-time fixture reads, source parsing, processes or model calls.
The two identity probe script modes are inert until separately approved R1/R2.
"""

from dataclasses import dataclass, replace
from hashlib import sha256
import json
from pathlib import Path
import sys

if __name__ == "__main__":
    # Isolated probe script: fixed repository root, not a target path resolver.
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

import engine_protocol as b1
import engine_protocol.semantic_revision1 as ep
from engine_protocol.semantic.records import canonical, digest
from engine_protocol.semantic.versions import ALGORITHMCAPS, TRANSPORTCAPS, OSCAPS, RECORD_SCHEMAS
from security_engine.semantics.bridge_types import AdmissionMaterial, BridgeInputs
from security_engine.semantics.boundary import admit, read_source, source_permit
from security_engine.semantics.bridge_versions import ACCOUNTING, CORE_VERSION
from security_engine.semantics.ir import Program, Origin, Expr, Statement, Parameter, Function, SemanticUnit
from security_engine.semantics.domain import Value, Atom
from security_engine.semantics.limits import Budget, BudgetStop, Bounds
from security_engine.semantics.summaries_e2b_v1 import Engine
from security_engine.semantics.identity_bridge import typed_key, record_id

NOW = "2026-11-01T00:00:01.000Z"
PRODUCER = {"id": "security-engine-semantic-bridge", "version": "0.1.0-rc2", "protocol_version": "1.1.0-rc1"}


def literal(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def fixture(name):
    root = Path(__file__).parent / "fixtures"
    index = json.loads((root / "semantic_bridge_fixture_index.json").read_bytes())
    row = next(r for r in index["files"] if r["path"] == name)
    raw = (root / name).read_bytes()
    if len(raw) != row["bytes"] or sha256(raw).hexdigest() != row["sha256"]:
        raise AssertionError("frozen author material bytes differ")
    return json.loads(raw)


def snippets(*ids):
    rows = fixture("semantic_bridge_cases.json")["sources"]
    return tuple((r["path"], r["language"], r["text"].encode("utf-8")) for sid in ids for r in rows if r["id"] == sid)


def expected(case):
    return fixture("semantic_bridge_expectations.json")["expectations"][case]


def wire(schema, **fields):
    return {"schema": schema, "protocol_version": "1.1.0-rc1", **fields}


def obj(row):
    scope = {"kind": "attempt", "binding": row["binding"]} if "binding" in row else {
        "kind": "snapshot", "snapshot": row["snapshot"]}
    return {"family": "b2_object", "object": wire(
        "se.semantic_object_ref/1", scope=scope, object_kind=row["schema"].split("/")[0].removeprefix("se.semantic_"),
        object_id=row.get("id", row.get("factset_id")), object_schema=row["schema"],
        bytes=len(literal(row)), sha256=sha256(literal(row)).hexdigest(), producer=PRODUCER)}


def all_refs(value):
    if type(value) is dict:
        if set(value) == {"family", "object"}:
            yield value
        else:
            for child in value.values():
                yield from all_refs(child)
    elif type(value) is list:
        for child in value:
            yield from all_refs(child)


def ss(values):
    return sorted({literal(v): v for v in values}.values(), key=literal)


class MemorySink:
    def __init__(self):
        self.files = {}
        self.references = {}

    def create(self, reference, raw):
        path = reference["relative_path"]
        if path in self.files:
            raise FileExistsError(path)
        self.files[path] = raw
        self.references[path] = reference


@dataclass
class Fixture:
    inputs: BridgeInputs
    contexts: list
    events: list
    sink: MemorySink
    reads: list
    cancellations: list
    documents: dict


def bootstrap(files=None, *, snapshot="s.e0005", workspace="w.e0005", purpose="engineering",
              mode=ACCOUNTING, approve_deviation=True, models=False):
    """Independent literal wire inputs, current synthetic M context and byte map."""
    if files is None:
        files = snippets("py03")
    snap = {"workspace_id": workspace, "project_id": "p.e0005", "snapshot_id": snapshot}
    raw_map = {}
    def content(raw, cid, *, hash_override=None, size_override=None):
        row = {"family": "b1_content", "object": {
            "schema": "se.content_ref/1", "protocol_version": "1.0.0-rc1", **snap,
            "content_id": cid, "bytes": len(raw) if size_override is None else size_override,
            "sha256": sha256(raw).hexdigest() if hash_override is None else hash_override}}
        if hash_override is None:
            raw_map[ep.ref_key(row)] = raw
        return row
    source_refs = [content(raw, "source." + str(i)) for i, (_, _, raw) in enumerate(files)]
    license_ref = content(b"Original benign E0005 engineering fixture only; CC0-1.0.\n", "license.fixture")
    deviation = content(b"Explicit synthetic engineering cumulative deviation, NOT real M approval.\n", "deviation.fixture")
    source_set = content(b"Frozen E0005 engineering composition; not an installed worker receipt.\n", "source-set.fixture")
    wheels = [
        content(b"", "wheel.binding", hash_override="b43a9e4c89d4d0839de27cd4d6902d33396de700e9ff4c5ab7631f277a85ead9", size_override=635418),
        content(b"", "wheel.grammar", hash_override="9dc04ba91fc8583344e57c1f1ed5b2c97ecaaf47480011b92fbeab8dda96db75", size_override=99728)]
    inventory = {"schema": "se.source_inventory/1", "protocol_version": "1.0.0-rc1", **snap,
                 "id": "inventory.e0005", "legacy_source_manifest_ref": None,
                 "entries": sorted([{"path": path, "bytes": len(raw), "sha256": sha256(raw).hexdigest(),
                                     "disposition": "included", "reason_code": None} for path, _, raw in files],
                                   key=lambda r: r["path"].encode("utf-8"))}
    invref = {"family": "b1_object", "object": {
        "schema": "se.object_ref/1", "protocol_version": "1.0.0-rc1", **snap,
        "object_kind": "source_inventory", "object_id": inventory["id"], "object_schema": inventory["schema"],
        "bytes": len(literal(inventory)), "sha256": sha256(literal(inventory)).hexdigest()}}
    raw_map[ep.ref_key(invref)] = literal(inventory)
    languages = sorted({language for _, language, _ in files})
    cells = [language + ".semantic" for language in languages]
    impl = wire("se.semantic_implementation_view/1", snapshot=snap, id="implementation.e0005",
                component_version="0.1.0-rc2", ir_version="e2-semantic/1", flow_version="e2-flow/1",
                graph_accounting=mode, source_set_ref=source_set, dependency_refs=ss(wheels),
                license_refs=[license_ref])
    budget = wire("se.semantic_budget_view/1", snapshot=snap, id="budget.e0005",
                  graph_accounting=mode, algorithm_caps=dict(ALGORITHMCAPS),
                  transport_caps=dict(TRANSPORTCAPS), os_caps=dict(OSCAPS),
                  cancel_closeout_ms=2000, hard_stop_ms=5000, exit_observe_ms=10000,
                  deviation_ref=deviation if mode == ACCOUNTING else None)
    frontends = [wire("se.semantic_frontend_view/1", snapshot=snap, id="frontend." + language,
                      language=language, distribution_refs=ss(wheels),
                      grammar_ref=wheels[1], abi="15" if language == "javascript" else "cpython-312",
                      declared_syntax_ref=source_set, license_refs=[license_ref]) for language in languages]
    effects, descriptors = [], []
    if models:
        effect = wire("se.semantic_model_effect/1", snapshot=snap, id="effect.e0005", revision="1",
                      selector={"language": "python", "module": "pure", "qualified_symbol": "neutral"},
                      effect_kind="propagate", input_positions=[0], output_positions=[0],
                      preconditions=[], guarantees=[], license_refs=[license_ref], provenance_refs=[source_set])
        effects.append(effect)
        descriptors.append(wire("se.semantic_model_descriptor/1", snapshot=snap, id="descriptor.e0005",
                                revision="1", language="python", applicability_ref=source_set,
                                effect_refs=[obj(effect)], precondition_refs=[], license_refs=[license_ref],
                                provenance_refs=[source_set]))
    model = wire("se.semantic_model_bundle/1", snapshot=snap, id="models.e0005", revision="1",
                 descriptor_refs=ss([obj(d) for d in descriptors]), license_refs=[],
                 empty_reason=None if descriptors else "explicit_no_external_models")
    policy = wire("se.semantic_policy_view/1", snapshot=snap, id="policy.e0005", purpose=purpose,
                  task_kind="analyze", stage="semantic", allowed_cells=cells,
                  allowed_source_inventory_ref=invref, allowed_model_refs=model["descriptor_refs"],
                  allowed_artifact_schemas=sorted(RECORD_SCHEMAS.values()), allow_constant_text=False,
                  external_io="deny", holdout_access="deny", persistent_cache="deny",
                  model_requests=0, network_requests=0)
    release = wire("se.semantic_capability_release/1", snapshot=snap, id="release.e0005", status="candidate",
                   component_ref=obj(impl), protocol="1.1.0-rc1", capability_cells=cells,
                   accepted_engineering_refs=[], accepted_integration_refs=[], license_refs=[license_ref],
                   dependency_refs=impl["dependency_refs"], allowed_budget_accounting=[mode])
    expectations = [wire("se.semantic_expectation_source/1", snapshot=snap, id="expected.e0005",
                         category="authored_contract", content_ref=source_set, version="1",
                         license_refs=[license_ref], applicable_cells=cells, visibility="engineering_visible")]
    manifest = wire("se.semantic_manifest/1", snapshot=snap, id="manifest.e0005", source_inventory_ref=invref,
                    policy_ref=obj(policy), budget_ref=obj(budget), implementation_ref=obj(impl),
                    model_bundle_ref=obj(model), frontend_refs=ss([obj(f) for f in frontends]),
                    e1_factset_refs=[], license_refs=[license_ref])
    plan = wire("se.semantic_plan/1", snapshot=snap, id="plan.e0005", purpose=purpose,
                source_manifest_ref=obj(manifest), expectation_source_refs=ss([obj(e) for e in expectations]),
                scope_source_refs=ss(source_refs), capability_cells=cells, policy_ref=obj(policy),
                budget_ref=obj(budget), implementation_ref=obj(impl), model_bundle_ref=obj(model),
                approval_evidence_ref=license_ref, deviation_refs=[deviation] if mode == ACCOUNTING else [])
    binding = {**snap, "run_id": "run.e0005", "job_id": "job.e0005", "attempt_id": "attempt.e0005",
               "manifest_sha256": sha256(literal(manifest)).hexdigest()}
    job = wire("se.engine_job_semantic/1", binding=binding, id="job.e0005", task_kind="analyze",
               analysis_stage="semantic", manifest_ref=obj(manifest), plan_ref=obj(plan),
               expectation_source_refs=plan["expectation_source_refs"], source_inventory_ref=invref,
               e1_factset_refs=[], e1_inputs=[], policy_ref=obj(policy), budget_ref=obj(budget),
               capability_release_ref=obj(release), implementation_ref=obj(impl),
               frontend_refs=manifest["frontend_refs"], model_bundle_ref=obj(model), read_grants=[],
               cancel_channel={"kind": "file", "logical_root": "cancel.e0005", "relative_path": "cancel/request.json",
                               "request_schema": "se.semantic_cancel_request/1", "poll_interval_ms": 100})
    documents = {"job": job, "manifest": manifest, "plan": plan, "policy": policy, "budget": budget,
                 "release": release, "implementation": impl, "model": model}
    refs = ss(list(all_refs([*documents.values(), *frontends, *expectations, *effects, *descriptors])))
    grant = wire("se.semantic_read_grant/1", binding=binding, id="grant.e0005",
                 issued_at="2026-11-01T00:00:00.000Z", expires_at="2026-11-01T01:00:00.000Z",
                 purpose="engineering_evaluate", allowed_refs=refs, allowed_record_kinds=sorted(RECORD_SCHEMAS))
    job["read_grants"] = [grant]
    context = ep.TrustedAdmissionContext(
        NOW, binding, trusted_plan_digests=frozenset((digest(plan),)),
        trusted_capability_digests=frozenset((digest(release),)),
        trusted_deviation_digests=frozenset((ep.ref_key(deviation),)) if approve_deviation and mode == ACCOUNTING else frozenset(),
        trusted_license_digests=frozenset((ep.ref_key(license_ref),)),
        allowed_model_digests=frozenset(digest(d) for d in descriptors),
        trusted_grant_digests=frozenset((digest(grant),)),
        committed_artifact_digests=frozenset(ep.ref_key(r) for r in refs if r["family"] != "b1_content"))
    for row in [*documents.values(), *frontends, *expectations, *effects, *descriptors]:
        raw_map[ep.ref_key(obj(row))] = literal(row)
    reads, events, cancellations = [], [], []
    contexts = [context]
    sink = MemorySink()
    def reader(ref, limit):
        reads.append(ref)
        raw = raw_map[ep.ref_key(ref)]
        if len(raw) > limit:
            raise ValueError("fixture bounded reader")
        return raw
    entries = tuple(ep.SourceEntry(path, language,
                                   {"source_inventory_ref": invref["object"], "path": path,
                                    "bytes": len(raw), "sha256": sha256(raw).hexdigest()},
                                   source_refs[i], raw) for i, (path, language, raw) in enumerate(files))
    mat = AdmissionMaterial(
        ep.validate(job["schema"], job), ep.validate(manifest["schema"], manifest), b1.validate(inventory["schema"], inventory),
        ep.validate(plan["schema"], plan), tuple(ep.validate(e["schema"], e) for e in expectations),
        ep.validate(policy["schema"], policy), ep.validate(budget["schema"], budget),
        ep.validate(release["schema"], release), tuple(ep.validate(f["schema"], f) for f in frontends),
        ep.validate(impl["schema"], impl), ep.validate(model["schema"], model),
        ep.ModelInputs(tuple(ep.validate(d["schema"], d) for d in descriptors),
                       tuple(ep.validate(e["schema"], e) for e in effects)),
        (ep.validate(grant["schema"], grant),))
    inputs = BridgeInputs(mat, entries, reader, lambda: contexts[0], mat.implementation.sha256, PRODUCER,
                          sink, events.append, lambda: cancellations[0] if cancellations else None,
                          lambda: NOW, lambda: 0.0, "stream.e0005")
    return Fixture(inputs, contexts, events, sink, reads, cancellations, documents)


def hand_program(fixture, *, recursive=False):
    """Pure IR authored by hand. Calls B1 byte prep, NEVER a native lowerer."""
    admitted = admit(fixture.inputs)
    source = read_source(admitted, admitted.source_entries[0])
    literal_source = b"def f(a):\n    return f(a)\n" if recursive else b"def f(a):\n    return a\n"
    if source.raw != literal_source:
        raise AssertionError("hand IR only applies to its exact literal source")
    def loc(lo, hi):
        return Origin("span", source.path, source.sha256, tuple(sorted(source.span(lo, hi).items())))
    root = Origin("file", source.path, source.sha256)
    parameter = Parameter("a", "positional", loc(6, 7))
    argument = Expr("x.a", "name", loc(23, 24) if recursive else loc(21, 22), name="a")
    expression = Expr("x.call", "call", loc(21, 25),
                      (Expr("x.f", "name", loc(21, 22), name="f"), argument), labels=("",)) if recursive else argument
    statement = Statement("s.return", "return", loc(14, 25) if recursive else loc(14, 22), (expression,))
    function = Function("fn.fixture", source.path, "f", "python", "module.fixture",
                        loc(0, len(source.data)), (parameter,), (statement,))
    declaration = Statement("s.define", "function", function.origin,
                            targets=(Expr("x.target", "name", loc(4, 5), name="f"),), name=function.id)
    module = Function("module.fixture", source.path, "<module>", "python", None, root, (), (declaration,), "module")
    unit = SemanticUnit(source, module.id, (module, function), (), (), (), "complete", "authored-hand-ir-only")
    program = Program((unit,))
    permit = source_permit(admitted, (source,))
    return admitted, program, permit


def pure_run(*, recursive=False, budget=None):
    f = bootstrap(snippets("py04") if recursive else None)
    admitted, program, permit = hand_program(f, recursive=recursive)
    budget = budget or Budget(clock=lambda: 0.0)
    engine = Engine(program, permit, budget, admitted.registry, identity_inputs=admitted.identity_inputs)
    result = engine.run()
    return f, admitted, program, permit, engine, result


def projected():
    from security_engine.semantics.closeout import initial_population
    from security_engine.semantics.artifacts import Projection, package
    f, admitted, program, permit, engine, result = pure_run()
    initial = initial_population(f.inputs)
    projection = Projection(admitted, initial, program, engine.budget)
    population, coverage, records = projection.project(result, engine)
    bundle = package(admitted, projection, population, coverage, records)
    return f, admitted, program, engine, projection, bundle


def cancel_request(inputs, *, nonce="nonce.e0005", why="user_cancel"):
    return ep.validate("se.semantic_cancel_request/1", wire(
        "se.semantic_cancel_request/1", binding=dict(inputs.material.job["binding"]), id="cancel.e0005",
        nonce=nonce, reason=why, requested_at=NOW))


def probe(reverse=False):
    order = ("b", "a") if reverse else ("a", "b")
    value = Value(sources=frozenset(order), constants=frozenset((Atom("bool", True), Atom("int", 1))))
    key = typed_key(value, Bounds(), ("ordered", "left", "right"))
    common = {"binding": {"workspace_id": "w.probe", "project_id": "p.probe", "snapshot_id": "s.probe",
                          "run_id": "r.probe", "job_id": "j.probe", "attempt_id": "a.probe", "manifest_sha256": "1" * 64},
              "factset_id": "semantic.probe", "kind": "unit", "source_ref": None,
              "unit_key": "unit.probe", "inputs": (value,), "ordinal": 0}
    return {"key": key, "public_id": record_id(**common),
            "reordered": typed_key(value, Bounds(), ("ordered", "right", "left"))}


if __name__ == "__main__":
    if sys.argv[1:] not in (["--identity-probe", "forward"], ["--identity-probe", "reverse"]):
        raise SystemExit("only separately approved fixed identity probe mode")
    print(json.dumps(probe(sys.argv[-1] == "reverse"), sort_keys=True, separators=(",", ":")))
