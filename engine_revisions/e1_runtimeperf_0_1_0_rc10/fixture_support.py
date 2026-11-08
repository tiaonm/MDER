"""Future test-only synthetic M authority and bounded in-memory byte callbacks.

Nothing here is a real approval/commit/license/worker receipt. Never used by engine
production code. Literal serializers/oracles do not call the engine under test.
"""

import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path

import engine_protocol as ep

from security_engine.boundary import ARTIFACT_SCHEMAS, RawInputs, Launch
from security_engine.frontends.base import Options, select
from security_engine.index.project import index_project
from security_engine.index.dependencies import CacheContext
from security_engine.limits import Budget, Limits
from security_engine.source import prepare
from security_engine.versions import (
    ENGINE_ID, ENGINE_VERSION, PYTHON_FRONTEND_ID, JAVASCRIPT_FRONTEND_ID, FRONTEND_VERSION,
    JAVASCRIPT_SYNTAX,
)

FIXTURES = Path(__file__).parent / "fixtures"
NOW = "2026-11-01T00:00:01.000Z"
SNAPSHOT_KEYS = ("workspace_id", "project_id", "snapshot_id")
JOB_KEYS = SNAPSHOT_KEYS + ("run_id", "job_id", "attempt_id", "manifest_sha256")


def literal(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(literal(value)).hexdigest()


def fixture_data(name):
    index = json.loads((FIXTURES / "fixture-index.json").read_bytes())
    item = next(x for x in index["files"] if x["path"] == name)
    data = (FIXTURES / name).read_bytes()
    if len(data) != item["bytes"] or hashlib.sha256(data).hexdigest() != item["sha256"]:
        raise AssertionError("authored fixture byte identity changed")
    return json.loads(data)


def case(case_id):
    return next(x for x in fixture_data("cases.json")["cases"] if x["id"] == case_id)


def expectation(case_id):
    return next(x["assertions"] for x in fixture_data("expectations.json")["expectations"] if x["id"] == case_id)


def source_files(case_id):
    return {
        x["path"]: bytes.fromhex(x["raw_hex"]) if "raw_hex" in x else x["utf8_text"].encode("utf-8")
        for x in case(case_id)["files"]
    }


def object_ref(value, kind):
    return {
        "schema": "se.object_ref/1", "protocol_version": "1.0.0-rc1",
        **{k: value[k] for k in SNAPSHOT_KEYS},
        "object_kind": kind, "object_id": value.get("id", value.get("job_id")),
        "object_schema": value["schema"], "bytes": len(literal(value)), "sha256": digest(value),
    }


class MemoryStage:
    def __init__(self):
        self.data = {}

    def create(self, path, data):
        if path in self.data:
            raise FileExistsError(path)
        self.data[path] = data

    def read(self, path, limit):
        return self.data[path][:limit + 1]


class Engineering:
    """Construct only benign unit inputs. Source never executes or opens host paths."""
    def __init__(self, files, *, snapshot="s.fixture", workspace="w.fixture",
                 project="p.fixture", limits=None, engine_label="fixture.e1.engine"):
        self.files = {p: raw if type(raw) is bytes else raw.encode("utf-8") for p, raw in files.items()}
        self.snapshot = {"workspace_id": workspace, "project_id": project, "snapshot_id": snapshot}
        self.reads = []
        self.committed = frozenset()
        self.ancestors = frozenset()
        self.private_digests = frozenset()
        s = self.snapshot

        def doc(schema, id_, **extra):
            return {"schema": schema, "protocol_version": "1.0.0-rc1", **s, "id": id_, **extra}

        def identity(label, kind="implementation"):
            raw = literal({"label": label, "version": "synthetic-engineering-only"})
            return {
                "schema": "se.object_ref/1", "protocol_version": "1.0.0-rc1", **s,
                "object_kind": kind, "object_id": label, "object_schema": "fixture.identity/1",
                "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            }

        self.analyzer = identity(engine_label)
        dependencies = [identity("fixture.cpython3.12.16", "dependency")]
        names = sorted(self.files, key=lambda p: p.encode("utf-8"))
        languages = sorted(set(self.language(p) for p in names))
        fronts = []
        for language in languages:
            if language not in ("python", "javascript"):
                continue
            impl = identity("fixture.e1." + language)
            fronts.append(doc("se.frontend_descriptor/1", "frontend." + language,
                              frontend_id=PYTHON_FRONTEND_ID if language == "python" else JAVASCRIPT_FRONTEND_ID,
                              frontend_version=FRONTEND_VERSION, implementation_ref=impl, language=language,
                              declared_syntax=["python-3.12"] if language == "python" else list(JAVASCRIPT_SYNTAX)))
        if "javascript" in languages:
            dependencies.extend([identity("fixture.ts0.25.2", "dependency"), identity("fixture.js0.25.0", "dependency")])
        entries, files_out = [], []
        for n, path in enumerate(names):
            raw = self.files[path]
            h = hashlib.sha256(raw).hexdigest()
            content = {"schema": "se.content_ref/1", "protocol_version": "1.0.0-rc1", **s,
                       "content_id": "c." + str(n), "bytes": len(raw), "sha256": h}
            entries.append({"path": path, "bytes": len(raw), "sha256": h, "disposition": "included", "reason_code": None})
            files_out.append({"path": path, "bytes": len(raw), "sha256": h,
                              "language_hint": self.language(path), "content_ref": content})
        inventory = doc("se.source_inventory/1", "inventory." + snapshot, legacy_source_manifest_ref=None, entries=entries)
        budget = doc("se.budget_view/1", "budget." + snapshot,
                     memory_bytes=1_073_741_824, cpu_millis=2000, wall_time_ms=1_200_000,
                     parse_time_ms=5000, cancel_poll_ms=100, max_files=5000, max_file_bytes=2_097_152,
                     max_source_bytes=104_857_600, max_nodes=500_000, max_edges=1_000_000,
                     max_members=4096, max_evidence_bytes=536_870_912, max_stderr_bytes=1_048_576,
                     model_requests=0, network_requests=0, automatic_retries=0)
        budget.update(limits or {})
        cells = [{"id": lang + "." + method, "language": lang, "framework": None, "api": None,
                  "method_id": method, "semantic_depth": "syntax" if method == "parse" else "index",
                  "registered": True, "implemented": True, "acceptance_refs": []}
                 # Capability describes the synthetic engine, not the source
                 # population. Empty input still needs a valid release; it does
                 # not acquire source files, frontend descriptors or plan units.
                 for lang in (languages or ["python"]) for method in ("parse", "index") if lang in ("python", "javascript")]
        policy = doc("se.policy_view/1", "policy." + snapshot, mode="engineering",
                     allowed_task_kinds=["index"], allowed_capability_cells=[x["id"] for x in cells],
                     source_inventory_ref={}, allowed_artifact_schemas=sorted(ARTIFACT_SCHEMAS),
                     external_io="none", holdout_access=False)
        capability = doc("se.capability_release_view/1", "release." + snapshot,
                         version="0.0.0-engineering", state="experimental",
                         implementation_refs=[self.analyzer, *(x["implementation_ref"] for x in fronts)],
                         dependency_refs=dependencies, cells=cells, acceptance_refs=[],
                         approval_ref=None, license_refs=[identity("fixture.notice.not-redistribution-permission", "license")])
        manifest = doc("se.analysis_manifest/1", "manifest." + snapshot, source_inventory_ref={},
                       files=files_out, exclusions=[], language_frontends=[],
                       scope={"scope_id": "scope." + snapshot, "allowed_source_paths": names, "task_purposes": ["index"]},
                       policy_ref={}, budget_ref={})
        job = doc("se.engine_job_index/1", "j." + snapshot, run_id="r." + snapshot, job_id="j." + snapshot,
                  attempt_id="a." + snapshot, manifest_sha256="0" * 64, manifest_ref={}, plan_ref=None,
                  task_kind="index", input_artifacts=[], capability_release_ref={}, policy_ref={}, budget_ref={},
                  read_grants=[], cancel_channel={"kind": "readonly_control_file", "logical_root": "control",
                      "relative_path": "cancel.json", "request_schema": "se.cancel_request/1", "poll_interval_ms": 100},
                  index_options={"frontend_refs": [], "previous_factset_ref": None, "include_declarations": True})
        job["read_grants"] = [{
            "schema": "se.read_grant/1", "protocol_version": "1.0.0-rc1",
            **{k: job[k] for k in JOB_KEYS}, "id": "g.source", "purpose": "source_input",
            "source_refs": [x["content_ref"] for x in files_out], "artifact_refs": [],
            "issued_at": "2026-11-01T00:00:00.000Z", "expires_at": "2026-11-01T01:00:00.000Z",
        }]
        self.values = {"job": job, "manifest": manifest, "inventory": inventory, "policy": policy,
                       "budget": budget, "capability": capability, "frontends": fronts}
        self.reseal()

    @staticmethod
    def language(path):
        return "javascript" if path.endswith((".js", ".mjs", ".cjs", ".jsx", ".ts")) else "python"

    def reseal(self):
        c = self.values
        inv = object_ref(c["inventory"], "source_inventory")
        c["policy"]["source_inventory_ref"] = inv
        c["manifest"]["source_inventory_ref"] = inv
        c["manifest"]["language_frontends"] = [
            {k: x[k] for k in ("frontend_id", "frontend_version", "implementation_ref", "language", "declared_syntax")}
            for x in c["frontends"]
        ]
        c["manifest"]["policy_ref"] = object_ref(c["policy"], "policy_view")
        c["manifest"]["budget_ref"] = object_ref(c["budget"], "budget_view")
        j = c["job"]
        j["manifest_ref"] = object_ref(c["manifest"], "analysis_manifest")
        j["manifest_sha256"] = digest(c["manifest"])
        j["policy_ref"], j["budget_ref"] = c["manifest"]["policy_ref"], c["manifest"]["budget_ref"]
        j["capability_release_ref"] = object_ref(c["capability"], "capability_release_view")
        j["index_options"]["frontend_refs"] = [object_ref(x, "frontend_descriptor") for x in c["frontends"]]
        for grant in j["read_grants"]:
            grant.update({k: j[k] for k in JOB_KEYS})
        return self

    def raw(self):
        c = self.values
        return RawInputs(**{k: literal(c[k]) for k in ("job", "manifest", "inventory", "policy", "budget", "capability")},
                         frontends=tuple(literal(x) for x in c["frontends"]))

    def context(self):
        c = self.values
        read = ep.ReadContext(NOW, frozenset(digest(x) for x in c["job"]["read_grants"]), self.committed, self.ancestors)
        return ep.AdmissionContext(read, frozenset([digest(c["policy"])]), frozenset([digest(c["budget"])]),
                                   frozenset([digest(c["capability"])]),
                                   frozenset(x["id"] for x in c["capability"]["cells"]), allow_experimental=True)

    def launch(self):
        c = self.values
        artifact = ep.ArtifactContext(
            ep.binding_dict(c["job"]), "out/" + c["job"]["job_id"] + "/" + c["job"]["attempt_id"] + "/",
            frozenset(c["policy"]["allowed_artifact_schemas"]), ENGINE_ID, ENGINE_VERSION,
            self.analyzer, tuple(c["capability"]["dependency_refs"]),
            c["budget"]["max_evidence_bytes"], c["budget"]["max_members"],
        )
        return Launch(self.context(), artifact, "stream." + c["job"]["snapshot_id"])

    def source_reader(self, reference, limit):
        content_id = reference["content_id"]
        item = next(x for x in self.values["manifest"]["files"] if x["content_ref"]["content_id"] == content_id)
        self.reads.append(item["path"])
        return self.files[item["path"]][:limit + 1]

    def run(self, *, stage=None, control=None, clock=None, previous_cache=None, artifact_reader=None):
        from security_engine.worker import run_index
        stage = stage or MemoryStage()
        events = []
        result = run_index(self.raw(), self.launch(), source_reader=self.source_reader,
                           artifact_reader=artifact_reader or (lambda _ref, _limit: (_ for _ in ()).throw(KeyError())),
                           stage=stage, event_sink=events.append, control_reader=control or (lambda: (None, NOW)),
                           clock=clock, previous_cache=previous_cache,
                           cache_context=CacheContext(self.private_digests))
        return result, stage, events

    def allow_cache(self, previous: "Engineering", result, stage):
        header = result.envelope.as_dict()["factset_ref"]
        j = self.values["job"]
        j["index_options"]["previous_factset_ref"] = header
        artifacts = [x for x in result.envelope.as_dict()["artifacts"] if x["kind"] != "checkpoint"]
        j["input_artifacts"] = artifacts
        j["read_grants"].append({
            "schema": "se.read_grant/1", "protocol_version": "1.0.0-rc1",
            **{k: j[k] for k in JOB_KEYS}, "id": "g.cache", "purpose": "incremental_cache",
            "source_refs": [], "artifact_refs": artifacts,
            "issued_at": "2026-11-01T00:00:00.000Z", "expires_at": "2026-11-01T01:00:00.000Z",
        })
        self.committed = frozenset(digest(x) for x in artifacts)
        self.ancestors = frozenset([tuple(previous.snapshot[k] for k in SNAPSHOT_KEYS)])
        self.private_digests = frozenset([result.private_cache.digest()])
        self.reseal()
        return lambda ref, limit: stage.read(ref["relative_path"], limit)


def engineering(case_id, **kwargs):
    opts = case(case_id)["options"]
    return Engineering(source_files(case_id), limits=opts.get("limits"), **kwargs)


def source(case_id, *, budget=None):
    c = engineering(case_id)
    path = next(iter(source_files(case_id)))
    return prepare(c.values["manifest"], path, c.files[path], budget or Budget()), c


def parse(case_id, *, options=None, budget=None):
    cdata = case(case_id)
    b = budget or Budget(Limits(**cdata["options"].get("limits", {})))
    src, _ = source(case_id, budget=b)
    return select(src.language).parse(src, b, options or Options(cdata["options"].get("python_minor", 12)))


def project(case_id, *, files=None):
    c = Engineering(files or source_files(case_id))
    b = Budget()
    units = []
    for path in sorted(c.files):
        src = prepare(c.values["manifest"], path, c.files[path], b)
        units.append(select(src.language).parse(src, b, Options()))
    return index_project(tuple(units), b), c


def rows(stage, kind):
    result = []
    for path, data in sorted(stage.data.items()):
        if path.endswith(".jsonl") and path.rsplit("/", 1)[-1].startswith(kind + "."):
            result.extend(json.loads(line) for line in data.splitlines())
    return result


def full_verify(c, result, stage, overlay=None):
    patches = overlay or {}
    env = result.envelope.as_dict()
    return ep.verify_index_bundle(
        env, job=c.values["job"], manifest=c.values["manifest"], sources=c.files,
        plan=ep.index_coverage_plan(c.values["job"], c.values["manifest"], c.values["inventory"], c.values["capability"]),
        reader=lambda path, limit: patches.get(path, stage.data[path])[:limit + 1],
        collected_paths=frozenset(x["relative_path"] for x in env["artifacts"]),
        context=c.launch().artifacts,
    )
