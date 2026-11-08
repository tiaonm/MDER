"""Future test support over the named, benign B1 fixtures only. Not executed in D56."""

import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path

import engine_protocol as ep

FIXTURES = Path(__file__).parent / "fixtures"


def literal_bytes(value):
    # Independent fixture serializer, not a call to the subject codec.
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(literal_bytes(value)).hexdigest()


def object_ref(value, kind):
    return {
        "schema": "se.object_ref/1", "protocol_version": "1.0.0-rc1",
        **{key: value[key] for key in ("workspace_id", "project_id", "snapshot_id")},
        "object_kind": kind, "object_id": value.get("id", value.get("request_id", value.get("job_id"))),
        "object_schema": value["schema"], "bytes": len(literal_bytes(value)), "sha256": digest(value),
    }


def reseal_case(c):
    """Keep fixture identity closure when isolating a semantic rejection branch.

    All authority here is explicitly synthetic; it is not a production approval.
    This avoids passing tests just because an unrelated old hash was rejected.
    """
    inventory_ref = object_ref(c["inventory"], "source_inventory")
    c["policy"]["source_inventory_ref"] = inventory_ref
    c["manifest"]["source_inventory_ref"] = inventory_ref
    c["manifest"]["policy_ref"] = object_ref(c["policy"], "policy_view")
    c["manifest"]["budget_ref"] = object_ref(c["budget"], "budget_view")
    c["job"]["manifest_ref"] = object_ref(c["manifest"], "analysis_manifest")
    c["job"]["manifest_sha256"] = digest(c["manifest"])
    c["job"]["policy_ref"] = c["manifest"]["policy_ref"]
    c["job"]["budget_ref"] = c["manifest"]["budget_ref"]
    c["job"]["capability_release_ref"] = object_ref(c["capability"], "capability_release_view")
    c["job"]["index_options"]["frontend_refs"] = [object_ref(item, "frontend_descriptor") for item in c["frontends"]]
    for grant in c["job"]["read_grants"]:
        grant["manifest_sha256"] = c["job"]["manifest_sha256"]
    authority = {
        "now_utc": c["now_utc"], "trusted_grant_digests": [digest(g) for g in c["job"]["read_grants"]],
        "approved_policy_digests": [digest(c["policy"])], "approved_budget_digests": [digest(c["budget"])],
        "approved_release_digests": [digest(c["capability"])], "ready_capability_cells": [cell["id"] for cell in c["capability"]["cells"]],
    }
    return admission(c, authoritative=authority)


def load(name):
    return json.loads((FIXTURES / name).read_bytes())


def case():
    return load("index-input.json")


def golden():
    return load("golden-projection.json")


def admission(c, *, authoritative=None):
    a = authoritative or load("authority.json")["cases"]["index-input.json"]
    read = ep.ReadContext(
        a["now_utc"], frozenset(a["trusted_grant_digests"]), frozenset(), frozenset(),
    )
    return ep.AdmissionContext(
        read, frozenset(a["approved_policy_digests"]),
        frozenset(a["approved_budget_digests"]), frozenset(a["approved_release_digests"]),
        frozenset(a["ready_capability_cells"]), allow_experimental=True,
    )


def artifact_context(c, g):
    return ep.ArtifactContext(
        binding=ep.binding_dict(c["job"]), output_prefix=g["prefix"],
        allowed_schemas=frozenset(c["policy"]["allowed_artifact_schemas"]),
        producer_id="fixture.engine", producer_version="0.0.0-fixture",
        analyzer_ref=c["analyzer_ref"], dependency_refs=(),
    )


def plan(c):
    return ep.index_coverage_plan(c["job"], c["manifest"], c["inventory"], c["capability"])


def reader(g, overlay=None):
    allowed = set(g["collected_paths"]) | {g["envelope_artifact"]["relative_path"]}
    patches = overlay or {}

    def read(path, limit):
        if path not in allowed:
            raise AssertionError("test reader was asked for undeclared path")
        if path in patches:
            return patches[path][:limit + 1]
        with (FIXTURES / "bundle_members" / path).open("rb") as source:
            return source.read(limit + 1)

    return read


def stream(c, g):
    return ep.EventStream(c["job"], c["stream_id"], plan=plan(c), artifacts=artifact_context(c, g))


def verify_bundle(c, g, *, envelope=None, overlay=None, collected=None):
    return ep.verify_index_bundle(
        envelope or g["envelope"], job=c["job"], manifest=c["manifest"],
        sources={"sample.py": (FIXTURES / "sources/sample.py").read_bytes()},
        plan=plan(c), reader=reader(g, overlay),
        collected_paths=frozenset(g["collected_paths"] if collected is None else collected),
        context=artifact_context(c, g),
    )


def fact_check(c, g, changed):
    header, directories = copy.deepcopy(g["header"]), copy.deepcopy(g["directories"])
    overlay = {}
    fields = {"node": "node_directory_ref", "edge": "edge_directory_ref", "index": "index_directory_ref", "diagnostic": "diagnostics_directory_ref"}
    for kind, rows in changed.items():
        directory = directories[kind]
        if rows:
            path = g["prefix"] + kind + ".00000.jsonl"
            data = b"".join(literal_bytes(row) + b"\n" for row in rows)
            overlay[path] = data
            key = lambda row: row["kind"] + ":" + row["key"] if kind == "index" else row["id"]
            directory["members"] = [{"ordinal": 0, "path": path, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "record_schema": "se." + kind + "_record/1", "records": len(rows), "first_key": key(rows[0]), "last_key": key(rows[-1])}]
        else:
            directory["members"] = []
        directory["record_count"] = len(rows)
        directory["member_count"] = len(directory["members"])
        raw = literal_bytes(directory)
        header[fields[kind]]["bytes"] = len(raw)
        header[fields[kind]]["sha256"] = hashlib.sha256(raw).hexdigest()
    # Changed diagnostics may add a new fixture page; this reader still cannot
    # read anything beyond the fixture-owned overlay and explicitly declared set.
    base = reader(g, overlay)

    def read(path, limit):
        return overlay[path][:limit + 1] if path in overlay else base(path, limit)

    return ep.verify_fact_projection(
        header, directories, read, artifact_context(c, g), manifest=c["manifest"],
        sources={"sample.py": (FIXTURES / "sources/sample.py").read_bytes()},
        coverage=g["coverage"], plan=plan(c),
    )


def reseal_coverage(envelope, coverage):
    value = copy.deepcopy(envelope)
    data = literal_bytes(coverage)
    value["coverage_ref"]["bytes"] = len(data)
    value["coverage_ref"]["sha256"] = hashlib.sha256(data).hexdigest()
    return value
