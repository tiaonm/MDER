"""Public index projection validation, not an AST, CFG or security-rule engine."""

from graphlib import CycleError, TopologicalSorter
from typing import Any, Mapping, TypedDict, Never

from .artifacts import ArtifactContext, DirectoryReceipt, MemberReader, record_id, verify_directory, _verify_directory, _StructuralReplay
from .bindings import JobBinding, assert_binding
from .canonical import canonical_bytes, object_digest
from .coverage import CoveragePlan, unit_id
from .errors import ErrorCode as E, fail
from .schema_registry import validate
from .references import ObjectRef, ArtifactRef, ContentRef, LocalRecordRef, LocatedOrigin, DiagnosticOrigin, make_object_ref, verify_ref_bytes
from .sources import PreparedSource, prepare_source, source_bytes, validate_prepared_span, _check_prepared_span_fields
from .versions import MAX_EDGES, MAX_NODES


class NodeRecord(TypedDict):
    id: str
    kind: str
    layer: str
    origin: LocatedOrigin
    scope_id: str | None
    name: str | None


class EdgeRecord(TypedDict):
    id: str
    relation: str
    source_id: str
    target_ids: list[str]
    certainty: str
    origin: LocatedOrigin
    condition_refs: list[LocalRecordRef]
    unknown_refs: list[LocalRecordRef]


class IndexRecord(TypedDict):
    kind: str
    key: str
    node_ids: list[str]
    dependency_refs: list[ContentRef | ObjectRef]


class DiagnosticRecord(TypedDict):
    id: str
    code: str
    severity: str
    phase: str
    message: str
    origin: DiagnosticOrigin
    affected_unit_refs: list[str]
    causes: list[LocalRecordRef]


class FactSetHeader(JobBinding):
    schema: str
    protocol_version: str
    id: str
    analysis_stage: str
    frontends: list[ObjectRef]
    analyzer_ref: ObjectRef
    model_refs: list[Never]
    dependency_refs: list[ObjectRef]
    node_directory_ref: ArtifactRef
    edge_directory_ref: ArtifactRef
    index_directory_ref: ArtifactRef
    diagnostics_directory_ref: ArtifactRef
    coverage_ref: ArtifactRef
    unknown_refs: list[LocalRecordRef]


def _reference_key(reference):
    """Exact typed equality of all fields in a schema-checked flat reference.

    No permissions or historical result is cached. SHA/size/scope/identity fields
    are all included. Current artifact bytes are still independently read and
    hashed by verify_directory/source_bytes/verify_ref_bytes.
    """
    if type(reference) is not dict or any(type(k) is not str or type(v) not in
            (str, int, bool, type(None)) for k, v in reference.items()):
        fail(E.SCHEMA_INVALID, '$reference', 'closed flat reference required')
    return tuple((k, type(v), v) for k, v in sorted(reference.items()))


def verify_fact_projection(
    header: dict[str, Any], directories: Mapping[str, dict[str, Any]], reader: MemberReader,
    context: ArtifactContext, *, manifest: dict[str, Any], sources: Mapping[str, bytes],
    coverage: dict[str, Any], plan: CoveragePlan,
    result_diagnostics: list[dict[str, Any]] | None = None,
) -> tuple[DirectoryReceipt, ...]:
    validate("se.factset_header/1", header)
    assert_binding(header, context.binding)
    validate("se.analysis_manifest/1", manifest)
    assert_binding(header, manifest, job=False)
    if header["manifest_sha256"] != object_digest(manifest):
        fail(E.ARTIFACT_INTEGRITY, "$facts", "manifest bytes differ from header binding")
    for kind, field in {
        "node": "node_directory_ref", "edge": "edge_directory_ref",
        "index": "index_directory_ref", "diagnostic": "diagnostics_directory_ref",
    }.items():
        directory = directories[kind]
        if directory["record_kind"] != kind or directory["factset_id"] != header["id"] or header[field]["artifact_schema"] != "se.directory_index/1":
            fail(E.ARTIFACT_INTEGRITY, "$facts", "directory kind/factset/schema differs")
        verify_ref_bytes(header[field], canonical_bytes(directory))
    files = {item["path"]: item for item in manifest["files"]}
    if set(sources) != set(files):
        fail(E.SCOPE_MISMATCH, "$sources", "source byte set differs from manifest")
    for path in files:
        source_bytes(manifest, path, sources[path])
    ids: dict[str, set[str]] = {kind: set() for kind in ("node", "edge", "index", "diagnostic")}
    node_kinds: dict[str, str] = {}
    scopes: dict[str, str | None] = {}
    prepared: dict[str, PreparedSource] = {}
    source_files: set[str] = set()
    allowed_algorithms = {_reference_key(header["analyzer_ref"])} | {_reference_key(x["implementation_ref"]) for x in manifest["language_frontends"]}
    dependencies = {_reference_key(x) for x in header["dependency_refs"]}
    contents = {_reference_key(x["content_ref"]) for x in manifest["files"]}
    input_objects = dependencies | {
        _reference_key(make_object_ref(manifest, "analysis_manifest")),
        _reference_key(manifest["source_inventory_ref"]),
        _reference_key(manifest["policy_ref"]), _reference_key(manifest["budget_ref"]),
    }
    provenance: dict[tuple[str, str], set[tuple[str, str]]] = {}

    def local(reference: dict[str, Any], *, kind: str | None = None, row_checked=False) -> tuple[str, str]:
        if not row_checked:
            validate("se.local_record_ref/1", reference)
        if reference["factset_id"] != header["id"] or (kind is not None and reference["record_kind"] != kind):
            fail(E.SCOPE_MISMATCH, "$fact.ref", "factset/kind differs")
        key = reference["record_kind"], reference["record_id"]
        if key[1] not in ids[key[0]]:
            fail(E.ARTIFACT_INTEGRITY, "$fact.ref", "referenced record absent")
        return key

    def origin(value: dict[str, Any], *, diagnostic: bool, closure: bool, own: tuple[str, str]) -> None:
        # This private function is called only from consume() on rows freshly
        # checked by verify_directory's complete record schema. Keep all scope,
        # byte-location and provenance checks, without re-encoding nested fields.
        if value["kind"] == "source_span":
            span = value["span"]
            path = span["path"]
            if path not in files:
                fail(E.SCOPE_MISMATCH, "$origin", "source path not allowed")
            if not closure:
                if path not in prepared:
                    prepared[path] = prepare_source(manifest, path, sources[path])
                _check_prepared_span_fields(span, prepared[path])
        elif value["kind"] == "source_file":
            path = value["path"]
            if path not in files or value["content_ref"] != files[path]["content_ref"]:
                fail(E.ARTIFACT_INTEGRITY, "$origin", "file origin differs")
        elif value["kind"] == "derived":
            assert_binding(value["algorithm_ref"], header, job=False)
            if _reference_key(value["algorithm_ref"]) not in allowed_algorithms:
                fail(E.REFERENCE_UNAUTHORIZED, "$origin", "derivation algorithm not pinned")
            if closure:
                premises = {local(item, row_checked=True) for item in value["premise_refs"]}
                if own in premises:
                    fail(E.ARTIFACT_INTEGRITY, "$origin", "self-supporting derivation")
                provenance[own] = premises
        elif value["kind"] == "unlocated":
            if not diagnostic:
                fail(E.POSITION_INVALID, "$origin", "unlocated source is diagnostic only")
            input_ref = value["input_ref"]
            assert_binding(input_ref, header, job=False)
            if input_ref["schema"] == "se.content_ref/1" and _reference_key(input_ref) not in contents:
                fail(E.SCOPE_MISMATCH, "$origin", "unlocated content not an input")
            if input_ref["schema"] == "se.object_ref/1" and _reference_key(input_ref) not in input_objects:
                fail(E.SCOPE_MISMATCH, "$origin", "unlocated object not in approved input closure")

    def consume(kind: str, row: dict[str, Any], *, closure: bool) -> None:
        rid = record_id(kind, row)
        own = kind, rid
        if not closure:
            if rid in ids[kind]:
                fail(E.ARTIFACT_INTEGRITY, "$facts", "duplicate record id")
            ids[kind].add(rid)
        if kind == "node":
            if not closure:
                if len(ids[kind]) > MAX_NODES:
                    fail(E.BUDGET_LIMIT, "$facts", "node limit")
                node_kinds[rid] = row["kind"]
                scopes[rid] = row["scope_id"]
                if row["scope_id"] is None and row["kind"] not in ("SourceFile", "Module", "Scope"):
                    fail(E.SCHEMA_INVALID, "$node.scope_id", "node needs lexical scope")
                if row["kind"] in ("Symbol", "Parameter", "Module") and row["name"] is None:
                    fail(E.SCHEMA_INVALID, "$node.name", "named node missing name")
                if row["layer"] == "syntax" and row["origin"]["kind"] not in ("source_span", "source_file"):
                    fail(E.ARTIFACT_INTEGRITY, "$node.layer", "syntax lacks original source")
                if row["layer"] == "deterministic_inference" and row["origin"]["kind"] != "derived":
                    fail(E.ARTIFACT_INTEGRITY, "$node.layer", "inference lacks algorithm premises")
                if row["kind"] == "SourceFile":
                    if row["origin"]["kind"] != "source_file" or row["origin"]["path"] in source_files:
                        fail(E.ARTIFACT_INTEGRITY, "$node", "duplicate/non-file SourceFile origin")
                    source_files.add(row["origin"]["path"])
            elif row["scope_id"] is not None and node_kinds.get(row["scope_id"]) != "Scope":
                fail(E.ARTIFACT_INTEGRITY, "$node.scope_id", "scope absent/not Scope")
            origin(row["origin"], diagnostic=False, closure=closure, own=own)
        elif kind == "edge":
            if len(ids[kind]) > MAX_EDGES:
                fail(E.BUDGET_LIMIT, "$facts", "edge limit")
            certainty = row["certainty"]
            if (certainty == "exact" and len(row["target_ids"]) != 1) or (certainty == "candidate" and not row["target_ids"]) or (certainty == "unresolved" and (row["target_ids"] or not row["unknown_refs"])):
                fail(E.SCHEMA_INVALID, "$edge", "certainty/targets/unknowns mismatch")
            if closure:
                if row["source_id"] not in ids["node"] or not set(row["target_ids"]) <= ids["node"]:
                    fail(E.ARTIFACT_INTEGRITY, "$edge", "dangling node reference")
                for item in row["condition_refs"] + row["unknown_refs"]:
                    local(item, row_checked=True)
            origin(row["origin"], diagnostic=False, closure=closure, own=own)
        elif kind == "index":
            if row["node_ids"] != sorted(row["node_ids"], key=lambda x: x.encode("utf-8")):
                fail(E.ARTIFACT_INTEGRITY, "$index", "node ids not canonical")
            if closure and not set(row["node_ids"]) <= ids["node"]:
                fail(E.ARTIFACT_INTEGRITY, "$index", "dangling node reference")
            for dependency in row["dependency_refs"]:
                assert_binding(dependency, header, job=False)
                if _reference_key(dependency) not in contents | dependencies:
                    fail(E.REFERENCE_UNAUTHORIZED, "$index", "dependency not in approved input closure")
        else:
            if not set(row["affected_unit_refs"]) <= set(plan.units):
                fail(E.ARTIFACT_INTEGRITY, "$diagnostic", "unknown affected unit")
            if closure:
                for item in row["causes"]:
                    local(item, row_checked=True)
            origin(row["origin"], diagnostic=True, closure=closure, own=own)

    # A call-local structural witness, never persisted or accepted as authority.
    # The second pass still performs all original reads/hash/order/context checks.
    replay = _StructuralReplay()
    reports = []
    for kind in ("node", "edge", "index", "diagnostic"):
        reports.append(_verify_directory(directories[kind], reader, context, consume=lambda row, k=kind: consume(k, row, closure=False), replay=replay))
    # Re-read each bounded page against the same byte digest to resolve forward
    # references without retaining all node/edge dictionaries in memory.
    for kind in ("node", "edge", "index", "diagnostic"):
        _verify_directory(directories[kind], reader, context, consume=lambda row, k=kind: consume(k, row, closure=True), replay=replay)
    for reference in header["unknown_refs"] + coverage["diagnostic_refs"] + (result_diagnostics or []):
        key = local(reference)
        if reference in coverage["diagnostic_refs"] or reference in (result_diagnostics or []):
            if key[0] != "diagnostic":
                fail(E.ARTIFACT_INTEGRITY, "$diagnostics", "non-diagnostic reference")
    try:
        for _ in TopologicalSorter(provenance).static_order():
            pass
        for _ in TopologicalSorter({key: [parent] if parent is not None else [] for key, parent in scopes.items() if node_kinds[key] == "Scope"}).static_order():
            pass
    except CycleError:
        fail(E.ARTIFACT_INTEGRITY, "$facts", "scope/provenance cycle in index projection")
    states = {row["unit_id"]: row for row in coverage["unit_records"]}
    for path in files:
        if states[unit_id("decode", path)]["processing_state"] == "complete":
            if path not in prepared:
                prepared[path] = prepare_source(manifest, path, sources[path])
            if path not in source_files:
                fail(E.ARTIFACT_INTEGRITY, "$facts", "completed decode lacks SourceFile observation")
    return tuple(reports)
