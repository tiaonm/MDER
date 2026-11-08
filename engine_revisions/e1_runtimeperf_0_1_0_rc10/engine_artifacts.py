"""Real bounded B1 pages/catalogs over M-owned staging callbacks, never host paths."""

from collections import Counter, defaultdict
from dataclasses import dataclass
import heapq
from typing import Protocol

import engine_protocol as ep
from engine_protocol.schema_registry import _encode_checked_record
from engine_protocol.versions import RECORD_SCHEMAS

from .ir.syntax import Issue, identity
from .limits import Interrupted


class Stage(Protocol):
    def create(self, relative_path: str, data: bytes) -> None:
        """Exclusive create in the M-owned attempt; must reject an existing member."""
        ...

    def read(self, relative_path: str, limit: int) -> bytes:
        """Read immutable staged bytes; no path outside the owned attempt."""
        ...


def _key(kind, row):
    return row["kind"] + ":" + row["key"] if kind == "index" else row["id"]


class Writer:
    def __init__(self, context: ep.ArtifactContext, stage: Stage, budget, event=None):
        self.context, self.stage, self.budget = context, stage, budget
        self.event = event
        self.references: dict[str, dict] = {}

    def put(self, name, kind, schema, data):
        path = self.context.output_prefix + name
        if path in self.references:
            raise ep.ProtocolError(ep.ErrorCode.ARTIFACT_INTEGRITY, "$staging", "member already written")
        ref = ep.make_artifact_ref(self.context.binding, path=path, kind=kind, schema=schema, data=data,
                                   producer_id=self.context.producer_id, producer_version=self.context.producer_version)
        ep.validate_artifact_ref(ref, self.context)
        if self.budget.evidence_bytes + len(data) > self.context.max_total_bytes or len(self.references) >= self.context.max_members:
            raise Interrupted("evidence")
        self.budget.stage(len(data))
        # Nothing is marked committed here. Stage.create is an M-enforced exclusive write.
        self.stage.create(path, data)
        self.references[path] = ref
        if self.event is not None:
            self.event("checkpoint" if kind == "checkpoint" else "artifact",
                       {"checkpoint_ref" if kind == "checkpoint" else "artifact_ref": ref}, [ref])
        return ref

    def document(self, name, kind, schema, value, *, event=True):
        ep.validate(schema, value)
        data = ep.canonical_bytes(value, max_bytes=16_777_216)
        if event:
            return self.put(name, kind, schema, data)
        # Envelope is not declared as one of its own members; its event is terminal.
        old = self.event
        self.event = None
        try:
            return self.put(name, kind, schema, data)
        finally:
            self.event = old

    def directory(self, kind: str, rows, factset_id):
        if kind not in RECORD_SCHEMAS:
            raise ep.ProtocolError(ep.ErrorCode.VERSION_UNSUPPORTED, "$page", "record kind not enabled")
        members = []
        page, size, previous, total = [], 0, None, 0
        first_key = last_key = None

        def flush():
            if not page:
                return
            # Each owned row was completely schema/domain/size checked below.
            # Store its immutable canonical bytes, never a mutable row alias.
            raw = b"".join(page)
            ordinal = len(members)
            ref = self.put(kind + f".{ordinal:05d}.jsonl", kind + "_page", "se." + kind + "_record/1", raw)
            members.append({
                "ordinal": ordinal, "path": ref["relative_path"], "bytes": len(raw), "sha256": ref["sha256"],
                "record_schema": ref["artifact_schema"], "records": len(page),
                "first_key": first_key, "last_key": last_key,
            })

        for row in rows:
            self.budget.poll()
            private, raw = _encode_checked_record(RECORD_SCHEMAS[kind], row)
            key_text = _key(kind, private)
            key = key_text.encode("utf-8")
            if previous is not None and key <= previous:
                raise ep.ProtocolError(ep.ErrorCode.ARTIFACT_INTEGRITY, "$projection", "records not strictly ordered/unique")
            previous = key
            line = raw + b"\n"
            line_size = len(line)
            if line_size > 65_536:
                raise Interrupted("record_bytes")
            if page and (len(page) >= 2000 or size + line_size > 1_048_576):
                flush()
                page, size = [], 0
            if not page:
                first_key = key_text
            last_key = key_text
            page.append(line)
            size += line_size
            total += 1
        flush()
        value = {
            "schema": "se.directory_index/1", "protocol_version": ep.PROTOCOL_VERSION,
            **ep.binding_dict(self.context.binding), "factset_id": factset_id, "record_kind": kind,
            "member_count": len(members), "record_count": total, "members": members,
        }
        return self.document(kind + ".directory.json", "directory", "se.directory_index/1", value)


@dataclass(frozen=True)
class Projection:
    factset_id: str
    rows: dict
    diagnostic_refs: tuple[dict, ...]


def project_rows(project, manifest, plan, analyzer_ref, *, input_issues=None) -> Projection:
    """Offsets are rebound to current bytes; private roles never leak into wire fields."""
    job = dict(plan.binding)
    factset_id = identity("facts", job["manifest_sha256"], job["job_id"], job["attempt_id"], analyzer_ref["sha256"])
    units = {u.source.path: u for u in project.units}
    files = {x["path"]: x for x in manifest["files"]}
    groups = defaultdict(list)
    for u in project.units:
        for issue in u.issues:
            groups[(u.source.path, issue.phase)].append(issue)
    for path, reasons in project.reasons.items():
        if reasons:
            groups[(path, "index")].append(Issue("INDEX_UNRESOLVED", "index", "Static index has unresolved relationships"))
    for path, issues in (input_issues or {}).items():
        for issue in issues:
            groups[(path, issue.phase)].append(issue)

    def local(kind, rid):
        return {"factset_id": factset_id, "record_kind": kind, "record_id": rid}

    diagnostic_rows, by_group = [], {}
    for (path, phase), issues in sorted(groups.items()):
        first = issues[0]
        u = units.get(path)
        code_counts = Counter(x.code for x in issues)
        reasons = project.reasons.get(path, ()) if phase == "index" else ()
        detail = first.message + "; codes=" + ",".join(sorted(code_counts)) + "; count=" + str(len(issues))
        if reasons:
            detail += "; unresolved=" + ",".join(reasons)
        if u is None:
            origin = {"kind": "unlocated", "reason_code": first.code, "input_ref": files[path]["content_ref"]}
        elif first.start is not None and first.end is not None and first.start < first.end:
            origin = {"kind": "source_span", "span": u.source.span(first.start, first.end)}
        else:
            origin = u.source.file_origin()
            if first.anchor is not None:
                # B1 DiagnosticOrigin has no anchor variant. Keep honest file origin,
                # print its independently validated point, do not fake a zero span.
                a = u.source.anchor(first.anchor)
                detail += f"; anchor.offset={a['offset']}; line={a['line']}; column_byte={a['column_byte']}"
        affected = [
            key for key, spec in plan.units.items()
            if spec.source_path == path or (spec.capability_id is not None and
                spec.language == files[path]["language_hint"] and spec.phase == phase)
        ]
        rid = identity("d", path, files[path]["sha256"], phase, sorted(code_counts))
        row = {
            "id": rid, "code": first.code, "severity": "error" if any(x.severity == "error" for x in issues) else "warning",
            "phase": phase, "message": detail[:4096], "origin": origin,
            "affected_unit_refs": sorted(affected), "causes": [],
        }
        diagnostic_rows.append(row)
        by_group[(path, phase)] = local("diagnostic", rid)
    if len(diagnostic_rows) > 10_000:
        raise Interrupted("diagnostics")

    def node_rows():
        # Bind u in each stream, rather than closing over a changing generator variable.
        def stream(u):
            for item in sorted(u.items, key=lambda x: x.id.encode("utf-8")):
                yield u, item
        merged = heapq.merge(*(stream(u) for u in project.units), key=lambda x: x[1].id.encode("utf-8"))
        for u, item in merged:
            origin = u.source.file_origin() if item.start is None else {
                "kind": "source_span", "span": u.source.span(item.start, item.end),
            }
            yield {"id": item.id, "kind": item.kind, "layer": "syntax", "origin": origin,
                   "scope_id": item.scope, "name": item.name}

    def edge_rows():
        for relation in project.relations:
            origin = {
                "kind": "derived", "algorithm_ref": dict(analyzer_ref),
                "premise_refs": [local("node", node) for node in relation.premises],
            }
            unknowns = [by_group[(relation.path, "index")]] if relation.reason else []
            yield {"id": relation.id, "relation": relation.relation, "source_id": relation.source_id,
                   "target_ids": list(relation.targets), "certainty": relation.certainty,
                   "origin": origin, "condition_refs": [], "unknown_refs": unknowns}

    def index_rows():
        rows = []
        for u in project.units:
            own = u.source.content.as_dict()
            source_file = next(x.id for x in u.items if x.kind == "SourceFile")
            rows.append({"kind": "file", "key": identity("file", u.source.path),
                         "node_ids": [source_file], "dependency_refs": [own]})
            symbols = defaultdict(list)
            for item in u.items:
                if item.kind in ("Symbol", "Parameter"):
                    symbols[(item.scope, item.name)].append(item.id)
            for (scope, name), nodes in symbols.items():
                nodes.sort()
                for offset in range(0, len(nodes), 256):
                    rows.append({"kind": "symbol", "key": identity("symbol", scope, name, offset // 256),
                                 "node_ids": nodes[offset:offset + 256], "dependency_refs": [own]})
            for kind, values in (("import", u.imports), ("call", u.calls)):
                # A require call and its binding can share no IDs with other records.
                grouped = sorted({x.node for x in values})
                for node in grouped:
                    rows.append({"kind": kind, "key": node, "node_ids": [node], "dependency_refs": [own]})
            deps = list(project.dependencies[u.source.path])
            for offset in range(0, len(deps), 32):
                subset = deps[offset:offset + 32]
                target_nodes = sorted(next(x.id for x in units[p].items if x.kind == "Module") for p in subset)
                refs = [own, *(units[p].source.content.as_dict() for p in subset)]
                unique = {ep.object_digest(x): x for x in refs}
                rows.append({"kind": "dependency", "key": identity("deps", u.source.path, offset // 32),
                             "node_ids": target_nodes, "dependency_refs": [unique[k] for k in sorted(unique)]})
        yield from sorted(rows, key=lambda row: _key("index", row).encode("utf-8"))

    return Projection(factset_id, {
        "node": node_rows, "edge": edge_rows, "index": index_rows,
        "diagnostic": lambda: iter(sorted(diagnostic_rows, key=lambda row: row["id"].encode("utf-8"))),
    }, tuple(by_group[key] for key in sorted(by_group)))


def make_header(writer: Writer, projection: Projection, coverage_ref: dict, job: dict):
    directories = {kind: writer.directory(kind, projection.rows[kind](), projection.factset_id)
                   for kind in ("node", "edge", "index", "diagnostic")}
    value = {
        "schema": "se.factset_header/1", "protocol_version": ep.PROTOCOL_VERSION,
        **ep.binding_dict(job), "id": projection.factset_id, "analysis_stage": "index",
        "frontends": job["index_options"]["frontend_refs"],
        "analyzer_ref": dict(writer.context.analyzer_ref), "model_refs": [],
        "dependency_refs": [dict(x) for x in writer.context.dependency_refs],
        "node_directory_ref": directories["node"], "edge_directory_ref": directories["edge"],
        "index_directory_ref": directories["index"], "diagnostics_directory_ref": directories["diagnostic"],
        "coverage_ref": coverage_ref, "unknown_refs": list(projection.diagnostic_refs),
    }
    artifact = writer.document("header.json", "factset_header", "se.factset_header/1", value)
    return ep.make_object_ref(value, "factset_header"), artifact
