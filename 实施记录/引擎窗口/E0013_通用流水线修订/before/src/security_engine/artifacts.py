# 索引事实的有界投影与暂存写入；只经管理端Stage回调写成员，不持有宿主路径或自行提交证据。
"""Real bounded B1 pages/catalogs over M-owned staging callbacks, never host paths."""

from collections import Counter, defaultdict
from dataclasses import dataclass
import heapq
from typing import Protocol

import engine_protocol as ep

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

    # 先核引用、成员数和证据字节预算，再排他写暂存并发事件；成功暂存不等于已提交。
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

    # 结构按schema校验后规范编码；终结封套禁用普通成员事件，避免封套把自身列作成员。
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

    # 逐记录核UTF-8键严格递增、单记录和分页预算，再输出带页范围及摘要的目录。
    def directory(self, kind: str, rows, factset_id):
        members = []
        page, size, previous, total = [], 0, None, 0

        def flush():
            if not page:
                return
            raw = ep.encode_page(kind, page)
            ordinal = len(members)
            ref = self.put(kind + f".{ordinal:05d}.jsonl", kind + "_page", "se." + kind + "_record/1", raw)
            members.append({
                "ordinal": ordinal, "path": ref["relative_path"], "bytes": len(raw), "sha256": ref["sha256"],
                "record_schema": ref["artifact_schema"], "records": len(page),
                "first_key": _key(kind, page[0]), "last_key": _key(kind, page[-1]),
            })

        for row in rows:
            self.budget.poll()
            key = _key(kind, row).encode("utf-8")
            if previous is not None and key <= previous:
                raise ep.ProtocolError(ep.ErrorCode.ARTIFACT_INTEGRITY, "$projection", "records not strictly ordered/unique")
            previous = key
            line_size = len(ep.canonical_bytes(row)) + 1
            if line_size > 65_536:
                raise Interrupted("record_bytes")
            if page and (len(page) >= 2000 or size + line_size > 1_048_576):
                flush()
                page, size = [], 0
            page.append(row)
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


# 把内部语法／索引关系投影到公开事实，位置重新绑定当前源字节；未定位或索引缺口保留诊断。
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

    # 各文件节点先排序后归并，不缓存全部公开节点，也不让循环变量错误绑定到最后一个文件。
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

    # 派生关系保留算法与前提引用；未解决关系引用相应诊断，不提升为确定关系。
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

    # 文件／符号／导入／调用／依赖各按固定分组上限展开，按公开键排序供分页器消费。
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


# 头只引用已经生成的四类目录和覆盖记录，包含同任务绑定及分析器／依赖身份。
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
