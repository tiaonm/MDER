# 管理端内存私有解析缓存：内容键用于失效判断，不能替代公开制品读授权或私有缓存签发事实。
"""Bounded private in-memory parse reuse. Hashes never issue cache read permission."""

from dataclasses import dataclass, fields, is_dataclass
from collections import defaultdict, deque
import hashlib
from types import MappingProxyType
from typing import Mapping

import engine_protocol as ep

from ..ir.syntax import SyntaxUnit
from ..versions import IR_VERSION, INDEX_VERSION, PYTHON_VERSION, TREE_SITTER_VERSION, JAVASCRIPT_VERSION


def _feed(h, value, budget=None):
    if budget is not None:
        budget.poll()
    if is_dataclass(value):
        _feed(h, [(x.name, getattr(value, x.name)) for x in fields(value)], budget)
    elif isinstance(value, Mapping):
        h.update(b"{")
        for key in sorted(value):
            _feed(h, key, budget)
            _feed(h, value[key], budget)
        h.update(b"}")
    elif isinstance(value, (tuple, list)):
        h.update(b"[")
        for child in value:
            _feed(h, child, budget)
        h.update(b"]")
    else:
        raw = ep.canonical_bytes(value)
        h.update(len(raw).to_bytes(8, "big"))
        h.update(raw)


# 键包含实现／依赖内容身份与语法选项，故意不把快照ID当成可复用条件。
def implementation_key(frontends: list[dict], analyzer_ref: dict, dependency_refs: tuple,
                       include_declarations: bool) -> str:
    # Snapshot bindings are deliberately absent. The exact code/dependency bytes remain.
    def content(ref):
        return [ref["object_kind"], ref["object_schema"], ref["bytes"], ref["sha256"]]
    value = [
        IR_VERSION, INDEX_VERSION, list(PYTHON_VERSION), TREE_SITTER_VERSION, JAVASCRIPT_VERSION,
        [[x["frontend_id"], x["frontend_version"], x["declared_syntax"], content(x["implementation_ref"])] for x in frontends],
        content(analyzer_ref), [content(x) for x in dependency_refs], include_declarations,
    ]
    h = hashlib.sha256()
    _feed(h, value)
    return h.hexdigest()


@dataclass(frozen=True)
class Stamp:
    implementation: str
    sources: tuple[tuple[str, str, str], ...]
    dependencies: tuple[tuple[str, tuple[str, ...]], ...]
    unresolved_importers: tuple[str, ...] = ()


def stamp(manifest: dict, implementation: str, dependencies: Mapping | None = None,
          unresolved_importers=()) -> Stamp:
    files = tuple(sorted((x["path"], x["sha256"], x["language_hint"]) for x in manifest["files"]))
    return Stamp(implementation, files,
                 tuple(sorted((p, tuple(sorted(v))) for p, v in (dependencies or {}).items())),
                 tuple(sorted(unresolved_importers)))


@dataclass(frozen=True)
class Invalidation:
    invalidated: tuple[str, ...]
    reusable: tuple[str, ...]
    reason: str


# 实现或源文件集合变化使全域失效；内容变化沿新旧反向依赖闭包扩散，并包含原未解决导入者。
def invalidate(previous: Stamp, current: Stamp, *, budget=None) -> Invalidation:
    old = {x[0]: x[1:] for x in previous.sources}
    new = {x[0]: x[1:] for x in current.sources}
    all_paths = set(old) | set(new)
    if previous.implementation != current.implementation:
        return Invalidation(tuple(sorted(all_paths)), (), "IMPLEMENTATION_CHANGED")
    if set(old) != set(new):
        # A newly resolvable module can affect formerly missing imports. Fail closed.
        return Invalidation(tuple(sorted(all_paths)), (), "SOURCE_SET_CHANGED")
    changed = {p for p in all_paths if old.get(p) != new.get(p)}
    if changed:
        changed.update(previous.unresolved_importers)
    reverse = defaultdict(set)
    for path, deps in (*previous.dependencies, *current.dependencies):
        if budget is not None:
            budget.poll()
        for dep in deps:
            reverse[dep].add(path)
    queue = deque(sorted(changed))
    while queue:
        if budget is not None:
            budget.poll()
        path = queue.popleft()
        for dependent in sorted(reverse[path]):
            if dependent not in changed:
                changed.add(dependent)
                queue.append(dependent)
    return Invalidation(tuple(sorted(changed)), tuple(sorted(set(new) - changed)), "DEPENDENCY_CLOSURE")


@dataclass(frozen=True)
class PrivateCache:
    """M-owned ephemeral object, NOT an artifact or a reconstruction from public nodes."""
    owner_binding: tuple[tuple[str, str], ...]
    header_ref: ep.ValidatedRecord
    stamp: Stamp
    units: tuple[SyntaxUnit, ...]

    # 摘要覆盖归属、头引用、失效戳及全部可复用内部语法单元，不能只核源文件摘要。
    def digest(self, budget=None) -> str:
        h = hashlib.sha256()
        _feed(h, [list(x) for x in self.owner_binding], budget)
        _feed(h, self.header_ref.as_dict(), budget)
        _feed(h, self.stamp, budget)
        for unit in self.units:
            _feed(h, [unit.source.path, unit.source.sha256, unit.source.language,
                      unit.frontend_id, unit.frontend_version, unit.syntax, unit.ir_version,
                      unit.parse_state, unit.declaration], budget)
            for collection in (unit.items, unit.scopes, unit.bindings, unit.imports,
                               unit.calls, unit.issues, unit.exports):
                _feed(h, collection, budget)
        return h.hexdigest()


@dataclass(frozen=True)
class CacheContext:
    # Explicit trusted M memory-registry fact, separate from public artifact grants.
    allowed_private_digests: frozenset[str] = frozenset()


# 保存索引关系的依赖及未解决导入者，用于后续保守失效而非恢复公开节点为私有语法。
def make_cache(project, manifest, job, header_ref: dict, implementation: str) -> PrivateCache:
    pending = [p for p, reasons in project.reasons.items()
               if any("MODULE" in x or "IMPORT" in x or "DEPENDENCY" in x for x in reasons)]
    return PrivateCache(
        tuple(sorted(ep.binding_dict(job).items())), ep.validate("se.object_ref/1", header_ref),
        stamp(manifest, implementation, project.dependencies, pending), project.units,
    )


# 先核同项目／获准祖先快照、确切前序头和可信私有摘要，再只复用完整且当前源身份一致的单元。
def eligible(cache: PrivateCache, *, job: dict, header: dict, context: CacheContext,
             read_context: ep.ReadContext, current: Stamp, budget) -> tuple[Mapping[str, SyntaxUnit], Invalidation]:
    if type(cache) is not PrivateCache or type(context) is not CacheContext:
        raise ep.ProtocolError(ep.ErrorCode.REFERENCE_UNAUTHORIZED, "$cache", "trusted private cache context required")
    owner = dict(cache.owner_binding)
    ancestor = (owner["workspace_id"], owner["project_id"], owner["snapshot_id"])
    if owner["workspace_id"] != job["workspace_id"] or owner["project_id"] != job["project_id"]:
        raise ep.ProtocolError(ep.ErrorCode.SCOPE_MISMATCH, "$cache", "cache belongs to another project")
    if owner["snapshot_id"] != job["snapshot_id"] and ancestor not in read_context.allowed_ancestor_snapshots:
        raise ep.ProtocolError(ep.ErrorCode.REFERENCE_UNAUTHORIZED, "$cache", "ancestor cache not authorized")
    if cache.header_ref.as_dict() != job["index_options"]["previous_factset_ref"]:
        raise ep.ProtocolError(ep.ErrorCode.ARTIFACT_INTEGRITY, "$cache", "private cache does not bind requested header")
    ep.verify_object_ref(cache.header_ref.as_dict(), header, kind="factset_header")
    if cache.digest(budget) not in context.allowed_private_digests:
        raise ep.ProtocolError(ep.ErrorCode.REFERENCE_UNAUTHORIZED, "$cache", "no M private-cache issuance fact")
    decision = invalidate(cache.stamp, current, budget=budget)
    known = {u.source.path: u for u in cache.units}
    sources = {x[0]: (x[1], x[2]) for x in current.sources}
    result = {}
    for path in decision.reusable:
        u = known.get(path)
        if u is not None and u.parse_state == "complete" and (u.source.sha256, u.source.language) == sources[path]:
            result[path] = u
    return MappingProxyType(result), decision
