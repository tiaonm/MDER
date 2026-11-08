# 显式许可的内存语义复用，不从公开节点重建私有状态；缓存命中不能冒充重新执行。
"""Explicitly permitted memory-only reuse, never reconstructed from public nodes."""

from dataclasses import dataclass, fields, is_dataclass, replace
from hashlib import sha256

from .ir import Origin, SemanticUnit, SourcePermit, SemanticError
from .versions import COMPONENT_VERSION, IR_VERSION, FLOW_VERSION, PYTHON_VERSION, TREE_SITTER_VERSION, JAVASCRIPT_VERSION


def _freeze(value, budget):
    budget.poll()
    if isinstance(value, (str, int, bool, bytes, float, type(None))):
        return (type(value).__name__, repr(value))
    if isinstance(value, frozenset):
        return tuple(sorted((_freeze(x, budget) for x in value), key=repr))
    if isinstance(value, tuple):
        return tuple(_freeze(x, budget) for x in value)
    if is_dataclass(value):
        if type(value).__name__ == "SourceUnit":
            return ("source", tuple(sorted(value.prepared.binding.items())), value.path, value.sha256, value.language)
        return (type(value).__name__, tuple((f.name, _freeze(getattr(value, f.name), budget)) for f in fields(value)))
    raise SemanticError("private_digest_type_not_supported", type(value).__name__)


def digest(value, budget):
    return sha256(repr(_freeze(value, budget)).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Dependency:
    function_id: str
    path: str
    source_sha: str
    callees: tuple[str, ...] = ()
    models: tuple[str, ...] = ()
    unresolved_imports: bool = False


@dataclass(frozen=True)
class Stamp:
    implementation: str
    sources: tuple[tuple[str, str, str], ...]
    models: tuple[str, ...]
    configuration: str
    entry_conditions: str
    dependencies: tuple[Dependency, ...]


# 实现、配置／预算、入口条件、模型及源身份共同固定复用条件，缺关键身份即拒绝。
def make_stamp(program, registry, budget, *, implementation_digest, entry_conditions, dependencies=()):
    if not implementation_digest or not entry_conditions:
        raise SemanticError("cache_implementation_and_entry_binding_required")
    config = digest((COMPONENT_VERSION, IR_VERSION, FLOW_VERSION, PYTHON_VERSION,
                     TREE_SITTER_VERSION, JAVASCRIPT_VERSION, budget.bounds), budget)
    return Stamp(implementation_digest,
                 tuple(sorted((u.source.path, u.source.sha256, u.source.language) for u in program.units)),
                 registry.revisions, config, entry_conditions,
                 tuple(sorted(dependencies, key=lambda d: d.function_id)))


@dataclass(frozen=True)
class Decision:
    invalidated_functions: tuple[str, ...]
    reusable_paths: tuple[str, ...]
    reason: str


# 实现／配置／入口或文件集合变化全部失效，其余变化沿新旧调用反向闭包扩散。
def invalidate(old: Stamp, new: Stamp, budget):
    all_deps = {d.function_id: d for d in (*old.dependencies, *new.dependencies)}
    old_src, new_src = {p: (h, l) for p, h, l in old.sources}, {p: (h, l) for p, h, l in new.sources}
    if (old.implementation, old.configuration, old.entry_conditions) != (
            new.implementation, new.configuration, new.entry_conditions):
        return Decision(tuple(sorted(all_deps)), (), "implementation_configuration_or_entry_changed")
    if set(old_src) != set(new_src):
        return Decision(tuple(sorted(all_deps)), (), "source_set_changed")
    changed_paths = {p for p in old_src if old_src[p] != new_src[p]}
    changed_models = set(old.models) ^ set(new.models)
    if changed_models and (not old.dependencies or not new.dependencies):
        return Decision(tuple(sorted(all_deps)), (), "model_dependency_coverage_missing")
    changed = {d.function_id for d in all_deps.values()
               if d.path in changed_paths or changed_models.intersection(d.models) or
               (changed_paths and d.unresolved_imports)}
    old_map = {d.function_id: d for d in old.dependencies}
    new_map = {d.function_id: d for d in new.dependencies}
    changed.update(f for f in set(old_map) | set(new_map) if old_map.get(f) != new_map.get(f))
    reverse = {}
    for d in (*old.dependencies, *new.dependencies):
        budget.poll()
        for target in d.callees:
            reverse.setdefault(target, set()).add(d.function_id)
    pending = list(sorted(changed))
    while pending:
        budget.poll()
        fid = pending.pop()
        for caller in sorted(reverse.get(fid, ())):
            if caller not in changed:
                changed.add(caller)
                pending.append(caller)
        budget.queue(len(pending))
    blocked_paths = changed_paths | {all_deps[f].path for f in changed if f in all_deps}
    return Decision(tuple(sorted(changed)), tuple(sorted(set(new_src) - blocked_paths)), "dependency_closure")


@dataclass(frozen=True)
class Cache:
    owner_binding: tuple[tuple[str, str], ...]
    stamp: Stamp
    units: tuple[SemanticUnit, ...]
    summaries: tuple[object, ...]
    provenance_digest: str

    def identity(self, budget):
        return digest(self, budget)


@dataclass(frozen=True)
class CachePermit:
    sources: SourcePermit
    allowed_private_digests: frozenset[str]
    committed_provenance_digests: frozenset[str]
    allowed_ancestor_bindings: frozenset[tuple[tuple[str, str], ...]]
    revision: str


@dataclass(frozen=True)
class Reuse:
    units: tuple[SemanticUnit, ...]
    summaries: tuple[object, ...]
    decision: Decision
    reused_not_executed: bool = True


# 只给同摘要来源重绑当前快照位置；精确跨度和锚点再次核当前源字节，变化不复用。
def _relocate(value, new_sources, budget):
    budget.poll()
    if type(value) is Origin:
        source = new_sources[value.path]
        if source.sha256 != value.file_sha256:
            raise SemanticError("cache_origin_source_changed")
        if value.kind in ("span", "anchor"):
            import engine_protocol as ep
            point = dict(value.coordinates)
            point.update(dict(source.prepared.binding))
            if value.kind == "span":
                ep.validate_prepared_span(point, source.prepared)
            else:
                offset = point["offset"]
                if source.prepared.point(offset) != (point["line"], point["column_byte"]):
                    raise SemanticError("cache_anchor_changed")
            return replace(value, coordinates=tuple(sorted(point.items())))
        return value
    if type(value) is SemanticUnit:
        return replace(value, source=new_sources[value.source.path],
                       functions=_relocate(value.functions, new_sources, budget),
                       diagnostics=_relocate(value.diagnostics, new_sources, budget),
                       imports=_relocate(value.imports, new_sources, budget))
    if isinstance(value, tuple):
        return tuple(_relocate(x, new_sources, budget) for x in value)
    if is_dataclass(value):
        return replace(value, **{f.name: _relocate(getattr(value, f.name), new_sources, budget) for f in fields(value)})
    return value


# 核同项目／祖先许可、可信私有摘要和已提交来源后，才返回未失效完整摘要与相应语法单元；旧计数器不继承。
def eligible(cache: Cache, current: Stamp, permit: CachePermit, new_sources, budget):
    if type(cache) is not Cache or type(permit) is not CachePermit or not permit.revision:
        raise SemanticError("explicit_private_cache_permit_required")
    old = dict(cache.owner_binding)
    now = dict(permit.sources.binding)
    if (old.get("workspace_id"), old.get("project_id")) != (now.get("workspace_id"), now.get("project_id")):
        raise SemanticError("cache_scope_mismatch")
    if cache.owner_binding != permit.sources.binding and cache.owner_binding not in permit.allowed_ancestor_bindings:
        raise SemanticError("cache_ancestor_not_permitted")
    if cache.identity(budget) not in permit.allowed_private_digests or cache.provenance_digest not in permit.committed_provenance_digests:
        raise SemanticError("cache_not_issued_or_committed")
    new_sources = tuple(new_sources)
    sources = {s.path: s for s in new_sources}
    if len(sources) != len(new_sources) or set(sources) != {p for p, _, _ in current.sources}:
        raise SemanticError("cache_source_population")
    for path, sha, language in current.sources:
        source = sources[path]
        permit.sources.require(source)
        if (source.sha256, source.language) != (sha, language):
            raise SemanticError("cache_current_source_mismatch")
    decision = invalidate(cache.stamp, current, budget)
    units = tuple(_relocate(u, sources, budget) for u in cache.units if u.source.path in decision.reusable_paths)
    invalid = set(decision.invalidated_functions)
    reusable_functions = {f.id for u in units for f in u.functions}
    covered = {d.function_id for d in current.dependencies}
    summaries = tuple(s for s in cache.summaries if getattr(s, "function_id", None) in reusable_functions & covered
                      and getattr(s, "function_id", None) not in invalid
                      and getattr(s, "processing_state", None) == "complete")
    # Never return old process/solver counters or claim a cold restart hit.
    return Reuse(units, summaries, decision)
