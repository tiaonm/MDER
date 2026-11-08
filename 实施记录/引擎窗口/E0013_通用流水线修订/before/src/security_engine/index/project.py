# 清单内词法模块／导入／调用索引，不查询宿主包目录、不加载模块；无法唯一解析的关系保持候选或未知。
"""Manifest-only lexical module/import/call indexing. No package or code loading."""

from collections import defaultdict
from dataclasses import dataclass
import posixpath
from types import MappingProxyType
from typing import Mapping

import engine_protocol as ep

from ..ir.syntax import SyntaxUnit, Issue, identity


@dataclass(frozen=True)
class Relation:
    id: str
    path: str
    relation: str
    source_id: str
    targets: tuple[str, ...]
    certainty: str
    reason: str | None
    premises: tuple[str, ...]


@dataclass(frozen=True)
class Project:
    units: tuple[SyntaxUnit, ...]
    relations: tuple[Relation, ...]
    dependencies: Mapping[str, tuple[str, ...]]
    states: Mapping[str, str]
    reasons: Mapping[str, tuple[str, ...]]

    def unit(self, path: str) -> SyntaxUnit:
        return next(u for u in self.units if u.source.path == path)


def _python_module(path: str) -> str:
    value = path[:-4] if path.endswith(".pyi") else path[:-3]
    parts = value.split("/")
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


class _Resolver:
    def __init__(self, units, budget):
        self.units = {u.source.path: u for u in units}
        self.budget = budget
        self.scopes = {u.source.path: {s.id: s for s in u.scopes} for u in units}
        self.roots = {p: next((s.id for s in u.scopes if s.parent is None), None) for p, u in self.units.items()}
        self.items = {x.id: (u.source.path, x) for u in units for x in u.items}
        self.by_scope = defaultdict(list)
        self.raw_by_scope = defaultdict(list)
        self.imports = {x.node: x for u in units for x in u.imports}
        self.modules = defaultdict(list)
        for path, u in self.units.items():
            if u.source.language == "python":
                self.modules[_python_module(path)].append(path)
            for binding in u.bindings:
                self.raw_by_scope[(path, binding.scope, binding.name)].append(binding)
        for path, u in self.units.items():
            for binding in u.bindings:
                scope = self.effective_scope(path, binding.scope, binding.name)
                if scope is not None:
                    self.by_scope[(path, scope, binding.name)].append(binding)

    # 按global/nonlocal重定向绑定；找不到有效外层声明就保留未解决，不默认归入模块。
    def effective_scope(self, path, scope, name):
        scopes = self.scopes[path]
        value = scopes[scope]
        if name in value.globals:
            return self.roots[path]
        if name in value.nonlocals:
            parent = value.parent
            while parent is not None:
                self.budget.poll()
                candidate = scopes[parent]
                if candidate.kind in ("function", "lambda") and self.raw_by_scope[(path, parent, name)]:
                    return parent
                parent = candidate.parent
            return None
        return scope

    # 沿支持的词法作用域查找，动态作用域、星号导入和不完整语法显式返回原因。
    def lookup(self, path, scope, name):
        u = self.units[path]
        scopes = self.scopes[path]
        start = scopes[scope]
        skip_class = u.source.language == "python" and start.kind in ("function", "lambda", "comprehension")
        redirected = self.effective_scope(path, scope, name)
        if redirected is None:
            return (), "NONLOCAL_UNRESOLVED"
        current = redirected
        while current is not None:
            self.budget.poll()
            value = scopes[current]
            if value.dynamic:
                return (), "DYNAMIC_SCOPE"
            if not (skip_class and value.kind == "class"):
                found = self.by_scope[(path, current, name)]
                if found:
                    return tuple(found), (None if u.parse_state == "complete" else "INCOMPLETE_SYNTAX")
            current = value.parent
        if any(x.imported == "*" for x in u.imports):
            return (), "STAR_IMPORT"
        return (), "UNBOUND_OR_EXTERNAL"

    def python_import_name(self, path, imp):
        if imp.level:
            pkg = path.split("/")[:-1]
            if imp.level > len(pkg):
                return None
            prefix = pkg[:len(pkg) - imp.level + 1]
            return ".".join([*prefix, *([imp.module] if imp.module else [])])
        return imp.module

    def is_submodule(self, path, imp, module):
        if self.units[path].source.language != "python" or not imp.imported or imp.imported == "*":
            return False
        return _python_module(module) == (self.python_import_name(path, imp) or "") + "." + imp.imported

    # 只在当前清单中解析相对JS或Python模块；动态导入、遮蔽require、缺失／歧义均不补唯一目标。
    def locate(self, path, imp):
        if imp.module is None or imp.dynamic:
            return (), "DYNAMIC_IMPORT"
        unit = self.units[path]
        if imp.source_kind == "require":
            shadow, reason = self.lookup(path, imp.scope, "require")
            if shadow or reason == "DYNAMIC_SCOPE":
                return (), "SHADOWED_REQUIRE"
        if unit.source.language == "python":
            module = self.python_import_name(path, imp)
            if module is None:
                return (), "MISSING_MODULE"
            candidates = self.modules.get(module, ())
            if imp.imported and imp.imported != "*":
                sub = self.modules.get(module + "." + imp.imported, ())
                if sub:
                    return tuple(sorted(sub)), (None if len(sub) == 1 else "AMBIGUOUS_MODULE")
            return tuple(sorted(candidates)), (None if len(candidates) == 1 else
                                               ("AMBIGUOUS_MODULE" if candidates else "MISSING_MODULE"))
        if not imp.module.startswith(("./", "../")):
            return (), "EXTERNAL_MODULE"
        base = posixpath.normpath(posixpath.join(posixpath.dirname(path), imp.module))
        if base.startswith(("../", "/")) or base in ("..", "."):
            return (), "MISSING_MODULE"
        names = [base] if posixpath.splitext(base)[1] else [
            *(base + suffix for suffix in (".js", ".mjs", ".cjs", ".jsx")),
            *(base + "/index" + suffix for suffix in (".js", ".mjs", ".cjs", ".jsx")),
        ]
        candidates = sorted(x for x in names if x in self.units and self.units[x].source.language == "javascript")
        return tuple(candidates), (None if len(candidates) == 1 else
                                    ("AMBIGUOUS_MODULE" if candidates else "MISSING_MODULE"))

    # 递归恢复支持的静态导出并限制循环／深度，动态导出或不完整依赖不提升为确定绑定。
    def exported(self, path, name, seen=()):
        self.budget.poll(depth=len(seen))
        if (path, name) in seen:
            return (), "IMPORT_CYCLE"
        if len(seen) >= 32:
            return (), "IMPORT_DEPTH"
        u = self.units[path]
        if u.parse_state != "complete":
            return (), "INCOMPLETE_DEPENDENCY"
        seen = (*seen, (path, name))
        if u.source.language == "python":
            bindings = tuple(self.by_scope[(path, self.roots[path], name)])
            return self.binding_targets(path, bindings, seen)
        declarations = [x for x in u.exports if x.name == name]
        dynamic = any(x.name == "*" or x.uncertain for x in u.exports)
        found = []
        reason = "DYNAMIC_EXPORT" if dynamic else None
        for item in declarations:
            if item.source:
                from ..ir.syntax import Import
                modules, why = self.locate(path, Import("", self.roots[path], item.source, None, None, source_kind="esm"))
                reason = reason or why
                for module in modules:
                    nodes, why = self.exported(module, item.imported or name, seen)
                    found.extend(nodes)
                    reason = reason or why
            elif item.local:
                nodes, why = self.binding_targets(path, tuple(self.by_scope[(path, self.roots[path], item.local)]), seen)
                found.extend(nodes)
                reason = reason or why
            else:
                reason = reason or "DYNAMIC_EXPORT"
        return tuple(sorted(set(found))), reason or (None if found else "MISSING_EXPORT")

    def import_targets(self, path, imp, seen=()):
        modules, reason = self.locate(path, imp)
        if imp.imported == "*":
            return (), "STAR_IMPORT", modules
        found = []
        for module in modules:
            if imp.namespace or imp.imported is None:
                found.append(next(x.id for x in self.units[module].items if x.kind == "Module"))
            elif self.is_submodule(path, imp, module):
                found.append(next(x.id for x in self.units[module].items if x.kind == "Module"))
            else:
                targets, why = self.exported(module, imp.imported, seen)
                found.extend(targets)
                reason = reason or why
        return tuple(sorted(set(found))), reason or (None if found else "MISSING_IMPORT"), modules

    # 重绑定、条件绑定和动态值保留不确定性，即使仍能列出候选节点也不称唯一确定调用。
    def binding_targets(self, path, bindings, seen=()):
        nodes = []
        reason = None
        if len(bindings) != 1:
            reason = "REBOUND_OR_AMBIGUOUS"
        for binding in bindings:
            self.budget.poll()
            if binding.uncertain:
                reason = reason or "CONDITIONAL_OR_DYNAMIC"
            if binding.role in ("function", "class", "method"):
                nodes.append(binding.node)
            elif binding.node in self.imports:
                imp = self.imports[binding.node]
                if imp.namespace:
                    modules, why = self.locate(path, imp)
                    reason = reason or why
                    for module in modules:
                        targets, why = self.exported(module, "default", seen)
                        nodes.extend(targets)
                        reason = reason or why
                else:
                    targets, why, _ = self.import_targets(path, imp, seen)
                    nodes.extend(targets)
                    reason = reason or why
            else:
                reason = reason or "DYNAMIC_VALUE"
        return tuple(sorted(set(nodes))), reason or (None if nodes else "UNBOUND_OR_EXTERNAL")

    # 多段调用仅支持可核的导入命名空间链，复杂接收者及别名关系不猜测。
    def call_targets(self, path, call):
        if not call.callee:
            return (), "DYNAMIC_RECEIVER", ()
        found, reason = self.lookup(path, call.scope, call.callee[0])
        if len(call.callee) == 1:
            nodes, why = self.binding_targets(path, found)
            return nodes, reason or why, tuple(x.node for x in found)
        targets, premises = [], []
        why = reason
        for binding in found:
            imp = self.imports.get(binding.node)
            if imp is None:
                why = why or "DYNAMIC_RECEIVER"
                continue
            modules, problem = self.locate(path, imp)
            why = why or problem
            tail = call.callee[1:]
            if imp.bound_prefix:
                if tail[:len(imp.bound_prefix)] != imp.bound_prefix:
                    why = why or "DYNAMIC_RECEIVER"
                    continue
                tail = tail[len(imp.bound_prefix):]
            if not imp.namespace and not (modules and all(self.is_submodule(path, imp, p) for p in modules)):
                why = why or "DYNAMIC_RECEIVER"
                continue
            if len(tail) != 1:
                why = why or "DYNAMIC_RECEIVER"
                continue
            premises.append(binding.node)
            if binding.uncertain or len(found) != 1:
                why = why or "REBOUND_OR_AMBIGUOUS"
            for module in modules:
                nodes, problem = self.exported(module, tail[0])
                targets.extend(nodes)
                why = why or problem
        return tuple(sorted(set(targets))), why or (None if targets else "DYNAMIC_RECEIVER"), tuple(sorted(set(premises)))


# 按文件稳定顺序建立defines/imports/calls，目标／前提超限退回未知，文件状态合并解析与索引缺口。
def index_project(units: tuple[SyntaxUnit, ...], budget) -> Project:
    if len({u.source.path for u in units}) != len(units):
        raise ep.ProtocolError(ep.ErrorCode.ARTIFACT_INTEGRITY, "$index", "duplicate file units")
    units = tuple(sorted(units, key=lambda u: u.source.path.encode("utf-8")))
    resolver = _Resolver(units, budget)
    relations = []
    dependencies = {u.source.path: set() for u in units}
    reasons = {u.source.path: {x.code for x in u.issues if x.phase == "index"} for u in units}

    # 关系确定性由目标数及未解决原因共同决定；有目标不自动等于exact。
    def add(path, relation, source, targets, reason, premises=()):
        targets = tuple(sorted(set(targets)))
        premises = tuple(sorted(set((source, *targets, *premises))))
        if len(targets) > 128 or len(premises) > 160:
            targets, premises, reason = (), (source,), "TARGET_BOUND"
        if not targets:
            reason = reason or "UNRESOLVED"
        elif len(targets) > 1:
            reason = reason or "AMBIGUOUS_TARGET"
        certainty = "unresolved" if not targets else ("candidate" if reason or len(targets) != 1 else "exact")
        if reason:
            reasons[path].add(reason)
        budget.edge()
        relations.append(Relation(identity("e", relation, source, list(targets), reason), path,
                                  relation, source, targets, certainty, reason, premises))

    for u in units:
        path = u.source.path
        if u.parse_state in ("failed", "not_run"):
            reasons[path].add("INCOMPLETE_SYNTAX")
            continue
        for binding in u.bindings:
            scope = resolver.effective_scope(path, binding.scope, binding.name)
            if scope is None:
                reasons[path].add("NONLOCAL_UNRESOLVED")
            else:
                add(path, "defines", scope, (binding.node,), None)
        for imp in u.imports:
            targets, why, modules = resolver.import_targets(path, imp)
            dependencies[path].update(modules)
            add(path, "imports", imp.node, targets, why)
        for call in u.calls:
            targets, why, premises = resolver.call_targets(path, call)
            add(path, "calls", call.node, targets, why, premises)
    states = {
        u.source.path: ("not_run" if u.parse_state in ("failed", "not_run") else
                        ("partial" if u.parse_state != "complete" or reasons[u.source.path] else "complete"))
        for u in units
    }
    return Project(units, tuple(sorted(relations, key=lambda x: x.id.encode("utf-8"))),
                   MappingProxyType({p: tuple(sorted(v)) for p, v in dependencies.items()}),
                   MappingProxyType(states),
                   MappingProxyType({p: tuple(sorted(v)) for p, v in reasons.items()}))
