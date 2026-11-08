# 私有词法单元与清单内模块解析；Python/global/nonlocal与JS块级／TDZ分别处理，外部或动态关系保持未知。
"""Language-specific lexical cells, in-memory modules and explicit unknowns."""

from dataclasses import dataclass
import posixpath

from .ir import Program, Expr, stable_id
from .domain import Value


def names(target: Expr):
    if target.kind == "name":
        yield target.name
    elif target.kind in ("array", "spread", "default_pattern"):
        for item in target.args[:1] if target.kind == "default_pattern" else target.args:
            yield from names(item)
    elif target.kind == "object":
        for item in target.args[1::2]:
            yield from names(item)


def handler_scope(fid, handler):
    return stable_id("handler", fid, handler.origin.coordinates, handler.name)


@dataclass(frozen=True)
class Layout:
    scope: str
    owner: str
    parent: str | None
    bindings: tuple[tuple[str, str], ...]


class Resolver:
    def __init__(self, program: Program, budget):
        self.program, self.budget = program, budget
        self.functions = {f.id: f for f in program.functions}
        self.units = {u.source.path: u for u in program.units}
        self.layouts = {}
        self.statement_scopes = {}
        self.creations = {}
        self.declarations = {}
        for function in program.functions:
            self._scan(function)
        # Capture a lexical block, not just the enclosing function.
        for fid, scope in self.creations.items():
            if fid in self.layouts:
                old = self.layouts[fid]
                self.layouts[fid] = Layout(old.scope, old.owner, scope, old.bindings)

    # 预扫描声明、实际块作用域和函数创建位置，闭包捕获词法块而不是仅捕获函数名。
    def _scan(self, fn):
        pending = [(fn.body, fn.id)]
        mutable = {fn.id: {}}
        parents = {fn.id: fn.parent}
        for p in fn.parameters:
            mutable[fn.id][p.name] = "parameter"
        while pending:
            statements, scope = pending.pop()
            for s in statements:
                self.budget.poll()
                self.statement_scopes[s.id] = scope
                child_scope = scope
                if fn.language == "javascript" and s.kind in ("block", "for", "for_each"):
                    child_scope = s.id
                    mutable.setdefault(child_scope, {})
                    parents[child_scope] = scope
                target_scope = fn.id if fn.language == "python" else child_scope
                role = "local"
                if s.kind == "declare" and fn.language == "javascript":
                    role = s.labels[0] if s.labels else "let"
                    if role == "var":
                        target_scope = fn.id
                for target in s.targets:
                    for name in names(target):
                        mutable.setdefault(target_scope, {})[name] = role
                if s.kind == "import":
                    mutable.setdefault(target_scope, {})[s.name] = "import"
                if s.kind == "function":
                    self.creations[s.name] = scope
                    for target in s.targets:
                        if target.kind == "name":
                            self.declarations.setdefault((scope, target.name), []).append(s.name)
                            mutable.setdefault(target_scope, {})[target.name] = "function"
                pending_expr = list(s.expressions)
                while pending_expr:
                    expr = pending_expr.pop()
                    if expr.kind == "function":
                        self.creations[expr.name] = scope
                    if (fn.language == "python" and expr.kind == "assign_expr" and expr.args
                            and expr.args[0].kind == "name"):
                        # Python walrus是函数级词法绑定（含推导式可能写标记），不因
                        # 它位于表达式内就回落到同名模块导入；JS规则不在这里改变。
                        # 已有参数身份保留，global/nonlocal继续由cell()原优先级处理。
                        mutable.setdefault(fn.id, {}).setdefault(expr.args[0].name, "local")
                    pending_expr.extend(expr.args)
                pending.extend(((s.body, child_scope), (s.alternate, child_scope), (s.cleanup, scope)))
                for handler in s.handlers:
                    hs = handler_scope(fn.id, handler) if fn.language == "javascript" else scope
                    mutable.setdefault(hs, {})
                    if hs != scope:
                        parents[hs] = scope
                    if handler.name:
                        mutable[hs][handler.name] = "exception"
                    pending.append((handler.body, hs))
        for scope, rows in mutable.items():
            self.layouts[scope] = Layout(scope, fn.id, parents.get(scope), tuple(sorted(rows.items())))

    def module(self, fid):
        fn = self.functions[fid]
        return self.units[fn.path].module_id

    def scope(self, fid, statement=None):
        return self.statement_scopes.get(statement.id, fid) if statement is not None else fid

    # 按global/nonlocal及词法链确定存储单元；无法解决的nonlocal单列，读外部与写模块不混淆。
    def cell(self, fid, name, scope=None, *, for_write=False):
        fn = self.functions[fid]
        scope = scope or fid
        if name in fn.globals:
            return self.module(fid) + "#" + name
        if name in fn.nonlocals:
            scope = self.layouts[fid].parent
            while scope is not None:
                layout = self.layouts.get(scope)
                if layout is None:
                    break
                if name in dict(layout.bindings) and self.functions[layout.owner].kind not in ("module", "class_body"):
                    return scope + "#" + name
                scope = layout.parent
            return "unresolved-nonlocal#" + name
        current = scope
        while current is not None:
            self.budget.poll()
            layout = self.layouts.get(current)
            if layout is None:
                break
            if name in dict(layout.bindings):
                return current + "#" + name
            current = layout.parent
        return (self.module(fid) if for_write else "external") + "#" + name

    # Python局部初始unbound，JS var为undefined而let/const为TDZ，函数声明按已登记目标初始化。
    def initialization(self, scope):
        layout = self.layouts.get(scope)
        if layout is None:
            return ()
        fn = self.functions[layout.owner]
        result = []
        for name, kind in layout.bindings:
            if kind == "parameter":
                continue
            value = Value.missing("unbound")
            if fn.language == "javascript":
                value = Value.literal("undefined", None) if kind == "var" else Value.missing("tdz")
                targets = tuple(self.declarations.get((scope, name), ()))
                if kind == "function" and targets:
                    value = Value(functions=frozenset(targets), types=frozenset(("function",)))
            result.append((scope + "#" + name, value))
        return tuple(result)

    def is_const(self, cell):
        scope, name = cell.rsplit("#", 1)
        layout = self.layouts.get(scope)
        return layout is not None and dict(layout.bindings).get(name) == "const"

    def fallback(self, fid, name, scope=None):
        current = scope or fid
        while current is not None:
            targets = self.declarations.get((current, name), ())
            if targets:
                return Value(functions=frozenset(targets), types=frozenset(("function",)))
            layout = self.layouts.get(current)
            current = layout.parent if layout else None
        imported = self.import_value(fid, name)
        if imported is not None:
            return imported
        return Value.missing("unbound" if self.functions[fid].language == "python" else "tdz")

    # 只枚举已分析清单中的受支持文件路径，不查询包管理器、宿主目录或执行模块初始化。
    def locate(self, unit, spec):
        # from . import name 的module为None，但相对层级仍提供真实包锚点。
        # JS无模块名及任意star不据此扩大搜索；不访问宿主目录。
        if spec.imported == "*" or (spec.module is None and not (
                unit.source.language == "python" and spec.level)):
            return ()
        if unit.source.language == "python":
            pkg = unit.source.path.split("/")[:-1]
            if spec.level:
                if spec.level > len(pkg):
                    return ()
                module = ".".join((*pkg[:len(pkg) - spec.level + 1], *(spec.module.split(".") if spec.module else ())))
            else:
                module = spec.module
            base = module.replace(".", "/")
            paths = [base + ".py", base + "/__init__.py"]
            if spec.imported:
                paths += [base + "/" + spec.imported + ".py", base + "/" + spec.imported + "/__init__.py"]
        else:
            if not spec.module.startswith(("./", "../")):
                return ()
            base = posixpath.normpath(posixpath.join(posixpath.dirname(unit.source.path), spec.module))
            if base.startswith(("../", "/")):
                return ()
            paths = [base] if posixpath.splitext(base)[1] else [
                *(base + ext for ext in (".js", ".mjs", ".cjs", ".jsx")),
                *(base + "/index" + ext for ext in (".js", ".mjs", ".cjs", ".jsx"))]
        return tuple(p for p in paths if p in self.units)

    def exported(self, path, name, seen=()):
        # 导出是带覆盖历史的静态图，而非仅按同名函数声明推断；别名和再导出
        # 仍返回原Function ID，动态/多定义/循环保持不完整，不另造公共wire。
        if not hasattr(self, "_export_links"):
            from .static_exports import StaticExports
            self._export_links = StaticExports(self)
        return self._export_links.resolve(path, name, seen)

    # 唯一导入仍须核模块及导出完整性，不完整目标加入ANY和原因；命名空间初始化保留假设。
    def import_value(self, fid, name):
        unit = self.units[self.functions[fid].path]
        specs = [s for s in unit.imports if s.local == name]
        if len(specs) != 1:
            return None
        spec = specs[0]
        modules = self.locate(unit, spec)
        if not modules:
            return Value.unknown("missing_or_external_module")
        if unit.source.language == "python" and spec.imported and len(modules) == 1:
            # from . import child 可唯一指向纳入的子模块；它是模块对象，
            # 不是恰好与child同名的函数。包初始化依旧作为未执行前提保留。
            pkg = unit.source.path.split("/")[:-1]
            base = (".".join((*pkg[:len(pkg) - spec.level + 1],
                              *((spec.module or "").split(".") if spec.module else ())))
                    if spec.level else spec.module or "").replace(".", "/")
            child = base + "/" + spec.imported
            if modules[0] in (child + ".py", child + "/__init__.py"):
                return Value(points=frozenset(("module:" + modules[0],)),
                             types=frozenset(("module",)),
                             unknowns=frozenset(("module_initialization_assumed",)))
        if spec.namespace:
            return Value(points=frozenset("module:" + p for p in modules),
                         types=frozenset(("module",)), unknowns=frozenset(("module_initialization_assumed",)))
        targets = set()
        exact = len(modules) == 1
        for path in modules:
            found, complete = self.exported(path, spec.imported or "default")
            targets.update(found)
            exact = exact and complete
        if not exact:
            targets.add("*")
        return Value(functions=frozenset(targets), types=frozenset(("function",)),
                     unknowns=frozenset() if exact else frozenset(("import_target_incomplete",)))

    def module_member(self, points, name):
        targets, exact = set(), True
        for point in points:
            if not point.startswith("module:"):
                exact = False
                continue
            found, ok = self.exported(point[7:], name)
            targets.update(found)
            exact = exact and ok
        if not exact or not targets:
            targets.add("*")
        return Value(functions=frozenset(targets), types=frozenset(("function",)),
                     unknowns=frozenset() if exact else frozenset(("module_member_unknown",)))
