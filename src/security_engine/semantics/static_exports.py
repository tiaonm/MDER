"""私有、清单内的静态导出图；不加载模块，不把循环或覆盖推成唯一目标。"""

from .ir import ImportSpec


class StaticExports:
    """只解析唯一直接声明/别名/显式再导出，所有目标仍是既有Function ID。"""

    def __init__(self, resolver):
        self.r = resolver
        self.definitions = {}
        self.positions = {}
        self.blocked = set()
        self.mutated = set()
        self.cache = {}
        for fn in resolver.program.functions:
            unit = resolver.units[fn.path]
            direct = {s.id for s in fn.body} if fn.kind == "module" else set()
            order = {s.id: i for i, s in enumerate(fn.body)}
            pending = list(fn.body)
            while pending:
                stmt = pending.pop()
                resolver.budget.poll()
                scope = resolver.scope(fn.id, stmt)
                certain = stmt.id in direct

                def add(name, kind, value=None):
                    cell = resolver.cell(fn.id, name, scope, for_write=True)
                    if cell == unit.module_id + "#" + name:
                        self.definitions.setdefault((fn.path, name), []).append(
                            (kind if certain else "unknown", value))
                        self.positions.setdefault((fn.path, name), []).append(order.get(stmt.id) if certain else None)

                if stmt.kind == "import":
                    spec = unit.imports[int(stmt.labels[0])] if stmt.labels else None
                    if spec is not None:
                        if spec.imported == "*":
                            self.blocked.add(fn.path)
                        add(spec.local, "import", spec)
                elif stmt.kind == "function":
                    for target in stmt.targets:
                        if target.kind == "name":
                            add(target.name, "function", stmt.name)
                    if any(t.kind == "name" and t.name == "__getattr__" for t in stmt.targets):
                        self.blocked.add(fn.path)
                else:
                    from .bindings import names
                    value = stmt.expressions[0] if len(stmt.expressions) == 1 and stmt.kind in ("assign", "declare") else None
                    for target in stmt.targets:
                        for name in names(target):
                            add(name, "value", value)
                todo = list(stmt.expressions)
                while todo:
                    expr = todo.pop()
                    if expr.kind in ("assign_expr", "augment_expr") and expr.args:
                        target = expr.args[0]
                        if target.kind == "name":
                            actual = certain and len(stmt.expressions) == 1 and stmt.expressions[0].id == expr.id
                            cell = resolver.cell(fn.id, target.name, scope, for_write=True)
                            if cell == unit.module_id + "#" + target.name:
                                value = expr.args[1] if actual and expr.kind == "assign_expr" and len(expr.args) == 2 else None
                                self.definitions.setdefault((fn.path, target.name), []).append(("value", value))
                                self.positions.setdefault((fn.path, target.name), []).append(order.get(stmt.id) if actual else None)
                    todo.extend(expr.args)
                pending.extend((*stmt.body, *stmt.alternate, *stmt.cleanup))
                pending.extend(s for h in stmt.handlers for s in h.body)
        self.namespace_mutations()

    def namespace_paths(self, unit, spec):
        """命名空间也可能来自from . import child；只检查纳入清单的实际路径。"""
        paths = self.r.locate(unit, spec)
        if spec.namespace:
            return paths
        if unit.source.language == 'python' and spec.imported:
            pkg = unit.source.path.split('/')[:-1]
            base = ('.'.join((*pkg[:len(pkg) - spec.level + 1],
                              *((spec.module or '').split('.') if spec.module else ())))
                    if spec.level else spec.module or '').replace('.', '/')
            child = base + '/' + spec.imported
            return tuple(p for p in paths if p in (child + '.py', child + '/__init__.py'))
        return ()

    def namespace(self, expr, fn, seen=()):
        """只定位已提供的模块命名空间；跨模块写入使旧导出不能继续当唯一值。"""
        if expr.kind != 'name':
            return ()
        unit = self.r.units[fn.path]
        cell = self.r.cell(fn.id, expr.name)
        key = (fn.path, expr.name)
        if cell != unit.module_id + '#' + expr.name or key in seen or len(seen) >= 32:
            return ()
        rows = self.definitions.get(key, ())
        specs = [s for s in unit.imports if s.local == expr.name]
        if specs:
            # 失效检查可以保守合并候选；该集合不用于证明唯一函数目标。
            return tuple(sorted({p for s in specs for p in self.namespace_paths(unit, s)}))
        if len(rows) == 1 and rows[0][0] == 'value' and rows[0][1] is not None:
            return self.namespace(rows[0][1], self.r.functions[unit.module_id], (*seen, key))
        return ()

    def namespace_mutations(self):
        for fn in self.r.program.functions:
            pending = list(fn.body)
            while pending:
                stmt = pending.pop(); self.r.budget.poll()
                targets, todo = list(stmt.targets), list(stmt.expressions)
                while todo:
                    expr = todo.pop(); todo.extend(expr.args)
                    if expr.kind in ('assign_expr', 'augment_expr') and expr.args:
                        targets.append(expr.args[0])
                    if expr.kind == 'unary' and expr.name == 'delete' and expr.args:
                        targets.append(expr.args[0])
                    if expr.kind == 'call' and len(expr.args) >= 3 and expr.args[0].kind == 'name' and expr.args[0].name in ('setattr', 'delattr'):
                        # 这是保守失效，不把同名调用的未知副作用当成稳定导出证明。
                        for path in self.namespace(expr.args[1], fn):
                            key = expr.args[2]
                            if key.kind == 'literal' and key.atom and key.atom[0] == 'str':
                                self.mutated.add((path, key.atom[1]))
                            else:
                                self.blocked.add(path)
                for target in targets:
                    if target.kind == 'field' and target.args:
                        for path in self.namespace(target.args[0], fn):
                            name = target.name or (target.args[1].atom[1] if len(target.args) > 1 and target.args[1].kind == 'literal' and target.args[1].atom and target.args[1].atom[0] == 'str' else None)
                            if name is None:
                                self.blocked.add(path)
                            else:
                                self.mutated.add((path, name))
                pending.extend((*stmt.body, *stmt.alternate, *stmt.cleanup))
                pending.extend(s for h in stmt.handlers for s in h.body)

    def readable(self, unit, name, at):
        rows = self.definitions.get((unit.source.path, name), ())
        positions = self.positions.get((unit.source.path, name), ())
        if len(rows) != 1 or len(positions) != 1:
            return False
        # ESM导入和顶层JS函数声明提升；const/let及Python赋值必须已初始化。
        if unit.source.language == 'javascript' and rows[0][0] in ('function', 'import'):
            return True
        return at is not None and positions[0] is not None and positions[0] < at

    def imported(self, unit, spec, seen):
        # 包/模块两种候选同时存在时不猜加载顺序；只在实际提供集合中链接。
        paths = self.r.locate(unit, spec)
        if spec.namespace or len(paths) != 1:
            return frozenset(), False
        return self.resolve(paths[0], spec.imported or "default", seen)

    def value(self, unit, expr, seen, at):
        if expr is None:
            return frozenset(), False
        if expr.kind == "function" and expr.name in self.r.functions:
            return frozenset((expr.name,)), True
        if expr.kind == "name":
            if not self.readable(unit, expr.name, at):
                return frozenset(), False
            return self.local(unit, expr.name, seen)
        if expr.kind == "field" and expr.name and expr.args and expr.args[0].kind == "name":
            rows = self.definitions.get((unit.source.path, expr.args[0].name), ())
            if len(rows) == 1 and rows[0][0] == "import" and self.readable(unit, expr.args[0].name, at):
                paths = self.namespace_paths(unit, rows[0][1])
                if len(paths) == 1 and paths == self.r.locate(unit, rows[0][1]):
                    return self.resolve(paths[0], expr.name, seen)
        return frozenset(), False

    def local(self, unit, name, seen):
        key = (unit.source.path, "local:" + name)
        if key in seen or len(seen) >= 32:
            return frozenset(), False
        rows = self.definitions.get((unit.source.path, name), ())
        if len(rows) != 1:
            return frozenset(), False
        kind, value = rows[0]
        seen = (*seen, key)
        if kind == "function" and value in self.r.functions:
            return frozenset((value,)), True
        if kind == "import":
            return self.imported(unit, value, seen)
        if kind == "value":
            positions = self.positions.get((unit.source.path, name), ())
            return self.value(unit, value, seen, positions[0] if len(positions) == 1 else None)
        return frozenset(), False

    def resolve(self, path, name, seen=()):
        self.r.budget.poll()
        key = (path, name)
        if key in seen or len(seen) >= 32 or path in self.blocked or key in self.mutated:
            return frozenset(), False
        unit = self.r.units[path]
        if unit.processing_state in ("failed", "not_run"):
            return frozenset(), False
        if key in self.cache:
            return self.cache[key]
        seen = (*seen, key)
        if unit.source.language == "javascript":
            entries = [e for e in unit.exports if e.name == name]
            if len(entries) != 1 or entries[0].local is None:
                return frozenset(), False
            entry = entries[0]
            if entry.module is not None:
                spec = ImportSpec("", entry.module, entry.local, False, 0, self.r.functions[unit.module_id].origin)
                result = self.imported(unit, spec, seen)
            else:
                result = self.local(unit, entry.local, seen)
        else:
            result = self.local(unit, name, seen)
        result = (result[0], result[1] and unit.processing_state == "complete")
        # 不缓存受循环/深度截断影响的不完整结论，避免一次局部失败污染其他查询。
        if result[1]:
            self.cache[key] = result
        return result
