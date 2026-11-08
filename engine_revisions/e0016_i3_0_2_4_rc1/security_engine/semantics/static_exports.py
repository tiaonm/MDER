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
        # 捕获查询只提供真实语法候选，不执行模块，也不在这里判断任意调用是否纯。
        # 消费者必须再以获准模型验证初始化表达式，并保留正常模块初始化前提。
        self.capture_declarations = {}
        self.capture_creations = {}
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

                if fn.kind == 'module':
                    position = order.get(stmt.id) if certain else None
                    if stmt.kind == 'function' and stmt.name:
                        self.capture_creations.setdefault(stmt.name, []).append(position)
                    # 闭包可能直接作为路由参数、对象成员或导出工厂初始化；只登记源IR
                    # 中确实出现的function节点，循环/条件/异常分支的创建位置保持未知。
                    creation_todo = list(stmt.expressions)
                    while creation_todo:
                        created = creation_todo.pop()
                        if created.kind == 'function' and created.name:
                            self.capture_creations.setdefault(created.name, []).append(position)
                        creation_todo.extend(created.args)
                    if (certain and stmt.kind == 'declare' and stmt.labels == ('const',)
                            and len(stmt.targets) == 1 and stmt.targets[0].kind == 'name'
                            and len(stmt.expressions) == 1):
                        name = stmt.targets[0].name
                        self.capture_declarations.setdefault((fn.path, name), []).append(
                            (stmt.expressions[0], stmt.origin, position))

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

    def capture_initializer(self, function, name, scope=None):
        """返回JS稳定模块const的语法候选：(Expr, module Function, 声明Origin)。

        只为开放函数缺失的真实词法祖先环境提供候选，不恢复任意全局值、
        不覆盖调用者已有store、不制造来源、也不把表达式叫成已执行的模块状态。
        call/成员/依赖是否属于已批准的纯标量模型由规则层另核；本层不凭拼写认证。
        """
        self.r.budget.poll()
        fn = self.r.functions.get(function) if isinstance(function, str) else function
        if fn is None or fn.language != 'javascript' or fn.kind == 'module':
            return None
        unit = self.r.units[fn.path]
        # partial可来自一个不支持的表达式，但截断或解析失败不能保证声明集合完整。
        incomplete = frozenset(('file_deadline', 'parse_lower_deadline', 'parser_or_lowering_resource',
                                'javascript_parse_failed', 'shared_graph', 'traversal_depth',
                                'function_population', 'diagnostic_limit'))
        if (unit.processing_state in ('failed', 'not_run') or fn.path in self.blocked
                or any(d.reason in incomplete for d in unit.diagnostics)):
            return None
        cell = self.r.cell(fn.id, name, scope)
        if cell != unit.module_id + '#' + name or (fn.path, name) in self.mutated:
            return None
        layout = self.r.layouts.get(unit.module_id)
        if layout is None or dict(layout.bindings).get(name) != 'const':
            return None
        key = (fn.path, name)
        rows, declarations = self.definitions.get(key, ()), self.capture_declarations.get(key, ())
        if len(rows) != 1 or rows[0][0] != 'value' or len(declarations) != 1:
            return None
        expression, origin, declared_at = declarations[0]
        if rows[0][1] != expression or declared_at is None:
            return None
        # 必须可沿真实parent链到同模块的创建节点。const在创建之后的情况
        # 仍可能合法，但没有调用时序证明，本次拒绝而不是消除TDZ/循环风险。
        owner, visited = fn, set()
        while owner.parent != unit.module_id:
            self.r.budget.poll()
            if owner.id in visited or owner.parent not in self.r.functions:
                return None
            visited.add(owner.id)
            owner = self.r.functions[owner.parent]
            if owner.path != fn.path or owner.kind == 'module':
                return None
        positions = self.capture_creations.get(owner.id, ())
        if len(positions) != 1 or positions[0] is None or declared_at >= positions[0]:
            return None
        return expression, self.r.functions[unit.module_id], origin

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
