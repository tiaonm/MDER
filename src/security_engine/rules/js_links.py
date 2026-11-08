# 有界词法JS能力传播，不模拟运行时对象或原型；未知实参和成员替换会阻止能力提升。
"""Bounded lexical capability links, never a runtime object/prototype emulator.

Resolve direct local constructor methods and API callback parameter identities.
All links retain conditional framework identity; conflicting/unknown actual
arguments and property replacements prevent capability promotion.
"""
from .bindings import field, expressions
from security_engine.semantics.ir import ImportSpec


class JsLinks:
    # 登记直接this方法与实际成员写入，后续替换／删除和原型变更使相应链接失效。
    def __init__(self, bindings):
        self.b = bindings
        self.methods, self.replaced, self.calls = {}, set(), []
        self.member_writes = set()
        self.conditions = {}
        self._targets_cache = {}
        for fn in bindings.program.functions:
            if fn.language != 'javascript':
                continue
            direct = {stmt.id for stmt in fn.body}
            for stmt in bindings.statements(fn.body):
                bindings.budget.poll()
                writes = [(t, stmt.expressions[0] if len(stmt.expressions) == 1 else None, stmt.id in direct) for t in stmt.targets]
                # JavaScript expression assignments are assign_expr inside an
                # eval statement, NOT Statement.targets (unlike declarations).
                for item in expressions(stmt):
                    if item.kind in ('assign_expr', 'augment_expr') and len(item.args) > 1:
                        direct_assignment = stmt.id in direct and len(stmt.expressions) == 1 and stmt.expressions[0].id == item.id
                        writes.append((item.args[0], item.args[1] if item.kind == 'assign_expr' else None, direct_assignment))
                    elif item.kind == 'unary' and item.name == 'delete' and item.args:
                        writes.append((item.args[0], None, False))
                for target, value, certain in writes:
                    if target.kind in ('field', 'optional_field') and target.args:
                        name = field(target)
                        receiver = target.args[0]
                        # Frozen E2 lowers JS `this` as opaque(name='this').
                        # Use that exact syntax ONLY for a lexical method index;
                        # do not fabricate a runtime this object or clear the gap.
                        is_this = receiver.name == 'this' and receiver.kind in ('name','opaque') and not receiver.args
                        if is_this:
                            if value and value.kind == 'function' and certain:
                                self.methods.setdefault((fn.id, name), []).append(value.name)
                            else:
                                self.replaced.add((fn.id,name or '*'))
                        else:
                            key = self.member_key(target, fn)
                            if key is None and name is None:
                                owner_key = self.member_key(receiver, fn)
                                if owner_key is not None:
                                    key = (*owner_key[:2], (*owner_key[2], '*'))
                            if key:
                                self.member_writes.add(key)
                            owner = target.args[0]
                            if owner.kind in ('field','optional_field') and field(owner) == 'prototype' and owner.args:
                                for fid in bindings.local_functions(owner.args[0],fn):
                                    self.replaced.add((fid,name or '*'))
                for expr in expressions(stmt):
                    if expr.kind in ('call', 'construct') and expr.args:
                        self.calls.append((fn, expr))
        if len(self.calls) > 20000:
            from security_engine.semantics.limits import BudgetStop
            raise BudgetStop('binding_link_population')
        self.member_index = {}
        for key in self.member_writes:
            self.member_index.setdefault(key[:2],set()).add(key[2])

    def require_name(self, expr, fn, depth=0, seen=frozenset()):
        """独立核require词法来源，避免成员失效归一期间反调qualify形成循环。"""
        self.b.budget.poll(depth=depth)
        if depth > 16 or expr.kind != 'name':
            return False
        cell = self.b.resolver.cell(fn.id, expr.name, self.b.scopes.get(expr.id, fn.id))
        definitions = self.b.definitions.get(cell, ())
        if not definitions:
            return expr.name == 'require' and cell.startswith('external#')
        if cell in seen or len(definitions) != 1 or definitions[0][1] is None:
            return False
        _, value, owner, _scope = definitions[0]
        return value.kind == 'name' and self.require_name(value, self.b.functions[owner], depth + 1, seen | {cell})

    def package_member(self, expr, fn, depth=0, seen=frozenset()):
        """只归一字面外部模块及其静态成员；任意调用结果不获得稳定构造身份。"""
        self.b.budget.poll(depth=depth)
        if depth > 16:
            return None
        if expr.kind in ('field', 'optional_field') and expr.args:
            name = field(expr)
            owner = self.package_member(expr.args[0], fn, depth + 1, seen)
            return (*owner[:2], (*owner[2], name)) if owner and name is not None else None
        if expr.kind == 'call' and len(expr.args) == 2:
            # require本身须无词法遮蔽，模块文字须通过已有本地模块/内部身份拒绝门。
            # 不调用目标require，不把工厂、模块钩子或动态实参当作已知模块。
            labels = expr.labels or ('',)
            callee, argument = expr.args
            if (labels != ('',) or not self.require_name(callee, fn)
                    or argument.kind != 'literal' or not argument.atom or argument.atom[0] != 'str'):
                return None
            module = argument.atom[1]
            if type(module) is not str:
                return None
            spec = ImportSpec('', module, None, True, 0, expr.origin)
            imported = self.b.imported(fn, spec)
            if imported is None:
                return None
            return ('external_package', imported, ())
        if expr.kind != 'name':
            return None
        cell = self.b.resolver.cell(fn.id, expr.name, self.b.scopes.get(expr.id, fn.id))
        definitions = self.b.definitions.get(cell, ())
        if cell in seen or len(definitions) != 1:
            return None
        if cell in self.b.imports:
            spec = self.b.imports[cell]
            if self.b.imported(fn, spec) is None:
                return None
            module = (spec.module or '').removeprefix('node:')
            path = (spec.imported,) if spec.imported and spec.imported not in ('default', '*') else ()
            return ('external_package', module, path)
        _, value, owner, _scope = definitions[0]
        if value is not None and value.kind in ('name', 'field', 'optional_field', 'call'):
            return self.package_member(value, self.b.functions[owner], depth + 1, seen | {cell})
        return None

    # 字面模块的直接成员与所有唯一别名共用同一键，成员/原型写不能换个拼写绕过。
    # 其余局部对象仍按词法单元索引，不能把任意call根或相同变量拼写混成同一对象。
    def member_key(self, expr, fn):
        package = self.package_member(expr, fn)
        if package is not None:
            return package
        names = []
        while expr.kind in ('field', 'optional_field') and expr.args:
            name = field(expr)
            if name is None:
                return None
            names.append(name); expr = expr.args[0]
        if expr.kind != 'name':
            return None
        cell = self.b.resolver.cell(fn.id, expr.name, self.b.scopes.get(expr.id, fn.id))
        seen = set()
        while cell not in seen:
            seen.add(cell); defs = self.b.definitions.get(cell, ())
            if len(defs) != 1 or defs[0][1] is None or defs[0][1].kind != 'name':
                break
            _, alias, fid, at = defs[0]
            cell = self.b.resolver.cell(fid, alias.name, at)
        return (fn.path if cell.startswith('external#') else '', cell, tuple(reversed(names)))

    def modified(self, expr, fn):
        key = self.member_key(expr, fn)
        if key is None:
            return False
        writes = self.member_index.get(key[:2], ())
        # 计算键写入可覆盖任一具名成员；不能只登记有拼写的写入而复活旧API。
        return any(key[2][:i] in writes or (*key[2][:i-1], '*') in writes
                   for i in range(1, len(key[2])+1))

    def constructor_modified(self, expr, fn, depth=0, seen=frozenset()):
        # 已登记外部构造器也不能在prototype改写后复活实例API；不执行或模拟原型链。
        self.b.budget.poll(depth=depth)
        if depth > 16:
            return True
        if expr.kind == 'name':
            cell = self.b.resolver.cell(fn.id, expr.name, self.b.scopes.get(expr.id, fn.id))
            defs = self.b.definitions.get(cell, ())
            if cell in seen:
                return True
            if len(defs) == 1 and defs[0][1] is not None and defs[0][1].kind in ('name','field','optional_field'):
                return self.constructor_modified(defs[0][1], self.b.functions[defs[0][2]], depth+1, seen | {cell})
        key = self.member_key(expr, fn)
        if key is None:
            return True
        if key[0] == 'external_package' and (key[1], key[2]) not in {
                ('express', ('Router',)), ('sequelize', ()), ('sequelize', ('Sequelize',))}:
            # 模块名与模块成员是不同身份：名为express.Router的假包不是Express的Router。
            # 只接受本目录已登记且需要此原型守门的构造接口；未知来源继续拒绝。
            return True
        prefix = (*key[2], 'prototype')
        return any(all(w[i] == '*' or w[i] == prefix[i] for i in range(min(len(w), len(prefix))))
                   for w in self.member_index.get(key[:2], ()))

    def instance(self, expr, fn, depth=0, seen=frozenset()):
        self.b.budget.poll(depth=depth)
        if depth > 12:
            return ()
        if expr.kind == 'construct' and expr.args:
            return self.b.local_functions(expr.args[0], fn)
        if expr.kind == 'name':
            cell = self.b.resolver.cell(fn.id, expr.name, self.b.scopes.get(expr.id, fn.id))
            defs = self.b.definitions.get(cell, ())
            if len(defs) == 1 and defs[0][1] is not None and cell not in seen:
                _, value, fid, _ = defs[0]
                return self.instance(value, self.b.functions[fid], depth + 1, seen | {cell})
        return ()

    def targets(self, callee, fn):
        key = (fn.id, callee.id)
        if key in self._targets_cache:
            return self._targets_cache[key]
        found = self._targets(callee,fn)
        self._targets_cache[key] = found
        return found

    # 先排除已改成员，再接受唯一直接函数或唯一构造实例的稳定方法。
    def _targets(self, callee, fn):
        if callee.kind in ('field','optional_field') and self.modified(callee,fn):
            return ()
        direct = self.b.local_functions(callee, fn)
        if direct:
            return direct
        if callee.kind in ('field', 'optional_field') and callee.args:
            name = field(callee)
            if not name:
                return ()
            owners = self.instance(callee.args[0], fn)
            if len(owners) == 1:
                if (owners[0],name) in self.replaced or (owners[0],'*') in self.replaced:
                    return ()
                values = self.methods.get((owners[0], name), ())
                return tuple(values) if len(values) == 1 else ()
        return ()

    # 回调模型只给实际参数条件身份；最多八轮传播且所有已知来参必须唯一一致，未知调用者不被忽略。
    def bind(self):
        b = self.b
        # A callback is not executed here. It supplies a declared, conditional
        # API identity only to its actual lexical parameter, never to a name.
        for fn, call in self.calls:
            target = b.qualify(call.args[0], fn)
            model = b.catalogue.resolve('javascript', target or '', roles={'callback'})
            if not model:
                continue
            index = model['argument'] + 1
            if index < len(call.args):
                for fid in b.local_functions(call.args[index], fn):
                    handler = b.functions[fid]
                    if len(handler.parameters) > 1:
                        b.role(handler, 1, model['returns_class'],
                               '已绑定MongoDB连接回调的第二参数；legacy Db形态/真实驱动版本仍待运行时复核')
                        b.activations.add((model['id'], target))
        # At most eight lexical capability hops; each round rebuilds actual
        # incoming constraints. A differently typed/unknown caller blocks it.
        for _ in range(8):
            incoming = {}
            for caller, call in self.calls:
                b.budget.poll()
                for fid in self.targets(call.args[0], caller):
                    callee = b.functions[fid]
                    for index, parameter in enumerate(callee.parameters):
                        if index + 1 >= len(call.args):
                            value = None
                        else:
                            arg = call.args[index + 1]
                            # Neutral self-forwarding constructor recursion.
                            if fid == caller.id and arg.kind == 'name' and arg.name == parameter.name:
                                continue
                            value = b.qualify(arg, caller)
                        cell = b.resolver.cell(fid, parameter.name, for_write=True)
                        incoming.setdefault(cell, []).append((value, callee, index))
            changed = False
            for cell, rows in incoming.items():
                values = {row[0] for row in rows}
                if len(values) != 1 or None in values:
                    continue
                value = next(iter(values))
                if not value.startswith(('mongodb.', 'mongoose.')):
                    continue
                fn, index = rows[0][1:]
                if cell not in b.parameter_roles:
                    b.role(fn, index, value, '源代码唯一实参身份传播；构造器/回调实际运行与对象替换仍须复核')
                    changed = cell in b.parameter_roles or changed
            if not changed:
                break
