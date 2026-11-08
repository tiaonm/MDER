"""Python批准DB-API的条件性身份并集；不执行配置、连接或包装函数。"""


class DbapiRelations:
    def __init__(self, bindings, drivers):
        self.b, self.drivers = bindings, drivers
        self.modules, self.instances = {}, {}
        self.active, self.gaps, self.controls, self.control_index = set(), {}, set(), {}
        self.definition_cache = {}

    def gap(self, cell, reason):
        self.gaps.setdefault(cell, set()).add(reason)

    def module(self, cell):
        """独立if按所有分支组合处理，重复批准导入不等于互斥或恰好执行一次。"""
        if cell in self.modules:
            return self.modules[cell]
        self.modules[cell] = None
        b = self.b
        defs, specs = b.definitions.get(cell, ()), b.import_history.get(cell, ())
        if (len(defs) < 2 or any(row[0] != 'import' for row in defs)
                or len({row[2] for row in defs}) != 1):
            return None
        owner = b.functions[defs[0][2]]
        if owner.language != 'python' or owner.kind != 'module':
            return None
        unit = b.units[owner.path]
        if any(spec.imported == '*' for spec in unit.imports):
            self.gap(cell, 'python_dbapi_star_import_identity_unknown')
            return None
        if len(specs) != len(defs) or any(spec.level or not spec.namespace or spec.imported
                or spec.module not in self.drivers or b.resolver.locate(unit, spec) for spec in specs):
            self.gap(cell, 'python_dbapi_driver_choice_not_closed')
            return None
        if not self.definition_available(cell):
            return None

        def walk(body, incoming, depth=0):
            b.budget.poll(depth=depth)
            if depth > 16:
                return None
            states = set(incoming)
            for statement in body:
                b.budget.poll()
                assigned = (b.resolver.cell(owner.id, statement.name,
                    b.resolver.scope(owner.id, statement), for_write=True)
                    if statement.kind == 'import' else None)
                if assigned == cell:
                    # 新成功导入覆盖旧绑定；绝不以“累计两次”推断歧义或if互斥。
                    states = {unit.imports[int(statement.labels[0])].module}
                elif statement.kind == 'if':
                    truth = self.literal_truth(statement.expressions[0]) if statement.expressions else None
                    left = walk(statement.body, states, depth + 1) if truth is not False else set()
                    right = walk(statement.alternate, states, depth + 1) if truth is not True else set()
                    if left is None or right is None:
                        return None
                    states = left | right
                elif statement.body or statement.alternate or statement.cleanup or statement.handlers:
                    # 导入失败/循环及上下文效果尚未形成本模块选择证明，不能吞掉异常路径。
                    if any(nested.kind == 'import' and b.resolver.cell(owner.id, nested.name,
                           b.resolver.scope(owner.id, nested), for_write=True) == cell
                           for nested in b.statements((statement,))):
                        self.gap(cell, 'python_dbapi_import_control_unsupported')
                        return None
                if len(states) > len(self.drivers) + 1:
                    return None
            return states

        states = walk(owner.body, {None})
        if not states or not states - {None} or any(value is not None and value not in self.drivers for value in states):
            self.gap(cell, 'python_dbapi_driver_choice_not_closed')
            return None
        if None in states:
            # 未匹配任一配置会未绑定；模型只覆盖已初始化的正常调用分支，缺口不能补成事实。
            self.gap(cell, 'initialization_unproven')
        if any(statement.kind == 'if' for statement in b.statements(owner.body)):
            self.gap(cell, 'independent_conditions_not_exclusive')
        self.gap(cell, 'python_dbapi_configuration_reachability_unverified')
        self.modules[cell] = 'dbapi'
        b.dbapi_choices[cell] = tuple(sorted(states - {None}))
        return 'dbapi'

    @staticmethod
    def literal_truth(expression):
        """仅Python有限内建字面量的真假；不推断配置比较互斥，不执行对象truth协议。"""
        if expression.kind != 'literal' or not expression.atom:
            return None
        kind, value = expression.atom
        if kind == 'null' and value is None:
            return False
        if kind in ('bool', 'int', 'float', 'str') and type(value) in (bool, int, float, str):
            return bool(value)
        return None

    def lambda_available(self, cell, expr_id=None):
        """唯一lambda仍须有可能完成的创建路径；调用点ID不替代运行时初始化证明。"""
        # 上层只传唯一直接lambda赋值；这里再次核形状，不能供任意动态函数值绕过身份门。
        b, defs = self.b, self.b.definitions.get(cell, ())
        if (len(defs) != 1 or defs[0][0] != 'assign' or defs[0][1] is None
                or defs[0][1].kind != 'function'):
            return False
        return self.definition_available(cell, expr_id)

    def definition_available(self, cell, expr_id=None):
        """批准家族的导入/构造定义至少有一条可能到达路径；不用于任意外部导入放宽。"""
        if cell in self.definition_cache:
            return self.definition_cache[cell]
        b, defs = self.b, self.b.definitions.get(cell, ())
        self.definition_cache[cell] = False
        if (not defs or any(row[0] not in ('import', 'assign', 'declare') for row in defs)
                or any(b.functions[row[2]].language != 'python' for row in defs)):
            return False
        value_ids = {row[1].id for row in defs if row[1] is not None}
        owners = {row[2] for row in defs}
        found, rejected = False, False

        def assigns(statement, fid):
            if statement.kind == 'import':
                return b.resolver.cell(fid, statement.name, b.resolver.scope(fid, statement), for_write=True) == cell
            return any(argument.id in value_ids for argument in statement.expressions)

        def nested_assignment(statement, fid):
            return any(assigns(child, fid) for child in b.statements((statement,)))

        def walk(body, fid, depth=0, conditional=False):
            nonlocal found, rejected
            b.budget.poll(depth=depth)
            if depth > 16:
                rejected = True
                self.gap(cell, 'python_binding_definition_control_budget')
                return False
            completing = True
            for statement in body:
                b.budget.poll()
                if not completing:
                    break
                if statement.kind in ('while', 'for', 'for_each', 'with', 'opaque', 'class'):
                    if nested_assignment(statement, fid):
                        rejected = True
                        self.gap(cell, 'python_binding_definition_control_unsupported')
                    continue
                if assigns(statement, fid):
                    found = True
                    if conditional:
                        self.gap(cell, 'initialization_unproven')
                if statement.kind == 'if':
                    truth = self.literal_truth(statement.expressions[0]) if statement.expressions else None
                    if truth is True:
                        completing = walk(statement.body, fid, depth + 1, conditional)
                    elif truth is False:
                        completing = walk(statement.alternate, fid, depth + 1, conditional)
                    else:
                        if nested_assignment(statement, fid):
                            self.gap(cell, 'independent_conditions_not_exclusive')
                        left = walk(statement.body, fid, depth + 1, True)
                        right = walk(statement.alternate, fid, depth + 1, True)
                        completing = left or right
                elif statement.kind == 'try':
                    if nested_assignment(statement, fid):
                        self.gap(cell, 'try_success_required')
                    normal = walk(statement.body, fid, depth + 1, True)
                    normal = walk(statement.alternate, fid, depth + 1, True) if normal else False
                    exceptional = [walk(handler.body, fid, depth + 1, True) for handler in statement.handlers]
                    cleaned = walk(statement.cleanup, fid, depth + 1, True)
                    completing = cleaned and (normal or any(exceptional))
                elif statement.kind in ('return', 'throw'):
                    completing = False
            return completing

        for fid in owners:
            walk(b.functions[fid].body, fid)
        if not found:
            self.gap(cell, 'python_binding_definition_unreachable')
        self.definition_cache[cell] = found and not rejected
        return self.definition_cache[cell]

    def instance(self, cell):
        """多次成功赋值仅在每个RHS均证明同类批准构造时合并；异常/未定义路径保留。"""
        # API写入索引在ModelBindings构造中稍后才挂载；早期只读探测不可冻结尚未失效的构造身份。
        if not hasattr(self.b, 'api_mutations'):
            self.instances.clear()
        if cell in self.instances:
            return self.instances[cell]
        if cell in self.active:
            self.gap(cell, 'python_dbapi_constructor_cycle_unknown')
            return None
        b, defs = self.b, self.b.definitions.get(cell, ())
        if len(defs) < 2 or any(row[0] not in ('assign', 'declare') or row[1] is None for row in defs):
            return None
        if not self.definition_available(cell):
            return None
        owners = {row[2] for row in defs}
        for fid in owners:
            for statement in b.statements(b.functions[fid].body):
                if statement.kind not in ('while', 'for', 'for_each', 'with', 'opaque', 'class'):
                    continue
                if any(b.resolver.cell(fid, name, b.resolver.scope(fid, nested), for_write=True) == cell
                       for nested in b.statements((statement,)) for target in nested.targets
                       for name in self._names(target)):
                    self.gap(cell, 'python_dbapi_receiver_control_unsupported')
                    return None
        self.active.add(cell)
        try:
            roles = []
            for _kind, value, fid, at in defs:
                b.budget.poll()
                role = b.qualify(value, b.functions[fid], at)
                roles.append({'sqlite3.connection': 'dbapi.connection', 'sqlite3.cursor': 'dbapi.cursor'}.get(role, role))
            if len(set(roles)) != 1 or roles[0] not in ('dbapi.connection', 'dbapi.cursor'):
                if any(role in ('dbapi.connection', 'dbapi.cursor') for role in roles):
                    self.gap(cell, 'python_dbapi_receiver_reassignment_not_closed')
                if hasattr(b, 'api_mutations'):
                    self.instances[cell] = None
                return None
            # 这不是SSA强写或try成功证明；unbound/异常仍由语义求值器保留。
            self.gap(cell, 'python_dbapi_successful_assignments_only')
            self.gap(cell, 'initialization_unproven')
            if any(statement.kind == 'try' for fid in owners for statement in b.statements(b.functions[fid].body)):
                self.gap(cell, 'try_success_required')
            if hasattr(b, 'api_mutations'):
                self.instances[cell] = roles[0]
            return roles[0]
        finally:
            self.active.remove(cell)

    @staticmethod
    def _names(target):
        # 只识别实际赋值目标，不让同名属性等同于重绑定变量。
        if target.kind == 'name':
            yield target.name
        elif target.kind in ('array', 'spread', 'default_pattern'):
            for item in target.args[:1] if target.kind == 'default_pattern' else target.args:
                yield from DbapiRelations._names(item)
        elif target.kind == 'object':
            for item in target.args[1::2]:
                yield from DbapiRelations._names(item)

    def control_gaps(self, cell):
        """声明位于条件/try只说明成功分支可用，不能据静态身份删除未定义/异常路径。"""
        if cell in self.controls:
            return
        self.controls.add(cell)
        b, defs = self.b, self.b.definitions.get(cell, ())
        for fid in {row[2] for row in defs}:
            if fid not in self.control_index:
                # 每个作用域只索引一次控制条件；不能让每个API变量都重扫大函数形成平方代价。
                indexed, pending = {}, [(b.functions[fid].body, frozenset())]
                while pending:
                    body, conditions = pending.pop()
                    for statement in body:
                        b.budget.poll()
                        assigned = ({statement.name} if statement.kind == 'import' else
                            {name for target in statement.targets for name in self._names(target)})
                        if conditions:
                            for name in assigned:
                                written = b.resolver.cell(fid, name, b.resolver.scope(fid, statement), for_write=True)
                                indexed.setdefault(written, set()).update(conditions | {'initialization_unproven'})
                        nested = conditions
                        if statement.kind == 'if':
                            nested |= {'independent_conditions_not_exclusive'}
                        if statement.kind == 'try':
                            nested |= {'try_success_required'}
                        pending.extend(((statement.body, nested), (statement.alternate, nested),
                                        (statement.cleanup, nested)))
                        pending.extend((handler.body, nested) for handler in statement.handlers)
                self.control_index[fid] = indexed
            for reason in self.control_index[fid].get(cell, ()):
                self.gap(cell, reason)
    def conditions(self, expression, function):
        """将实际被用到的条件身份缺口返回调用点，不把其他文件的失败套给本次API。"""
        b, pending, seen, found = self.b, [(expression, function)], set(), set()
        while pending:
            b.budget.poll()
            item, owner = pending.pop()
            if item.id in seen:
                continue
            seen.add(item.id)
            pending.extend((argument, owner) for argument in item.args)
            if item.kind == 'name':
                cell = b.resolver.cell(owner.id, item.name, b.scopes.get(item.id, owner.id))
                self.control_gaps(cell)
                found.update(self.gaps.get(cell, ()))
                for _kind, value, fid, _at in b.definitions.get(cell, ()):
                    if value is not None:
                        pending.append((value, b.functions[fid]))
        return tuple(sorted(found))
