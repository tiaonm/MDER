"""CommonJS闭合装配对象的有界字段证明；不是JavaScript执行器或一般堆模拟器。"""
from dataclasses import dataclass, field as datafield

from .bindings import field, expressions
from security_engine.diagnostics import emit as diagnostic


@dataclass(frozen=True)
class Fact:
    kind: str = 'unknown'
    identity: str = ''
    capability: str = ''
    origin: object = None
    function_id: str = ''
    constructor_target: str = ''
    constructor_model: str = ''


UNKNOWN = Fact()


@dataclass(frozen=True)
class FieldObservation:
    value: Fact
    origin: object
    rhs_origin: object
    function_id: str
    node_id: str
    sequence: int


@dataclass
class PathState:
    values: dict = datafield(default_factory=dict)
    objects: dict = datafield(default_factory=dict)
    writes: set = datafield(default_factory=set)
    blocked: set = datafield(default_factory=set)
    exports: dict = datafield(default_factory=dict)
    invalid: bool = False
    escaped_cells: set = datafield(default_factory=set)
    observed_fields: dict = datafield(default_factory=dict)
    export_observations: dict = datafield(default_factory=dict)
    hard_blocks: set = datafield(default_factory=set)
    block_reasons: dict = datafield(default_factory=dict)
    sequence: int = 0

    def fork(self):
        # 路径各持独立字典，不能让一个分支的字段初始化流到另一分支。
        return PathState(values=dict(self.values), objects={k: dict(v) for k, v in self.objects.items()},
            writes=set(self.writes), blocked=set(self.blocked), exports=dict(self.exports), invalid=self.invalid,
            escaped_cells=set(self.escaped_cells), observed_fields={k: dict(v) for k, v in self.observed_fields.items()},
            export_observations=dict(self.export_observations), hard_blocks=set(self.hard_blocks),
            block_reasons={k: set(v) for k, v in self.block_reasons.items()}, sequence=self.sequence)


class ClosedObjectExports:
    """只证明每条有限模块路径上的同类构造身份及先行字段初始化。"""
    MAX_PATHS = 16
    MAX_DEPTH = 16
    MAX_OBJECTS = 128
    MAX_FIELDS = 32

    def __init__(self, commonjs):
        self.cjs, self.b = commonjs, commonjs.b
        self.cache, self.active = {}, set()
        self.field_limit = min(self.MAX_FIELDS, self.b.budget.bounds.fields)

    def cell(self, value, fn):
        return self.b.resolver.cell(fn.id, value.name, self.b.scopes.get(value.id, fn.id), for_write=True)

    def block(self, value, state, *, deep=False, seen=frozenset(), origin=None,
              function_id=None, node_id=None, reason='capability_invalidated', hard=False):
        if value.kind not in ('object', 'instance') or value.identity in seen:
            return
        first = value.identity not in state.blocked
        state.blocked.add(value.identity)
        state.block_reasons.setdefault(value.identity, set()).add(reason)
        if hard:
            state.hard_blocks.add(value.identity)
        if first:
            diagnostic('capability', origin=origin, function_id=function_id,
                       node_id=node_id or value.identity, operation='capability_blocked',
                       target=value.capability or None, reason=reason)
        if deep:
            for item in state.objects.get(value.identity, {}).values():
                self.block(item, state, deep=True, seen=seen | {value.identity}, origin=origin,
                           function_id=function_id, node_id=node_id, reason=reason, hard=hard)

    def escape(self, value, state, **diagnostic_context):
        # 未知调用可修改传入对象及其已知子字段；不能只保留一个看似稳定的实例标签。
        self.block(value, state, deep=True, **diagnostic_context)

    def closure_escape(self, value, fn, state):
        # 直接函数表达式和唯一词法函数引用都可能捕获模块对象；这里只失效捕获，
        # 不执行回调体，也不把函数名当作透明/纯函数保证。
        targets = self.b.local_functions(value, fn)
        if len(targets) > self.MAX_PATHS:
            state.invalid = True
            return
        for fid in targets:
            target = self.b.functions[fid]
            for row in self.b.statements(target.body):
                for item in expressions(row):
                    self.b.budget.poll()
                    if item.kind == 'name':
                        cell = self.cell(item, target)
                        # 回调捕获词法单元而非注册时的值；在对象初始化前外泄的回调
                        # 以后也可取得新对象，不能因当前查不到Fact就遗忘这次逃逸。
                        state.escaped_cells.add(cell)
                        self.escape(state.values.get(cell, UNKNOWN), state, origin=value.origin,
                                    function_id=fn.id, node_id=value.id, reason='callback_capture_escape')

    def value(self, expr, fn, state, depth=0):
        self.b.budget.poll(depth=depth)
        if depth > self.MAX_DEPTH:
            state.invalid = True
            return UNKNOWN
        if expr.kind == 'name':
            return state.values.get(self.cell(expr, fn), UNKNOWN)
        if expr.kind == 'object':
            if (len(expr.args) % 2 or len(expr.args) // 2 > self.field_limit
                    or len(state.objects) >= self.MAX_OBJECTS or any(x != 'pair' for x in expr.labels)):
                state.invalid = True
                return UNKNOWN
            members = {}
            for key, child in zip(expr.args[::2], expr.args[1::2]):
                item = key.atom[1] if key.kind == 'literal' and key.atom and key.atom[0] == 'str' else None
                if item is None or item in members or item in ('__proto__', 'prototype', 'constructor'):
                    # 计算键/访问器/原型特殊键不能被当成闭合普通字段。
                    state.invalid = True
                    return UNKNOWN
                members[item] = self.value(child, fn, state, depth+1)
            state.objects[expr.id] = members
            state.writes.update((expr.id, name) for name in members)
            observed = {}
            for key, child in zip(expr.args[::2], expr.args[1::2]):
                name = key.atom[1]
                state.sequence += 1
                observed[name] = FieldObservation(members[name], key.origin, child.origin, fn.id, key.id, state.sequence)
            state.observed_fields[expr.id] = observed
            return Fact('object', expr.id)
        if expr.kind in ('field', 'optional_field') and expr.args:
            owner = self.value(expr.args[0], fn, state, depth+1)
            name = field(expr)
            if owner.kind == 'object' and owner.identity not in state.blocked and name is not None:
                return state.objects.get(owner.identity, {}).get(name, UNKNOWN)
            return UNKNOWN
        if expr.kind in ('call', 'construct') and expr.args:
            target = self.b.qualify(expr.args[0], fn)
            model = self.b.catalogue.resolve('javascript', target or '', roles={'constructor'})
            # 只承接目录已批准的Sequelize构造器，不按类名、query成员或自报实例字符串认身份。
            approved = bool(model and model['returns_class'] == 'sequelize.instance'
                            and hasattr(self.b, 'js_links')
                            and not self.b.js_links.constructor_modified(expr.args[0], fn))
            # 明确描述符/原型写不是普通未知I/O；may模型也不能越过已知setter/原型改写。
            callee = expr.args[0]
            special = field(callee) if callee.kind in ('field', 'optional_field') and callee.args else None
            builtin = callee.args[0] if special and callee.args else None
            if (special in ('defineProperty', 'defineProperties', 'setPrototypeOf') and builtin is not None
                    and builtin.kind == 'name' and builtin.name in ('Object', 'Reflect')
                    and not self.b.definitions.get(self.cell(builtin, fn)) and len(expr.args) > 1):
                self.block(self.value(expr.args[1], fn, state, depth+1), state,
                           origin=expr.origin, function_id=fn.id, node_id=expr.id,
                           reason='explicit_descriptor_or_prototype_write', hard=True)
            if special in ('__defineGetter__', '__defineSetter__'):
                self.block(self.value(callee.args[0], fn, state, depth+1), state,
                           origin=expr.origin, function_id=fn.id, node_id=expr.id,
                           reason='explicit_accessor_write', hard=True)
            for actual in expr.args[1:]:
                self.escape(self.value(actual, fn, state, depth+1), state)
                self.closure_escape(actual, fn, state)
            if approved:
                diagnostic('capability', origin=expr.origin, function_id=fn.id, node_id=expr.id,
                           operation='constructor_fact', target=model['returns_class'],
                           model_id=model['id'], reason='source_bound_constructor')
                return Fact('instance', expr.id, model['returns_class'], expr.origin, fn.id,
                            target, model['id'])
            # 未知方法可修改receiver；require的字面模块名不产生对象能力。
            callee = expr.args[0]
            self.closure_escape(callee, fn, state)
            if callee.kind in ('field', 'optional_field') and callee.args:
                self.escape(self.value(callee.args[0], fn, state, depth+1), state, origin=expr.origin,
                            function_id=fn.id, node_id=expr.id, reason='unmodeled_receiver_call')
            return UNKNOWN
        if expr.kind == 'function':
            return UNKNOWN
        if expr.kind == 'literal':
            return UNKNOWN
        # 不支持的关系只收集可能逃逸/写入，不把任意表达式的子值直接当作返回值。
        for child in expr.args:
            value = self.value(child, fn, state, depth+1)
            if expr.kind in ('assign_expr', 'augment_expr', 'opaque', 'spread', 'await', 'yield'):
                self.escape(value, state)
        return UNKNOWN

    def export_target(self, target, fn):
        from .commonjs import chain
        parts = chain(target)
        if self.b.definitions.get(self.b.resolver.cell(fn.id, 'module')):
            return None
        if parts == ('module', 'exports'):
            return 'default'
        if parts and len(parts) == 3 and parts[:2] == ('module', 'exports'):
            return parts[2]
        if parts and len(parts) == 2 and parts[0] == 'exports' and not self.b.definitions.get(
                self.b.resolver.cell(fn.id, 'exports')):
            return parts[1]
        return None

    def write(self, target, rhs, fn, state, *, rhs_origin=None):
        state.sequence += 1
        observation = FieldObservation(rhs, target.origin, rhs_origin or target.origin, fn.id, target.id, state.sequence)
        export = self.export_target(target, fn)
        if export is not None:
            if export in state.exports or state.exports and ('default' in state.exports or export == 'default'):
                state.invalid = True
            state.exports[export] = rhs
            state.export_observations[export] = observation
            return
        if target.kind == 'name':
            cell = self.cell(target, fn)
            state.values[cell] = rhs
            if cell in state.escaped_cells:
                self.escape(rhs, state, origin=target.origin, function_id=fn.id, node_id=target.id,
                            reason='late_captured_cell_escape')
            return
        if target.kind not in ('field', 'optional_field') or not target.args:
            self.escape(rhs, state)
            state.invalid = True
            return
        owner = self.value(target.args[0], fn, state)
        name = field(target)
        diagnostic('capability', origin=target.origin, function_id=fn.id, node_id=target.id,
                   operation='field_assignment', target=rhs.capability or None,
                   reason=('field_rhs_identity_blocked' if rhs.identity in state.blocked
                           else 'field_owner_identity_blocked' if owner.identity in state.blocked
                           else 'field_assignment_observed'))
        if owner.kind == 'instance':
            self.block(owner, state, origin=target.origin, function_id=fn.id, node_id=target.id,
                       reason='instance_member_write', hard=True)  # 明确成员替换连may身份也不可复活。
        elif owner.kind == 'object':
            members = state.objects.get(owner.identity, {})
            observed = state.observed_fields.setdefault(owner.identity, {})
            published = any(self.contains(v, owner.identity, state) for v in state.exports.values())
            # 证明层继续blocked；单独的最新写观察只供获准may关系读取，不把stale RHS当最新。
            if name is not None:
                if name not in observed and len(observed) >= self.field_limit:
                    state.invalid = True
                else:
                    previous = observed.get(name)
                    observed[name] = observation
                    if previous is not None:
                        self.block(owner, state, reason='explicit_repeated_field_write', hard=True)
            if name in ('__proto__', 'prototype', 'constructor'):
                self.block(owner, state, reason='explicit_prototype_field_write', hard=True)
            if (name is None or name in ('__proto__', 'prototype', 'constructor') or published
                    or (owner.identity, name) in state.writes or len(members) >= self.field_limit):
                self.block(owner, state, origin=target.origin, function_id=fn.id, node_id=target.id,
                           reason='dynamic_duplicate_or_published_field_write')
            else:
                members[name] = rhs
                state.writes.add((owner.identity, name))
        else:
            # 写到未知对象会使右侧对象逃逸，不能随后借另一个别名把它当封闭实例。
            self.escape(rhs, state)

    def contains(self, fact, identity, state, seen=frozenset()):
        if fact.identity == identity:
            return True
        if fact.kind != 'object' or fact.identity in seen:
            return False
        return any(self.contains(v, identity, state, seen | {fact.identity})
                   for v in state.objects.get(fact.identity, {}).values())

    def opaque(self, stmt, fn, state):
        # 未建模控制区内的写入/调用可能发生也可能不发生；仅失效所触及的闭合对象。
        for row in self.b.statements((stmt,)):
            for target in row.targets:
                if target.kind == 'name':
                    self.escape(state.values.get(self.cell(target, fn), UNKNOWN), state)
                    state.values[self.cell(target, fn)] = UNKNOWN
            for item in expressions(row):
                self.b.budget.poll()
                if item.kind == 'name':
                    self.escape(state.values.get(self.cell(item, fn), UNKNOWN), state)
                if item.kind in ('assign_expr', 'augment_expr') and item.args and item.args[0].kind == 'name':
                    state.values[self.cell(item.args[0], fn)] = UNKNOWN

    def captured(self, expr, fn, state, depth=0, seen=frozenset()):
        """仅沿词法单元及唯一名称别名找已有对象；不执行嵌套函数或属性协议。"""
        self.b.budget.poll(depth=depth)
        if depth > self.MAX_DEPTH:
            state.invalid = True
            return UNKNOWN
        if expr.kind == 'name':
            cell = self.cell(expr, fn)
            if cell in state.values:
                return state.values[cell]
            definitions = self.b.definitions.get(cell, ())
            if cell not in seen and len(definitions) == 1 and definitions[0][1] is not None:
                _kind, value, fid, _scope = definitions[0]
                if value.kind in ('name', 'field', 'optional_field'):
                    return self.captured(value, self.b.functions[fid], state, depth+1, seen | {cell})
        if expr.kind in ('field', 'optional_field') and expr.args:
            owner = self.captured(expr.args[0], fn, state, depth+1, seen)
            name = field(expr)
            if owner.kind == 'object' and name is not None:
                return state.objects.get(owner.identity, {}).get(name, UNKNOWN)
        return UNKNOWN

    def nested_writes(self, path, state):
        # 保持原全局成员改写的保守门：嵌套体即使尚未调用，也可能在导出后修改
        # 捕获的实例/聚合对象。这里只失效实际写目标；只读捕获不失效，顶层逐字段
        # 初始化仍由顺序路径处理，不能拿整个member_index把正常装配一并拒绝。
        for fn in self.b.program.functions:
            if fn.language != 'javascript' or fn.path != path or fn.kind == 'module':
                continue
            for row in self.b.statements(fn.body):
                self.b.budget.poll()
                targets = list(row.targets)
                for expr in expressions(row):
                    if expr.kind in ('assign_expr', 'augment_expr', 'update') and expr.args:
                        targets.append(expr.args[0])
                    elif expr.kind == 'unary' and expr.name == 'delete' and expr.args:
                        targets.append(expr.args[0])
                for target in targets:
                    if target.kind in ('field', 'optional_field') and target.args:
                        self.block(self.captured(target.args[0], fn, state), state, origin=target.origin,
                                   function_id=fn.id, node_id=target.id,
                                   reason='nested_possible_member_write' if field(target) is not None else 'nested_dynamic_member_write',
                                   hard=field(target) is not None)

    def body(self, rows, fn, states, depth=0):
        self.b.budget.poll(depth=depth)
        if depth > self.MAX_DEPTH:
            return ()
        for row in rows:
            self.b.budget.poll()
            next_states = []
            for state in states:
                if row.kind == 'block':
                    next_states.extend(self.body(row.body, fn, (state,), depth+1))
                elif row.kind == 'if':
                    for condition in row.expressions:
                        self.value(condition, fn, state)
                    # 不假定两个独立if互斥；每个缺else路径都真正保留未初始化状态。
                    next_states.extend(self.body(row.body, fn, (state.fork(),), depth+1))
                    next_states.extend(self.body(row.alternate, fn, (state.fork(),), depth+1))
                elif row.kind in ('assign', 'declare') and len(row.targets) == len(row.expressions) == 1:
                    self.write(row.targets[0], self.value(row.expressions[0], fn, state), fn, state,
                               rhs_origin=row.expressions[0].origin)
                    next_states.append(state)
                elif row.kind == 'eval':
                    for expr in row.expressions:
                        if expr.kind == 'assign_expr' and len(expr.args) == 2:
                            self.write(expr.args[0], self.value(expr.args[1], fn, state), fn, state,
                                       rhs_origin=expr.args[1].origin)
                        elif expr.kind == 'unary' and expr.name == 'delete' and expr.args:
                            self.write(expr.args[0], UNKNOWN, fn, state)
                        else:
                            self.value(expr, fn, state)
                    next_states.append(state)
                elif row.kind in ('function', 'import', 'pass'):
                    next_states.append(state)
                else:
                    self.opaque(row, fn, state)
                    if row.kind in ('throw', 'return'):
                        state.invalid = True
                    next_states.append(state)
            if len(next_states) > self.MAX_PATHS:
                return ()  # 超界不取截断后的部分路径宣称完整。
            states = tuple(next_states)
        return states

    def states(self, path):
        if path in self.cache:
            return self.cache[path]
        if path in self.active:
            return ()
        self.active.add(path)
        try:
            fn = self.b.functions[self.b.units[path].module_id]
            states = self.body(fn.body, fn, (PathState(),))
            for state in states:
                self.nested_writes(path, state)
            self.cache[path] = states
            return self.cache[path]
        finally:
            self.active.remove(path)

    def capability(self, path, name):
        """每条可能路径都须给出同一批准能力；未知/逃逸/前置读取永不被末尾值补齐。"""
        found = set()
        states = self.states(path)
        if not states:
            return None
        for state in states:
            if state.invalid:
                return None
            value = state.exports.get(name, UNKNOWN)
            if 'default' in state.exports:
                owner = state.exports['default']
                if owner.kind != 'object' or owner.identity in state.blocked:
                    return None
                value = state.objects.get(owner.identity, {}).get(name, UNKNOWN)
            if value.kind != 'instance' or value.identity in state.blocked:
                return None
            found.add(value.capability)
        return next(iter(found)) if len(found) == 1 else None
