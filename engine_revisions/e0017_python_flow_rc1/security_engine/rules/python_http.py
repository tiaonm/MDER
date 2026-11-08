"""HTTPServer及普通Python实例的受限静态身份，不执行项目或推断动态类名。"""
from dataclasses import dataclass


SERVER_BASES = frozenset(('http.server.HTTPServer', 'http.server.ThreadingHTTPServer'))
HANDLER_BASES = frozenset(('http.server.BaseHTTPRequestHandler', 'http.server.SimpleHTTPRequestHandler'))
INSTANCE_PREFIX = 'python.instance.'
REQUEST = 'http.server.request'


def collect(tree, budget):
    """复用已有AST解析，补足旧IR缺失的装饰器/metaclass边界；只返回私有结构事实。"""
    import ast
    rows, counts, mutated = {}, {}, set()
    for node in tree.body:
        budget.poll()
        if isinstance(node, ast.ClassDef):
            counts[node.name] = counts.get(node.name, 0) + 1
            # 元类/多继承/装饰器可改变描述符或构造协议，不能仅按bases名称推断。
            hooks = {'__getattribute__', '__getattr__', '__setattr__', '__delattr__', '__slots__', '__new__'}
            methods = [child for child in node.body if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))]
            declared_hooks = {child.name for child in methods}
            for child in node.body:
                if isinstance(child, (ast.Assign, ast.AnnAssign)):
                    targets = child.targets if isinstance(child, ast.Assign) else (child.target,)
                    declared_hooks.update(target.id for target in targets if isinstance(target, ast.Name))
            rows[node.name] = {'line': node.lineno, 'column': node.col_offset,
                'plain_header': not node.decorator_list and not node.keywords and len(node.bases) <= 1,
                'plain_instance': not (declared_hooks & hooks),
                'method_names': tuple(child.name for child in methods if not child.decorator_list),
                'blocked_methods': tuple(child.name for child in methods if child.decorator_list), 'node': node}
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            counts[node.name] = counts.get(node.name, 0) + 1
        else:
            for child in ast.walk(node):
                budget.poll()
                if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
                    counts[child.id] = counts.get(child.id, 0) + 1
    for node in ast.walk(tree):
        budget.poll()
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
            root = node.value
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name):
                mutated.add(root.id)
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id in ('setattr', 'delattr') and node.args and isinstance(node.args[0], ast.Name)):
            mutated.add(node.args[0].id)
    # AST只在本次私有绑定器内使用，不序列化、不复制到规则或诊断。
    return {'classes': {name: row for name, row in rows.items() if counts.get(name) == 1 and name not in mutated}, 'tree': tree}


@dataclass(frozen=True)
class ClassInfo:
    identity: str
    owner: str
    path: str
    name: str
    declaration: object
    body: object
    methods: tuple[tuple[str, str], ...]
    plain_instance: bool
    syntax: object


class HttpRelations:
    """明确类/构造/静态字段的条件性角色；动态dispatch仍交回unknown。"""
    def __init__(self, bindings, *, xml_selections=()):
        self.b = bindings
        self.classes, self.cells, self.bases, self.family_cache = {}, {}, {}, {}
        self.receiver_classes, self.handler_servers, self.conditions_by_function = {}, {}, {}
        self.field_writes, self.blocked_fields = {}, set()
        self.active, self.binding = set(), False
        self.xml_selections, self.dispatch = tuple(xml_selections), None
        self.request_writes = {}
        # 辅助器须先可见，以便同一绑定器的递归qualify不会产生第二份索引。
        bindings.python_http = self
        for owner in bindings.program.functions:
            if owner.language != 'python' or owner.kind != 'module':
                continue
            facts = bindings.framework_facts.get(owner.path, {}).get('python_http', {}).get('classes', {})
            for statement in owner.body:
                bindings.budget.poll()
                if statement.kind != 'class' or statement.name not in bindings.functions or len(statement.targets) != 1:
                    continue
                target = statement.targets[0]
                if target.kind != 'name':
                    continue
                row = facts.get(target.name)
                body = bindings.functions[statement.name]
                cell = bindings.resolver.cell(owner.id, target.name, for_write=True)
                definitions = bindings.definitions.get(cell, ())
                if (row is None or not row['plain_header'] or not row['plain_instance']
                        or len(definitions) != 1 or definitions[0][0] != 'class'
                        or row['line'] != body.origin.point('start_line')
                        or body.kind != 'class_body' or len(statement.expressions) > 1):
                    continue
                methods = []
                seen, duplicates = set(), set()
                for child in body.body:
                    if child.kind == 'function':
                        function = bindings.functions.get(child.name)
                        if function is None:
                            continue
                        if function.name in seen:
                            duplicates.add(function.name)
                        seen.add(function.name)
                        if function.name in row['method_names'] and not child.labels and function.kind == 'function':
                            methods.append((function.name, function.id))
                    for assigned in child.targets:
                        if assigned.kind == 'name' and child.kind != 'function':
                            duplicates.add(assigned.name)
                methods = tuple((name, fid) for name, fid in methods if name not in duplicates)
                self.classes[body.id] = ClassInfo(body.id, owner.id, owner.path, target.name,
                                                statement, body, methods, True, row['node'])
                self.cells[cell] = body.id
                for blocked in row['blocked_methods']:
                    self.blocked_fields.add((body.id, blocked))
                for child in body.body:
                    if child.kind in ('assign', 'declare') and any(value.kind not in ('literal', 'array', 'object')
                                                                  for value in child.expressions):
                        # 未知类属性可能为descriptor，不能在实例读取时跳过其协议。
                        for assigned in child.targets:
                            if assigned.kind == 'name':
                                self.blocked_fields.add((body.id, assigned.name))
        for identity, cls in self.classes.items():
            self.bases[identity] = (cls.declaration.expressions[0] if cls.declaration.expressions else None)
            for _name, fid in cls.methods:
                function = bindings.functions[fid]
                if function.parameters:
                    first = function.parameters[0]
                    cell = bindings.resolver.cell(fid, first.name, for_write=True)
                    definitions = bindings.definitions.get(cell, ())
                    if len(definitions) == 1 and definitions[0][0] == 'parameter':
                        self.receiver_classes[cell] = identity
                for statement in bindings.statements(function.body):
                    for target in statement.targets:
                        if target.kind != 'field' or not target.args or target.args[0].kind != 'name':
                            continue
                        root = target.args[0]
                        cell = bindings.resolver.cell(fid, root.name, bindings.scopes.get(root.id, fid))
                        if self.receiver_classes.get(cell) != identity:
                            continue
                        key = self._field(target)
                        if key in ('__class__', '__dict__'):
                            self.blocked_fields.add((identity, '*'))
                        if (key is None or statement.kind != 'assign' or len(statement.targets) != 1
                                or len(statement.expressions) != 1 or statement not in function.body):
                            self.blocked_fields.add((identity, key or '*'))
                        else:
                            self.field_writes.setdefault((identity, key), []).append((statement.expressions[0], fid, statement))
                    for expression in self._expressions(statement):
                        if (expression.kind == 'call' and expression.args
                                and expression.args[0].kind == 'name'
                                and expression.args[0].name in ('setattr', 'delattr') and len(expression.args) > 1):
                            receiver = expression.args[1]
                            if receiver.kind == 'name':
                                cell = bindings.resolver.cell(fid, receiver.name, bindings.scopes.get(receiver.id, fid))
                                if self.receiver_classes.get(cell) == identity:
                                    self.blocked_fields.add((identity, '*'))

    @staticmethod
    def _field(expression):
        if expression.name:
            return expression.name
        if len(expression.args) > 1:
            key = expression.args[1]
            if key.kind == 'literal' and key.atom and key.atom[0] == 'str':
                return key.atom[1]
        return None

    @staticmethod
    def _expressions(statement):
        pending = list((*statement.expressions, *statement.targets))
        while pending:
            expression = pending.pop()
            yield expression
            pending.extend(expression.args)

    def class_of(self, expression, function, depth=0, seen=frozenset()):
        """唯一顶层class及清单内相对导入；别名/覆盖/参数同名不取得class身份。"""
        self.b.budget.poll(depth=depth)
        if depth > 16 or expression is None:
            return None
        b = self.b
        if expression.kind == 'name':
            cell = b.resolver.cell(function.id, expression.name, b.scopes.get(expression.id, function.id))
            if cell in seen:
                return None
            if cell in self.cells:
                return self.cells[cell]
            definitions = b.definitions.get(cell, ())
            if len(definitions) != 1:
                return None
            kind, value, fid, _scope = definitions[0]
            if kind == 'import' and cell in b.imports:
                spec = b.imports[cell]
                unit = b.units[b.functions[fid].path]
                paths = b.resolver.locate(unit, spec)
                if len(paths) == 1 and spec.imported and not spec.namespace:
                    candidate = b.units[paths[0]].module_id + '#' + spec.imported
                    return self.cells.get(candidate)
                return None
            if kind in ('assign', 'declare') and value is not None:
                return self.class_of(value, b.functions[fid], depth + 1, seen | {cell})
        if expression.kind == 'field' and expression.args and expression.args[0].kind == 'name':
            paths = b.python_namespace(expression.args[0], function)
            if len(paths) == 1:
                return self.cells.get(b.units[paths[0]].module_id + '#' + (self._field(expression) or ''))
        return None

    def family(self, identity, seen=frozenset()):
        if identity in self.family_cache:
            return self.family_cache[identity]
        if identity in seen or len(seen) >= 16:
            return None
        cls, base = self.classes[identity], self.bases.get(identity)
        if base is None:
            return None
        owner = self.b.functions[cls.owner]
        parent = self.class_of(base, owner)
        target = self.b.qualify(base, owner) if parent is None else None
        family = ('server' if target in SERVER_BASES else 'handler' if target in HANDLER_BASES else
                  self.family(parent, seen | {identity}) if parent is not None else None)
        # 重写__init__却未明确转交继承构造协议，不能凭父类名字建立服务器接线。
        initializer = dict(cls.methods).get('__init__')
        if (family is not None and initializer is None and any(getattr(node, 'name', None) == '__init__'
                for node in cls.syntax.body)):
            family = None
        if family is not None and initializer is not None:
            fn = self.b.functions[initializer]
            reachable = []
            for statement in fn.body:
                reachable.append(statement)
                if statement.kind in ('return', 'throw'):
                    break
            delegates = any(e.kind == 'call' and e.args and e.args[0].kind == 'field'
                and self._field(e.args[0]) == '__init__' and e.args[0].args
                and e.args[0].args[0].kind == 'call' and e.args[0].args[0].args
                and e.args[0].args[0].args[0].kind == 'name'
                and e.args[0].args[0].args[0].name == 'super'
                and self.b.resolver.cell(fn.id, 'super').startswith('external#')
                for s in reachable for e in self._expressions(s))
            if not delegates:
                family = None
        self.family_cache[identity] = family
        return family

    def bind(self):
        """只由明确服务器构造第二槽激活请求类；没有网络启动或实际入口可达证明。"""
        b = self.b
        self.binding = True
        try:
            for caller in b.program.functions:
                if caller.language != 'python':
                    continue
                for statement in b.statements(caller.body):
                    for call in self._expressions(statement):
                        if call.kind != 'call' or len(call.args) < 3:
                            continue
                        labels = call.labels or ('',) * (len(call.args) - 1)
                        if len(labels) != len(call.args) - 1 or any(labels):
                            continue  # 未展开*args或猜关键字槽；后续单独补具名协议。
                        server = self.class_of(call.args[0], caller)
                        external = b.qualify(call.args[0], caller) if server is None else None
                        if (self.family(server) if server else None) != 'server' and external not in SERVER_BASES:
                            continue
                        handler = self.class_of(call.args[2], caller)
                        if handler is None or self.family(handler) != 'handler':
                            continue
                        self.handler_servers.setdefault(handler, set()).add(server or 'http.server.instance')
                        condition = ('明确HTTPServer构造第二参数关联请求类；仅在正常初始化、继承协议与运行时调度成立时适用；'
                                     + caller.path + '#' + call.id + '，SHA256=' + call.origin.file_sha256)
                        for _name, fid in self.classes[handler].methods:
                            fn = b.functions[fid]
                            if fn.parameters:
                                b.role(fn, 0, REQUEST, condition)
                                b.entry_conditions.setdefault(fid, set()).add(condition)
                                self.conditions_by_function.setdefault(fid, set()).add(condition)
            # 本地已证明普通类方法的第一槽仅取得条件实例身份，绝不把第二槽按handler名字授请求。
            for cell, identity in self.receiver_classes.items():
                if cell not in b.parameter_roles:
                    fid = cell.rsplit('#', 1)[0]
                    fn = b.functions[fid]
                    condition = '按明确类的普通实例方法协议解释第一参数；动态手工调用/描述符与外部调用者仍须复核。'
                    b.role(fn, 0, INSTANCE_PREFIX + identity, condition)
                    self.conditions_by_function.setdefault(fid, set()).add(condition)
        finally:
            self.binding = False
        if self.xml_selections:
            from .python_dispatch import FiniteDispatch
            self.dispatch = FiniteDispatch(self, self.xml_selections)
            self.dispatch.bind()

    def instance_class(self, expression, function):
        if expression is None:
            return None
        if expression.kind == 'name':
            cell = self.b.resolver.cell(function.id, expression.name, self.b.scopes.get(expression.id, function.id))
            if cell in self.receiver_classes:
                return self.receiver_classes[cell]
        value = self.role(expression, function)
        return value[len(INSTANCE_PREFIX):] if value and value.startswith(INSTANCE_PREFIX) else None

    def role(self, expression, function):
        if function.language != 'python' or expression is None:
            return None
        if self.invalidated_container(expression, function):
            return None
        key = (function.id, expression.id)
        if key in self.active or len(self.active) > 16:
            return None
        self.active.add(key)
        try:
            b = self.b
            if expression.kind == 'field' and expression.args:
                receiver, name = expression.args[0], self._field(expression)
                if self.role(receiver, function) == REQUEST and not self.request_field_intact(receiver, name, expression, function):
                    return None
            if self.dispatch is not None:
                # 同一local在if/else明确构造不同普通类时，在此读取点保留完整may族；
                # 未赋值/未知/普通值重赋等路径不从旧initializer恢复身份。
                from .python_instances import local_family
                local = local_family(self, expression, function)
                if local is False:
                    return None
                if local is not None:
                    return local
                result = self.dispatch.role(expression, function)
                if result is not None:
                    return result
            if expression.kind == 'name':
                cell = b.resolver.cell(function.id, expression.name, b.scopes.get(expression.id, function.id))
                if cell in b.parameter_roles:
                    value = b.parameter_roles[cell][0]
                    if value == REQUEST or value.startswith(INSTANCE_PREFIX):
                        return value
                definitions = b.definitions.get(cell, ())
                if len(definitions) == 1 and definitions[0][0] in ('assign', 'declare') and definitions[0][1] is not None:
                    return self.role(definitions[0][1], b.functions[definitions[0][2]])
            if expression.kind == 'call' and expression.args:
                identity = self.class_of(expression.args[0], function)
                if identity:
                    return INSTANCE_PREFIX + identity
            if expression.kind == 'field' and expression.args:
                name = self._field(expression)
                receiver = expression.args[0]
                role = self.role(receiver, function)
                if role and role.startswith('python.family.'):
                    # 有限族未能统一证明字段时，不回退声明类的单个字段冒充全部实例。
                    return None
                identity = None
                if receiver.kind == 'name':
                    cell = b.resolver.cell(function.id, receiver.name, b.scopes.get(receiver.id, function.id))
                    identity = self.receiver_classes.get(cell)
                if role == REQUEST:
                    if identity is None and self.dispatch is not None:
                        ids = self.dispatch.request_classes(receiver, function)
                        identity = ids[0] if len(ids) == 1 else None
                    if name in ('path', 'headers', 'rfile'):
                        # 仅HTTP分发do_*方法可用入口字段；本方法已经写后不再当原输入。
                        # 其他分发方法的历史path写不等于本次parse_request已执行该写。
                        if (not function.name.startswith('do_') or not identity
                                or (identity, name) in self.blocked_fields
                                or (identity, '*') in self.blocked_fields):
                            return None
                        here = expression.origin.point('start_byte')
                        for _value, fid, statement in self.field_writes.get((identity, name), ()):
                            if fid != function.id:
                                continue
                            if statement.kind != 'assign':
                                return None
                            before = statement.origin.point('end_byte')
                            if type(before) is not int or type(here) is not int or before <= here:
                                return None
                        return REQUEST + '.' + name
                    if name == 'server':
                        identities = self.dispatch.request_classes(receiver, function) if self.dispatch is not None else ()
                        if not identities and identity in self.handler_servers:
                            identities = (identity,)
                        # 转发参数携带的是已证HTTP类全集，不能只拿声明类或随便选第一个。
                        if identities and all(cid in self.classes and self.family(cid) == 'handler'
                                              and cid in self.handler_servers and self.handler_servers[cid]
                                              for cid in identities):
                            servers = {server for cid in identities for server in self.handler_servers[cid]}
                        else:
                            servers = set()
                        if len(servers) == 1:
                            server = next(iter(servers))
                            return INSTANCE_PREFIX + server if server in self.classes else server
                if role and role.startswith(INSTANCE_PREFIX):
                    identity = role[len(INSTANCE_PREFIX):]
                if identity and name:
                    return self.field_role(identity, name)
            return None
        finally:
            self.active.remove(key)

    def _address_paths(self, expression, function, seen=frozenset()):
        """私有对象地址形状；多次别名写取可能并集，仅用于失效，不授予任何角色。"""
        if len(seen) >= 16:
            return ()
        if expression.kind == 'field' and expression.args:
            return tuple((cell, (*path, self._field(expression)))
                         for cell, path in self._address_paths(expression.args[0], function, seen))
        if expression.kind != 'name':
            return ()
        b = self.b
        cell = b.resolver.cell(function.id, expression.name, b.scopes.get(expression.id, function.id))
        if cell in seen:
            return ()
        defs = b.definitions.get(cell, ())
        aliases = []
        for kind, value, fid, _scope in defs:
            if kind in ('assign', 'declare') and value is not None and value.kind in ('name', 'field'):
                aliases.extend(self._address_paths(value, b.functions[fid], seen | {cell}))
        return tuple(sorted(set(aliases), key=repr)) if aliases else ((cell, ()),)

    def _derived_container_root(self, expression, function, seen=frozenset()):
        """只沿明确赋值别名回溯既有派生字段证明，不调用qualify或扩张运行时堆。"""
        key = (function.id, expression.id)
        if key in seen or len(seen) >= 16 or self.dispatch is None or not self.dispatch.converged:
            return None
        seen = seen | {key}
        if expression.kind == 'name':
            cell = self.b.resolver.cell(function.id, expression.name, self.b.scopes.get(expression.id, function.id))
            rows = self.b.definitions.get(cell, ())
            if len(rows) == 1 and rows[0][0] in ('assign', 'declare') and rows[0][1] is not None:
                return self._derived_container_root(rows[0][1], self.b.functions[rows[0][2]], seen)
            return None
        if expression.kind == 'field' and expression.args:
            name = self._field(expression)
            classes = self.dispatch.request_classes(expression.args[0], function)
            if (classes and name and all((identity, name) in self.dispatch.derived_fields for identity in classes)
                    and self.b.catalogue.resolve('python', REQUEST + '.parameters', roles={'source'}) is not None):
                return expression, function
            return self._derived_container_root(expression.args[0], function, seen)
        if expression.kind == 'call' and expression.args and expression.args[0].kind == 'field':
            # get等成员调用只能继承原接收容器失效；未知函数返回不回推为该容器。
            return self._derived_container_root(expression.args[0].args[0], function, seen)
        return None

    def invalidated_container(self, expression, function):
        """当前用点前同派生容器/子项写撤销来源能力；未来写不追溯删除先前来源。"""
        if function.language != 'python' or expression is None:
            return False
        root = self._derived_container_root(expression, function)
        if root is None:
            return False
        source, owner = root
        if owner.id != function.id:
            return True  # 不把跨函数尚未证明的对象别名当成同一可变容器状态。
        return not self.request_field_intact(source.args[0], self._field(source), expression, function)

    def request_field_intact(self, receiver, name, read, function):
        """同函数任意已证REQUEST参数/别名的先行属性写使协议失效，不仅扫描self。"""
        addresses, before = self._address_paths(receiver, function), read.origin.point('start_byte')
        if not addresses or name is None:
            return False
        def related(target):
            for cell, path in self._address_paths(target, function):
                for owner, base in addresses:
                    if cell != owner or len(path) <= len(base):
                        continue
                    prefix = path[:len(base)]
                    if any(a is not None and b is not None and a != b for a, b in zip(prefix, base)):
                        continue
                    key = path[len(base)]
                    if key is None or key == name:
                        return True
            return False
        def completed(origin):
            end = origin.point('end_byte')
            return type(before) is not int or type(end) is not int or end <= before
        if function.id not in self.request_writes:
            writes = []
            for statement in self.b.statements(function.body):
                self.b.budget.poll()
                # alias=container只重绑定本地单元，绝不能当成写入container本身。
                writes.extend((target, statement.origin) for target in statement.targets
                              if target.kind in ('field', 'optional_field'))
                for value in self._expressions(statement):
                    if (value.kind in ('assign_expr', 'augment_expr') and value.args
                            and value.args[0].kind in ('field', 'optional_field')):
                        writes.append((value.args[0], value.origin))
                    if (value.kind == 'call' and len(value.args) >= 2 and value.args[0].kind == 'name'
                            and value.args[0].name in ('setattr', 'delattr')):
                        # 同名未知变更函数也不能证明不改字段；动态key按通配失效。
                        key = value.args[2] if len(value.args) > 2 else None
                        field = key.atom[1] if key is not None and key.kind == 'literal' and key.atom and key.atom[0] == 'str' else None
                        target = type(read)(value.id, 'field', value.origin, (value.args[1],), field or '')
                        writes.append((target, value.origin))
            self.request_writes[function.id] = tuple(writes)
        for target, origin in self.request_writes[function.id]:
            self.b.budget.poll()
            if related(target) and completed(origin):
                return False
        return True

    def field_role(self, identity, name):
        if (identity, '*') in self.blocked_fields or (identity, name) in self.blocked_fields:
            return None
        rows = self.field_writes.get((identity, name), ())
        if not rows or len(rows) > 32:
            return None
        roles = set()
        for value, fid, _statement in rows:
            self.b.budget.poll()
            # 只有构造阶段明确赋值才能定义稳定字段；其他方法写入不证明调用顺序。
            fn = self.b.functions[fid]
            if fn.name != '__init__':
                return None
            result = self.b.qualify(value, fn)
            if result not in ('sqlite3.connection', 'sqlite3.cursor', 'dbapi.connection', 'dbapi.cursor'):
                return None
            roles.add(result)
        return next(iter(roles)) if len(roles) == 1 else None

    def targets(self, callee, caller):
        if self.dispatch is not None:
            result = self.dispatch.targets(callee, caller)
            if result:
                return result
        if callee.kind != 'field' or not callee.args:
            return ()
        identity = self.instance_class(callee.args[0], caller)
        name = self._field(callee)
        if identity not in self.classes or not name:
            return ()
        if (identity, '*') in self.blocked_fields or (identity, name) in self.field_writes:
            return ()
        found = dict(self.classes[identity].methods).get(name)
        return (found,) if found else ()

    def conditions(self, expression, function):
        # 内部附回具体类/构造条件，不添加公共字段或把已知角色写成实际网络可达。
        conditions = set(self.conditions_by_function.get(function.id, ()))
        if self.role(expression, function):
            conditions.add('Python实例/字段身份仅在明确普通类、正常构造及静态写入协议成立时适用；未证明运行时可达或动态副作用。')
        if self.dispatch is not None:
            conditions.update(self.dispatch.conditions(expression, function))
        return sorted(conditions)
