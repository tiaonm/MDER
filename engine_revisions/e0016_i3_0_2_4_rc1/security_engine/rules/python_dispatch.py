"""有界配置实例族与实际实参身份；不把未知类或字段拼写补成来源。"""
import ast
import posixpath
from security_engine.semantics.ir import stable_id

FAMILY = 'python.family.'
REGISTRY = 'python.registry.'


class FiniteDispatch:
    def __init__(self, http, xml_selections):
        self.h, self.b = http, http.b
        self.configs = {row.logical_path: row for row in xml_selections}
        self.families, self.registries, self.registry_fields = {}, {}, {}
        self.parameter_classes, self.parameter_requests, self.parameter_proofs = {}, {}, {}
        self.derived_fields, self.field_roles, self.loop_roles = {}, {}, {}
        self.active, self.binding, self.converged = set(), False, False
        self.calls, self.nodes = [], {}
        for fn in self.b.program.functions:
            if fn.language != 'python':
                continue
            index = {}
            for statement in self.b.statements(fn.body):
                for value in self.h._expressions(statement):
                    index.setdefault((value.origin.point('start_byte'), value.origin.point('end_byte')), []).append(value)
                    if value.kind == 'call' and value.args:
                        self.calls.append((fn, value))
            self.nodes[fn.id] = index
        self._registries()

    def _ir(self, fn, node):
        lines = self.b.units[fn.path].source.data.splitlines(keepends=True)
        if not hasattr(node, 'end_lineno') or node.end_lineno is None:
            return None
        begin = sum(map(len, lines[:node.lineno - 1])) + node.col_offset
        end = sum(map(len, lines[:node.end_lineno - 1])) + node.end_col_offset
        rows = self.nodes.get(fn.id, {}).get((begin, end), ())
        return rows[0] if len(rows) == 1 else None

    def _target(self, fn, node):
        value = self._ir(fn, node)
        return self.b.qualify(value, fn) if value is not None else None

    def _module(self, fn, node):
        original = node
        names = []
        while isinstance(node, ast.Attribute):
            names.append(node.attr); node = node.value
        if not isinstance(node, ast.Name):
            return None
        dotted = '.'.join((node.id, *reversed(names)))
        cell = self.b.resolver.cell(fn.id, node.id)
        defs, spec = self.b.definitions.get(cell, ()), self.b.imports.get(cell)
        if len(defs) != 1 or defs[0][0] != 'import' or spec is None:
            return None
        if isinstance(original, ast.Name):
            value = self._ir(fn, original)
            paths = self.b.python_namespace(value, fn) if value is not None else ()
            if len(paths) == 1:
                return paths[0]
        module = spec.module or ''
        if spec.level:
            package = fn.path.split('/')[:-1]
            if spec.level > len(package):
                return None
            module = '.'.join((*package[:len(package) - spec.level + 1],
                               *(module.split('.') if module else ())))
        if spec.namespace and not spec.imported:
            effective = module if spec.local != module.split('.')[0] else dotted
            if effective != module:
                return None
        elif not names and spec.imported:
            effective = module + '.' + spec.imported
        else:
            return None
        paths = [path for path in self.b.resolver.locate(self.b.units[fn.path], spec)
                 if path.replace('/', '.').removesuffix('.py').removesuffix('.__init__') == effective]
        return paths[0] if len(paths) == 1 else None

    @staticmethod
    def _literal(node, value=None):
        return isinstance(node, ast.Constant) and type(node.value) is str and (value is None or node.value == value)

    def _selection(self, fn, loop):
        call = loop.iter
        if (not isinstance(loop.target, ast.Name) or not isinstance(call, ast.Call)
                or not isinstance(call.func, ast.Attribute) or call.func.attr != 'findall'
                or call.keywords or len(call.args) != 1 or not self._literal(call.args[0], 'attack')):
            return None
        parsed = call.func.value
        if (not isinstance(parsed, ast.Call) or parsed.keywords or len(parsed.args) != 1
                or not self._literal(parsed.args[0]) or self._target(fn, parsed.func) != 'xml.etree.ElementTree.parse'):
            return None
        path = posixpath.normpath(parsed.args[0].value.replace('\\', '/'))
        return self.configs.get(path) if not path.startswith(('../', '/')) else None

    def _registries(self):
        for identity, cls in self.h.classes.items():
            fn = cls.body
            declarations = {n.targets[0].id: n for n in cls.syntax.body
                if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
                and isinstance(n.value, ast.List) and not n.value.elts}
            for loop in cls.syntax.body:
                self.b.budget.poll()
                if not isinstance(loop, ast.For) or loop.orelse:
                    continue
                selection = self._selection(fn, loop)
                if selection is None:
                    continue
                assigned, constructed, appended, valid = set(), {}, [], True
                for child in loop.body:
                    if isinstance(child, ast.Assign) and len(child.targets) == 1 and isinstance(child.targets[0], ast.Name):
                        local = child.targets[0].id
                        if local in assigned or local == loop.target.id:
                            valid = False
                        assigned.add(local)
                        value = child.value
                        if not isinstance(value, ast.Call) or not isinstance(value.func, ast.Call):
                            continue
                        dynamic = value.func
                        if (not isinstance(dynamic.func, ast.Name) or dynamic.func.id != 'getattr'
                                or not self.b.resolver.cell(fn.id, 'getattr').startswith('external#')
                                or dynamic.keywords or len(dynamic.args) != 2):
                            continue
                        selector = dynamic.args[1]
                        if (not isinstance(selector, ast.Call) or selector.keywords or len(selector.args) != 1
                                or not self._literal(selector.args[0], 'class')
                                or not isinstance(selector.func, ast.Attribute) or selector.func.attr != 'findtext'
                                or not isinstance(selector.func.value, ast.Name) or selector.func.value.id != loop.target.id):
                            continue
                        path = self._module(fn, dynamic.args[0])
                        if path is None:
                            continue
                        classes = []
                        for name in selection.classes:
                            candidate = self.h.cells.get(self.b.units[path].module_id + '#' + name)
                            if candidate is None or not self._constructor_closed(candidate):
                                valid = False; break
                            classes.append(candidate)
                        if classes:
                            constructed[local] = tuple(sorted(set(classes)))
                    elif (isinstance(child, ast.Expr) and isinstance(child.value, ast.Call)
                            and isinstance(child.value.func, ast.Attribute) and isinstance(child.value.func.value, ast.Name)
                            and child.value.func.attr == 'append' and len(child.value.args) == 1
                            and not child.value.keywords and isinstance(child.value.args[0], ast.Name)):
                        appended.append((child.value.func.value.id, child.value.args[0].id))
                    else:
                        valid = False
                if not valid or len(appended) != 1:
                    continue
                field, instance = appended[0]
                defs = self.b.definitions.get(cls.identity + '#' + field, ())
                if (field not in declarations or declarations[field].lineno >= loop.lineno
                        or instance not in constructed or len(defs) != 1 or defs[0][0] != 'assign'
                        or (identity, '*') in self.h.blocked_fields or (identity, field) in self.h.field_writes
                        or not self._registry_safe(cls.syntax, field, loop)):
                    continue
                token = REGISTRY + stable_id('xml_registry', identity, field, selection.sha256)
                self.registries[token] = (self._family(constructed[instance]), selection)
                self.registry_fields[(identity, field)] = token

    def _constructor_closed(self, identity, seen=frozenset()):
        """未知外部父类可能改变metaclass/__new__，不能只按子类声明保留构造身份。"""
        if identity in seen or len(seen) >= 16 or (identity, '*') in self.h.blocked_fields:
            return False
        cls = self.h.classes[identity]
        base = self.h.bases.get(identity)
        if base is None:
            return True
        owner = self.b.functions[cls.owner]
        parent = self.h.class_of(base, owner)
        if parent:
            return self._constructor_closed(parent, seen | {identity})
        return base.kind == 'name' and base.name == 'object' and self.b.resolver.cell(owner.id, 'object').startswith('external#')

    @staticmethod
    def _registry_safe(node, field, permitted_loop):
        allowed = {id(child) for child in ast.walk(permitted_loop)}
        declarations = {id(child) for child in node.body if isinstance(child, ast.Assign)
                        and len(child.targets) == 1 and isinstance(child.targets[0], ast.Name)
                        and child.targets[0].id == field and isinstance(child.value, ast.List) and not child.value.elts}
        def registry_root(value):
            while isinstance(value, ast.Subscript):
                value = value.value
            return ((isinstance(value, ast.Name) and value.id == field)
                    or (isinstance(value, ast.Attribute) and value.attr == field))
        for child in ast.walk(node):
            if isinstance(child, (ast.Return, ast.Yield, ast.YieldFrom)) and child.value is not None:
                if any(registry_root(part) for part in ast.walk(child.value)):
                    return False
            if isinstance(child, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.Delete)):
                targets = child.targets if isinstance(child, (ast.Assign, ast.Delete)) else (child.target,)
                if id(child) not in declarations and any(registry_root(target) for target in targets):
                    return False
                value = getattr(child, 'value', None)
                if value is not None and any(registry_root(part) for part in ast.walk(value)):
                    return False  # 不追踪registry别名逃逸后再反向写入的效果。
            if isinstance(child, ast.Call):
                fn = child.func
                if ((isinstance(fn, ast.Name) and fn.id in ('setattr', 'delattr'))
                        or (isinstance(fn, ast.Attribute) and fn.attr in ('setattr', 'delattr'))):
                    if (len(child.args) < 2 or not isinstance(child.args[1], ast.Constant)
                            or type(child.args[1].value) is not str or child.args[1].value == field):
                        return False
                if isinstance(fn, ast.Attribute):
                    if isinstance(fn.value, ast.Attribute) and fn.value.attr == field:
                        return False
                    if isinstance(fn.value, ast.Name) and fn.value.id == field and id(child) not in allowed:
                        return False
                if any((isinstance(arg, ast.Attribute) and arg.attr == field) or
                       (isinstance(arg, ast.Name) and arg.id == field) for arg in child.args):
                    return False
        return True

    def _family(self, classes):
        ids = tuple(sorted(set(classes)))
        if not ids or len(ids) > 64 or any(identity not in self.h.classes for identity in ids):
            return None
        key = FAMILY + stable_id('python_class_set', *ids)
        self.families[key] = ids
        return key

    def _classes(self, role):
        from .python_http import INSTANCE_PREFIX
        if role and role.startswith(INSTANCE_PREFIX):
            identity = role[len(INSTANCE_PREFIX):]
            return (identity,) if identity in self.h.classes else ()
        return self.families.get(role, ())

    def _method(self, identity, name, seen=frozenset()):
        if identity in seen or len(seen) >= 16:
            return None
        cls = self.h.classes[identity]
        own = dict(cls.methods).get(name)
        if own:
            return own
        if any(getattr(node, 'name', None) == name for node in cls.syntax.body):
            return None
        for node in cls.syntax.body:
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Delete)):
                targets = node.targets if isinstance(node, (ast.Assign, ast.Delete)) else (node.target,)
                if any(isinstance(target, ast.Name) and target.id == name for target in targets):
                    return None
        base = self.h.bases.get(identity)
        parent = self.h.class_of(base, self.b.functions[cls.owner]) if base is not None else None
        return self._method(parent, name, seen | {identity}) if parent else None

    def targets(self, callee, caller):
        if callee.kind != 'field' or not callee.args:
            return ()
        classes = self._classes(self.h.role(callee.args[0], caller))
        name = self.h._field(callee)
        if not classes or name is None:
            return ()
        targets = []
        for identity in classes:
            if (identity, '*') in self.h.blocked_fields or (identity, name) in self.h.field_writes:
                return ()
            target = self._method(identity, name)
            if target is None:
                return ()
            targets.append(target)
        return tuple(sorted(set(targets)))

    def role(self, expression, function):
        if self.h.invalidated_container(expression, function):
            return None
        key = (function.id, expression.id)
        if key in self.active or len(self.active) >= 32 or (not self.binding and not self.converged):
            return None
        self.active.add(key)
        try:
            b = self.b
            if expression.kind == 'name':
                cell = b.resolver.cell(function.id, expression.name, b.scopes.get(expression.id, function.id))
                if cell in self.loop_roles:
                    return self.loop_roles[cell]
                if cell in self.parameter_classes:
                    return self._family(self.parameter_classes[cell])
            if expression.kind == 'field' and expression.args:
                name = self.h._field(expression)
                role = self.h.role(expression.args[0], function)
                classes = self._classes(role)
                if classes and name:
                    if any((identity, '*') in self.h.blocked_fields or (identity, name) in self.h.blocked_fields
                           for identity in classes):
                        return None
                    values = {self.registry_fields.get((identity, name)) or self.field_roles.get((identity, name))
                              for identity in classes}
                    if len(values) == 1 and None not in values:
                        return next(iter(values))
                if role == 'http.server.request' and name:
                    if not self.h.request_field_intact(expression.args[0], name, expression, function):
                        return None
                    classes = self.request_classes(expression.args[0], function)
                    if classes and all((identity, name) in self.derived_fields for identity in classes):
                        model = b.catalogue.resolve('python', 'http.server.request.parameters', roles={'source'})
                        if model is not None and self.registries:
                            return 'http.server.request.parameters'
            return None
        finally:
            self.active.remove(key)

    def request_classes(self, expression, function, seen=frozenset()):
        key = (function.id, expression.id)
        if key in seen or len(seen) >= 16:
            return ()
        seen = seen | {key}
        if expression.kind == 'field' and expression.args:
            name = self.h._field(expression)
            classes = self._classes(self.h.role(expression.args[0], function))
            rows = [self.h.field_writes.get((identity, name), ()) for identity in classes]
            if rows and all(len(row) == 1 for row in rows):
                result = set()
                for row in rows:
                    value, fid, _statement = row[0]
                    result.update(self.request_classes(value, self.b.functions[fid], seen))
                return tuple(sorted(result))
            return ()
        if expression.kind != 'name':
            return ()
        cell = self.b.resolver.cell(function.id, expression.name, self.b.scopes.get(expression.id, function.id))
        identity = self.h.receiver_classes.get(cell)
        if identity in self.h.handler_servers:
            return (identity,)
        return self.parameter_requests.get(cell, ())

    def _parse_fields(self):
        # 精确已登记HTTP类的解析赋值协议，不按params字符串或参数名字给予来源。
        for (identity, field), rows in self.h.field_writes.items():
            if identity not in self.h.handler_servers or len(rows) != 1:
                continue
            value, fid, statement = rows[0]
            fn = self.b.functions[fid]
            if (not fn.name.startswith('do_') or (identity, '*') in self.h.blocked_fields
                    or (identity, field) in self.h.blocked_fields or value.kind != 'call'
                    or len(value.args) != 2 or any(value.labels)
                    or self.b.qualify(value.args[0], fn) not in ('urllib.parse.parse_qs', 'urllib.parse.parse_qsl')):
                continue
            query = value.args[1]
            if query.kind != 'field' or self.h._field(query) != 'query' or not query.args:
                continue
            parsed = query.args[0]
            if parsed.kind == 'name':
                cell = self.b.resolver.cell(fid, parsed.name, self.b.scopes.get(parsed.id, fid))
                defs = self.b.definitions.get(cell, ())
                parsed = defs[0][1] if len(defs) == 1 and defs[0][0] == 'assign' else None
                if parsed is not None and not self._defined_before(parsed, fn, query):
                    parsed = None
            if (parsed is None or parsed.kind != 'call' or len(parsed.args) != 2 or any(parsed.labels)
                    or self.b.qualify(parsed.args[0], fn) not in ('urllib.parse.urlparse', 'urllib.parse.urlsplit')):
                continue
            source = parsed.args[1]
            if self.h.role(source, fn) != 'http.server.request.path':
                continue
            self.derived_fields[(identity, field)] = (source.origin, parsed.origin, value.origin, statement.origin)

    def _defined_before(self, value, function, read):
        before = read.origin.point('start_byte')
        if type(before) is not int:
            return False
        for statement in function.body:
            if statement.kind in ('return', 'throw'):
                return False
            if statement.kind == 'assign' and any(item.id == value.id for item in statement.expressions):
                end = statement.origin.point('end_byte')
                return type(end) is int and end <= before
        return False

    @staticmethod
    def _slots(function, call, receiver=None):
        args = ([receiver] if receiver is not None else []) + list(call.args[1:])
        labels = ([''] if receiver is not None else []) + list(call.labels or ('',) * (len(call.args) - 1))
        if len(args) != len(labels) or any(label in ('*', '**') for label in labels):
            return None
        positional, keywords = [], {}
        for value, label in zip(args, labels):
            if label:
                if label in keywords:
                    return None
                keywords[label] = value
            else:
                positional.append(value)
        mapped, index, used = [], 0, set()
        for p in function.parameters:
            if p.kind in ('vararg', 'kwarg', 'rest', 'pattern'):
                return None
            if p.kind != 'keyword_only' and index < len(positional):
                if p.name in keywords:
                    return None
                mapped.append(positional[index]); index += 1
            elif p.name in keywords and p.kind != 'positional_only':
                mapped.append(keywords[p.name]); used.add(p.name)
            else:
                mapped.append(None)
        return tuple(mapped) if index == len(positional) and set(keywords) == used else None

    def bind(self):
        from .python_http import INSTANCE_PREFIX, REQUEST
        self.binding = True
        original, derived = dict(self.b.parameter_roles), {}
        try:
            self._parse_fields()
            for _round in range(8):
                self.b.budget.poll()
                # 每轮重新计算真实已知入边，冲突/未知实参不被上一轮值掩盖。
                incoming = {}
                for fn in self.b.program.functions:
                    for statement in self.b.statements(fn.body):
                        if statement.kind != 'for_each' or len(statement.expressions) != 1 or len(statement.targets) != 1:
                            continue
                        target = statement.targets[0]
                        if target.kind != 'name':
                            continue
                        token = self.h.role(statement.expressions[0], fn)
                        cell = self.b.resolver.cell(fn.id, target.name, self.b.scopes.get(target.id, fn.id), for_write=True)
                        if token in self.registries and len(self.b.definitions.get(cell, ())) == 1:
                            self.loop_roles[cell] = self.registries[token][0]
                for caller, call in self.calls:
                    identity = self.h.class_of(call.args[0], caller)
                    receiver, targets = None, ()
                    if identity:
                        target = self._method(identity, '__init__')
                        targets = (target,) if target else ()
                    else:
                        targets = self.targets(call.args[0], caller)
                        receiver = call.args[0].args[0] if targets else None
                    for fid in targets:
                        callee = self.b.functions[fid]
                        if identity:
                            from dataclasses import replace
                            receiver = replace(call.args[0], id=stable_id('implicit_instance', call.id, identity),
                                               kind='rule_object', name=INSTANCE_PREFIX + identity, args=())
                        slots = self._slots(callee, call, receiver)
                        if slots is None:
                            continue
                        for index, (p, actual) in enumerate(zip(callee.parameters, slots)):
                            cell = self.b.resolver.cell(fid, p.name, for_write=True)
                            role = (INSTANCE_PREFIX + identity if identity and index == 0 else
                                    self.h.role(actual, caller) if actual is not None else None)
                            requests = self.request_classes(actual, caller) if actual is not None and role == REQUEST else ()
                            incoming.setdefault(cell, []).append((role, requests, caller, call))
                updated, classes, requests, proofs = {}, {}, {}, {}
                for cell, rows in incoming.items():
                    defs = self.b.definitions.get(cell, ())
                    if len(defs) != 1 or defs[0][0] != 'parameter' or len(rows) > 64:
                        continue
                    if {row[0] for row in rows} == {REQUEST} and all(row[1] for row in rows):
                        updated[cell] = (REQUEST, '所有纳入的有限配置调用实参均为明确HTTP请求类；真实调度/初始化仍为条件。')
                        requests[cell] = tuple(sorted({cid for row in rows for cid in row[1]}))
                    elif all(self._classes(row[0]) for row in rows):
                        ids = tuple(sorted({cid for row in rows for cid in self._classes(row[0])}))
                        classes[cell] = ids
                        updated[cell] = (self._family(ids), '明确配置及调用协议支持有限实例集合，未宣称唯一接收者。')
                    else:
                        continue
                    proofs[cell] = tuple((row[2].path, row[3].id, row[3].origin.file_sha256) for row in rows)
                protocol_unchanged = classes == self.parameter_classes and requests == self.parameter_requests
                self.parameter_classes, self.parameter_requests, self.parameter_proofs = classes, requests, proofs
                self.b.parameter_roles = {**original, **updated}
                fields = {}
                for key, rows in self.h.field_writes.items():
                    if key in self.h.blocked_fields or (key[0], '*') in self.h.blocked_fields:
                        continue
                    roles = {self.h.role(value, self.b.functions[fid]) for value, fid, _s in rows
                             if self.b.functions[fid].name == '__init__'}
                    if len(rows) == 1 and len(roles) == 1 and None not in roles:
                        value = next(iter(roles))
                        if value == REQUEST or self._classes(value):
                            fields[key] = value
                unchanged = updated == derived and fields == self.field_roles and protocol_unchanged
                self.field_roles = fields
                if unchanged:
                    self.converged = True
                    break
                derived = updated
            if not self.converged:
                self.b.parameter_roles = original
                self.parameter_classes.clear(); self.parameter_requests.clear(); self.parameter_proofs.clear()
                self.loop_roles.clear(); self.field_roles.clear()
        finally:
            self.binding = False

    def conditions(self, expression, function):
        if not self.converged:
            return []
        result = []
        for _token, (_family, config) in self.registries.items():
            result.append('有限配置选择来自' + config.logical_path + '，SHA256=' + config.sha256
                          + '；仅解释已核XML字节中的class选择，不证明实际加载/构造或可达。')
        for cell, rows in self.parameter_proofs.items():
            if not cell.startswith(function.id + '#'):
                continue
            for path, call, digest in rows:
                result.append('参数身份由实际静态调用点' + path + '#' + call + '，SHA256=' + digest + '支持；动态副作用仍须复核。')
        if self.role(expression, function) == 'http.server.request.parameters':
            for (_identity, _field), origins in self.derived_fields.items():
                result.extend('派生请求字段前提' + origin.path + ':' + str(origin.point('start_line'))
                              + '，SHA256=' + origin.file_sha256
                              + '；path→urlparse.query→parse_qs→明确字段写仅为静态协议，未声称赋值已执行。'
                              for origin in origins)
        return sorted(set(result))
