"""必要stdlib普通值协议的静态证明；不执行库、不增加正式模型或按项目命名。"""
from dataclasses import dataclass

from security_engine.semantics.ir import stable_id


@dataclass(frozen=True)
class LibraryPlan:
    kind: str
    arguments: tuple
    labels: tuple
    name: str = ''
    atom: object = None
    conditions: tuple = ()


class LibraryBindings:
    def __init__(self, bindings, slots):
        self.b, self.h, self.slots = bindings, bindings.python_http, slots
        self.integrity, self.cli_facts = {}, None
        from .xml_scalar_fields import XmlScalarFields
        self.xml_fields = XmlScalarFields(bindings, slots)

    def _root(self, expression):
        while expression.kind == 'field' and expression.args:
            expression = expression.args[0]
        return expression

    def _imported_root(self, expression, fn, package):
        root, owner, seen = expression, fn, set()
        # alias=http.cookies之类解析后仍是field；必须再次剥字段并追别名，
        # 直到真实import单元，不能因别名解析结果不是name就漏掉模块逃逸。
        for _ in range(16):
            key = (owner.id, root.id)
            if key in seen:
                return False
            seen.add(key)
            plain = self._root(root)
            resolved, next_owner = self._alias(plain, owner)
            if resolved is plain:
                root, owner = plain, next_owner
                break
            root, owner = resolved, next_owner
        if root.kind != 'name':
            return False
        cell = self.b.resolver.cell(owner.id, root.name, self.b.scopes.get(root.id, owner.id))
        spec = self.b.imports.get(cell)
        return spec is not None and (spec.module or '').split('.')[0] == package

    def intact_library(self, target):
        """源码内同包、模块成员写/动态setattr或模块传出，均不沿stdlib标签猜协议。"""
        if target in self.integrity:
            return self.integrity[target]
        first = target.split('.')[0]
        if any(path == first + '.py' or path.startswith(first + '/') for path in self.b.units):
            self.integrity[target] = False
            return False
        good = True
        for fn in self.b.program.functions:
            if fn.language != 'python':
                continue
            for statement in self.b.statements(fn.body):
                self.b.budget.poll()
                for assigned in statement.targets:
                    if assigned.kind == 'field':
                        role = self.b.qualify(self._root(assigned), fn) or ''
                        # http.server.request等是内部实例角色，不是stdlib模块；普通
                        # 请求字段写不能被误当http模块monkeypatch。
                        if (role == first or role.startswith(first + '.')) and self._imported_root(assigned, fn, first):
                            good = False
                for value in self.h._expressions(statement):
                    if value.kind != 'call' or not value.args:
                        continue
                    for argument in value.args[1:]:
                        role = self.b.qualify(argument, fn) or ''
                        # 受同一写入门保护的os.name是内建str值，不携模块身份；
                        # 将该值传给open/print不等于把os模块或可变函数对象传出。
                        if ((role == first or role.startswith(first + '.')) and role != 'os.name'
                                and self._imported_root(argument, fn, first)):
                            good = False
        self.integrity[target] = good
        return good

    def _alias(self, expression, fn, seen=frozenset()):
        if expression.kind != 'name' or len(seen) >= 16:
            return expression, fn
        cell = self.b.resolver.cell(fn.id, expression.name, self.b.scopes.get(expression.id, fn.id))
        rows = self.b.definitions.get(cell, ())
        if (cell in seen or len(rows) != 1 or rows[0][0] not in ('assign', 'declare')
                or rows[0][1] is None):
            return expression, fn
        return self._alias(rows[0][1], self.b.functions[rows[0][2]], seen | {cell})

    def cookie_role(self, expression, fn, seen=frozenset()):
        """仅精确SimpleCookie构造/唯一普通__init__字段与它的item/value链。"""
        if expression is None or len(seen) >= 16:
            return None
        key = (fn.id, expression.id)
        if key in seen:
            return None
        seen = seen | {key}
        resolved, owner = self._alias(expression, fn)
        if resolved is not expression:
            return self.cookie_role(resolved, owner, seen)
        if expression.kind == 'call' and len(expression.args) == 1:
            target = self.b.qualify(expression.args[0], fn)
            if target == 'http.cookies.SimpleCookie' and self.intact_library(target):
                return target
        if expression.kind != 'field' or not expression.args:
            return None
        field = self.h._field(expression)
        if not expression.name and len(expression.args) == 2:
            if self.cookie_role(expression.args[0], fn, seen) == 'http.cookies.SimpleCookie':
                return 'http.cookies.Morsel'
        if field == 'value' and self.cookie_role(expression.args[0], fn, seen) == 'http.cookies.Morsel':
            return 'str'
        classes = self.h.dispatch.request_classes(expression.args[0], fn) if self.h.dispatch else ()
        if not classes or not field or not self.h.request_field_intact(expression.args[0], field, expression, fn):
            return None
        for identity in classes:
            rows = self.h.field_writes.get((identity, field), ())
            if len(rows) != 1:
                return None
            value, fid, _statement = rows[0]
            owner = self.b.functions[fid]
            if (owner.name != '__init__' or value.kind != 'call' or len(value.args) != 1
                    or self.b.qualify(value.args[0], owner) != 'http.cookies.SimpleCookie'
                    or not self.intact_library('http.cookies.SimpleCookie')):
                return None
        return 'http.cookies.SimpleCookie'

    def _parser(self, expression, fn):
        value, owner = self._alias(expression, fn)
        if (owner.id != fn.id or value.kind != 'call' or not value.args
                or self.b.qualify(value.args[0], owner) != 'argparse.ArgumentParser'
                or not self.intact_library('argparse.ArgumentParser')):
            return None
        labels = value.labels or ('',) * (len(value.args) - 1)
        if (len(labels) != len(value.args) - 1
                or any(label not in ('prog', 'description', 'epilog', 'add_help', 'allow_abbrev') for label in labels)
                or any(arg.kind != 'literal' or not arg.atom or arg.atom[0] not in ('str', 'bool')
                       for arg in value.args[1:])):
            return None
        return value.id

    @staticmethod
    def _argument(call, label):
        labels = call.labels or ('',) * (len(call.args) - 1)
        if len(labels) != len(call.args) - 1 or labels.count(label) != 1:
            return None
        return call.args[1 + labels.index(label)]

    def _default_builtin(self, expression, fn):
        if expression is None:
            return True
        if expression.kind == 'literal':
            return bool(expression.atom and expression.atom[0] in ('int', 'str'))
        # argparse仅对字符串default应用type；未知任意对象default不自动变成int。
        if (expression.kind == 'call' and len(expression.args) in (2, 3)
                and self.b.qualify(expression.args[0], fn) == 'os.getenv'
                and self.intact_library('os.getenv') and not any(expression.labels)):
            # getenv无fallback可返回None，argparse不会把这个None自动转换为int。
            return len(expression.args) == 3 and self._default_builtin(expression.args[2], fn)
        return False

    def _choices_builtin(self, expression, fn):
        # 自定义choices可能执行__contains__/迭代协议；只承认有限内建整数值。
        if expression is None:
            return True
        if expression.kind in ('array', 'set'):
            values = expression.args
        elif (expression.kind == 'call' and 2 <= len(expression.args) <= 4
                and expression.args[0].kind == 'name' and expression.args[0].name == 'range'
                and self.b.resolver.cell(fn.id, 'range').startswith('external#') and not any(expression.labels)):
            values = expression.args[1:]
        else:
            return False
        return bool(values) and len(values) <= 128 and all(value.kind == 'literal' and value.atom
            and value.atom[0] == 'int' and type(value.atom[1]) is int and value.atom[1].bit_length() <= 128
            for value in values)

    def _namespace_type(self, expression, fn):
        if expression.kind != 'field' or not expression.name or not expression.args:
            return None
        namespace, owner = self._alias(expression.args[0], fn)
        if (namespace.kind != 'call' or len(namespace.args) != 1
                or namespace.args[0].kind != 'field' or namespace.args[0].name != 'parse_args'):
            return None
        parser = namespace.args[0].args[0]
        identity = self._parser(parser, owner)
        if identity is None:
            return None
        direct_calls = {statement.expressions[0].id for statement in owner.body
                        if statement.kind == 'eval' and len(statement.expressions) == 1}
        direct_parse = any(statement.kind in ('assign', 'declare') and len(statement.expressions) == 1
                           and statement.expressions[0].id == namespace.id for statement in owner.body)
        if not direct_parse:
            return None
        use = expression.origin.point('start_byte')
        for statement in self.b.statements(owner.body):
            before = statement.origin.point('end_byte')
            if type(use) is not int or type(before) is not int:
                return None
            if before > use:
                continue
            for target in statement.targets:
                if target.kind == 'field' and target.args:
                    root, _ = self._alias(self._root(target), owner)
                    if root.id == namespace.id:
                        return None  # Namespace普通字段先行覆写不能继承parse_args旧类型。
            for call in self.h._expressions(statement):
                if call.kind == 'call' and any(self._alias(arg, owner)[0].id == namespace.id for arg in call.args[1:]):
                    return None  # Namespace传给未知协议后不再由原parser标签担保字段类型。
        rows, escaped = [], False
        for statement in self.b.statements(owner.body):
            for call in self.h._expressions(statement):
                self.b.budget.poll()
                if call.kind != 'call' or not call.args:
                    continue
                callee = call.args[0]
                if callee.kind == 'field' and callee.args and self._parser(callee.args[0], owner) == identity:
                    if callee.name not in ('add_argument', 'parse_args'):
                        escaped = True
                    if callee.name == 'add_argument':
                        rows.append(call)
                if any(self._parser(arg, owner) == identity for arg in call.args[1:] if arg.kind == 'name'):
                    escaped = True
        selected = []
        for row in rows:
            positional = [arg for arg, label in zip(row.args[1:], row.labels or ('',) * (len(row.args) - 1)) if not label]
            if not positional or any(p.kind != 'literal' or not p.atom or p.atom[0] != 'str' for p in positional):
                return None
            names = [p.atom[1] for p in positional]
            explicit = self._argument(row, 'dest')
            dest = explicit.atom[1] if explicit is not None and explicit.kind == 'literal' and explicit.atom and explicit.atom[0] == 'str' else None
            if explicit is not None and dest is None:
                return None
            long = next((name for name in names if name.startswith('--')), None)
            dest = dest or (long[2:].replace('-', '_') if long else None)
            if dest != expression.name:
                continue
            before, after = row.origin.point('end_byte'), namespace.origin.point('start_byte')
            if row.id not in direct_calls or type(before) is not int or type(after) is not int or before > after:
                return None  # 条件注册或parse_args之后的注册不能反向证明已有Namespace。
            converter = self._argument(row, 'type')
            default, required = self._argument(row, 'default'), self._argument(row, 'required')
            required_true = (required is not None and required.kind == 'literal' and required.atom == ('bool', True))
            if (converter is None or converter.kind != 'name' or converter.name != 'int'
                    or not self.b.resolver.cell(owner.id, 'int').startswith('external#')
                    or self._argument(row, 'action') is not None or self._argument(row, 'nargs') is not None
                    or self._argument(row, 'const') is not None
                    or (default is None and not required_true)
                    or not self._default_builtin(default, owner)
                    or not self._choices_builtin(self._argument(row, 'choices'), owner)):
                return None
            selected.append(row)
        if escaped or len(selected) != 1:
            return None
        return 'int'

    def _cli(self):
        if self.cli_facts is not None:
            return self.cli_facts
        facts, ambiguous = {}, set()
        for fn in self.b.program.functions:
            if fn.language != 'python':
                continue
            for statement in self.b.statements(fn.body):
                self.b.budget.poll()
                if len(statement.targets) != 1:
                    continue
                target = statement.targets[0]
                if target.kind != 'field' or not target.name or not target.args:
                    continue
                owner = target.args[0]
                handler = None
                if owner.kind == 'field' and owner.name == 'RequestHandlerClass' and owner.args:
                    server, server_fn = self._alias(owner.args[0], fn)
                    if server.kind == 'call' and len(server.args) >= 3 and server_fn.id == fn.id:
                        server_cls = self.h.class_of(server.args[0], fn)
                        external = self.b.qualify(server.args[0], fn)
                        valid_server = (self.h.family(server_cls) == 'server' if server_cls in self.h.classes
                            else external in ('http.server.HTTPServer', 'http.server.ThreadingHTTPServer'))
                        if valid_server:
                            handler = self.h.class_of(server.args[2], fn)
                elif owner.kind == 'name':
                    handler = self.h.class_of(owner, fn)
                if handler not in self.h.classes:
                    continue
                key = (handler, target.name)
                typ = (self._namespace_type(statement.expressions[0], fn)
                       if statement.kind == 'assign' and len(statement.expressions) == 1 else None)
                if typ is None or key in facts:
                    ambiguous.add(key)
                else:
                    facts[key] = typ
        self.cli_facts = {key: value for key, value in facts.items() if key not in ambiguous}
        return self.cli_facts

    def plan(self, expression, fn):
        if fn.language != 'python':
            return None
        if expression.kind == 'field' and expression.args:
            role = self.cookie_role(expression, fn)
            if role == 'http.cookies.SimpleCookie' and expression.name:
                return self.slots.create_plan(expression, fn, mode='object', role=role)
            if not expression.name and len(expression.args) == 2 and role == 'http.cookies.Morsel':
                return LibraryPlan('rule_library_value', expression.args, ('library-v1', 'cookie_item'))
            if expression.name == 'value' and role == 'str':
                return LibraryPlan('rule_library_value', expression.args, ('library-v1', 'morsel_value'))
            classes = self.h.dispatch.request_classes(expression.args[0], fn) if self.h.dispatch else ()
            if classes and expression.name:
                kinds = {self._cli().get((identity, expression.name)) for identity in classes}
                if len(kinds) == 1 and None not in kinds:
                    return self.slots.create_plan(expression, fn, mode='scalar', role=next(iter(kinds)))
            if self.b.qualify(expression, fn) == 'os.name' and self.intact_library('os.name'):
                return LibraryPlan('rule_library_value', expression.args, ('library-v1', 'os_name'))
            metadata = self.xml_fields.plan(expression, fn)
            if metadata is not None:
                return metadata
        if expression.kind != 'call' or not expression.args or any(expression.labels):
            return None
        target = self.b.qualify(expression.args[0], fn)
        if target == 're.sub' and len(expression.args) == 4 and self.intact_library(target):
            return LibraryPlan('rule_library_value', (self._root(expression.args[0]), *expression.args[1:]),
                               ('library-v1', 're_sub'))
        if target == 'http.cookies.SimpleCookie' and len(expression.args) == 1 and self.intact_library(target):
            return LibraryPlan('rule_library_value', (self._root(expression.args[0]),), ('library-v1', 'cookie_new'))
        callee = expression.args[0]
        if (callee.kind == 'field' and callee.name == 'load' and len(expression.args) == 2
                and self.cookie_role(callee.args[0], fn) == 'http.cookies.SimpleCookie'):
            return LibraryPlan('rule_library_value', (callee.args[0], expression.args[1]), ('library-v1', 'cookie_load'))
        return None
