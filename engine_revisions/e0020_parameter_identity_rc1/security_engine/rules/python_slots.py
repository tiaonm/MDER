"""普通Python字段的私有静态计划；只消费已证类/HTTP关系，不按字段拼写猜值。"""
from dataclasses import dataclass
import math

from security_engine.semantics.ir import stable_id
from .python_http import HANDLER_BASES, SERVER_BASES, INSTANCE_PREFIX, REQUEST


DB_OBJECTS = frozenset(('sqlite3.connection', 'sqlite3.cursor', 'dbapi.connection', 'dbapi.cursor'))


def scalar_types(role):
    """私有标量型采用有界规范并集；nullable事实不能在字段读取时偷偷删None。"""
    if type(role) is not str or len(role) > 64:
        return None
    kinds = role.split('|')
    allowed = {'str', 'int', 'float', 'bool', 'null'}
    return (frozenset(kinds) if 1 <= len(kinds) <= 3 and set(kinds) <= allowed
            and kinds == sorted(set(kinds)) else None)


@dataclass(frozen=True)
class SlotPlan:
    """arguments保留真实receiver和静态纯literal，不重放__init__/项目调用。"""
    arguments: tuple
    labels: tuple
    conditions: tuple
    kind: str = 'rule_plain_slot'
    name: str = ''
    atom: object = None


def _literal(expression):
    if expression.kind != 'literal' or not expression.atom or len(expression.atom) != 2:
        return False
    kind, value = expression.atom
    return ((kind == 'str' and type(value) is str and len(value) <= 4096)
            or (kind == 'int' and type(value) is int and value.bit_length() <= 4096)
            or (kind == 'float' and type(value) is float and math.isfinite(value))
            or (kind == 'bool' and type(value) is bool) or (kind == 'null' and value is None))


class SlotBindings:
    """有限普通类字段/HTTP服务器链接；未知继承、descriptor和先行写均不授计划。"""
    def __init__(self, bindings):
        self.b = bindings

    def _lineage(self, identity, field):
        h, result, seen = self.b.python_http, [], set()
        while identity is not None and len(seen) < 16:
            self.b.budget.poll()
            if identity in seen or identity not in h.classes:
                return None
            seen.add(identity)
            cls = h.classes[identity]
            if (not cls.plain_instance or (identity, '*') in h.blocked_fields
                    or (identity, field) in h.blocked_fields):
                return None
            result.append(identity)
            base = h.bases.get(identity)
            if base is None:
                return tuple(result)
            owner = self.b.functions[cls.owner]
            parent = h.class_of(base, owner)
            if parent is None:
                target = self.b.qualify(base, owner)
                # 只给现有已证HTTP普通继承协议留口；未知第三方基类可改变descriptor。
                return tuple(result) if target in HANDLER_BASES | SERVER_BASES and h.family(identity) else None
            identity = parent
        return None

    def _classes(self, receiver, function):
        h = self.b.python_http
        role = h.role(receiver, function)
        if role == REQUEST:
            classes = h.dispatch.request_classes(receiver, function) if h.dispatch is not None else ()
            if not classes and receiver.kind == 'name':
                cell = self.b.resolver.cell(function.id, receiver.name, self.b.scopes.get(receiver.id, function.id))
                identity = h.receiver_classes.get(cell)
                classes = (identity,) if identity in h.handler_servers else ()
            return tuple(sorted(set(classes))), REQUEST
        if h.dispatch is not None:
            classes = h.dispatch._classes(role)
            if classes:
                return tuple(sorted(set(classes))), role
        identity = h.instance_class(receiver, function)
        return ((identity,), INSTANCE_PREFIX + identity) if identity in h.classes else ((), None)

    def _definition(self, lineage, field):
        """实例单一普通初始化写优先；否则沿已知继承找直接literal类字段。"""
        h = self.b.python_http
        rows = [row for identity in lineage for row in h.field_writes.get((identity, field), ())]
        if rows:
            if len(rows) != 1:
                return None
            value, owner, statement = rows[0]
            fn = self.b.functions[owner]
            if fn.name != '__init__' or statement not in fn.body:
                return None
            # 已完成__init__正常前提不包含return/raise之后的不可达赋值。
            if any(part.kind in ('return', 'throw') for part in fn.body[:fn.body.index(statement)]):
                return None
            if _literal(value):
                return 'literal', value
            role = self.b.qualify(value, fn)
            if role in DB_OBJECTS and value.kind == 'call':
                model = self.b.catalogue.resolve('python', self.b.qualify(value.args[0], fn) or '',
                                                 roles={'constructor'}) if value.args else None
                if model is not None and model.get('returns_class') == role:
                    return 'object', role
            return None
        for identity in lineage:
            cls = h.classes[identity]
            assigned = [statement for statement in cls.body.body
                        if any(target.kind == 'name' and target.name == field for target in statement.targets)]
            if not assigned:
                continue
            if (len(assigned) != 1 or assigned[0].kind not in ('assign', 'declare')
                    or len(assigned[0].targets) != 1 or len(assigned[0].expressions) != 1
                    or not _literal(assigned[0].expressions[0])):
                return None
            return 'literal', assigned[0].expressions[0]
        return None

    def create_plan(self, expression, function, *, mode, role, atom=None):
        """供另一已闭合私有事实生产者请求字段；本方法不猜CLI/XML/Cookie来源。

        调用者必须先证明唯一精确外部字段装配。这里仍独立核receiver全类族、
        普通继承、无descriptor和先行写；只接受有限内建标量及精确stdlib Cookie，
        不支持任意对象role通配或项目可执行代码。
        """
        h = getattr(self.b, 'python_http', None)
        supported = ((mode == 'scalar' and scalar_types(role) is not None)
                     or (mode == 'object' and role == 'http.cookies.SimpleCookie'))
        if (not supported or atom is not None
                or h is None or function.language != 'python' or expression.kind != 'field'
                or not expression.name or len(expression.args) != 1):
            return None
        field, receiver = h._field(expression), expression.args[0]
        if not field or field.startswith('__'):
            return None
        classes, receiver_role = self._classes(receiver, function)
        if not classes or len(classes) > 16 or not h.request_field_intact(receiver, field, expression, function):
            return None
        for identity in classes:
            lineage = self._lineage(identity, field)
            if lineage is None:
                return None
            for owner in lineage:
                # 精确外部赋值不应被借用来把一个已声明方法/未知descriptor当标量。
                cls = h.classes[owner]
                if any(getattr(node, 'name', None) == field for node in cls.syntax.body):
                    return None
        authority = stable_id('python_slot_authority', mode, role, field, *classes)
        conditions = tuple(sorted(set(h.conditions(expression, function)) | {
            '字段类型由另一已闭合的精确私有装配事实提供；初始化、异常与动态改写仍须复核。'}))
        return SlotPlan((receiver,), ('slot-v1', mode, role, authority, field, receiver_role or '', *classes), conditions)

    def plan(self, expression, function):
        b, h = self.b, getattr(self.b, 'python_http', None)
        if (h is None or function.language != 'python' or expression.kind != 'field'
                or not expression.name or len(expression.args) != 1):
            return None
        field = h._field(expression)
        if not field or field.startswith('__'):
            return None
        # 只有真正的dot单receiver读取属于普通属性；即使[]键是字面字符串，
        # 也可能调用__getitem__或确定TypeError，不得借普通字段协议绕过。
        receiver = expression.args[0]
        classes, receiver_role = self._classes(receiver, function)
        if not classes or len(classes) > 16 or not h.request_field_intact(receiver, field, expression, function):
            return None
        lineages = [self._lineage(identity, field) for identity in classes]
        if any(lineage is None for lineage in lineages):
            return None
        result_role, literals = None, ()
        actual_role = h.role(expression, function)
        if receiver_role == REQUEST and field == 'server':
            if actual_role and (actual_role.startswith(INSTANCE_PREFIX) or actual_role == 'http.server.instance'):
                result_role = actual_role
        elif actual_role == REQUEST + '.parameters':
            # 仅作为原参数carrier的真实字段guard；绝不在这里生产source或map authority。
            from .parameter_bindings import ParameterBindings
            if ParameterBindings(b).container(expression, function):
                result_role = 'python.http_parameter_storage'
        if result_role is None:
            definitions = [self._definition(lineage, field) for lineage in lineages]
            if any(item is None for item in definitions):
                return None
            if all(kind == 'object' for kind, _value in definitions):
                roles = {value for _kind, value in definitions}
                if len(roles) != 1:
                    return None
                result_role = next(iter(roles))
            elif all(kind == 'literal' for kind, _value in definitions):
                literals = tuple(value for _kind, value in definitions)
            else:
                return None
        mode = 'object' if result_role else 'literal'
        role = result_role or 'scalar'
        authority = stable_id('python_slot_authority', mode, role, field, *classes)
        conditions = tuple(sorted(set(h.conditions(expression, function)) | {
            '普通字段仅在明确普通类、正常初始化/静态赋值及无动态改写的正常读取分支适用；未执行项目。'}))
        return SlotPlan((receiver, *literals), ('slot-v1', mode, role, authority, field, receiver_role or '', *classes), conditions)
