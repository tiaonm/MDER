"""已批准XML登记构造形参到普通字段的标量型证明，不读取路径或执行ElementTree。"""
import ast
from dataclasses import dataclass, replace
import re
from .constructor_metadata import ConstructorMetadata


_CHILD = re.compile(r'[A-Za-z_][A-Za-z_0-9.-]{0,127}\Z')


@dataclass(frozen=True)
class XmlScalarProof:
    role: str
    classes: tuple
    conditions: tuple


class XmlScalarFields:
    """只消费当前FiniteDispatch已经发布的registry与准确Selection，绝不另选XML。"""
    def __init__(self, bindings, slots):
        self.b, self.h, self.slots = bindings, bindings.python_http, slots
        self._facts = None
        self.constructors = ConstructorMetadata(bindings, slots)

    def _xml_intact(self):
        b = self.b
        if any(path == 'xml.py' or path.startswith('xml/') for path in b.units):
            return False
        api = getattr(b, 'api_mutations', None)
        if api is not None and any(api.modified(target) for target in (
                'xml.etree.ElementTree.parse', 'xml.etree.ElementTree.Element',
                'xml.etree.ElementTree.Element.findtext', 'xml.etree.ElementTree.Element.findall')):
            return False
        # 已批准parse路径仍不授权把stdlib模块传给未知callee后继续假定原方法。
        for fn in b.program.functions:
            if fn.language != 'python':
                continue
            for statement in b.statements(fn.body):
                for value in self.h._expressions(statement):
                    b.budget.poll()
                    if value.kind == 'call':
                        for arg in value.args[1:]:
                            role = b.qualify(arg, fn) or ''
                            if role == 'xml' or role.startswith('xml.etree.ElementTree'):
                                return False
        return True

    @staticmethod
    def _constant(node):
        if isinstance(node, ast.Constant):
            if type(node.value) is str and len(node.value) <= 4096:
                return frozenset(('str',))
            if node.value is None:
                return frozenset(('null',))
        return None

    def _argument_type(self, node, loop_name):
        constant = self._constant(node)
        if constant is not None:
            return constant
        if (not isinstance(node, ast.Call) or node.keywords or len(node.args) not in (1, 2)
                or not isinstance(node.func, ast.Attribute) or node.func.attr != 'findtext'
                or not isinstance(node.func.value, ast.Name) or node.func.value.id != loop_name
                or not isinstance(node.args[0], ast.Constant) or type(node.args[0].value) is not str
                or _CHILD.fullmatch(node.args[0].value) is None):
            return None
        # Selection只保类引用，不保metadata正文。无default时None必须作为可能值留下，
        # 即便开发资料某次确有该字段，也不能将这条通用保证收窄成str。
        if len(node.args) == 1:
            return frozenset(('null', 'str'))
        return frozenset(('str',)) if self._constant(node.args[1]) == frozenset(('str',)) else None

    def _factory(self, owner, field, token, family, selection):
        """复核唯一append对应的已批准factory；loop row不能被重绑、传出或伪造成元素。"""
        dispatch = self.h.dispatch
        expected_classes = tuple(sorted(dispatch._classes(family)))
        matches = []
        for loop in owner.syntax.body:
            self.b.budget.poll()
            if (not isinstance(loop, ast.For) or not isinstance(loop.target, ast.Name)
                    or len(loop.body) != 2 or dispatch._selection(owner.body, loop) != selection):
                continue
            assignment, appended = loop.body
            if (not isinstance(assignment, ast.Assign) or len(assignment.targets) != 1
                    or not isinstance(assignment.targets[0], ast.Name) or assignment.targets[0].id == loop.target.id
                    or not isinstance(assignment.value, ast.Call)
                    or not isinstance(assignment.value.func, ast.Call)):
                continue
            factory, dynamic = assignment.value, assignment.value.func
            if (not isinstance(dynamic.func, ast.Name) or dynamic.func.id != 'getattr' or dynamic.keywords
                    or len(dynamic.args) != 2 or not self.b.resolver.cell(owner.body.id, 'getattr').startswith('external#')):
                continue
            selector = dynamic.args[1]
            if (not isinstance(selector, ast.Call) or selector.keywords or len(selector.args) != 1
                    or not isinstance(selector.args[0], ast.Constant) or selector.args[0].value != 'class'
                    or not isinstance(selector.func, ast.Attribute) or selector.func.attr != 'findtext'
                    or not isinstance(selector.func.value, ast.Name) or selector.func.value.id != loop.target.id):
                continue
            call = appended.value if isinstance(appended, ast.Expr) else None
            if (not isinstance(call, ast.Call) or call.keywords or len(call.args) != 1
                    or not isinstance(call.func, ast.Attribute) or call.func.attr != 'append'
                    or not isinstance(call.func.value, ast.Name) or call.func.value.id != field
                    or not isinstance(call.args[0], ast.Name) or call.args[0].id != assignment.targets[0].id):
                continue
            path = dispatch._module(owner.body, dynamic.args[0])
            if path not in self.b.units:
                continue
            classes = tuple(sorted(self.h.cells.get(self.b.units[path].module_id + '#' + name, '')
                                   for name in selection.classes))
            if classes != expected_classes or not classes or any(not identity for identity in classes):
                continue
            matches.append((factory, loop.target.id, classes, path))
        return matches[0] if len(matches) == 1 else None

    def _collect(self):
        if self._facts is not None:
            return self._facts
        self._facts = {}
        dispatch = self.h.dispatch
        if dispatch is None or not dispatch.converged or not self._xml_intact():
            return self._facts
        rows, duplicated = {}, set()
        for (owner_id, field), token in dispatch.registry_fields.items():
            self.b.budget.poll()
            registered = dispatch.registries.get(token)
            owner = self.h.classes.get(owner_id)
            if registered is None or owner is None:
                continue
            family, selection = registered
            if selection not in self.b.xml_selections:
                continue
            factory = self._factory(owner, field, token, family, selection)
            if factory is None:
                continue
            call, loop_name, classes, path = factory
            for identity in classes:
                if identity in rows:
                    duplicated.add(identity)
                    continue
                result = self.constructors.analyze(identity, call, loop_name, self._argument_type)
                if result is None:
                    duplicated.add(identity)
                    continue
                condition = ('XML普通字段参数仅来自已批准配置' + selection.logical_path + '，SHA256=' + selection.sha256
                    + '；已发布registry=' + token + '，factory来源=' + owner.path + '，SHA256='
                    + self.b.units[owner.path].source.sha256 + '；类模块=' + path
                    + '，SHA256=' + self.b.units[path].source.sha256 + '；仅按普通继承和真实透明super/pack顺序证明最终内建标量形状；构造/格式化/编码异常和运行可达仍未证明。')
                rows[identity] = (result, condition)
        # 另一显式构造不是本registry的已证实例，不能让开放方法入口继承原参数假设。
        for fn in self.b.program.functions:
            for statement in self.b.statements(fn.body):
                for call in self.h._expressions(statement):
                    self.b.budget.poll()
                    if call.kind == 'call' and call.args:
                        identity = self.h.class_of(call.args[0], fn)
                        if identity in rows:
                            duplicated.add(identity)
        self._facts = {identity: row for identity, row in rows.items() if identity not in duplicated}
        return self._facts

    def proof(self, expression, function):
        if expression.kind != 'field' or not expression.name or len(expression.args) != 1:
            return None
        classes, _role = self.slots._classes(expression.args[0], function)
        field = self.h._field(expression)
        if not classes or not field:
            return None
        facts, kinds, conditions = self._collect(), set(), set()
        for identity in classes:
            fact = facts.get(identity)
            lineage = self.slots._lineage(identity, field)
            if fact is None or lineage is None:
                return None
            result, condition = fact
            final = dict(result.fields).get(field)
            if final is None:
                return None
            # 字段按真实constructor执行顺序得到last有效值；后续其它方法写入则
            # 不再由初始化事实担保，不能拿基类的旧单一赋值覆盖子类新值。
            writes = [row for owner in lineage for row in self.h.field_writes.get((owner, field), ())]
            if any(self.b.functions[owner].name != '__init__' for _value, owner, _statement in writes):
                return None
            kinds.update(final); conditions.add(condition)
        role = '|'.join(sorted(kinds))
        return XmlScalarProof(role, tuple(classes), tuple(sorted(conditions)))

    def plan(self, expression, function):
        proof = self.proof(expression, function)
        if proof is None:
            return None
        plan = self.slots.create_plan(expression, function, mode='scalar', role=proof.role)
        return replace(plan, conditions=tuple(sorted(set(plan.conditions) | set(proof.conditions)))) if plan else None
