"""已证参数字典只读操作与Python内建比较；不执行项目对象协议。"""
from dataclasses import replace
import math

from security_engine.semantics.domain import Atom, HeapObject, Value
from security_engine.semantics.ir import stable_id
from security_engine.semantics.transfer import binary
from .parameter_values import MAP_TYPES, _intact_map


VIEW_TYPES = frozenset(('object', 'python.parameter_keys_view'))
SCALARS = frozenset(('int', 'float', 'bool', 'null', 'str', 'bytes'))
NUMBERS = frozenset(('int', 'float', 'bool'))
OPS = frozenset(('Eq', 'NotEq', 'Lt', 'LtE', 'Gt', 'GtE', 'Is', 'IsNot', 'In', 'NotIn'))


def _bool(values, constants=None, reason=None):
    # 比较是控制依赖，不把参与比较的请求source伪装为布尔结果的数据来源。
    unknowns = frozenset(reason for value in values for reason in value.unknowns)
    if reason:
        unknowns |= {reason}
    return Value(constants=constants, types=frozenset(('bool',)), unknowns=unknowns)


def _scalar(value):
    return bool(value.types) and value.types <= SCALARS and not value.points and not value.functions


def _atoms(value, bounds):
    if not value.constants or len(value.constants) > bounds.constants:
        return None
    types = {'int': int, 'float': float, 'bool': bool, 'null': type(None), 'str': str, 'bytes': bytes}
    for atom in value.constants:
        if atom.kind not in types or type(atom.value) is not types[atom.kind]:
            return None
        if atom.kind in ('str', 'bytes') and len(atom.value) > 4096:
            return None
        if atom.kind == 'int' and atom.value.bit_length() > 4096:
            return None
        if atom.kind == 'float' and not math.isfinite(atom.value):
            return None
    return tuple(value.constants)


def _set_of_strings(evaluator, value):
    # 父transfer的内建set使用plain=False；只认本引擎allocation地址及全部内建str元素，
    # 不把任意不可见set、用户hash/eq或被扰动的集合当作纯比较。
    if (value.types != frozenset(('set',)) or value.functions or not value.points or '*' in value.points
            or len(value.points) > evaluator.bounds.points_to):
        return False
    heap = dict(evaluator.state.heap)
    for address in value.points:
        evaluator.budget.poll()
        obj = heap.get(address)
        if (not address.startswith('allocation.') or obj is None or obj.plain or obj.escaped
                or obj.unknown_field is not None or len(obj.fields) > evaluator.bounds.fields):
            return False
        names = sorted((name for name, _ in obj.fields if name.isdecimal()), key=int)
        if names != [str(index) for index in range(len(obj.fields))]:
            return False
        for _name, member in obj.fields:
            atoms = _atoms(member, evaluator.bounds)
            if (member.types != frozenset(('str',)) or member.points or member.functions
                    or atoms is None or any(atom.kind != 'str' for atom in atoms)):
                return False
    return True


def _keys_intact(evaluator, value):
    if (value.types != VIEW_TYPES or value.functions or not value.points or '*' in value.points
            or len(value.points) > evaluator.bounds.points_to):
        return False
    heap, markers, maps = dict(evaluator.state.heap), [], set()
    for address in value.points:
        if address.startswith('parameter_keys.'):
            markers.append(address)
        elif address.startswith('parameter_map.'):
            maps.add(address)
        else:
            return False
    if not markers or not maps:
        return False
    reached = set()
    for address in markers:
        evaluator.budget.poll()
        obj = heap.get(address)
        if (obj is None or not obj.plain or obj.escaped or obj.unknown_field is not None
                or len(obj.fields) != 1 or obj.fields[0][0] != '$map'):
            return False
        source = obj.fields[0][1]
        if not _intact_map(evaluator, source) or not source.points <= maps:
            return False
        reached.update(source.points)
    return reached == maps


def _fallback(evaluator, op, left, right):
    # 不支持的真实值仍沿旧运算/副作用，不重放任何已求值表达式，不给自定义对象免疫。
    value = binary(op, left, right, 'python', evaluator.bounds)
    if value.unknowns:
        value = evaluator.unknown_effect('operator_effect_unknown', (value,))
    return value


def _comparison(evaluator, op, left, right):
    values = (left, right)
    if op in ('Is', 'IsNot'):
        # Python身份运算不可重载；不根据int/str常量或分配site猜宿主intern身份。
        a, b = _atoms(left, evaluator.bounds), _atoms(right, evaluator.bounds)
        constants = None
        if a and b and all(atom.kind in ('null', 'bool') for atom in (*a, *b)):
            constants = frozenset(Atom('bool', (x.value is y.value) != (op == 'IsNot')) for x in a for y in b)
        return _bool(values, constants)
    if op in ('In', 'NotIn') and _intact_map(evaluator, right) and _scalar(left):
        # parse_qs只含内建字符串键，内建不可变键的查找不调用项目__contains__/hash。
        # 具体字符串是否存在仍未知；有限非字符串标量则确定缺失。
        atoms = _atoms(left, evaluator.bounds)
        absent = atoms is not None and all(atom.kind != 'str' for atom in atoms)
        constants = frozenset((Atom('bool', op == 'NotIn'),)) if absent else None
        return _bool(values, constants)
    if op in ('Eq', 'NotEq') and ((_keys_intact(evaluator, left) and _set_of_strings(evaluator, right))
                                  or (_keys_intact(evaluator, right) and _set_of_strings(evaluator, left))):
        # 这里只承诺两边均为内建键集合；未知请求键不能据期待集合推成真。
        return _bool(values)
    if not _scalar(left) or not _scalar(right):
        return _fallback(evaluator, op, left, right)
    if op not in OPS:
        return _fallback(evaluator, op, left, right)
    valid, invalid = False, False
    for a in left.types:
        for b in right.types:
            evaluator.budget.poll()
            allowed = (op in ('Eq', 'NotEq') or
                       op in ('Lt', 'LtE', 'Gt', 'GtE') and (a in NUMBERS and b in NUMBERS or a == b and a in ('str', 'bytes')) or
                       op in ('In', 'NotIn') and (a == b == 'str' or b == 'bytes' and a in ('bytes', 'int', 'bool')))
            valid |= allowed
            invalid |= not allowed
    if invalid:
        evaluator.may_raise('python_comparison_type_error', certain=not valid)
    if not valid or not evaluator.normal:
        return Value.unknown('python_comparison_type_error')
    a, b = _atoms(left, evaluator.bounds), _atoms(right, evaluator.bounds)
    results, errors = set(), set()
    if a is not None and b is not None:
        for x in a:
            for y in b:
                evaluator.budget.poll()
                av, bv = x.value, y.value
                try:
                    result = (av == bv if op == 'Eq' else av != bv if op == 'NotEq' else
                              av < bv if op == 'Lt' else av <= bv if op == 'LtE' else
                              av > bv if op == 'Gt' else av >= bv if op == 'GtE' else
                              av in bv if op == 'In' else av not in bv)
                    results.add(Atom('bool', result))
                except TypeError:
                    errors.add('python_comparison_type_error')
                except ValueError:
                    errors.add('python_comparison_value_error')
        for reason in sorted(errors):
            evaluator.may_raise(reason, certain=not results)
        if not evaluator.normal:
            return Value.unknown('python_comparison_abrupt')
        constants = frozenset(results) if len(results) <= evaluator.bounds.constants else None
        return _bool(values, constants)
    if op in ('In', 'NotIn') and 'bytes' in right.types and left.types & NUMBERS:
        evaluator.may_raise('python_comparison_value_error')  # 未知字节整数可能超出0..255。
    return _bool(values)


def _chain(evaluator, expression, left, index, depth, parents):
    evaluator.budget.poll(depth=depth)
    argument = expression.args[index + 1]
    right = evaluator.eval(argument, depth + 1)
    parents.append(argument.id)
    if not evaluator.normal:
        return Value.unknown('comparison_arguments_raised')
    value = _comparison(evaluator, expression.labels[index], left, right)
    if not evaluator.normal or index + 1 == len(expression.labels):
        return value
    if value.points or value.functions or not value.types or not value.types <= SCALARS:
        # 不支持的富比较可返回任意对象；链式比较还会调用它的truth协议。
        # 不能因旧binary合并了一个int类型就忽略其TOP points/自定义__bool__。
        evaluator.unknown_effect('truthiness_effect_unknown', (value,))
    if not evaluator.normal:
        return Value.unknown('comparison_truth_raised')
    choice = value.truth('python')
    if choice is False:
        return value
    if choice is True:
        return _chain(evaluator, expression, right, index + 1, depth + 1, parents)
    # 未知比较有false短路与true续算两条路；后续确定异常只结束true路，不复活该路。
    before = evaluator.state
    branch = type(evaluator)(evaluator.fn, evaluator.resolver, evaluator.registry, evaluator.budget,
                             before, evaluator.scope, evaluator.context, evaluator.invoke, evaluator.evidence)
    tail = _chain(branch, expression, right, index + 1, depth + 1, parents)
    evaluator.exceptional = evaluator.exceptional.join(branch.exceptional, evaluator.bounds)
    evaluator.state = before.join(branch.state, evaluator.bounds) if branch.normal else before
    # Python链式比较的false分支返回比较结果本身；只有已证bool才可缩成False。
    # 自定义富比较的未知对象必须原样保留，不能借后续纯比较把它改成精确布尔。
    short = (_bool((value,), frozenset((Atom('bool', False),)))
             if value.types == frozenset(('bool',)) and not value.points and not value.functions else value)
    return short.join(tail, evaluator.bounds) if branch.normal else short


def evaluate_parameter_ops(evaluator, expression, depth=0):
    """消费绑定器私有节点；输入表达式按源顺序一次求值，输出不扩大公开协议。"""
    kind = expression.kind
    if kind not in ('rule_parameter_contains', 'rule_parameter_keys', 'rule_python_compare') or evaluator.fn.language != 'python':
        return None
    if not evaluator.normal:
        return None
    valid = (kind == 'rule_parameter_contains' and len(expression.args) == 2 and expression.labels in (('In',), ('NotIn',)) or
             kind == 'rule_parameter_keys' and len(expression.args) == 1 and not expression.labels or
             kind == 'rule_python_compare' and len(expression.args) >= 2 and len(expression.labels) == len(expression.args) - 1
             and all(op in OPS for op in expression.labels))
    if not valid:
        values, parents = [], []
        for argument in expression.args:
            values.append(evaluator.eval(argument, depth + 1)); parents.append(argument.id)
            if not evaluator.normal:
                break
        value = evaluator.unknown_effect('parameter_operation_shape_unknown', values) if evaluator.normal else Value.unknown('parameter_operation_arguments_raised')
        return evaluator.record(expression, value, parents)
    first = evaluator.eval(expression.args[0], depth + 1)
    parents = [expression.args[0].id]
    if not evaluator.normal:
        return evaluator.record(expression, Value.unknown('parameter_operation_arguments_raised'), parents)
    if kind in ('rule_parameter_contains', 'rule_python_compare'):
        return evaluator.record(expression, _chain(evaluator, expression, first, 0, depth + 1, parents), parents)
    if not _intact_map(evaluator, first):
        return evaluator.record(expression, evaluator.unknown_effect('parameter_keys_receiver_unknown', (first,)), parents)
    address = stable_id('parameter_keys', evaluator.fn.id, evaluator.context, expression.id)
    points = first.points | {address}
    if len(points) > evaluator.bounds.points_to:
        return evaluator.record(expression, evaluator.unknown_effect('parameter_keys_population_unknown', (first,)), parents)
    obj = HeapObject(fields=(('$map', first),), plain=True)
    old = dict(evaluator.state.heap).get(address)
    if old is not None:
        obj = replace(old.join(obj, evaluator.bounds), singleton=False)
    evaluator.state = evaluator.state.object(address, obj)
    # 父havoc只追直接points，故view也保守携带backing-map地址；opaque(view)必须撤销两者。
    value = Value(points=frozenset(points), types=VIEW_TYPES)
    return evaluator.record(expression, value, parents)
