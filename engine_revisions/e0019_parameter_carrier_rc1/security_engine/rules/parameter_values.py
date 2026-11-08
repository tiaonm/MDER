"""已证 parse_qs 参数载体的受限值语义；不执行解析、目标协议或宿主容器操作。"""
from dataclasses import dataclass, replace

from security_engine.semantics.domain import Atom, HeapObject, Value
from security_engine.semantics.ir import stable_id
from security_engine.semantics.transfer import combine


MAP_TYPES = frozenset(('object', 'python.http_parameter_map'))


@dataclass(frozen=True)
class _Branch:
    value: Value
    parameter: bool = False
    query_list: bool = False
    roots: tuple[str, ...] = ()


def _coalesce(evaluator, branches):
    # 参数命中/默认缺失分开，分支内的有限索引选择按既有Value域合并；
    # 不让连续多次索引的常量组合形成指数级作者私有分支。
    buckets = {}
    for branch in branches:
        evaluator.budget.poll()
        key = (branch.parameter, branch.query_list, branch.roots)
        previous = buckets.get(key)
        buckets[key] = (branch.value if previous is None else previous.join(branch.value, evaluator.bounds))
    return [_Branch(value, parameter, query_list, roots)
            for (parameter, query_list, roots), value in buckets.items()]


def _proof(evaluator, expression):
    return stable_id('proof', evaluator.fn.id, evaluator.context, expression.id)


def _unknown(evaluator, reason, values=()):
    # 未证明协议不猜字符串/标量；既有点集升到TOP、来源和副作用仍保留，不清points伪造成功。
    return replace(evaluator.unknown_effect(reason, values), types=frozenset())


def _put_object(evaluator, address, obj):
    previous = dict(evaluator.state.heap).get(address)
    if previous is not None:
        # 循环/重复求值不能把已逃逸或被扰动的同地址对象重置成干净单例。
        obj = replace(previous.join(obj, evaluator.bounds), singleton=False)
    evaluator.state = evaluator.state.object(address, obj)


def _intact_map(evaluator, value):
    if (value.types != MAP_TYPES or value.functions or not value.points or '*' in value.points
            or len(value.points) > evaluator.bounds.points_to):
        return False
    heap = dict(evaluator.state.heap)
    for address in value.points:
        evaluator.budget.poll()
        obj = heap.get(address)
        if (not address.startswith('parameter_map.') or obj is None or not obj.plain or obj.escaped
                or obj.fields or obj.unknown_field is not None):
            return False
    return True


def _source_list(evaluator, expression, token):
    address = stable_id('parameter_values', evaluator.fn.id, evaluator.context, expression.id)
    text = Value(sources=frozenset((token,)), types=frozenset(('str',)))
    _put_object(evaluator, address, HeapObject(unknown_field=text, plain=True, singleton=True))
    return _Branch(Value(sources=frozenset((token,)), points=frozenset((address,)),
                         types=frozenset(('array',))), parameter=True, query_list=True)


def _lookup(evaluator, expression, receiver, key, default, default_root, mode):
    if not _intact_map(evaluator, receiver):
        values = (receiver,) + ((default,) if default is not None else ())
        return [_Branch(_unknown(evaluator, 'parameter_container_identity_or_escape_unknown', values),
                        roots=(default_root,) if default_root else ())]
    atoms = key.constants
    closed = (atoms is not None and bool(atoms) and len(atoms) <= evaluator.bounds.constants
              and not key.points and not key.functions)
    if not closed:
        values = (receiver,) + ((default,) if default is not None else ())
        return [_Branch(_unknown(evaluator, 'parameter_key_protocol_unknown', values),
                        roots=(default_root,) if default_root else ())]
    strings = all(atom.kind == 'str' and type(atom.value) is str and len(atom.value) <= 4096 for atom in atoms)
    scalar_absent = all(atom.kind in ('null', 'bool', 'int', 'float') for atom in atoms)
    if not strings and not scalar_absent:
        return [_Branch(_unknown(evaluator, 'parameter_key_protocol_unknown', (receiver,)))]
    result = [_source_list(evaluator, expression, expression.name)] if strings else []
    # parse_qs映射只承诺命中时list[str]且非空；任何具体键仍可能缺失。
    if mode == 'item':
        evaluator.may_raise('parameter_key_may_be_missing', certain=not result)
    else:
        result.append(_Branch(default if default is not None else Value.literal('null', None),
                              roots=(default_root,) if default_root else ()))
    return result


def _indices(value, bounds):
    if (not value.constants or len(value.constants) > bounds.constants or value.points or value.functions):
        return None, False
    result, invalid = [], False
    for atom in value.constants:
        if atom.kind == 'bool' and type(atom.value) is bool:
            result.append(int(atom.value))
        elif atom.kind == 'int' and type(atom.value) is int and atom.value.bit_length() <= 4096:
            result.append(atom.value)
        else:
            invalid = True
    # 有限混合集合的合法索引仍有正常分支；非法成员另列可能TypeError，不能全盘certain。
    return tuple(result), invalid


def _indexed(evaluator, branch, index):
    """返回正常值分支及异常原因；不在单一分支内提前设置全局certain异常。"""
    value = branch.value
    indices, invalid = _indices(index, evaluator.bounds)
    if indices == ():
        return [], {'parameter_index_type_error'}
    if indices is None:
        return [replace(branch, value=_unknown(evaluator, 'parameter_index_protocol_unknown', (value,)),
                        query_list=False)], {'parameter_index_protocol_unknown'}
    normal, reasons = _indexed_known(evaluator, branch, indices)
    return normal, reasons | ({'parameter_index_type_error'} if invalid else set())


def _indexed_known(evaluator, branch, indices):
    """只处理已提取的有限合法整数；混合类型异常由调用者合并，不覆盖正常分支。"""
    value = branch.value
    if branch.query_list:
        if not value.points or '*' in value.points or len(value.points) > evaluator.bounds.points_to:
            return [replace(branch, value=_unknown(evaluator, 'parameter_values_escape_or_shape_unknown', (value,)),
                            query_list=False)], {'parameter_values_escape_or_shape_unknown'}
        heap, texts = dict(evaluator.state.heap), []
        for address in sorted(value.points):
            evaluator.budget.poll()
            obj = heap.get(address)
            if (obj is None or not obj.plain or obj.escaped or obj.fields or obj.unknown_field is None
                    or obj.unknown_field.types != frozenset(('str',))
                    or obj.unknown_field.points or obj.unknown_field.functions):
                return [replace(branch, value=_unknown(evaluator, 'parameter_values_escape_or_shape_unknown', (value,)),
                                query_list=False)], {'parameter_values_escape_or_shape_unknown'}
            texts.append(obj.unknown_field)
        # 命中的parse_qs值列表至少一个成员；0/-1有效，其他索引有成功与越界两种可能。
        reasons = {'parameter_index_may_be_out_of_range'} if any(i not in (0, -1) for i in indices) else set()
        return [replace(branch, value=combine(texts, evaluator.bounds), query_list=False)], reasons
    if (value.types and value.types <= {'str', 'bytes'} and not value.points and not value.functions):
        if value.constants is None:
            # 只有已证内建字符串/字节分支才保留对应元素类型；未知长度不能保证任一索引存在。
            kind = 'int' if value.types == frozenset(('bytes',)) else 'str' if value.types == frozenset(('str',)) else None
            if kind is None:
                return [replace(branch, value=_unknown(evaluator, 'parameter_index_receiver_unknown', (value,)))], {
                    'parameter_index_receiver_unknown'}
            return [replace(branch, value=replace(value, constants=None, types=frozenset((kind,)), guarantees=frozenset()))], {
                'parameter_index_may_be_out_of_range'}
        if len(value.constants) > evaluator.bounds.constants:
            return [replace(branch, value=_unknown(evaluator, 'parameter_index_constant_budget', (value,)))], {
                'parameter_index_constant_budget'}
        output, failed = [], False
        for atom in value.constants:
            if atom.kind not in ('str', 'bytes') or type(atom.value) not in (str, bytes) or len(atom.value) > 4096:
                return [replace(branch, value=_unknown(evaluator, 'parameter_index_receiver_unknown', (value,)))], {
                    'parameter_index_receiver_unknown'}
            for number in indices:
                evaluator.budget.poll()
                if -len(atom.value) <= number < len(atom.value):
                    item = atom.value[number]
                    literal = Atom('int' if type(item) is int else 'str', item)
                    output.append(replace(branch, value=replace(value, constants=frozenset((literal,)),
                        types=frozenset((literal.kind,)), guarantees=frozenset())))
                else:
                    failed = True
        return output, {'parameter_index_out_of_range'} if failed else set()
    if value.types == frozenset(('array',)) and value.points and '*' not in value.points and not value.functions:
        if len(value.points) > evaluator.bounds.points_to:
            return [replace(branch, value=_unknown(evaluator, 'parameter_default_sequence_unknown', (value,)))], {
                'parameter_default_sequence_unknown'}
        heap, output, failed = dict(evaluator.state.heap), [], False
        for address in sorted(value.points):
            evaluator.budget.poll()
            obj = heap.get(address)
            if obj is None or not obj.plain or obj.escaped or obj.unknown_field is not None:
                return [replace(branch, value=_unknown(evaluator, 'parameter_default_sequence_unknown', (value,)))], {
                    'parameter_default_sequence_unknown'}
            names = sorted((name for name, _ in obj.fields if name.isdecimal()), key=int)
            if names != [str(i) for i in range(len(obj.fields))]:
                return [replace(branch, value=_unknown(evaluator, 'parameter_default_sequence_unknown', (value,)))], {
                    'parameter_default_sequence_unknown'}
            fields_by_name = dict(obj.fields)
            for number in indices:
                evaluator.budget.poll()
                if -len(names) <= number < len(names):
                    output.append(replace(branch, value=fields_by_name[str(number % len(names))]))
                else:
                    failed = True
        return output, {'parameter_index_out_of_range'} if failed else set()
    if value.types and value.types <= {'null', 'bool', 'int', 'float'} and not value.points and not value.functions:
        return [], {'parameter_receiver_not_subscriptable'}
    return [replace(branch, value=_unknown(evaluator, 'parameter_index_receiver_unknown', (value,)))], {
        'parameter_index_receiver_unknown'}


def _support(evaluator, roots, tokens):
    """默认list元素证据沿实际透明父边展开；不越未知调用或按标签搜全图。"""
    pending, seen, found = list(roots), set(), set()
    while pending and len(seen) < evaluator.bounds.witness_steps:
        evaluator.budget.poll()
        key = pending.pop()
        if key in seen or key not in evaluator.evidence:
            continue
        seen.add(key)
        step = evaluator.evidence[key]
        if step.sources & tokens:
            found.add(key)
        elif step.operation in ('array', 'name', 'assign', 'declare'):
            pending.extend(step.parents)
    return tuple(sorted(found)), bool(pending)


def evaluate_parameter(evaluator, expression, depth=0):
    """仅接收绑定器注入的两节点；普通dict/headers/任意source标签不授予本协议。"""
    if expression.kind not in ('rule_parameter_container', 'rule_parameter_access') or evaluator.fn.language != 'python':
        return None
    if not evaluator.normal:
        return None
    if expression.kind == 'rule_parameter_container':
        identity = expression.labels[1] if len(expression.labels) == 2 else None
        prefix = 'http_parse_qs_authority.'
        valid_identity = (type(identity) is str and identity.startswith(prefix)
                          and len(identity) == len(prefix) + 64
                          and all(character in '0123456789abcdef' for character in identity[len(prefix):]))
        if (expression.name or len(expression.labels) != 2 or expression.labels[0] != 'parse_qs'
                or not valid_identity or len(expression.args) != 1):
            return evaluator.record(expression, _unknown(evaluator, 'parameter_container_shape_unknown'), ())
        evaluator.eval(expression.args[0], depth + 1)
        if not evaluator.normal:
            return evaluator.record(expression, Value.unknown('parameter_container_guard_raised'), (expression.args[0].id,))
        # authority只由绑定器的已证request-class集合+field产生，不是来源标签。
        # 同authority在跨读取点/函数/上下文继承state时使用同一个保守class-field地址；
        # 不因为新表达式ID或新调用上下文就把旧escaped对象重新铸成干净单例。
        address = stable_id('parameter_map', identity)
        _put_object(evaluator, address, HeapObject(plain=True, singleton=True))
        return evaluator.record(expression, Value(points=frozenset((address,)), types=MAP_TYPES), (expression.args[0].id,))

    labels = expression.labels
    mode = labels[0] if labels else None
    default_present = len(labels) >= 2 and labels[1] == 'default_present'
    base = 3 if default_present else 2
    valid = (mode in ('get', 'item') and len(labels) >= 2
        and labels[1] in ('default_present', 'default_absent') and (mode == 'get' or not default_present)
        and len(expression.args) >= base and len(labels) == 2 + len(expression.args) - base
        and all(label == 'index' for label in labels[2:]) and bool(expression.name))
    if not valid:
        values, roots = [], []
        for argument in expression.args:
            values.append(evaluator.eval(argument, depth + 1)); roots.append(argument.id)
            if not evaluator.normal:
                break
        value = (_unknown(evaluator, 'parameter_access_shape_unknown', values) if evaluator.normal else
                 Value.unknown('parameter_access_arguments_raised'))
        return evaluator.record(expression, value, roots)

    roots, values = [], []
    # 顺序必须是receiver→key→default→lookup→index→read，不把后续索引提前求值。
    for argument in expression.args[:base]:
        values.append(evaluator.eval(argument, depth + 1)); roots.append(argument.id)
        if not evaluator.normal:
            return evaluator.record(expression, Value.unknown('parameter_access_arguments_raised'), roots)
    receiver, key = values[:2]
    default = values[2] if default_present else None
    default_root = _proof(evaluator, expression.args[2]) if default_present else None
    branches = _lookup(evaluator, expression, receiver, key, default, default_root, mode)
    for argument in expression.args[base:]:
        if not branches or not evaluator.normal:
            break
        index = evaluator.eval(argument, depth + 1); roots.append(argument.id)
        if not evaluator.normal:
            branches = []
            break
        outputs, reasons = [], set()
        for branch in branches:
            evaluator.budget.poll()
            normal, errors = _indexed(evaluator, branch, index)
            outputs.extend(normal); reasons.update(errors)
        for reason in sorted(reasons):
            evaluator.may_raise(reason, certain=not outputs)
        branches = _coalesce(evaluator, outputs)
    if not branches or not evaluator.normal:
        return evaluator.record(expression, Value.unknown('parameter_access_abrupt'), roots)
    result = combine([branch.value for branch in branches], evaluator.bounds)
    external = set()
    actual_parameters = [branch.value for branch in branches if branch.parameter and expression.name in branch.value.sources]
    if actual_parameters:
        # 独立proof ID保留原outer来源位置与token。默认来源不冒名落到这个参数source根。
        source = replace(expression, id=stable_id('parameter_source', expression.id), kind='rule_source', args=(), labels=())
        source_value = replace(combine(actual_parameters, evaluator.bounds), sources=frozenset((expression.name,)),
                               guarantees=frozenset())
        evaluator.record(source, source_value, (), evaluator.registry.revisions[:1])
        external.add(_proof(evaluator, source))
    default_tokens = result.sources - {expression.name, '*'}
    supported, truncated = _support(evaluator, (root for branch in branches for root in branch.roots), default_tokens)
    external.update(supported)
    if truncated:
        result = result.lose('parameter_default_evidence_truncated')
    return evaluator.record(expression, result, roots, external_parents=tuple(sorted(external)))
