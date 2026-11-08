"""批准标准库的受限值/容器模型：只计算依赖，不运行URL、进程或目标函数。"""
from dataclasses import replace
from security_engine.semantics.domain import Value, HeapObject
from security_engine.semantics.ir import stable_id
from security_engine.semantics.transfer import combine
from .arguments import flow_arguments


JOIN_TARGETS = frozenset(('builtin.str.literal.join', 'builtin.str.join'))
URL_PARTS = frozenset(('urllib.parse.urlparse', 'urllib.parse.urlsplit'))
QUERY_MAPS = frozenset(('urllib.parse.parse_qs', 'urllib.parse.parse_qsl'))


def apply_flow(request, descriptor, target, budget, evidence):
    """返回(value,state,实际证据根)，或None表示不是本模块负责的精确模型。"""
    expected = ('e-i3.python-url-parts' if target in URL_PARTS else
                'e-i3.python-query-values' if target in QUERY_MAPS else
                'e-i3.python-string-join' if target in JOIN_TARGETS else None)
    if expected is None or descriptor['id'] != expected:
        return None
    indices = flow_arguments(request, descriptor)
    if indices is None:
        return Value.unknown('stdlib_model_argument_shape_unknown'), request.state, ()
    values = [request.arguments[i] for i in indices]
    parents = tuple(request.argument_steps[i] for i in indices if i < len(request.argument_steps))
    bounds, state = budget.bounds, request.state
    if target in JOIN_TARGETS:
        if len(values) != 2 or values[0].types != frozenset(('str',)):
            return Value.unknown('string_join_receiver_unknown'), state, ()
        sequence = values[1]
        if ('str' in sequence.types and sequence.types <= {'str', 'undefined', 'unbound'}
                and not sequence.points and not sequence.functions):
            # Python字符串本身也是字符序列；不因此推断一般对象可迭代或调用其转换方法。
            result = combine(values, bounds)
            if sequence.types != frozenset(('str',)):
                result = result.lose('string_join_initialization_success_required')
            return replace(result, constants=None, types=frozenset(('str',)), points=frozenset(),
                           functions=frozenset(), guarantees=frozenset()), state, parents
        heap, elements = dict(state.heap), []
        if not sequence.points or '*' in sequence.points:
            return Value.unknown('string_join_iterable_unknown'), state, ()
        for address in sorted(sequence.points):
            budget.poll()
            obj = heap.get(address)
            if obj is None or not obj.plain or obj.escaped:
                return Value.unknown('string_join_iterable_unknown'), state, ()
            if any(not name.isdecimal() for name, _ in obj.fields):
                return Value.unknown('string_join_iterable_unknown'), state, ()
            elements.extend(value for _, value in obj.fields)
            if obj.unknown_field is not None:
                elements.append(obj.unknown_field)
            if len(elements) > bounds.fields:
                return Value.unknown('string_join_population_unknown'), state, ()
        if any('str' not in v.types or not v.types <= {'str', 'undefined', 'unbound'} or v.points or v.functions for v in elements):
            return Value.unknown('string_join_element_type_unknown'), state, ()
        result = combine([values[0], *elements], bounds)
        if any(v.types != frozenset(('str',)) for v in elements):
            result = result.lose('string_join_initialization_success_required')
        # 字面序列自身的Value只携地址；实际元素求值的证据父边仍在array/name/assign链。
        # 只为本次真实元素的token找原图根，不穿未知调用或据变量名制造来源。
        supported = set(parents[:1])
        pending = list(parents[1:])
        visited = set()
        while pending and len(visited) < bounds.witness_steps:
            key = pending.pop()
            if key in visited or key not in evidence:
                continue
            budget.poll()
            visited.add(key)
            step = evidence[key]
            if result.sources & step.sources:
                supported.add(key)
            elif step.operation in ('name', 'assign', 'declare', 'array'):
                pending.extend(step.parents)
        if pending:
            return Value.unknown('string_join_evidence_truncated'), state, ()
        return replace(result, constants=None, types=frozenset(('str',)), points=frozenset(),
                       functions=frozenset(), guarantees=frozenset()), state, tuple(sorted(supported))

    if len(values) != 1:
        return Value.unknown('stdlib_model_argument_shape_unknown'), state, ()
    incoming = values[0]
    reason = ('url_parse_runtime_success_required' if target in URL_PARTS else
              'query_parse_runtime_success_required')
    text = replace(incoming, constants=None, points=frozenset(), functions=frozenset(),
                   types=frozenset(('str',)), guarantees=frozenset(), path_depth=0,
                   unknowns=incoming.unknowns | {reason})
    address = stable_id('stdlib_allocation', request.caller, request.context, request.site)
    if target in URL_PARTS:
        # 只说明成功解析时各标量部件可依赖原URL，不求真实URL/主机，不声称约束或净化。
        fields = ('scheme', 'netloc', 'path', 'query', 'fragment')
        if target.endswith('urlparse'):
            fields = (*fields, 'params')
        obj = HeapObject(fields=tuple(sorted((name, text) for name in fields)), singleton=True, plain=True)
        state = state.object(address, obj)
    else:
        element_address = address + ':values'
        if target.endswith('parse_qs'):
            # 未知键指向有界抽象的字符串列表；缺键/空列表仍可能，不能从模型保证索引存在。
            state = state.object(element_address, HeapObject(unknown_field=text, plain=True))
            sequence = replace(text, points=frozenset((element_address,)), types=frozenset(('array',)))
            obj = HeapObject(unknown_field=sequence, plain=True)
        else:
            state = state.object(element_address, HeapObject(fields=(('0', text), ('1', text)), plain=True))
            pair = replace(text, points=frozenset((element_address,)), types=frozenset(('array',)))
            obj = HeapObject(unknown_field=pair, plain=True)
        state = state.object(address, obj)
    state = replace(state, unknowns=state.unknowns | {reason})
    return replace(text, points=frozenset((address,)), types=frozenset(('object',))), state, parents
