"""已证明stdlib协议的受限值效果：只计算抽象值，不调用正则/CLI/HTTP实现。"""
from dataclasses import replace

from security_engine.semantics.domain import Atom, HeapObject, Value
from security_engine.semantics.ir import stable_id
from security_engine.semantics.transfer import combine
from .library_capabilities import QUOTE_OPTIONS, quote_option


def _str(value):
    return value.types == frozenset(('str',)) and not value.points and not value.functions


def _cookie(evaluator, value, role):
    if (value.types != frozenset(('object', role)) or value.functions or not value.points
            or '*' in value.points or len(value.points) > evaluator.bounds.points_to):
        return False
    heap = dict(evaluator.state.heap)
    if role.endswith('Morsel') and not any(address.startswith('cookie_morsel.') for address in value.points):
        return False
    for address in value.points:
        evaluator.budget.poll()
        if not address.startswith(('plain_slot_object.', 'cookie_object.', 'cookie_morsel.')):
            return False
        obj = heap.get(address)
        if obj is None or not obj.plain or obj.escaped or obj.unknown_field is not None or obj.fields:
            return False
    return True


def _object(evaluator, expression, role, parent_addresses=()):
    # 同站点继承的脏对象不重置；Morsel地址同时关联原jar，不能换id洗净。
    address = stable_id('cookie_object' if role.endswith('SimpleCookie') else 'cookie_morsel',
                        expression.id, *sorted(parent_addresses))
    previous = dict(evaluator.state.heap).get(address)
    if previous is not None and (not previous.plain or previous.escaped or previous.unknown_field is not None or previous.fields):
        return evaluator.unknown_effect('cookie_runtime_identity_or_escape_unknown')
    if previous is None:
        evaluator.state = evaluator.state.object(address, HeapObject(plain=True, singleton=False))
    points = frozenset((address, *parent_addresses))
    if len(points) > evaluator.bounds.points_to:
        return evaluator.unknown_effect('cookie_alias_points_widened')
    return Value(points=points, types=frozenset(('object', role)))


def evaluate_library(evaluator, expression, depth=0):
    """只消费绑定器证明的私有节点；未知实参仍走原副作用路径，不宽松转字符串。"""
    if (expression.kind != 'rule_library_value' or evaluator.fn.language != 'python'
            or not evaluator.normal):
        return None
    labels = expression.labels
    mode = labels[1] if len(labels) >= 2 and labels[0] == 'library-v1' else None
    counts = {'os_name': 1, 'cookie_new': 1, 'cookie_item': 2, 'morsel_value': 1,
              'cookie_load': 2, 're_sub': 4}
    values, roots = [], []
    for argument in expression.args:
        values.append(evaluator.eval(argument, depth + 1)); roots.append(argument.id)
        if not evaluator.normal:
            return evaluator.record(expression, Value.unknown('library_argument_raised'), roots)
    quoted = (mode == 'quote_plus' and 2 <= len(values) <= 5 and len(labels) == len(values) + 1
              and len(set(labels[2:])) == len(labels) - 2 and 'string' in labels[2:]
              and all(name in QUOTE_OPTIONS for name in labels[2:]))
    if not quoted and (mode not in counts or len(labels) != 2 or len(values) != counts[mode]):
        return evaluator.record(expression, evaluator.unknown_effect('library_protocol_shape_unknown', values), roots)
    if quoted:
        # 依据已读CPython3.12.3 urllib/parse.py (SHA708c070638fb372ef0c7a8ec7dc38702a2d93a1b1c6598a31682ba05d7269be5)。
        # 不调用quote/encode/codec lookup；真实参数先各求一次，正常str结果和编码异常独立保留。
        actual = dict(zip(labels[2:], zip(expression.args[1:], values[1:])))
        good = all(_str(value) and (name == 'string' or quote_option(name, argument))
                   for name, (argument, value) in actual.items())
        if not good:
            value = evaluator.unknown_effect('quote_plus_protocol_unknown', values[1:])
        else:
            evaluator.may_raise('quote_plus_encoding_or_lookup_may_raise')
            carried = combine(values[1:], evaluator.bounds)
            value = replace(carried, constants=None, types=frozenset(('str',)), guarantees=frozenset())
    elif mode == 'os_name':
        # 不读取宿主os.name；本引擎ABI支持的CPython平台两种结果都保留。
        value = Value(constants=frozenset((Atom('str', 'posix'), Atom('str', 'nt'))), types=frozenset(('str',)))
    elif mode == 'cookie_new':
        evaluator.may_raise('stdlib_cookie_normal_construction_assumed')
        value = _object(evaluator, expression, 'http.cookies.SimpleCookie')
    elif mode == 'cookie_item':
        jar, key = values
        if not _cookie(evaluator, jar, 'http.cookies.SimpleCookie') or not _str(key):
            value = evaluator.unknown_effect('cookie_item_receiver_or_key_unknown', values)
        else:
            # 内容存在与否不是类型证明：普通成功item才返回Morsel，缺键异常独立保留。
            evaluator.may_raise('cookie_key_may_be_missing')
            value = _object(evaluator, expression, 'http.cookies.Morsel', jar.points)
            value = replace(value, sources=jar.sources | {'*'},
                            unknowns=value.unknowns | {'cookie_content_provenance_unresolved'})
    elif mode == 'morsel_value':
        if not _cookie(evaluator, values[0], 'http.cookies.Morsel'):
            value = evaluator.unknown_effect('cookie_morsel_identity_or_escape_unknown', values)
        else:
            # 本轮只闭合成功值的内建类型；不把cookie内容未建模说成无来源或安全。
            value = Value(sources=values[0].sources | {'*'}, types=frozenset(('str',)),
                          unknowns=values[0].unknowns | {'cookie_content_provenance_unresolved'})
    elif mode == 'cookie_load':
        if not _cookie(evaluator, values[0], 'http.cookies.SimpleCookie') or not _str(values[1]):
            value = evaluator.unknown_effect('cookie_load_protocol_unknown', values)
        else:
            # 精确SimpleCookie加载字符串只改本jar内容，不改变其成功item为Morsel的协议；
            # 解析失败仍可发生，不执行load、也不声明任一key必存在。
            evaluator.may_raise('cookie_load_may_raise')
            value = Value.literal('null', None)
    else:
        _guard, pattern, replacement, text = values
        constant_strings = lambda item: (item.constants is not None and bool(item.constants)
            and len(item.constants) <= evaluator.bounds.constants
            and all(atom.kind == 'str' and type(atom.value) is str and len(atom.value) <= 4096
                    for atom in item.constants))
        if (not all(_str(item) for item in (pattern, replacement, text))
                or not constant_strings(pattern) or not constant_strings(replacement)):
            # callable replacement、自定义pattern/bytes、未知receiver继续不透明，不能借名跳过。
            value = evaluator.unknown_effect('regex_sub_protocol_unknown', values[1:])
        else:
            evaluator.may_raise('regex_sub_may_raise')
            combined = combine((pattern, replacement, text), evaluator.bounds)
            value = replace(combined, constants=None, types=frozenset(('str',)), guarantees=frozenset())
    return evaluator.record(expression, value, roots)
