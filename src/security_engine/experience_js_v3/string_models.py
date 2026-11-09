"""D157有限String.match纯模型：只解释封闭模式形状，不调用正则引擎或执行目标。

输入是固定解析器留下的regex descriptor及旧JS Value。支持普通非嵌套捕获、
有限原子与无flags模式；来源只在成功匹配分支传播。动态/复杂模式保unknown。
固定字面量可用字符串边界推导，不能把任意模式交给Python re或Node执行。
"""
from dataclasses import dataclass

from ..experience_js.values import Value, UNKNOWN, UNDEFINED, points, unknown


MODEL_ID = 'string-match-capture/0.3.0-rc1'
MAX_PATTERN = 256
MAX_GROUPS = 4
_META = frozenset('.^$*+?{}[]\\|()')
_LINE_BREAKS = '\n\r\u2028\u2029'


@dataclass(frozen=True)
class ModelResult:
    """reasons是真未知；conditions只限成功分支，不应被上层误作summary partial。"""
    value: Value
    reasons: tuple = ()
    conditions: tuple = ()


class _Unsupported(ValueError):
    pass


def _safe(text):
    return type(text) is str and not any(0xD800 <= ord(char) <= 0xDFFF for char in text)


def _atom(text, offset):
    """返回受限原子(kind,payload)、下一位置；不计算正则匹配或运行回溯。"""
    char = text[offset]
    if char == '\\':
        if offset + 1 >= len(text):
            raise _Unsupported('trailing_escape')
        escaped = text[offset + 1]
        if escaped in 'dws':
            return ('class', '\\' + escaped), offset + 2
        if escaped in 'nrt':
            return ('literal', {'n': '\n', 'r': '\r', 't': '\t'}[escaped]), offset + 2
        if escaped in _META or escaped == '/':
            return ('literal', escaped), offset + 2
        # 本模型只允许无flags模式；legacy IdentityEscape中的ASCII非word标点
        # 等价相应字面符号（如\!、\"），不是backref/Unicode/u语义，也不执行regex。
        if 0x21 <= ord(escaped) <= 0x7e and not escaped.isalnum() and escaped != '_':
            return ('literal', escaped), offset + 2
        # backref、unicode property、hex和word identity escape仍没有闭合模型。
        raise _Unsupported('unsupported_escape')
    if char == '.':
        return ('dot', ''), offset + 1
    if char == '[':
        cursor = offset + 1
        if cursor < len(text) and text[cursor] == '^':
            cursor += 1
        body_start = cursor
        while cursor < len(text) and text[cursor] != ']':
            if text[cursor] == '\\':
                if cursor + 1 >= len(text) or text[cursor + 1] not in 'dwsnrt\\]-':
                    raise _Unsupported('unsupported_class_escape')
                cursor += 2
            elif text[cursor] == '[':
                raise _Unsupported('nested_character_class')
            else:
                cursor += 1
        if cursor >= len(text) or cursor == body_start:
            raise _Unsupported('empty_or_unclosed_class')
        return ('class', text[offset:cursor + 1]), cursor + 1
    if char in _META:
        raise _Unsupported('unsupported_operator')
    return ('literal', char), offset + 1


def _compile(pattern):
    anchored_start = pattern.startswith('^')
    anchored_end = pattern.endswith('$') and not pattern.endswith('\\$')
    body = pattern[1:] if anchored_start else pattern
    body = body[:-1] if anchored_end else body
    atoms, groups = [], []
    active, cursor = 0, 0
    while cursor < len(body):
        char = body[cursor]
        if char == '(':
            if active or body[cursor + 1:cursor + 2] == '?' or len(groups) >= MAX_GROUPS:
                raise _Unsupported('nested_or_special_capture')
            groups.append([])
            active = len(groups)
            cursor += 1
            continue
        if char == ')':
            if not active:
                raise _Unsupported('unbalanced_capture')
            active = 0
            cursor += 1
            continue
        atom, cursor = _atom(body, cursor)
        minimum, maximum = 1, 1
        if cursor < len(body) and body[cursor] in '*+?':
            quantifier = body[cursor]
            minimum, maximum = (0, None) if quantifier == '*' else (1, None) if quantifier == '+' else (0, 1)
            cursor += 1
            if cursor < len(body) and body[cursor] in '*+?{':
                raise _Unsupported('lazy_or_nested_quantifier')
        token = (*atom, minimum, maximum, active)
        atoms.append(token)
        if active:
            groups[active - 1].append(token)
    if active:
        raise _Unsupported('unbalanced_capture')
    return {'pattern': pattern, 'flags': '', 'start': anchored_start, 'end': anchored_end,
            'atoms': tuple(atoms), 'groups': tuple(tuple(group) for group in groups),
            'minimum_characters': sum(atom[2] for atom in atoms)}


def literal_regex(node, point=None):
    """仅regex.pattern/flags提供静态身份；JSON中RegExp替换对象不能变成普通常量。"""
    descriptor = node.get('regex') if type(node) is dict and node.get('type') == 'Literal' else None
    if type(descriptor) is not dict or set(descriptor) != {'pattern', 'flags'}:
        return ModelResult(UNKNOWN, ('js_match_regex_descriptor_unknown',))
    pattern, flags = descriptor.get('pattern'), descriptor.get('flags')
    if not _safe(pattern) or not _safe(flags) or len(pattern) > MAX_PATTERN:
        return ModelResult(UNKNOWN, ('js_match_regex_pattern_budget_or_shape',))
    if flags:
        # g返回形状不同；其余flags尚未闭合，不能忽略后冒用无flags捕获语义。
        return ModelResult(UNKNOWN, ('js_match_regex_flags_unknown',))
    try:
        compiled = _compile(pattern)
    except _Unsupported as error:
        return ModelResult(UNKNOWN, ('js_match_regex_' + str(error),))
    return ModelResult(Value('regexp_static', compiled, trace=(point,) if point else ()))


def _literal(atoms):
    if all(kind == 'literal' and lo == hi == 1 for kind, _text, lo, hi, _group in atoms):
        return ''.join(text for _kind, text, _lo, _hi, _group in atoms)
    return None


def _constant_match(text, compiled):
    """只推导固定字面或单dot捕获的前后缀；非本子集返回None表示尚未知。"""
    atoms, groups = compiled['atoms'], compiled['groups']
    # JS的$在末尾换行前也有语义，此处不草率把Python字符串endswith当完整JS规则。
    if any(char in text for char in _LINE_BREAKS):
        return None
    fixed = _literal(atoms)
    if fixed is not None:
        start = (0 if compiled['start'] else len(text) - len(fixed) if compiled['end'] and text.endswith(fixed)
                 else -1 if compiled['end'] else text.find(fixed))
        matched = start >= 0 and text.startswith(fixed, start) and (not compiled['end'] or start + len(fixed) == len(text))
        if not matched:
            return ()
        return (fixed, *(_literal(group) for group in groups))
    if not text and compiled['minimum_characters'] > 0:
        return ()
    if len(groups) != 1 or len(groups[0]) != 1 or groups[0][0][0] != 'dot':
        return None
    captured = groups[0][0]
    if captured[3] is not None or captured[2] not in (0, 1):
        return None
    group_index = next(index for index, atom in enumerate(atoms) if atom[4] == 1)
    prefix, suffix = _literal(atoms[:group_index]), _literal(atoms[group_index + 1:])
    if prefix is None or suffix is None:
        return None
    start = 0 if compiled['start'] else text.find(prefix)
    if start < 0 or not text.startswith(prefix, start):
        return ()
    low = start + len(prefix)
    high = len(text) - len(suffix) if compiled['end'] else text.rfind(suffix, low) if suffix else len(text)
    if high < low or not text.startswith(suffix, high) or high - low < captured[2]:
        return ()
    if compiled['end'] and high + len(suffix) != len(text):
        return ()
    return (text[start:high + len(suffix)], text[low:high])


def match_value(receiver, regexp, point=None):
    """仅正常成功分支传播输入；may_no_match必须由消费端作为条件保留，不当sanitize。"""
    if regexp.kind != 'regexp_static' or type(regexp.data) is not dict:
        return ModelResult(unknown(receiver, regexp), ('js_match_pattern_not_static',))
    compiled = regexp.data
    # 值域是私有类型也不能借一个kind字符串铸完整模型；重核封闭descriptor的派生结构。
    checked = literal_regex({'type': 'Literal', 'regex': {
        'pattern': compiled.get('pattern'), 'flags': compiled.get('flags')}})
    if checked.reasons or checked.value.data != compiled:
        return ModelResult(unknown(receiver, regexp), ('js_match_pattern_state_unknown',))
    trace = points(receiver.trace, regexp.trace, (point,) if point else ())
    if receiver.kind == 'constant' and _safe(receiver.data):
        result = _constant_match(receiver.data, compiled)
        if result is None:
            return ModelResult(unknown(receiver), ('js_match_constant_relation_unknown',))
        if result == ():
            return ModelResult(Value('constant', None, trace=trace))
        items = tuple(Value('constant', item, trace=trace) for item in result)
        return ModelResult(Value('match_result', {'items': items, 'may_no_match': False}, trace=trace))
    if receiver.kind != 'input' or not receiver.sources:
        return ModelResult(unknown(receiver), ('js_match_receiver_origin_or_shape_unknown',))
    atoms = (compiled['atoms'], *compiled['groups'])
    items = tuple(Value('constant', literal, trace=trace) if (literal := _literal(group)) is not None else
                  Value('input', sources=receiver.sources, trace=trace) for group in atoms)
    result = Value('match_result', {'items': items, 'may_no_match': True}, sources=receiver.sources, trace=trace)
    return ModelResult(result, conditions=(
        'String.match捕获仅在接收者实际为字符串且有限模式成功匹配的正常分支成立；仍可能无匹配返回null。',))


def capture_value(result, index, point=None):
    """按静态非负整数索引提取；越界为undefined，未知索引/未知shape不铸来源。"""
    if result.kind != 'match_result' or type(result.data) is not dict:
        return ModelResult(unknown(result), ('js_match_result_shape_unknown',))
    if type(index) is str:
        if not index or any(char not in '0123456789' for char in index) or (len(index) > 1 and index[0] == '0'):
            return ModelResult(unknown(result), ('js_match_index_unknown',))
        index = int(index) if len(index) <= 3 else MAX_GROUPS + 1
    if type(index) is not int or index < 0:
        return ModelResult(unknown(result), ('js_match_index_unknown',))
    items = result.data.get('items')
    if (type(items) is not tuple or not 1 <= len(items) <= MAX_GROUPS + 1
            or type(result.data.get('may_no_match')) is not bool
            or any(type(value) is not Value for value in items)):
        return ModelResult(unknown(result), ('js_match_result_shape_unknown',))
    value = items[index] if index < len(items) else UNDEFINED
    if point and value.kind != 'undefined':
        value = Value(value.kind, value.data, value.sources, points(value.trace, (point,)))
    conditions = ('String.match捕获索引仅表示成功匹配分支；null分支不能当作已排除。',) if result.data.get('may_no_match') else ()
    return ModelResult(value, conditions=conditions)
