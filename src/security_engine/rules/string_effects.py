"""已证明字符串接收者的受限format实参流；不调用目标format或对象转换方法。"""
from dataclasses import replace
from string import Formatter
from security_engine.semantics.domain import Value
from security_engine.semantics.transfer import combine


FORMAT_TARGETS = frozenset(('builtin.str.literal.format', 'builtin.str.format'))


def format_value(request, bounds):
    # 接收者由绑定器注入槽0；仅字面字段/位置/具名实参可闭合，展开不猜。
    values = request.arguments
    labels = request.labels or ('',) * len(values)
    if not values or len(values) != len(labels) or len(values) > 128 or any(x in ('*', '**') for x in labels):
        return Value.unknown('string_format_argument_shape_unknown'), ()
    keys = [x for x in labels[1:] if x]
    if len(keys) != len(set(keys)):
        return Value.unknown('string_format_argument_shape_unknown'), ()
    template = values[0]
    if (template.points or template.types != frozenset(('str',)) or not template.constants
            or len(template.constants) != 1):
        return Value.unknown('string_format_template_unknown'), ()
    atom = next(iter(template.constants))
    if atom.kind != 'str' or type(atom.value) is not str or len(atom.value) > 4096:
        return Value.unknown('string_format_template_unknown'), ()
    positional = [i for i in range(1, len(values)) if not labels[i]]
    named = {label: i for i, label in enumerate(labels) if i and label}
    selected, auto, used_auto, used_numeric = {0}, 0, False, False
    try:
        for literal, name, spec, conversion in Formatter().parse(atom.value):
            if name is None:
                continue
            # 属性/下标字段和嵌套格式说明可能调用用户对象，不能当纯字符串传播。
            if conversion or spec or any(c in name for c in '.[]'):
                return Value.unknown('string_format_conversion_or_field_unknown'), ()
            if name == '':
                used_auto = True
                if auto >= len(positional):
                    return Value.unknown('string_format_argument_missing'), ()
                selected.add(positional[auto]); auto += 1
            elif name.isascii() and name.isdecimal():
                used_numeric = True
                if len(name) > 8 or int(name) >= len(positional):
                    return Value.unknown('string_format_argument_missing'), ()
                selected.add(positional[int(name)])
            elif name.isidentifier() and name in named:
                selected.add(named[name])
            else:
                return Value.unknown('string_format_argument_missing'), ()
            if used_auto and used_numeric:
                return Value.unknown('string_format_argument_shape_unknown'), ()
    except ValueError:
        return Value.unknown('string_format_template_invalid'), ()
    chosen = [values[i] for i in sorted(selected)]
    if any(v.points or not v.types or not v.types <= {'str', 'int', 'float', 'bool', 'null'} for v in chosen):
        return Value.unknown('string_format_object_conversion_unknown'), ()
    result = combine(chosen, bounds)
    # 只用实际插入槽的父边，未使用的额外参数不影响SQL/路径文本；不是净化。
    return replace(result, constants=None, types=frozenset(('str',)), points=frozenset(),
                   functions=frozenset(), guarantees=frozenset()), tuple(
                       request.argument_steps[i] for i in sorted(selected) if i < len(request.argument_steps))
