"""D155有限JS值域；私有内存对象，不是公共wire，也不执行目标对象的方法。"""
from dataclasses import dataclass, replace
from hashlib import sha256
import json


@dataclass(frozen=True)
class Value:
    kind: str = 'unknown'
    data: object = None
    sources: tuple = ()
    trace: tuple = ()


UNKNOWN = Value()
UNDEFINED = Value('undefined')


def points(*groups):
    """同一原位去重；只合并真实已产生证据，不凭变量名补来源。"""
    result = []
    for group in groups:
        for point in group:
            if point not in result:
                result.append(point)
    return tuple(result)


def unknown(*values):
    return Value('unknown', sources=points(*(v.sources for v in values)),
                 trace=points(*(v.trace for v in values)))


def join(left, right):
    if left == right:
        return left
    source = points(left.sources, right.sources)
    trace = points(left.trace, right.trace)
    # 合流不能丢失unknown分支而把may值铸成已知API/来源或已净化值。
    if left.kind in {'input', 'constant'} and right.kind in {'input', 'constant'} and source:
        return Value('input', sources=source, trace=trace)
    return Value('unknown', sources=source, trace=trace)


def decorate(value, evidence):
    """参数/导入证据不使常量变输入；request对象只携身份与真实边界trace。"""
    if value.sources:
        return replace(value, sources=points(value.sources, evidence))
    if value.kind == 'request':
        return replace(value, trace=points(value.trace, evidence))
    return value


def token(value):
    """确定性类型编码用于真实E值池，不使用对象地址或可执行序列化。"""
    def stable(part, depth=0):
        if depth > 64:
            raise ValueError('js_value_depth')
        if isinstance(part, Value):
            return ['js_value', part.kind, stable(part.data, depth + 1),
                    stable(part.sources, depth + 1), stable(part.trace, depth + 1)]
        if part is None or type(part) in {str, int, float, bool}:
            return [type(part).__name__, part]
        if type(part) in {tuple, list}:
            return [type(part).__name__, [stable(item, depth + 1) for item in part]]
        if type(part) is dict and all(type(key) is str for key in part):
            return ['dict', [[key, stable(item, depth + 1)] for key, item in sorted(part.items())]]
        raise ValueError('js_value_shape')
    raw = json.dumps(stable(value), sort_keys=True, ensure_ascii=False,
                     separators=(',', ':'), allow_nan=False).encode('utf-8')
    return 'js-value.' + sha256(raw).hexdigest()
