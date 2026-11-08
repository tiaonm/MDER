"""已证普通字段的私有值语义；真实receiver只求一次，脏状态绝不重新铸干净对象。"""
from dataclasses import replace

from security_engine.semantics.domain import HeapObject, Value
from security_engine.semantics.ir import stable_id
from security_engine.semantics.transfer import combine
from .python_slots import scalar_types


_BENIGN_STATE_CONDITIONS = frozenset(('closed_module_capture_initialization_assumed',
    'python_module_file_context_assumed', 'python_module_name_context_assumed'))
_SCALARS = frozenset(('str', 'bytes', 'int', 'float', 'bool', 'null', 'undefined', 'unbound', 'tdz', 'array', 'function'))


def _unknown(evaluator, expression, reason, values, roots):
    # 失败继续走原副作用/可能异常路径，来源和points的TOP不因有静态角色而被删除。
    return evaluator.record(expression, evaluator.unknown_effect(reason, tuple(values)), roots)


def evaluate_slot(evaluator, expression, depth=0):
    """消费SlotBindings唯一私有节点；不是一般对象属性读取或未知接收者类型推断。"""
    if expression.kind != 'rule_plain_slot' or evaluator.fn.language != 'python' or not evaluator.normal:
        return None
    labels = expression.labels
    valid = (len(labels) >= 7 and labels[0] == 'slot-v1' and labels[1] in ('object', 'literal', 'scalar')
             and not expression.name and expression.atom is None and expression.args
             and type(labels[3]) is str and labels[3].startswith('python_slot_authority.')
             and len(labels[3]) == len('python_slot_authority.') + 64
             and all(character in '0123456789abcdef' for character in labels[3].split('.')[-1])
             and type(labels[2]) is str and bool(labels[2])
             and type(labels[4]) is str and bool(labels[4]) and type(labels[5]) is str and bool(labels[5])
             and all(type(cid) is str and cid for cid in labels[6:])
             and (len(expression.args) == 1 if labels[1] in ('object', 'scalar') else len(expression.args) >= 2)
             and (scalar_types(labels[2]) is not None if labels[1] == 'scalar' else True))
    if not valid:
        return _unknown(evaluator, expression, 'plain_slot_shape_unknown', (), ())
    receiver = evaluator.eval(expression.args[0], depth + 1)
    roots = [expression.args[0].id]
    if not evaluator.normal:
        return evaluator.record(expression, Value.unknown('plain_slot_receiver_raised'), roots)
    if (receiver.unknowns or '*' in receiver.sources or receiver.functions or receiver.resumable
            or receiver.init != frozenset(('value',)) or receiver.types & _SCALARS
            or receiver.constants is not None or '*' in receiver.points
            or evaluator.state.unknowns - _BENIGN_STATE_CONDITIONS):
        return _unknown(evaluator, expression, 'plain_slot_receiver_or_prior_effect_unknown', (receiver,), roots)
    # 静态普通实例协议允许尚未具象化的open-entry参数，但显式不同对象类型不被覆盖。
    expected = {labels[5], *('python.instance.' + identity for identity in labels[6:])}
    actual = receiver.types - {'object'}
    # 已知may类型必须全部被静态类全集覆盖；仅存在一个匹配类型不能证明其余
    # joined分支也遵守该slot协议，更不能把另一已知类静默收窄成已证接收者。
    if actual and not actual <= expected:
        return _unknown(evaluator, expression, 'plain_slot_receiver_type_mismatch', (receiver,), roots)
    heap = dict(evaluator.state.heap)
    for address in receiver.points:
        evaluator.budget.poll()
        obj = heap.get(address)
        if obj is None or not obj.plain or obj.escaped or obj.unknown_field is not None:
            return _unknown(evaluator, expression, 'plain_slot_receiver_heap_unknown', (receiver,), roots)
    # 有真实字段值时优先消费原状态；绝不以声明初始化覆盖此前实际写入或非正常值。
    actual_fields = [dict(heap[address].fields).get(labels[4]) for address in receiver.points]
    if actual_fields and any(value is not None for value in actual_fields):
        if any(value is None for value in actual_fields):
            return _unknown(evaluator, expression, 'plain_slot_runtime_field_incomplete', (receiver,), roots)
        return evaluator.record(expression, combine(actual_fields, evaluator.bounds), roots)
    evaluator.may_raise('plain_slot_normal_initialization_assumed')
    if labels[1] == 'scalar':
        return evaluator.record(expression, Value(types=scalar_types(labels[2])), roots)
    if labels[1] == 'literal':
        values = []
        for literal in expression.args[1:]:
            if literal.kind != 'literal' or literal.atom is None:
                return _unknown(evaluator, expression, 'plain_slot_literal_shape_unknown', (receiver,), roots)
            values.append(evaluator.eval(literal, depth + 1)); roots.append(literal.id)
            if not evaluator.normal:
                return evaluator.record(expression, Value.unknown('plain_slot_literal_raised'), roots)
        return evaluator.record(expression, combine(values, evaluator.bounds), roots)
    address = stable_id('plain_slot_object', labels[3])
    old = heap.get(address)
    if old is not None and (not old.plain or old.escaped or old.unknown_field is not None or old.fields):
        return _unknown(evaluator, expression, 'plain_slot_result_identity_or_escape_unknown', (receiver,), roots)
    if old is None:
        evaluator.state = evaluator.state.object(address, HeapObject(plain=True, singleton=False))
    value = Value(points=frozenset((address,)), types=frozenset(('object', labels[2])))
    return evaluator.record(expression, value, roots)
