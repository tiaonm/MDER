"""Python 内建属性读取的最小受限语义；不调用宿主 getattr 或目标 descriptor。"""
from dataclasses import replace

from security_engine.semantics.domain import Value


def evaluate_getattr(evaluator, expression, depth=0):
    """识别未遮蔽的内建名称，返回 Value；非本核身份返回 None 交原求值器。

    本增量只修正「Python 已有内建名称被误读为必然 unbound」的正常完成门。
    未具备可证明的 Python 属性布局时，属性、descriptor、__getattribute__/
    __getattr__ 及缺失属性分支一律未知；不把字典键当 Python 对象属性。
    """
    if (evaluator.fn.language != 'python' or expression.kind != 'call'
            or not expression.args or expression.args[0].kind != 'name'
            or expression.args[0].name != 'getattr'):
        return None
    callee = expression.args[0]
    cell = evaluator.resolver.cell(evaluator.fn.id, callee.name, evaluator.scope)
    if (cell != 'external#getattr' or cell in dict(evaluator.state.store)
            or evaluator.registry.external(evaluator.scope, 'getattr') is not None):
        # 参数、本地/模块赋值、显式外部绑定均优先；不能按拼写覆盖用户函数或其异常。
        return None
    if not evaluator.normal:
        return None
    labels = expression.labels or ('',) * (len(expression.args) - 1)
    if len(expression.args) not in (3, 4) or len(labels) != len(expression.args) - 1 or any(labels):
        # 只承接已明确的两/三位置参数。展开、关键字或错误数量不获得此受限语义。
        return None

    # 默认值表达式也在属性查找之前按 Python 参数顺序求值；不重放 receiver。
    values, roots = [], []
    for argument in expression.args[1:]:
        values.append(evaluator.eval(argument, depth + 1))
        roots.append(argument.id)
        if not evaluator.normal:
            return evaluator.record(expression, Value.unknown('python_getattr_arguments_raised'), roots)

    selector = values[1]
    literal = (selector is not None and selector.types == frozenset(('str',))
               and not selector.points and not selector.functions and selector.constants is not None
               and len(selector.constants) == 1
               and all(atom.kind == 'str' and type(atom.value) is str and len(atom.value) <= 512
                       for atom in selector.constants))
    reason = ('python_getattr_attribute_protocol_unknown' if literal else
              'python_getattr_selector_unknown')
    # 属性协议可能调用用户代码及修改状态；不声明纯、不猜现有字段、不运行任何 hook。
    value = evaluator.unknown_effect(reason)
    evaluator.state = replace(evaluator.state,
                              unknowns=evaluator.state.unknowns | {'python_builtin_getattr_identity'})
    if len(values) == 3:
        # default 只是属性缺失时的可能分支。已有属性不能被无条件替换；即使 default
        # 是已知字符串，返回仍含属性未知及可能异常。只保留已实际求值 default 的 may 来源。
        value = value.join(values[2], evaluator.bounds)
        value = value.lose('python_getattr_default_branch_possible')
    return evaluator.record(expression, value, roots)
