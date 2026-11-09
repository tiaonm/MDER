"""E0025导出实例方法的有限覆盖缺口：声明可达不等于方法已分析。

只消费内存中的已证明静态导出Value和ESTree，不运行构造器或方法，不凭req等
变量名建立请求来源。仅导出构造器里的this静态方法赋值、未访问且本体含调用时
交回原节点；私有未用helper和只返回字面量的方法不据此批量产生缺口。
"""
from ..experience_js.values import Value


FUNCTIONS = frozenset({'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'})
CALLS = frozenset({'CallExpression', 'NewExpression', 'ImportExpression'})
MAX_NODES = 200000


def _children(node):
    """仅遍历实际AST子节点，忽略loc/range等定位辅助对象。"""
    result = []
    for key, value in node.items():
        if key in {'loc', 'range'}:
            continue
        if type(value) is dict and type(value.get('type')) is str:
            result.append(value)
        elif type(value) is list:
            result.extend(item for item in value if type(item) is dict and type(item.get('type')) is str)
    return result


def _walk_body(body, population):
    """有限迭代；不进入本体中额外定义、但尚未调用的内部函数。"""
    if type(body) is not dict:
        return
    pending = [body]
    while pending:
        node = pending.pop()
        population[0] += 1
        if population[0] > MAX_NODES:
            raise ValueError('js_exported_method_coverage_budget')
        yield node
        if node.get('type') not in FUNCTIONS:
            pending.extend(reversed(_children(node)))


def _target(value):
    target = value.data
    return target if (type(target) is tuple and len(target) == 2 and
                      all(type(part) is str for part in target)) else None


def _exported_functions(exported, population):
    """只沿实际导出值；不由全函数表、函数名或文件名猜测公共可达性。"""
    pending = [(path, value) for path, members in sorted(exported.items())
               if type(members) is dict for _name, value in sorted(members.items())]
    seen, targets = set(), set()
    while pending:
        path, value = pending.pop()
        if not isinstance(value, Value):
            continue
        # id仅为当前内存循环保护，绝不输出或作为稳定证据身份。
        identity = (path, id(value))
        if identity in seen:
            continue
        seen.add(identity)
        population[0] += 1
        if population[0] > MAX_NODES:
            raise ValueError('js_exported_method_coverage_budget')
        if value.kind == 'function':
            target = _target(value)
            if target is not None:
                targets.add(target)
        elif value.kind == 'object' and type(value.data) in {tuple, list}:
            for member in value.data:
                if type(member) in {tuple, list} and len(member) == 2 and isinstance(member[1], Value):
                    pending.append((path, member[1]))
        elif value.kind == 'array' and type(value.data) in {tuple, list}:
            pending.extend((path, member) for member in value.data if isinstance(member, Value))
    return targets


def _instance_method(assignment):
    if assignment.get('type') != 'AssignmentExpression' or assignment.get('operator') != '=':
        return None
    left, right = assignment.get('left'), assignment.get('right')
    if (type(left) is not dict or left.get('type') != 'MemberExpression' or
            (left.get('object') or {}).get('type') != 'ThisExpression' or
            type(right) is not dict or right.get('type') not in FUNCTIONS):
        return None
    prop = left.get('property', {})
    if not left.get('computed') and prop.get('type') == 'Identifier':
        name = prop.get('name')
    elif left.get('computed') and prop.get('type') == 'Literal':
        name = prop.get('value')
    else:
        return None
    if type(name) is not str or not name or any(0xD800 <= ord(char) <= 0xDFFF for char in name):
        return None
    return right


def pending_instance_methods(exported, functions, visited):
    """返回(path,方法本体原节点,本体实际调用原节点tuple)，不制造新跨度或来源。

    构造函数本身已访问不代表它安装的方法已访问；只有方法自身在visited中才
    排除。返回方法体仅辅助说明，消费者仍须给每个实际调用独立精确缺口。
    """
    population, selected = [0], {}
    for target in sorted(_exported_functions(exported, population)):
        constructor = functions.get(target)
        if type(constructor) is not dict or constructor.get('type') not in FUNCTIONS:
            continue
        path = target[0]
        for node in _walk_body(constructor.get('body'), population):
            method = _instance_method(node)
            if method is None:
                continue
            if type(method.get('start_byte')) is not int or type(method.get('end_byte')) is not int:
                continue
            method_target = (path, str(method['start_byte']) + ':' + str(method['end_byte']))
            if method_target in visited:
                continue
            body = method.get('body')
            if type(body) is not dict:
                continue
            calls = tuple(part for part in _walk_body(body, population) if part.get('type') in CALLS)
            if calls:
                selected[method_target] = (path, body, calls)
    return [selected[target] for target in sorted(selected)]
