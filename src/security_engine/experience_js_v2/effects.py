"""D156有限副作用可达性：局部绑定不是任意外部调用可写的全局堆。

仅遍历已交ESTree/私有Value，不执行函数。实参、receiver、容器和回调真实捕获写
构成保守影响范围；未知结果仍由流核报告，不能凭变量名恢复丢失的能力。
"""
from ..experience_js.bridge import FUNCTIONS
from ..experience_js.values import Value


def pattern_names(node):
    if type(node) is not dict:
        return set()
    kind = node.get('type')
    if kind == 'Identifier':
        return {node['name']}
    if kind == 'AssignmentPattern':
        return pattern_names(node.get('left'))
    if kind == 'RestElement':
        return pattern_names(node.get('argument'))
    if kind == 'Property':
        return pattern_names(node.get('value'))
    if kind in {'ObjectPattern', 'ArrayPattern'}:
        children = node.get('properties', ()) if kind == 'ObjectPattern' else node.get('elements', ())
        return set().union(*(pattern_names(child) for child in children))
    return set()


def children(node):
    if type(node) is not dict:
        return ()
    result = []
    for value in node.values():
        if type(value) is dict and 'type' in value:
            result.append(value)
        elif type(value) is list:
            result.extend(item for item in value if type(item) is dict and 'type' in item)
    return result


def receiver_values(value):
    """只沿实际私有Value引用递归；不通过名字扫描整个环境来制造逃逸。"""
    if value.kind == 'method' and type(value.data) is tuple and value.data and isinstance(value.data[0], Value):
        return (value.data[0],)
    if value.kind == 'object':
        return tuple(item for _name, item in value.data if isinstance(item, Value))
    if value.kind == 'array':
        return tuple(item for item in value.data if isinstance(item, Value))
    if value.kind == 'server' and type(value.data) is tuple and value.data and isinstance(value.data[0], Value):
        return (value.data[0],)
    return ()


def capture_effects(function, *, readonly_app_names=()):
    """返回自由绑定写与可达自由对象名；参数/局部遮蔽不误指外层同名对象。

    赋值与成员写分开：前者影响捕获单元，后者影响对象/别名。向其他调用传递的
    自由值及自由receiver也按may-effect处理。闭包嵌套保守递归，但不执行其正文。
    """
    writes, objects, population = set(), set(), [0]
    readonly_app_names = frozenset(readonly_app_names)

    def app_configuration_read(node, bound):
        # 名字集合来自流核实际Value('app')，不是看到app变量名便猜框架身份。
        if type(node) is not dict or node.get('type') != 'CallExpression':
            return False
        target, args = node.get('callee', {}), node.get('arguments', ())
        owner, field = target.get('object', {}), target.get('property', {})
        return (target.get('type') == 'MemberExpression' and not target.get('computed') and
                not target.get('optional') and owner.get('type') == 'Identifier' and
                owner.get('name') in readonly_app_names - bound and field.get('type') == 'Identifier' and
                field.get('name') in {'get', 'set'} and len(args) == 1 and
                args[0].get('type') == 'Literal' and type(args[0].get('value')) is str)

    def declared(body, kind=None):
        names = set()
        for item in body:
            if item.get('type') == 'VariableDeclaration' and (kind is None or item.get('kind') == kind):
                for entry in item.get('declarations', ()):
                    names.update(pattern_names(entry.get('id')))
            elif item.get('type') == 'FunctionDeclaration' and kind is None and item.get('id'):
                names.add(item['id']['name'])
        return names

    def vars_in(node):
        result, pending = set(), [node]
        while pending:
            item = pending.pop()
            if item is not node and item.get('type') in FUNCTIONS:
                continue
            if item.get('type') == 'VariableDeclaration' and item.get('kind') == 'var':
                for entry in item.get('declarations', ()):
                    result.update(pattern_names(entry.get('id')))
            pending.extend(children(item))
        return result

    def roots(node, bound):
        if type(node) is not dict:
            return set()
        if node.get('type') == 'Identifier':
            return {node['name']} - bound
        if app_configuration_read(node, bound):
            return set()
        if node.get('type') == 'MemberExpression':
            return roots(node.get('object'), bound)
        if node.get('type') in FUNCTIONS:
            return set()
        # 容器实参中的自由引用同样可达；属性键不是引用。
        if node.get('type') == 'Property':
            return roots(node.get('value'), bound)
        return set().union(*(roots(child, bound) for child in children(node)))

    def visit(node, bound):
        if type(node) is not dict:
            return
        population[0] += 1
        if population[0] > 200000:
            raise ValueError('js_callback_effect_budget')
        kind = node.get('type')
        if kind in FUNCTIONS:
            local = set().union(*(pattern_names(p) for p in node.get('params', ())))
            if node.get('id'):
                local.add(node['id']['name'])
            body = node.get('body', {})
            local.update(vars_in(body))
            local.update(declared(body.get('body', ())))
            visit(body, bound | local)
            return
        if kind == 'BlockStatement':
            local = bound | declared(node.get('body', ()))
            for child in node.get('body', ()):
                visit(child, local)
            return
        if kind in {'AssignmentExpression', 'UpdateExpression'}:
            target = node.get('left') if kind == 'AssignmentExpression' else node.get('argument')
            if target and target.get('type') == 'Identifier':
                writes.update(pattern_names(target) - bound)
            elif target:
                objects.update(roots(target, bound))
        elif kind == 'UnaryExpression' and node.get('operator') == 'delete':
            objects.update(roots(node.get('argument'), bound))
        elif kind in {'CallExpression', 'NewExpression'}:
            callee = node.get('callee', {})
            if callee.get('type') == 'MemberExpression' and not app_configuration_read(node, bound):
                objects.update(roots(callee.get('object'), bound))
            elif callee.get('type') == 'Identifier':
                # 自由callee可能本身是有捕获写的已知闭包；交流核按实际Value继续追。
                objects.update(roots(callee, bound))
            for argument in node.get('arguments', ()):
                objects.update(roots(argument, bound))
        for child in children(node):
            visit(child, bound)

    visit(function, set())
    return frozenset(writes), frozenset(objects)
