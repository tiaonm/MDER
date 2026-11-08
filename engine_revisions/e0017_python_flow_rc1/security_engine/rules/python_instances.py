"""局部闭合分支的普通实例may族；只做静态身份，不宣称分支实际可达。"""


def local_family(http, expression, function):
    """在实际读取点合并所有正常到达定义，不从同名变量或最后赋值猜唯一类。

    仅支持同函数局部名、1..16个直接普通构造赋值及有界结构化if。
    未赋值分支、未知构造、重赋普通值、循环/异常分支内写均返回unknown。
    这不是全程序入口可达性算法，也不把实例族授予第二参数来源。
    """
    if expression.kind != 'name' or http.dispatch is None:
        return None
    b, fid = http.b, function.id
    cell = b.resolver.cell(fid, expression.name, b.scopes.get(expression.id, fid))
    owner = b.resolver.layouts.get(cell.rsplit('#', 1)[0])
    definitions = b.definitions.get(cell, ())
    if (owner is None or owner.owner != fid or not 1 <= len(definitions) <= 16
            or any(row[0] not in ('assign', 'declare') or row[1] is None or row[2] != fid for row in definitions)
            or any('dynamic' in reason for reason in function.unknowns)):
        return None
    assignments = {}
    for _kind, value, _fid, _scope in definitions:
        if value.kind != 'call' or not value.args:
            return None
        identity = http.class_of(value.args[0], function)
        if identity is None:
            return None
        if not http.dispatch._constructor_closed(identity):
            return False
        assignments[value.id] = identity

    visited = 0
    query = expression.id

    def includes(value):
        return value.id == query or any(includes(arg) for arg in value.args)

    def writes(statement):
        return any(target.kind == 'name' and b.resolver.cell(fid, target.name,
                   b.scopes.get(target.id, fid), for_write=True) == cell for target in statement.targets)

    def nested_writes(statement):
        return any(writes(child) for child in b.statements((statement,)))

    def walk(statements, current, depth=0):
        # None成员代表至少一条未赋值/不支持路径；空集合代表无正常出口。
        nonlocal visited
        if depth > 16:
            return frozenset((None,)), None
        for statement in statements:
            visited += 1
            b.budget.poll(depth=depth)
            if visited > 256:
                return frozenset((None,)), None
            if not current:
                return current, None
            if any(includes(value) for value in statement.expressions):
                return current, current
            if statement.kind == 'if':
                left, found = walk(statement.body, current, depth + 1)
                if found is not None:
                    return left, found
                right, found = walk(statement.alternate, current, depth + 1)
                if found is not None:
                    return right, found
                current = left | right
            elif statement.kind == 'try':
                # 只透过没有该local写入的try外壳定位body内读取；异常边不补身份。
                if nested_writes(statement):
                    return frozenset((None,)), frozenset((None,))
                _end, found = walk(statement.body, current, depth + 1)
                if found is not None:
                    return current, found
                if any(includes(value) for child in (*statement.alternate, *statement.cleanup,
                       *(s for handler in statement.handlers for s in handler.body))
                       for part in b.statements((child,)) for value in part.expressions):
                    return current, frozenset((None,))
                # try之后的读取不能忽略body/except/else/finally的退出控制。
                # 这里只支持无该local写、无退出边的外壳；不完整合成异常CFG时宁取unknown。
                if any(part.kind in ('return', 'throw', 'break', 'continue')
                       for part in b.statements((statement,))):
                    return frozenset((None,)), None
            elif statement.kind in ('return', 'throw'):
                return frozenset(), None
            elif writes(statement):
                if (statement.kind not in ('assign', 'declare') or len(statement.targets) != 1
                        or len(statement.expressions) != 1 or statement.expressions[0].id not in assignments):
                    current = frozenset((None,))
                else:
                    current = frozenset((assignments[statement.expressions[0].id],))
            elif statement.body or statement.alternate or statement.cleanup or statement.handlers:
                # 循环/with等不能按执行一次恢复完整实例集合。
                if nested_writes(statement) or any(includes(value) for part in b.statements((statement,))
                                                  for value in part.expressions):
                    return frozenset((None,)), frozenset((None,))
        return current, None

    _out, reaching = walk(function.body, frozenset((None,)))
    if not reaching or None in reaching:
        # False表示本核已识别构造局部名却未证明读取点赋值；调用者不能再退回
        # 旧len(defs)==1 initializer规则，把条件/未来定义恢复为必有身份。
        return False
    if len(reaching) == 1:
        from .python_http import INSTANCE_PREFIX
        return INSTANCE_PREFIX + next(iter(reaching))
    return http.dispatch._family(tuple(sorted(reaching)))
