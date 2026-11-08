"""HTTP parse_qs参数的私有读取计划；不凭变量名或宽prefix授予容器身份。"""
from dataclasses import dataclass
from security_engine.semantics.ir import stable_id


PARAMETERS = 'http.server.request.parameters'
MODEL = 'e-i3.httpserver-parameters'


@dataclass(frozen=True)
class ParameterAccess:
    receiver: object
    key: object
    default: object | None
    indices: tuple
    operation: str
    target: str
    model: object

    @property
    def arguments(self):
        return (self.receiver, self.key, *((self.default,) if self.default is not None else ()), *self.indices)

    @property
    def labels(self):
        return (self.operation, 'default_present' if self.default is not None else 'default_absent',
                *('index' for _index in self.indices))


class ParameterBindings:
    """只建立静态协议，不读取/执行项目，不把已注册来源等同于真实运行值。"""
    def __init__(self, bindings):
        self.b = bindings

    def container(self, expression, function, *, seen=frozenset()):
        """唯一普通赋值别名最终须回到已登记HTTP类的唯一parse_qs字段写。"""
        b = self.b
        if function.language != 'python' or expression is None or len(seen) >= 16:
            return False
        h = getattr(b, 'python_http', None)
        if h is None or h.dispatch is None or not h.dispatch.converged or h.invalidated_container(expression, function):
            return False
        if expression.kind == 'name':
            cell = b.resolver.cell(function.id, expression.name, b.scopes.get(expression.id, function.id))
            definitions = b.definitions.get(cell, ())
            if cell in seen or len(definitions) != 1 or definitions[0][0] not in ('assign', 'declare'):
                return False
            _kind, value, owner, _scope = definitions[0]
            return self.container(value, b.functions[owner], seen=seen | {cell})
        if expression.kind != 'field' or not expression.args or h.role(expression, function) != PARAMETERS:
            return False
        field = h._field(expression)
        classes = h.dispatch.request_classes(expression.args[0], function)
        if field is None or not classes:
            return False
        for identity in classes:
            if (identity, field) not in h.dispatch.derived_fields:
                return False
            rows = h.field_writes.get((identity, field), ())
            if len(rows) != 1:
                return False
            value, owner, _statement = rows[0]
            # 既有HTTP派生协议同时认识parse_qsl；本次专属map只允许真正parse_qs。
            if (value.kind != 'call' or not value.args
                    or b.qualify(value.args[0], b.functions[owner]) != 'urllib.parse.parse_qs'):
                return False
        return True

    def access(self, expression, function):
        """截完整item/get及索引链；key/default/index原表达式留给求值器逐步只求一次。"""
        if function.language != 'python' or expression.kind not in ('field', 'call'):
            return None
        h = getattr(self.b, 'python_http', None)
        if h is None or h.invalidated_container(expression, function):
            return None
        cursor, indices = expression, []
        # 只有[]的二实参field才是索引；.get以外的方法/任意属性不混入item协议。
        while cursor.kind == 'field' and not cursor.name and len(cursor.args) == 2:
            indices.insert(0, cursor.args[1])
            cursor = cursor.args[0]
            if len(indices) > 16:
                return None
        default = None
        if cursor.kind == 'call' and cursor.args:
            callee = cursor.args[0]
            if (callee.kind != 'field' or len(callee.args) != 1 or h._field(callee) != 'get'
                    or len(cursor.args) not in (2, 3) or any(cursor.labels)):
                return None
            receiver, key = callee.args[0], cursor.args[1]
            default = cursor.args[2] if len(cursor.args) == 3 else None
            operation = 'get'
        elif indices:
            receiver, key = cursor, indices.pop(0)
            operation = 'item'
        else:
            return None
        if not self.container(receiver, function):
            return None
        model = self.b.catalogue.resolve('python', PARAMETERS, roles={'source'})
        if model is None or model['id'] != MODEL:
            return None
        # SQL-id等原来已由最外层item登记的源，沿原qualify目标/原id生成同一token。
        # get后的索引以前未有完整目标，则仍引用已批准的精确get来源协议。
        target = self.b.qualify(expression, function) or PARAMETERS + ('.get' if operation == 'get' else '')
        return ParameterAccess(receiver, key, default, tuple(indices), operation, target, model)

    def container_identity(self, expression, function):
        """同类/字段共享保守authority site；不同源码读取点不能清洗先前逃逸。

        只从明确root field建键，别名只消费已有运行值；不重放initializer。
        键不含读取Expr id、函数或context，避免跨包装/开放上下文重铸clean map。
        它不是source token，也不自行证明实际实例唯一或初始化成功。
        """
        if expression.kind != 'field' or not self.container(expression, function):
            return None
        h = self.b.python_http
        field = h._field(expression)
        classes = tuple(sorted(set(h.dispatch.request_classes(expression.args[0], function))))
        if field is None or not classes:
            return None
        return stable_id('http_parse_qs_authority', field, *classes)
