"""普通元数据构造器的受限类型解释；不执行构造器、super、format或库函数。"""
from dataclasses import dataclass
from string import Formatter
import math

from .library_capabilities import LibraryCapabilities, quote_plus_shape


SCALARS = frozenset(('str', 'null', 'bool', 'int', 'float'))


@dataclass(frozen=True)
class ConstructorFields:
    fields: tuple
    constructors: tuple


class ConstructorMetadata:
    """只解释明确普通继承链和有限纯语法；任何不透明步骤使整条构造保证失效。"""
    def __init__(self, bindings, slots):
        self.b, self.h, self.slots = bindings, bindings.python_http, slots
        self.capabilities = LibraryCapabilities(bindings)
        self.cache = {}

    @staticmethod
    def _literal(expression):
        if expression.kind != 'literal' or not expression.atom:
            return None
        kind, value = expression.atom
        valid = ((kind == 'str' and type(value) is str and len(value) <= 4096)
                 or (kind == 'int' and type(value) is int and value.bit_length() <= 4096)
                 or (kind == 'float' and type(value) is float and math.isfinite(value))
                 or (kind == 'bool' and type(value) is bool) or (kind == 'null' and value is None))
        return frozenset((kind,)) if valid else None

    def _parent(self, identity):
        cls = self.h.classes.get(identity)
        if (cls is None or not cls.plain_instance or (identity, '*') in self.h.blocked_fields
                or (identity, '__init__') in self.h.blocked_fields):
            return False
        declared_init = dict(cls.methods).get('__init__')
        if declared_init is not None:
            declaration = self.b.functions.get(declared_init)
            if declaration is None or any(parameter.default is not None and self._literal(parameter.default) is None
                                          for parameter in declaration.parameters):
                # 默认表达式在函数定义期已经求值；即使本次显式供参或子类不走这个
                # 基类__init__，也不能跳过opaque()/可变容器默认的未知效果。
                return False
        base = self.h.bases.get(identity)
        if base is None:
            return None
        parent = self.h.class_of(base, self.b.functions[cls.owner])
        if parent in self.h.classes:
            return parent
        # object仅可作为确实未遮蔽的零状态根；未知第三方基类不获得透明MRO。
        owner = self.b.functions[cls.owner]
        if base.kind == 'name' and base.name == 'object' and self.b.resolver.cell(owner.id, 'object').startswith('external#'):
            return None
        return False

    def _bind(self, fn, positional, keywords):
        if not fn.parameters or fn.parameters[0].kind not in ('positional', 'positional_only'):
            return None
        if any(parameter.default is not None and self._literal(parameter.default) is None
               for parameter in fn.parameters):
            return None  # 所有默认均受定义期纯度门保护，不仅检查本次恰好未供的槽。
        values, packs, used, cursor = {}, {}, set(), 0
        positional = tuple(positional)
        kwargs_parameter = None
        for parameter in fn.parameters[1:]:
            self.b.budget.poll()
            if parameter.kind == 'vararg':
                packs[parameter.name] = ('*', positional[cursor:]); cursor = len(positional)
                continue
            if parameter.kind == 'kwarg':
                if kwargs_parameter is not None:
                    return None
                kwargs_parameter = parameter.name
                continue
            if parameter.kind not in ('positional', 'positional_only', 'keyword_only'):
                return None
            if parameter.kind != 'keyword_only' and cursor < len(positional):
                if parameter.name in keywords:
                    return None
                kinds = positional[cursor]; cursor += 1
            elif parameter.kind != 'positional_only' and parameter.name in keywords:
                kinds = keywords[parameter.name]; used.add(parameter.name)
            elif parameter.default is not None:
                kinds = self._literal(parameter.default)
            else:
                return None
            if not kinds or not kinds <= SCALARS:
                return None
            values[parameter.name] = kinds
        if cursor != len(positional):
            return None
        leftovers = {name: kinds for name, kinds in keywords.items() if name not in used}
        if kwargs_parameter is None and leftovers:
            return None
        if kwargs_parameter is not None:
            packs[kwargs_parameter] = ('**', leftovers)
        return values, packs

    def _format(self, expression, fn, values, fields, receiver, depth):
        callee = expression.args[0]
        if (callee.kind != 'field' or callee.name != 'format' or len(callee.args) != 1
                or self._literal(callee.args[0]) != frozenset(('str',))):
            return None
        template = callee.args[0].atom[1]
        args = expression.args[1:]
        labels = expression.labels or ('',) * len(args)
        if len(args) > 128 or len(labels) != len(args) or any(label in ('*', '**') for label in labels):
            return None
        # 未使用的实参仍先求值；不能借format没有引用它来跳过未知调用/副作用。
        kinds = [self._expression(arg, fn, values, fields, receiver, depth + 1) for arg in args]
        if any(kind is None or not kind <= SCALARS for kind in kinds):
            return None
        named = [name for name in labels if name]
        if len(named) != len(set(named)):
            return None
        positions = [index for index, name in enumerate(labels) if not name]
        keyed = {name: index for index, name in enumerate(labels) if name}
        auto, used_auto, used_numeric = 0, False, False
        try:
            for _text, name, spec, conversion in Formatter().parse(template):
                self.b.budget.poll()
                if name is None:
                    continue
                if spec or conversion or any(char in name for char in '.[]'):
                    return None
                if name == '':
                    used_auto = True
                    if auto >= len(positions):
                        return None
                    auto += 1
                elif name.isascii() and name.isdecimal():
                    used_numeric = True
                    if len(name) > 8 or int(name) >= len(positions):
                        return None
                elif not name.isidentifier() or name not in keyed:
                    return None
                if used_auto and used_numeric:
                    return None
        except ValueError:
            return None
        return frozenset(('str',))

    def _expression(self, expression, fn, values, fields, receiver, depth=0):
        self.b.budget.poll(depth=depth)
        if depth > 24:
            return None
        literal = self._literal(expression)
        if literal is not None:
            return literal
        if expression.kind == 'name':
            return values.get(expression.name)
        if expression.kind == 'field' and expression.name and len(expression.args) == 1:
            root = expression.args[0]
            if root.kind == 'name' and root.name == receiver:
                return fields.get(expression.name)
            if self.b.qualify(expression, fn) == 'os.name' and self.capabilities.intact('os.name'):
                return frozenset(('str',))
            return None
        if expression.kind == 'conditional' and len(expression.args) == 3:
            condition, left, right = expression.args
            test = self._expression(condition, fn, values, fields, receiver, depth + 1)
            if not test or not test <= SCALARS:
                return None
            if condition.kind == 'literal' and condition.atom:
                chosen = left if bool(condition.atom[1]) else right
                return self._expression(chosen, fn, values, fields, receiver, depth + 1)
            a = self._expression(left, fn, values, fields, receiver, depth + 1)
            b = self._expression(right, fn, values, fields, receiver, depth + 1)
            return a | b if a is not None and b is not None else None
        if expression.kind in ('binary', 'compare_chain'):
            args = [self._expression(arg, fn, values, fields, receiver, depth + 1) for arg in expression.args]
            if any(arg is None for arg in args):
                return None
            if expression.kind == 'binary' and expression.name in ('Add', '+') and len(args) == 2:
                return frozenset(('str',)) if args[0] == args[1] == frozenset(('str',)) else None
            operators = expression.labels if expression.kind == 'compare_chain' else (expression.name,)
            if len(operators) != len(args) - 1:
                return None
            for operator, a, b in zip(operators, args, args[1:]):
                if operator in ('Eq', 'NotEq', 'Is', 'IsNot') and a <= SCALARS and b <= SCALARS:
                    continue
                if operator in ('Lt', 'LtE', 'Gt', 'GtE') and (a | b <= {'int', 'float', 'bool'} or a == b == {'str'}):
                    continue
                return None
            return frozenset(('bool',))
        if expression.kind == 'call' and expression.args:
            formatted = self._format(expression, fn, values, fields, receiver, depth + 1)
            if formatted is not None:
                return formatted
            shape = quote_plus_shape(self.b, expression, fn, capabilities=self.capabilities)
            if shape is None:
                return None
            text = self._expression(shape.text, fn, values, fields, receiver, depth + 1)
            if text != frozenset(('str',)):
                return None
            for option in (shape.safe, shape.encoding, shape.errors):
                if option is not None and self._literal(option) != frozenset(('str',)):
                    return None
            return frozenset(('str',))
        return None

    def _forward(self, expression, fn, packs, values):
        """只认真实零参builtin super的__init__；*和**须是未改写的准确pack。"""
        if expression.kind != 'call' or not expression.args:
            return None
        callee = expression.args[0]
        if callee.kind != 'field' or callee.name != '__init__' or len(callee.args) != 1:
            return None
        super_call = callee.args[0]
        if (super_call.kind != 'call' or len(super_call.args) != 1 or super_call.labels
                or super_call.args[0].kind != 'name' or super_call.args[0].name != 'super'
                or not self.b.resolver.cell(fn.id, 'super').startswith('external#')):
            return None
        args, labels = expression.args[1:], expression.labels or ('',) * (len(expression.args) - 1)
        if len(args) != len(labels):
            return None
        positional, keywords, used = [], {}, set()
        for argument, label in zip(args, labels):
            self.b.budget.poll()
            if label not in ('*', '**'):
                kinds = values.get(argument.name) if argument.kind == 'name' else self._literal(argument)
                if kinds is None:
                    return None
                if not label:
                    positional.append(kinds)
                elif label in keywords:
                    return None
                else:
                    keywords[label] = kinds
                continue
            # 原native call的展开实参是裸pack Expr，不能把独立spread包装误当同一协议。
            if argument.kind != 'name' or argument.name in used:
                return None
            used.add(argument.name)
            packed = packs.get(argument.name)
            if packed is None or packed[0] != label:
                return None
            if label == '*':
                positional.extend(packed[1])
            else:
                if set(keywords) & set(packed[1]):
                    return None
                keywords.update(packed[1])
        # 透明转发不能漏掉含实际值的pack，也不能复制它；空pack允许未转发。
        if any(name not in used and packed[1] for name, packed in packs.items()):
            return None
        return tuple(positional), keywords

    def _initialize(self, identity, positional, keywords, seen=()):
        self.b.budget.poll(depth=len(seen))
        if identity in seen or len(seen) >= 16:
            return None
        key = (identity, tuple(positional), tuple(sorted(keywords.items())))
        if key in self.cache:
            return self.cache[key]
        parent = self._parent(identity)
        if parent is False:
            return None
        cls = self.h.classes[identity]
        own_init = dict(cls.methods).get('__init__')
        if own_init is None:
            if any(getattr(node, 'name', None) == '__init__' for node in cls.syntax.body):
                return None
            if any(any(target.kind == 'name' and target.name == '__init__' for target in statement.targets)
                   for statement in cls.body.body):
                return None
            # 子类没覆盖构造器时才继承原字段；有override必须真实走super，不能回基类补值。
            if parent is None:
                result = None if positional or keywords else ConstructorFields((), ())
            else:
                result = self._initialize(parent, positional, keywords, (*seen, identity))
            self.cache[key] = result
            return result
        fn = self.b.functions.get(own_init)
        if fn is None or fn.kind != 'function' or len(fn.body) > 128:
            return None
        bound = self._bind(fn, positional, keywords)
        if bound is None:
            return None
        values, packs = bound
        receiver, fields, constructors, forwarded = fn.parameters[0].name, {}, [fn.id], False
        for statement in fn.body:
            self.b.budget.poll()
            if statement.body or statement.alternate or statement.cleanup or statement.handlers:
                return None
            if statement.kind == 'pass':
                continue
            if statement.kind == 'eval' and len(statement.expressions) == 1:
                expression = statement.expressions[0]
                if self._literal(expression) is not None:
                    continue
                call = self._forward(expression, fn, packs, values)
                if call is None or forwarded or parent is None:
                    return None
                forwarded_positional, forwarded_keywords = call
                inherited = self._initialize(parent, forwarded_positional, forwarded_keywords, (*seen, identity))
                if inherited is None:
                    return None
                # super可能覆盖先前字段；按实际时序生效，后续本地赋值还会再覆盖。
                fields.update(dict(inherited.fields)); constructors.extend(inherited.constructors); forwarded = True
                continue
            if statement.kind == 'return':
                if statement.expressions and self._literal(statement.expressions[0]) != frozenset(('null',)):
                    return None
                break
            if statement.kind != 'assign' or len(statement.targets) != 1 or len(statement.expressions) != 1:
                return None
            target, expression = statement.targets[0], statement.expressions[0]
            kinds = self._expression(expression, fn, values, fields, receiver)
            if kinds is None:
                return None
            if target.kind == 'name':
                if target.name == receiver or target.name in packs:
                    return None
                values[target.name] = kinds
            elif (target.kind == 'field' and target.name and len(target.args) == 1
                  and target.args[0].kind == 'name' and target.args[0].name == receiver
                  and not target.name.startswith('__') and self.slots._lineage(identity, target.name) is not None):
                fields[target.name] = kinds  # last有效覆盖，不从基类旧写入恢复被改成None的值。
            else:
                return None
        result = ConstructorFields(tuple(sorted(fields.items())), tuple(sorted(set(constructors))))
        self.cache[key] = result
        return result

    def analyze(self, identity, factory, loop_name, argument_type):
        """外层factory实参必须先由已批准XML元素/字面值证明，展开只能发生在真实wrapper。"""
        import ast
        # 类定义期包含整个已知继承链的构造默认表达式，即便某条运行路径没有
        # 调用基类__init__，也不代表它的未知默认表达式从未执行。
        ancestor, seen = identity, set()
        while ancestor is not None:
            self.b.budget.poll()
            if ancestor in seen or len(seen) >= 16:
                return None
            seen.add(ancestor)
            ancestor = self._parent(ancestor)
            if ancestor is False:
                return None
        positional, keywords = [], {}
        if len(factory.args) + len(factory.keywords) > 128:
            return None
        for argument in factory.args:
            if isinstance(argument, ast.Starred):
                return None
            kinds = argument_type(argument, loop_name)
            if kinds is None:
                return None
            positional.append(kinds)
        for keyword in factory.keywords:
            if keyword.arg is None or keyword.arg in keywords:
                return None
            kinds = argument_type(keyword.value, loop_name)
            if kinds is None:
                return None
            keywords[keyword.arg] = kinds
        return self._initialize(identity, tuple(positional), keywords)
