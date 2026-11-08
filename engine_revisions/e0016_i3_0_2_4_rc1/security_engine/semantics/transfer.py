# 按源求值顺序进行有限抽象转移；强／弱更新、异常、短路、别名及不透明效果显式分列。
"""Ordered abstract evaluation with finite strong/weak updates and explicit effects."""

from dataclasses import dataclass, replace
import math

from .domain import Value, Atom, State, HeapObject, ANY, cap_union, source_union
from .ir import EvidenceStep, SemanticError, Expr, stable_id
from .calls import CallRequest


@dataclass(frozen=True)
class Place:
    kind: str
    cell: str = ""
    points: frozenset[str] = frozenset()
    key: str | None = None


@dataclass(frozen=True)
class Outcome:
    state: State
    exceptional: State
    condition: bool | None
    normal: bool


def combine(values, bounds):
    if not values:
        return Value.literal("undefined", None)
    value = values[0]
    for item in values[1:]:
        value = value.join(item, bounds)
    return value


def owned_cell(resolver, cell, function_id):
    """按实际layout.owner区分本次调用的块/catch局部与闭包/模块单元。"""
    layout = resolver.layouts.get(cell.rsplit('#', 1)[0]) if '#' in cell else None
    return layout is not None and layout.owner == function_id


# 只对有限支持类型计算常量，隐式转换、异常、非有限结果或过大集合保持未知，不调用目标运算符。
def binary(op, left, right, language, bounds):
    base = replace(left.join(right, bounds), constants=None, guarantees=frozenset(),
                   points=frozenset(), functions=frozenset())
    if left.constants is None or right.constants is None:
        return base.lose("operator_types_unknown")
    results = set()
    arithmetic = {
        "Add": "+", "Sub": "-", "Mult": "*", "Div": "/", "FloorDiv": "//",
        "Mod": "%", "Eq": "==", "NotEq": "!=", "Lt": "<", "LtE": "<=",
        "Gt": ">", "GtE": ">=", "Is": "is", "IsNot": "is not",
    }
    op = arithmetic.get(op, op)
    for a in left.constants:
        for b in right.constants:
            if len(results) >= bounds.constants:
                return base.lose("constant_widened")
            if a.kind not in ("int", "float", "bool", "str", "null", "undefined") or b.kind not in ("int", "float", "bool", "str", "null", "undefined"):
                return base.lose("operator_types_unknown")
            av, bv = a.value, b.value
            try:
                if op in ("===", "!=="):
                    result = a.kind == b.kind and av == bv
                    if op == "!==":
                        result = not result
                elif op in ("is", "is not"):
                    if a.kind not in ("null", "bool") or b.kind not in ("null", "bool"):
                        return base.lose("identity_unknown")
                    result = a.kind == b.kind and av == bv
                    if op == "is not":
                        result = not result
                elif op in ("==", "!="):
                    if language == "javascript" and a.kind != b.kind:
                        return base.lose("coercion_unknown")
                    result = av == bv if op == "==" else av != bv
                elif op in ("<", "<=", ">", ">="):
                    if a.kind != b.kind and not ({a.kind, b.kind} <= {"int", "float"}):
                        return base.lose("comparison_unknown")
                    result = av < bv if op == "<" else av <= bv if op == "<=" else av > bv if op == ">" else av >= bv
                else:
                    if op == "+" and a.kind == b.kind == "str" and len(av) + len(bv) <= 4096:
                        result = av + bv
                    elif a.kind in ("int", "float") and b.kind in ("int", "float"):
                        if op == "+":
                            result = av + bv
                        elif op == "-":
                            result = av - bv
                        elif op == "*":
                            result = av * bv
                        elif op == "/" and bv != 0:
                            result = av / bv
                        elif op == "//" and bv != 0 and language == "python":
                            result = av // bv
                        elif op == "%" and bv != 0:
                            if language == "javascript" and (av < 0 or bv < 0):
                                return base.lose("remainder_semantics_unknown")
                            result = av % bv
                        else:
                            return base.lose("operator_semantics_unknown")
                    else:
                        return base.lose("operator_semantics_unknown")
                if type(result) is float and not math.isfinite(result):
                    return base.lose("nonfinite_constant")
                if type(result) is int and result.bit_length() > 4096:
                    return base.lose("constant_magnitude")
                kind = "bool" if type(result) is bool else "str" if type(result) is str else "int" if type(result) is int else "float"
                results.add(Atom(kind, result))
            except (ArithmeticError, TypeError, ValueError, OverflowError):
                return base.lose("operator_may_raise")
    return replace(base, constants=frozenset(results), types=frozenset(x.kind for x in results))


class Evaluator:
    def __init__(self, function, resolver, registry, budget, state, scope, context, invoke, evidence):
        self.fn, self.resolver, self.registry, self.budget = function, resolver, registry, budget
        self.state, self.scope, self.context = state, scope, context
        self.invoke, self.evidence = invoke, evidence
        self.exceptional = State()
        self.normal = state.reachable

    @property
    def bounds(self):
        return self.budget.bounds

    def may_raise(self, reason, *, certain=False):
        thrown = self.state.put("$exception", Value.unknown(reason))
        self.exceptional = self.exceptional.join(thrown, self.bounds)
        if certain:
            self.normal = False

    # 实际证据父边按上下文累积去重并占图预算，展示支撑与抽象值语义各自保留。
    def record(self, expr, value, parents=(), model_refs=(), *, external_parents=(), summary_refs=()):
        key = stable_id("proof", self.fn.id, self.context, expr.id)
        refs = tuple(sorted(set(stable_id("proof", self.fn.id, self.context, x) for x in parents if x != expr.id)
                            | set(external_parents)))
        old = self.evidence.get(key)
        step = EvidenceStep(key, self.fn.id, expr.kind, expr.origin, refs, value.sources,
                            tuple(sorted(model_refs)), value.unknowns, tuple(sorted(summary_refs)))
        if old is not None:
            source_losses = old.unknowns | step.unknowns
            if len(old.sources | step.sources) > self.bounds.sources:
                source_losses |= {'sources_widened'}
            joined_sources = (frozenset((ANY,)) if 'sources_widened' in source_losses else
                              source_union(old.sources, step.sources, self.bounds.sources))
            step = replace(step, parents=tuple(sorted(set(old.parents) | set(step.parents))),
                           sources=joined_sources,
                           unknowns=source_losses,
                           model_refs=tuple(sorted(set(old.model_refs) | set(step.model_refs))),
                           summary_refs=tuple(sorted(set(old.summary_refs) | set(step.summary_refs))))
        else:
            self.budget.graph(nodes=1)
        added = set(step.parents) - (set(old.parents) if old is not None else set())
        if added:
            self.budget.graph(edges=len(added))
        self.evidence[key] = step
        return value

    # 未知效果扰动可能接收堆及可见非局部单元，附可能异常，不能由空返回值推断无副作用。
    def unknown_effect(self, reason, values=(), *, dynamic_scope=False):
        points = frozenset(p for value in values for p in value.points)
        self.state = self.state.havoc(reason, self.bounds, points if points else None)
        for key, value in tuple(self.state.store):
            if key.startswith("$"):
                continue
            if dynamic_scope or not owned_cell(self.resolver, key, self.fn.id):
                self.state = self.state.put(key, value.join(Value.unknown(reason), self.bounds))
        self.may_raise(reason)
        return combine(list(values), self.bounds).join(Value.unknown(reason), self.bounds)

    def truth(self, value, *, nullish=False):
        choice = value.truth(self.fn.language, nullish=nullish)
        if (choice is None and not nullish and self.fn.language == "python" and
                (not value.types or not value.types <= {"bool", "int", "float", "str", "null"})):
            self.unknown_effect("truthiness_effect_unknown", (value,))
        return choice

    def ambient_fallback(self, cell, expr):
        """开放函数缺少祖先环境不是确定未绑定；只对真实声明的祖先单元保留两种可能。"""
        value = self.resolver.fallback(self.fn.id, expr.name, self.scope)
        # 已知函数/导入，以及任何非缺失值继续沿原语义；本方法也不覆盖state已有值。
        if (value.functions or value.points or value.init - {'unbound', 'tdz'}
                or '#' not in cell):
            return value
        declared_scope, name = cell.rsplit('#', 1)
        owner = self.resolver.layouts.get(declared_scope)
        if (owner is None or owner.owner == self.fn.id
                or name not in dict(owner.bindings)):
            return value
        # 仅接受当前词法链里的祖先声明，external/未解决nonlocal/同名其他函数均不能借此复活。
        current, visited = self.scope, set()
        while current is not None and current not in visited:
            self.budget.poll()
            if current == declared_scope:
                reason = 'ambient_lexical_binding_unavailable'
                role = dict(owner.bindings)[name]
                invalid = 'unbound' if self.fn.language == 'python' else 'tdz'
                initializations = {'value', invalid}
                if self.fn.language == 'javascript' and role == 'var':
                    # var在祖先调用环境中可为undefined；不能制造let/const的TDZ规则。
                    initializations = {'value', 'undefined'}
                self.state = replace(self.state, unknowns=self.state.unknowns | {reason})
                return replace(Value.unknown(reason), init=frozenset(initializations))
            visited.add(current)
            layout = self.resolver.layouts.get(current)
            current = layout.parent if layout else None
        return value

    # 先有界求接收者及索引再生成写位置，字段链超限保守失精度，不猜唯一对象。
    def place(self, expr, depth=0):
        if expr.kind in ("field", "optional_field"):
            cursor, path_depth = expr, 0
            while cursor.kind in ("field", "optional_field") and cursor.args:
                path_depth += 1
                cursor = cursor.args[0]
            if path_depth > self.bounds.field_depth:
                self.unknown_effect("field_path_widened")
                return Place("unknown")
        if expr.kind == "name":
            return Place("cell", self.resolver.cell(self.fn.id, expr.name, self.scope, for_write=True))
        if expr.kind in ("field", "optional_field"):
            obj = self.eval(expr.args[0], depth + 1)
            if obj.path_depth >= self.bounds.field_depth:
                self.unknown_effect("field_path_widened", (obj,))
                return Place("unknown")
            key = expr.name or None
            if not key and len(expr.args) > 1:
                index = self.eval(expr.args[1], depth + 1)
                if index.constants is not None and len(index.constants) == 1:
                    atom = next(iter(index.constants))
                    if atom.kind in ("str", "int"):
                        key = str(atom.value)
            return Place("field", points=obj.points or frozenset((ANY,)), key=key)
        return Place("unknown")

    def read_place(self, place, expr):
        if place.kind == "cell":
            value = dict(self.state.store).get(place.cell)
            if value is None:
                value = self.ambient_fallback(place.cell, expr)
                if value.functions or value.points:
                    self.state = replace(self.state, unknowns=self.state.unknowns | {"ambient_binding_assumed"})
            invalid = value.init & {"unbound", "tdz"}
            if invalid:
                self.may_raise("read_" + sorted(invalid)[0], certain=not bool(value.init & {"value", "undefined"}))
            return value
        if place.kind == "field":
            if place.points and all(p.startswith("module:") for p in place.points) and place.key is not None:
                return self.resolver.module_member(place.points, place.key)
            heap = dict(self.state.heap)
            values = []
            for address in place.points:
                obj = heap.get(address)
                if obj is None or not obj.plain:
                    values.append(self.unknown_effect("property_access_unknown"))
                else:
                    values.append(obj.read(place.key, self.bounds))
            return combine(values, self.bounds)
        return self.unknown_effect("read_place_unknown")

    # 只有必须写、单点、明确字段且对象唯一未逃逸时强写；const非法改写可使正常路径中止。
    def write_place(self, place, value, definition, *, must=True):
        if place.kind == "cell":
            current = dict(self.state.store).get(place.cell)
            if self.fn.language == "javascript" and self.resolver.is_const(place.cell) and current is not None and "value" in current.init:
                self.may_raise("const_write", certain=True)
                return
            self.state = self.state.put(place.cell, value, definition, weak=not must, bounds=self.bounds)
        elif place.kind == "field":
            heap = dict(self.state.heap)
            if ANY in place.points or not place.points:
                self.unknown_effect("field_write_target_unknown", (value,))
            for address in place.points:
                obj = heap.get(address)
                if obj is None or not obj.plain:
                    self.unknown_effect("field_write_receiver_unknown", (value,))
                    continue
                strong = (must and len(place.points) == 1 and place.key is not None and obj.singleton and not obj.escaped)
                self.state = self.state.object(address, obj.write(place.key, value, self.bounds, strong=strong))
        else:
            self.unknown_effect("write_place_unknown", (value,))

    # 默认模式、容器解构及rest分别传播，声明初始化与后续赋值遵守不同规则。
    def assign(self, target, value, definition, depth=0, *, declaration=False):
        self.budget.poll(depth=depth)
        if target.kind == "default_pattern":
            test = value.types <= {"undefined"} and bool(value.types)
            if test:
                value = self.eval(target.args[1], depth + 1)
            elif "undefined" in value.types or not value.types:
                original = self.state
                fallback = self.eval(target.args[1], depth + 1)
                self.state = original.join(self.state, self.bounds)
                value = value.join(fallback, self.bounds)
            return self.assign(target.args[0], value, definition, depth + 1, declaration=declaration)
        if target.kind in ("array", "object"):
            pairs = enumerate(target.args) if target.kind == "array" else (
                (target.args[i].atom[1] if target.args[i].atom is not None else None, target.args[i + 1])
                for i in range(0, len(target.args) - 1, 2))
            for key, child in pairs:
                item = self.read_place(Place("field", points=value.points or frozenset((ANY,)),
                                              key=str(key) if key is not None else None), target)
                self.assign(child, item, definition, depth + 1, declaration=declaration)
            return
        if target.kind == "spread":
            for child in target.args:
                self.assign(child, value.lose("rest_shape_unknown"), definition, depth + 1, declaration=declaration)
            return
        place = self.place(target, depth + 1)
        if declaration and place.kind == "cell":
            self.state = self.state.put(place.cell, value, definition)
        else:
            self.write_place(place, value, definition)

    def _branch_eval(self, expression, state, depth):
        # 分支保留调用方明确注入的求值器类型；规则来源/模型不能在条件分支退回基类未知。
        branch = type(self)(self.fn, self.resolver, self.registry, self.budget, state,
                           self.scope, self.context, self.invoke, self.evidence)
        value = branch.eval(expression, depth + 1)
        self.exceptional = self.exceptional.join(branch.exceptional, self.bounds)
        return value, branch.state, branch.normal

    # 遵守逻辑／条件／可选链短路并分别合并分支状态；实参按顺序求值，未知构造和挂起体不被模拟成普通纯值。
    def eval(self, expr, depth=0):
        self.budget.poll(depth=depth)
        if not self.normal:
            return Value.unknown("unreachable_after_exception")
        k, args = expr.kind, expr.args
        parents = [a.id for a in args]
        if k == "literal":
            value = Value.literal(*expr.atom) if expr.atom is not None else Value.unknown("literal_missing")
        elif k == "name":
            cell = self.resolver.cell(self.fn.id, expr.name, self.scope)
            value = dict(self.state.store).get(cell)
            if value is None and cell.startswith("external#"):
                value = self.registry.external(self.scope, expr.name)
            if value is None:
                value = self.ambient_fallback(cell, expr)
            parents = list(dict(self.state.definitions).get(cell, ()))
            invalid = value.init & {"unbound", "tdz"}
            if invalid:
                self.may_raise("read_" + sorted(invalid)[0], certain=not bool(value.init & {"value", "undefined"}))
        elif k == "function":
            value = Value(functions=frozenset((expr.name,)), types=frozenset(("function",)))
        elif k == "slice_read":
            # 仅对已证标量字符串/字节和有限整数/null索引做内建切片；不触发目标对象协议。
            values = [self.eval(x, depth + 1) for x in args]
            if not self.normal:
                value = Value.unknown("slice_arguments_raised")
            elif len(values) != 4 or not values[0].types or values[0].points or not values[0].types <= {"str", "bytes"}:
                value = self.unknown_effect("slice_receiver_or_shape_unknown", values)
            elif any(v.constants is None or not v.constants or len(v.constants) != 1 for v in values[1:]):
                value = self.unknown_effect("slice_index_unknown", values)
            else:
                indices = [next(iter(v.constants)) for v in values[1:]]
                if any(not (a.kind == 'null' and a.value is None or a.kind == 'int' and type(a.value) is int
                            and a.value.bit_length() <= 4096) for a in indices):
                    value = self.unknown_effect("slice_index_protocol_unknown", values)
                elif indices[2].value == 0:
                    self.may_raise("slice_step_zero", certain=True)
                    value = Value.unknown("slice_step_zero")
                else:
                    base = values[0]
                    constants = None
                    if base.constants is not None and len(base.constants) <= self.bounds.constants:
                        constants = set()
                        for a in base.constants:
                            self.budget.poll()
                            if a.kind not in ('str', 'bytes') or type(a.value) not in (str, bytes) or len(a.value) > 4096:
                                constants = None; break
                            constants.add(Atom(a.kind, a.value[slice(*(a.value for a in indices))]))
                    value = replace(base, constants=None if constants is None else frozenset(constants),
                                    points=frozenset(), functions=frozenset(), guarantees=frozenset())
        elif k == "comprehension":
            # 外层iterable按语言顺序求一次；内部绑定target不是外层读取，主体仍明确不透明。
            parents = [args[0].id] if args else []
            values = [self.eval(args[0], depth + 1)] if args else []
            if not self.normal:
                value = Value.unknown("comprehension_iterable_raised")
            elif expr.labels and expr.labels[0] == 'GeneratorExp':
                self.may_raise('comprehension_iterator_creation_unknown')
                self.state = replace(self.state, unknowns=self.state.unknowns | {'comprehension_body_deferred'})
                value = Value(types=frozenset(('generator',)), unknowns=frozenset(('comprehension_body_deferred',)))
            else:
                value = self.unknown_effect("comprehension_effects_unknown", values)
                # NamedExpr可能写外层，但循环可能为空；弱更新保留unbound/旧值，不伪造已执行主体。
                for marker in args[1:]:
                    self.budget.poll()
                    if marker.kind == 'assign_expr' and marker.args and marker.args[0].kind == 'name':
                        target = marker.args[0]
                        cell = self.resolver.cell(self.fn.id, target.name, self.scope, for_write=True)
                        self.state = self.state.put(cell, self.state.get(cell).join(
                            Value.unknown('comprehension_binding_unknown'), self.bounds), weak=True, bounds=self.bounds)
        elif k in ("field", "optional_field"):
            cursor, path_depth = expr, 0
            while cursor.kind in ("field", "optional_field") and cursor.args:
                path_depth += 1
                cursor = cursor.args[0]
            if path_depth > self.bounds.field_depth:
                values = [self.eval(x, depth + 1) for x in args]
                return self.record(expr, self.unknown_effect("field_path_widened", values), parents)
            receiver = self.eval(args[0], depth + 1)
            if receiver.path_depth >= self.bounds.field_depth:
                values = [receiver, *(self.eval(x, depth + 1) for x in args[1:])]
                return self.record(expr, self.unknown_effect("field_path_widened", values), parents)
            nullish = receiver.truth(self.fn.language, nullish=True) if k == "optional_field" else False
            if nullish is True:
                value = Value.literal("undefined", None)
            else:
                before = self.state
                key = expr.name or None
                if not key and len(args) > 1:
                    index = self.eval(args[1], depth + 1)
                    if index.constants is not None and len(index.constants) == 1:
                        atom = next(iter(index.constants))
                        if atom.kind in ("str", "int"):
                            key = str(atom.value)
                value = self.read_place(Place("field", points=receiver.points or frozenset((ANY,)), key=key), expr)
                value = replace(value, path_depth=max(value.path_depth, receiver.path_depth + 1))
                if nullish is None:
                    self.state = before.join(self.state, self.bounds)
                    value = value.join(Value.literal("undefined", None), self.bounds)
        elif k in ("array", "object", "set"):
            values = [self.eval(x, depth + 1) for x in args]
            address = stable_id("allocation", self.fn.id, self.context, expr.id)
            previous = dict(self.state.heap).get(address)
            obj = HeapObject(singleton=previous is None, plain=k in ("array", "object"))
            if k == "object":
                for i in range(0, len(values) - 1, 2):
                    keyval = values[i]
                    key = None
                    if keyval.constants is not None and len(keyval.constants) == 1:
                        atom = next(iter(keyval.constants))
                        if atom.kind in ("str", "int"):
                            key = str(atom.value)
                    obj = obj.write(key, values[i + 1], self.bounds, strong=True)
            else:
                for i, item in enumerate(values):
                    obj = obj.write(str(i), item, self.bounds, strong=True)
            if previous is not None:
                obj = replace(previous.join(obj, self.bounds), singleton=False)
            self.state = self.state.object(address, obj)
            value = Value(points=frozenset((address,)), types=frozenset((k,)))
        elif k == "logical":
            value = self.eval(args[0], depth + 1)
            parents = [args[0].id]
            for rhs in args[1:]:
                if not self.normal:
                    # 左值或前一必要右值已确定异常，不能再创建可达分支来复活正常完成。
                    break
                choice = self.truth(value, nullish=expr.name == "??")
                if not self.normal:
                    break
                take = choice if expr.name in ("and", "&&", "??") else (None if choice is None else not choice)
                if take is True:
                    parents.append(rhs.id)
                    value = self.eval(rhs, depth + 1)
                elif take is None:
                    parents.append(rhs.id)
                    alternate, state, _normal = self._branch_eval(rhs, self.state, depth)
                    self.state = self.state.join(state, self.bounds)
                    value = value.join(alternate, self.bounds)
        elif k == "conditional":
            condition = self.eval(args[0], depth + 1)
            parents = [args[0].id]
            if not self.normal:
                # 条件表达式的确定异常已结束本路径；不求truth也不求任一结果分支。
                value = Value.unknown('conditional_condition_raised')
            else:
                choice = self.truth(condition)
                if not self.normal:
                    value = Value.unknown('conditional_truth_raised')
                elif choice is not None:
                    chosen = args[1] if choice else args[2]
                    parents.append(chosen.id)
                    value = self.eval(chosen, depth + 1)
                else:
                    parents.extend((args[1].id, args[2].id))
                    left, ls, ln = self._branch_eval(args[1], self.state, depth)
                    right, rs, rn = self._branch_eval(args[2], self.state, depth)
                    self.state, self.normal = ls.join(rs, self.bounds), ln or rn
                    value = left.join(right, self.bounds)
        elif k in ("binary", "compare_chain"):
            if k == "binary":
                left, right = self.eval(args[0], depth + 1), self.eval(args[1], depth + 1)
                value = binary(expr.name, left, right, self.fn.language, self.bounds)
            else:
                left = self.eval(args[0], depth + 1)
                value = Value.literal("bool", True)
                for label, child in zip(expr.labels, args[1:]):
                    right = self.eval(child, depth + 1)
                    comparison = binary(label, left, right, self.fn.language, self.bounds)
                    value = replace(value.join(comparison, self.bounds), types=frozenset(("bool",)))
                    if comparison.truth(self.fn.language) is False:
                        value = comparison
                        break
                    left = right
            if value.unknowns:
                value = self.unknown_effect("operator_effect_unknown", (value,))
        elif k == "unary":
            value = self.eval(args[0], depth + 1)
            if expr.name in ("Not", "!"):
                truth = value.truth(self.fn.language)
                value = replace(value, constants=frozenset((Atom("bool", not truth),)) if truth is not None else None,
                                points=frozenset(), functions=frozenset(), guarantees=frozenset(), types=frozenset(("bool",)))
            elif expr.name in ("USub", "-"):
                value = binary("-", Value.literal("int", 0), value, self.fn.language, self.bounds)
            elif expr.name in ("UAdd", "+"):
                value = value.lose("unary_coercion_unknown") if not value.types <= {"int", "float"} else value
            elif expr.name == "typeof":
                value = replace(value, constants=None, types=frozenset(("str",)), guarantees=frozenset())
            else:
                value = self.unknown_effect("unary_effect_unknown", (value,))
        elif k in ("assign_expr", "augment_expr", "update"):
            target = args[0]
            if k == "assign_expr":
                value = self.eval(args[1], depth + 1)
                self.assign(target, value, expr.id)
            else:
                place = self.place(target, depth + 1)  # exactly once, before RHS
                old = self.read_place(place, target)
                logical = k == "augment_expr" and expr.name in ("&&=", "||=", "??=")
                if logical:
                    choice = old.truth(self.fn.language, nullish=expr.name == "??=")
                    take_rhs = (not choice) if expr.name == "||=" and choice is not None else choice
                    if take_rhs is False:
                        value = old
                    else:
                        before = self.state
                        value = self.eval(args[1], depth + 1)
                        self.write_place(place, value, expr.id)
                        if take_rhs is None:
                            self.state = before.join(self.state, self.bounds)
                            value = old.join(value, self.bounds)
                else:
                    rhs = self.eval(args[1], depth + 1) if len(args) > 1 else Value.literal("int", 1)
                    op = expr.name.rstrip("=") if k == "augment_expr" else "-" if "--" in expr.name else "+"
                    value = binary(op, old, rhs, self.fn.language, self.bounds)
                    self.write_place(place, value, expr.id)
                if k == "update" and "postfix" in expr.labels:
                    value = old
        elif k in ("call", "optional_call", "construct"):
            callee = self.eval(args[0], depth + 1)
            choice = callee.truth(self.fn.language, nullish=True) if k == "optional_call" else False
            if choice is True:
                value = Value.literal("undefined", None)
            else:
                before = self.state
                actual = tuple(self.eval(x, depth + 1) for x in args[1:])
                if self.normal:
                    request = CallRequest(self.fn.id, self.context, expr.id, expr.origin, callee, actual, expr.labels, self.state,
                                          tuple(stable_id("proof", self.fn.id, self.context, x.id) for x in args[1:]))
                    outcome = self.invoke(request)
                    value, self.state = outcome.value, outcome.state
                    if outcome.may_throw:
                        thrown = outcome.exceptional or self.state
                        self.exceptional = self.exceptional.join(
                            thrown.put("$exception", Value.unknown("callee_may_throw")), self.bounds)
                    self.normal = self.normal and outcome.returns_normally
                    if k == "construct":
                        value = self.unknown_effect("constructor_semantics_unknown", (value,))
                    if choice is None:
                        self.state = before.join(self.state, self.bounds)
                        value = value.join(Value.literal("undefined", None), self.bounds)
                    return self.record(expr, value, parents, outcome.model_refs,
                                       external_parents=outcome.evidence_parents, summary_refs=outcome.summary_refs)
                value = Value.unknown("arguments_raised")
        elif k == "sequence":
            value = Value.literal("undefined", None)
            for arg in args:
                value = self.eval(arg, depth + 1)
        elif k in ("await", "yield"):
            values = [self.eval(x, depth + 1) for x in args]
            value = self.unknown_effect("suspension_or_resume_unknown", values)
        elif k in ("format", "spread", "opaque", "unknown"):
            values = [self.eval(x, depth + 1) for x in args]
            value = self.unknown_effect(expr.name or k + "_unknown", values,
                                        dynamic_scope=expr.name in ("exec", "eval", "dynamic_scope"))
        else:
            value = self.unknown_effect("expression_kind_unknown")
        return self.record(expr, value, parents)

    # CFG角色决定条件、迭代、catch和完成处理；返回／抛出值和异常状态独立记录。
    def statement(self, statement, role="statement"):
        s = statement
        if s is None:
            return Outcome(self.state, self.exceptional, None, self.normal)
        kind, condition = s.kind, None
        if role == "condition" and kind in ("if", "while", "do", "for"):
            condition = self.truth(self.eval(s.expressions[0]))
        elif role == "iteration":
            # Iterator source is evaluated once by the predecessor iterator block.
            self.state = replace(self.state, unknowns=self.state.unknowns | {"iteration_protocol_unknown"})
            self.may_raise("iteration_protocol_unknown")
        elif kind in ("assign", "declare"):
            imported = None
            if self.fn.language == "javascript" and s.targets and s.targets[0].kind == "name" and s.expressions:
                rhs = s.expressions[0]
                if rhs.kind == "call" and rhs.args and rhs.args[0].kind == "name" and rhs.args[0].name == "require":
                    require_cell = self.resolver.cell(self.fn.id, "require", self.scope)
                    if require_cell.startswith("external#"):
                        imported = self.resolver.import_value(self.fn.id, s.targets[0].name)
            value = imported if imported is not None else (
                self.eval(s.expressions[0]) if s.expressions else Value.missing("unbound"))
            if self.normal:
                for target in s.targets:
                    self.assign(target, value, s.id, declaration=kind == "declare")
        elif kind == "augment":
            place = self.place(s.targets[0])
            left = self.read_place(place, s.targets[0])
            right = self.eval(s.expressions[0])
            value = binary(s.name, left, right, self.fn.language, self.bounds)
            if value.unknowns:
                value = self.unknown_effect("augmented_operator_unknown", (value,))
            self.write_place(place, value, s.id)
        elif kind == "delete":
            for target in s.targets:
                self.assign(target, Value.missing("unbound" if self.fn.language == "python" else "undefined"), s.id)
        elif kind == "function":
            for expression in s.expressions:
                self.eval(expression)
            value = Value(functions=frozenset((s.name,)), types=frozenset(("function",)))
            if "decorated" in s.labels:
                value = self.unknown_effect("decorator_replacement_unknown", (value,))
            for target in s.targets:
                self.assign(target, value, s.id, declaration=True)
        elif kind in ("return", "throw"):
            value = self.eval(s.expressions[0]) if s.expressions else Value.literal(
                "null" if self.fn.language == "python" else "undefined", None)
            if self.normal:
                self.state = self.state.put("$return" if kind == "return" else "$exception", value, s.id)
                if kind == "throw":
                    self.exceptional = self.exceptional.join(self.state, self.bounds)
        elif kind == "enter_scope":
            for cell, value in self.resolver.initialization(s.name):
                if cell in dict(self.state.store):
                    self.state = replace(self.state, unknowns=self.state.unknowns | {"reentered_lexical_cell"})
                self.state = self.state.put(cell, value)
        elif kind == "catch_bind":
            if self.fn.language == "javascript" and self.scope != self.fn.id:
                for cell, value in self.resolver.initialization(self.scope):
                    self.state = self.state.put(cell, value)
            if s.name:
                cell = self.resolver.cell(self.fn.id, s.name, self.scope, for_write=True)
                self.state = self.state.put(cell, self.state.get("$exception"), s.id)
        elif kind == "iterator":
            value = self.eval(s.expressions[0])
            self.state = self.state.put("$iterator:" + s.name, value)
            self.unknown_effect("iteration_protocol_unknown", (value,))
        elif kind == "iterate_bind":
            value = self.state.get("$iterator:" + s.name).lose("iterator_value_unknown")
            value = value.join(Value.unknown("iterator_value_unknown"), self.bounds)
            for target in s.targets:
                self.assign(target, value, s.id, declaration=True)
        elif kind == "switch_value":
            self.state = self.state.put("$switch:" + s.name, self.eval(s.expressions[0]), s.id)
        elif kind == "switch_test":
            value = binary("===", self.state.get("$switch:" + s.name), self.eval(s.expressions[0]),
                           self.fn.language, self.bounds)
            condition = value.truth(self.fn.language)
        elif kind == "import":
            value = self.resolver.import_value(self.fn.id, s.name) or Value.unknown("import_unresolved")
            self.state = self.state.put(self.resolver.cell(self.fn.id, s.name, self.scope, for_write=True), value, s.id)
            self.state = replace(self.state, unknowns=self.state.unknowns | {"module_initialization_assumed"})
        elif kind == "assert":
            value = self.eval(s.expressions[0])
            condition = value.truth(self.fn.language)
            if condition is not True:
                self.may_raise("assertion_may_fail", certain=condition is False)
        elif kind in ("opaque", "opaque_effect", "context_enter", "class"):
            values = [self.eval(x) for x in s.expressions]
            value = self.unknown_effect(s.name or kind + "_unknown", values, dynamic_scope=s.name == "dynamic_scope")
            for target in s.targets:
                self.assign(target, value, s.id, declaration=True)
        elif kind == "eval":
            for expr in s.expressions:
                self.eval(expr)
        elif kind not in ("pass", "global", "nonlocal", "break", "continue"):
            self.unknown_effect("statement_kind_unknown")
        if kind == "return":
            displayed = self.state.get("$return")
        elif kind == "throw":
            displayed = self.state.get("$exception")
        else:
            values = [self.state.get(self.resolver.cell(self.fn.id, t.name, self.scope, for_write=True))
                      for t in s.targets if t.kind == "name"]
            displayed = combine(values, self.bounds) if values else Value(types=frozenset(("control",)))
        self.record(Expr(s.id, s.kind, s.origin), displayed, [x.id for x in s.expressions])
        return Outcome(self.state, self.exceptional, condition, self.normal)
