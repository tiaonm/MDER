# 结构化控制图为normal／return／throw和break／continue分别生成finally续接，表达式短路边也单独记录。
"""Structured control graph with completion-specific finally continuations."""

from dataclasses import dataclass, replace
from .ir import Statement, Expr, Origin, SemanticError, stable_id
from .limits import BudgetStop
from .bindings import handler_scope


@dataclass(frozen=True)
class Block:
    id: str
    operation: Statement | None
    scope: str
    role: str


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    kind: str


@dataclass(frozen=True)
class ExprEdge:
    source: str
    target: str
    kind: str


@dataclass(frozen=True)
class CFG:
    function_id: str
    blocks: tuple[Block, ...]
    edges: tuple[Edge, ...]
    expression_edges: tuple[ExprEdge, ...]
    entry: str
    normal_exit: str
    return_exit: str
    throw_exit: str

    def block(self, key):
        return next(x for x in self.blocks if x.id == key)


@dataclass(frozen=True)
class Routes:
    return_to: str
    throw_to: str
    loops: tuple[tuple[str, str, str | None], ...] = ()

    # 从内向外选择合法循环／标签目标，switch无continue目标时继续找外层循环。
    def abrupt(self, kind, label=""):
        for name, break_to, continue_to in reversed(self.loops):
            if not label or label == name:
                if kind == "continue" and continue_to is None and not label:
                    continue
                return break_to if kind == "break" else continue_to
        return None


class Builder:
    def __init__(self, function, resolver, budget):
        self.fn, self.resolver, self.budget = function, resolver, budget
        self.blocks, self.edges, self.expression_edges = [], [], []
        self.expression_seen = set()
        self.operations = 0
        self.ordinal = 0

    # 块、操作及表达式边累计计预算，不因一个语句复制为多个finally续接而免费。
    def block(self, operation, scope, role="statement"):
        self.budget.poll()
        if len(self.blocks) >= self.budget.bounds.blocks_per_function:
            raise BudgetStop("function_cfg_blocks")
        self.ordinal += 1
        key = stable_id("b", self.fn.id, self.ordinal, role,
                        operation.id if operation is not None else "")
        self.budget.graph(nodes=1)
        self.blocks.append(Block(key, operation, scope, role))
        if operation is not None:
            self.budget.operation(self.fn.id)
            self.operations += 1
            if self.operations > self.budget.bounds.operations_per_function:
                raise BudgetStop("function_operations")
            for expr in operation.expressions:
                self.expr_control(expr)
        return key

    def edge(self, source, target, kind="normal"):
        if target is None:
            raise SemanticError("control_target_missing", kind)
        self.budget.graph(edges=1)
        self.edges.append(Edge(source, target, kind))

    # 记录逻辑短路、条件、可选链和挂起恢复的表达式依赖，不把所有操作数都视为无条件求值。
    def expr_control(self, expr):
        pending = [(expr, 0)]
        while pending:
            x, depth = pending.pop()
            self.budget.poll(depth=depth)
            if x.id in self.expression_seen:
                continue
            self.expression_seen.add(x.id)
            for i, arg in enumerate(x.args):
                kind = "operand"
                if x.kind == "logical" and i > 0:
                    kind = "short_circuit_" + x.name
                elif x.kind == "conditional" and i > 0:
                    kind = "true" if i == 1 else "false"
                elif x.kind in ("optional_field", "optional_call") and i > 0:
                    kind = "non_nullish"
                elif x.kind in ("await", "yield"):
                    kind = "suspend_resume"
                self.budget.graph(edges=1)
                self.expression_edges.append(ExprEdge(x.id, arg.id, kind))
                pending.append((arg, depth + 1))

    def synthetic(self, template, kind, *, expressions=(), targets=(), name=""):
        return Statement(stable_id("synth", template.id, kind, name, self.ordinal), kind,
                         Origin("derived", template.origin.path, template.origin.file_sha256,
                                premises=(template.id,)), tuple(expressions), tuple(targets), name=name)

    def sequence(self, rows, after, routes, scope, depth=0):
        self.budget.poll(depth=depth)
        target = after
        for s in reversed(rows):
            target = self.statement(s, target, routes, scope, depth + 1)
        return target

    def wrap(self, cleanup, target, outer, scope, depth):
        return self.sequence(cleanup, target, outer, scope, depth + 1) if cleanup else target

    # 按完成目标缓存cleanup续接；return、异常和循环跳转各自先经过相应finally。
    def final_routes(self, cleanup, normal, routes, scope, depth):
        if not cleanup:
            return normal, routes
        memo = {}

        def wrapped(target):
            if target is None:
                return None
            if target not in memo:
                memo[target] = self.wrap(cleanup, target, routes, scope, depth)
            return memo[target]
        new = Routes(wrapped(routes.return_to), wrapped(routes.throw_to),
                     tuple((label, wrapped(br), wrapped(co)) for label, br, co in routes.loops))
        return wrapped(normal), new

    # 按语句形态建控制分支与异常路径；with未知退出可能抑制异常，保留两类完成。
    def statement(self, s, after, routes, scope, depth):
        self.budget.poll(depth=depth)
        kind = s.kind
        if kind == "block":
            scope = s.id if self.fn.language == "javascript" else scope
            entry = self.sequence(s.body, after, routes, scope, depth + 1)
            init = self.block(self.synthetic(s, "enter_scope", name=scope), scope, "scope")
            self.edge(init, entry)
            return init
        if kind == "if":
            node = self.block(s, scope, "condition")
            self.edge(node, self.sequence(s.body, after, routes, scope, depth + 1), "true")
            self.edge(node, self.sequence(s.alternate, after, routes, scope, depth + 1), "false")
            self.edge(node, routes.throw_to, "exception")
            return node
        if kind in ("while", "do", "for", "for_each"):
            loop_scope = s.id if self.fn.language == "javascript" and kind in ("for", "for_each") else scope
            condition = self.block(s, loop_scope, "iteration" if kind == "for_each" else "condition")
            step = condition
            if kind == "for":
                update = self.synthetic(s, "eval", expressions=s.expressions[1:])
                step = self.block(update, loop_scope, "update")
                self.edge(step, condition)
                self.edge(step, routes.throw_to, "exception")
            loop_label = s.labels[-1][6:] if s.labels and s.labels[-1].startswith("label:") else ""
            inner = replace(routes, loops=(*routes.loops, (loop_label, after, step)))
            body_entry = self.sequence(s.body, step, inner, loop_scope, depth + 1)
            if kind == "for_each":
                assign = self.block(self.synthetic(s, "iterate_bind", targets=s.targets, name=s.id),
                                    loop_scope, "iteration_value")
                self.edge(assign, body_entry)
                self.edge(assign, routes.throw_to, "exception")
                body_entry = assign
            exhausted = self.sequence(s.alternate if kind != "for" else (), after, routes, scope, depth + 1)
            self.edge(condition, body_entry, "true")
            self.edge(condition, exhausted, "false")
            self.edge(condition, routes.throw_to, "exception")
            entry = body_entry if kind == "do" else condition
            if kind == "for_each":
                iterator = self.block(self.synthetic(s, "iterator", expressions=s.expressions, name=s.id),
                                      loop_scope, "iterator")
                self.edge(iterator, condition)
                self.edge(iterator, routes.throw_to, "exception")
                entry = iterator
            if kind == "for":
                entry = self.sequence(s.alternate, entry, routes, loop_scope, depth + 1)
            if loop_scope != scope:
                init = self.block(self.synthetic(s, "enter_scope", name=loop_scope), loop_scope, "scope")
                self.edge(init, entry)
                entry = init
            return entry
        if kind == "label":
            if len(s.body) == 1 and s.body[0].kind in ("while", "do", "for", "for_each"):
                loop = replace(s.body[0], labels=(*s.body[0].labels, "label:" + s.name))
                return self.statement(loop, after, routes, scope, depth + 1)
            inner = replace(routes, loops=(*routes.loops, (s.name, after, None)))
            return self.sequence(s.body, after, inner, scope, depth + 1)
        if kind == "switch":
            routes_in = replace(routes, loops=(*routes.loops, ("", after, None)))
            entries = []
            fall = after
            for handler in reversed(s.handlers):
                fall = self.sequence(handler.body, fall, routes_in, scope, depth + 1)
                entries.append((handler, fall))
            entries.reverse()
            default = next((entry for h, entry in entries if h.catch_all), after)
            dispatch = default
            for handler, entry in reversed(entries):
                if handler.test is None:
                    continue
                test = self.synthetic(s, "switch_test", expressions=(handler.test,), name=s.id)
                node = self.block(test, scope, "condition")
                self.edge(node, entry, "true")
                self.edge(node, dispatch, "false")
                self.edge(node, routes.throw_to, "exception")
                dispatch = node
            node = self.block(self.synthetic(s, "switch_value", expressions=s.expressions, name=s.id), scope)
            self.edge(node, dispatch)
            self.edge(node, routes.throw_to, "exception")
            return node
        if kind == "try":
            normal, final = self.final_routes(s.cleanup, after, routes, scope, depth)
            else_entry = self.sequence(s.alternate, normal, final, scope, depth + 1)
            catch_entries = []
            for h in s.handlers:
                hs = handler_scope(self.fn.id, h) if self.fn.language == "javascript" else scope
                hroutes, hnormal = final, normal
                if h.name and self.fn.language == "python":
                    target = Expr(stable_id("exception-name", s.id, h.name), "name", h.origin, name=h.name)
                    delete = self.synthetic(s, "delete", targets=(target,), name=h.name)
                    hnormal, hroutes = self.final_routes((delete,), normal, final, hs, depth)
                body_entry = self.sequence(h.body, hnormal, hroutes, hs, depth + 1)
                bind = self.block(self.synthetic(s, "catch_bind", name=h.name), hs, "catch")
                self.edge(bind, body_entry)
                catch_entries.append((h, bind))
            if catch_entries:
                dispatch = self.block(None, scope, "exception_dispatch")
                for h, entry in catch_entries:
                    self.edge(dispatch, entry, "handler")
                    if h.catch_all:
                        break
                if not any(h.catch_all for h, _ in catch_entries):
                    self.edge(dispatch, final.throw_to, "unhandled")
            else:
                dispatch = final.throw_to
            return self.sequence(s.body, else_entry, replace(final, throw_to=dispatch), scope, depth + 1)
        if kind == "with":
            # Unknown exit may suppress an exception. Preserve both completions.
            exit_normal = self.block(self.synthetic(s, "opaque_effect", name="context_exit"), scope)
            self.edge(exit_normal, after)
            self.edge(exit_normal, routes.throw_to, "exception")
            exit_throw = self.block(self.synthetic(s, "opaque_effect", name="context_exit"), scope)
            self.edge(exit_throw, after, "suppressed")
            self.edge(exit_throw, routes.throw_to, "exception")
            wrapped_normal, wrapped = self.final_routes(
                (self.synthetic(s, "opaque_effect", name="context_exit"),), after, routes, scope, depth)
            inner = replace(wrapped, throw_to=exit_throw)
            body_entry = self.sequence(s.body, wrapped_normal, inner, scope, depth + 1)
            enter = self.block(self.synthetic(s, "context_enter", expressions=s.expressions, targets=s.targets), scope)
            self.edge(enter, body_entry)
            self.edge(enter, routes.throw_to, "exception")
            return enter
        node = self.block(s, scope)
        if kind == "return":
            self.edge(node, routes.return_to, "return")
            self.edge(node, routes.throw_to, "exception")
        elif kind == "throw":
            self.edge(node, routes.throw_to, "throw")
        elif kind in ("break", "continue"):
            target = routes.abrupt(kind, s.name)
            if target is None:
                raise SemanticError("control_target_unresolved", kind + ":" + s.name)
            self.edge(node, target, kind)
        else:
            self.edge(node, after)
            if kind not in ("pass", "function", "global", "nonlocal", "enter_scope"):
                self.edge(node, routes.throw_to, "exception")
        return node

    # 先建独立正常／返回／抛出出口，再逆向连接函数体，未解决跳转不能凭空补边。
    def finish(self):
        self.budget.function(self.fn.id)
        normal = self.block(None, self.fn.id, "normal_exit")
        returns = self.block(None, self.fn.id, "return_exit")
        throws = self.block(None, self.fn.id, "throw_exit")
        entry = self.sequence(self.fn.body, normal, Routes(returns, throws), self.fn.id)
        return CFG(self.fn.id, tuple(self.blocks), tuple(self.edges), tuple(self.expression_edges),
                   entry, normal, returns, throws)


def build(function, resolver, budget):
    return Builder(function, resolver, budget).finish()
