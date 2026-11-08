# 调用图反映解析出的函数目标集合；导入循环与调用递归是不同关系，不可混判。
"""Call target sets and iterative SCCs; import cycles are not call recursion."""

from dataclasses import dataclass
from .domain import Value, State
from .ir import Origin

UNKNOWN_CALLEE = "*"


# 一次抽象调用携带调用者、上下文、参数与状态，不是真实函数调用请求。
@dataclass(frozen=True)
class CallRequest:
    caller: str
    context: tuple[str, ...]
    site: str
    origin: Origin
    callee: Value
    arguments: tuple[Value, ...]
    labels: tuple[str, ...]
    state: State
    argument_steps: tuple[str, ...] = ()


# 同时保留正常值／状态及可抛异常状态，不能把未知异常副作用吞成正常返回。
@dataclass(frozen=True)
class CallOutcome:
    value: Value
    state: State
    may_throw: bool = False
    returns_normally: bool = True
    model_refs: tuple[str, ...] = ()
    exceptional: State | None = None
    evidence_parents: tuple[str, ...] = ()
    summary_refs: tuple[str, ...] = ()


# 目标超限时在同一额度内预留unknown槽，不额外增一个槽偷偷扩大分母。
def target_set(value: Value, limit: int):
    known = sorted(value.functions - {UNKNOWN_CALLEE})
    incomplete = UNKNOWN_CALLEE in value.functions or not known or bool(value.unknowns)
    if len(known) + int(incomplete) > limit:
        # Reserve the unknown slot within the SAME limit, not limit + 1.
        return tuple(known[:max(0, limit - 1)]), True
    return tuple(known), incomplete


# 有限函数集合内维护已知边和未解析调用点，新增边才推进epoch使摘要可失效。
class CallGraph:
    # 所有函数先入图，即使当前没有边也保留单节点组件。
    def __init__(self, function_ids, budget):
        self.budget = budget
        self.edges = {f: set() for f in function_ids}
        self.unresolved_sites = set()
        self.epoch = 0

    # 仅向已知函数加边，逐边轮询／计量；不完整调用另留unresolved_sites。
    def record(self, caller, site, targets, incomplete):
        changed = False
        if incomplete:
            self.unresolved_sites.add((caller, site))
        for target in targets:
            self.budget.poll()
            if target in self.edges and target not in self.edges[caller]:
                self.budget.graph(edges=1)
                self.edges[caller].add(target)
                changed = True
        if changed:
            self.epoch += 1
        return changed

    # 迭代Kosaraju避免深递归占栈，排序遍历使结果稳定，并以被调用组件优先返回。
    def sccs(self):
        """Iterative Kosaraju, returned in callee-first condensation order."""
        visited, finished = set(), []
        for root in sorted(self.edges):
            if root in visited:
                continue
            visited.add(root)
            todo = [(root, iter(sorted(self.edges[root])))]
            while todo:
                self.budget.poll()
                node, children = todo[-1]
                target = next(children, None)
                if target is None:
                    finished.append(node)
                    todo.pop()
                elif target not in visited:
                    visited.add(target)
                    todo.append((target, iter(sorted(self.edges[target]))))
        reverse = {n: set() for n in self.edges}
        for node, children in self.edges.items():
            for target in children:
                reverse[target].add(node)
        seen, components = set(), []
        for root in reversed(finished):
            if root in seen:
                continue
            group, stack = [], [root]
            seen.add(root)
            while stack:
                self.budget.poll()
                node = stack.pop()
                group.append(node)
                for parent in sorted(reverse[node], reverse=True):
                    if parent not in seen:
                        seen.add(parent)
                        stack.append(parent)
            components.append(tuple(sorted(group)))
        return tuple(reversed(components))

    # 多节点SCC或单节点自环才算调用递归；普通孤立节点不是递归。
    def recursive(self, members):
        return len(members) > 1 or any(n in self.edges[n] for n in members)

    # 沿反向调用边找变化函数的全部依赖调用者，用于失效传播，不推断未解析的边。
    def reverse_closure(self, changed):
        result, pending = set(changed), list(changed)
        reverse = {f: set() for f in self.edges}
        for caller, targets in self.edges.items():
            for target in targets:
                reverse[target].add(caller)
        while pending:
            self.budget.poll()
            node = pending.pop()
            for caller in sorted(reverse.get(node, ())):
                if caller not in result:
                    result.add(caller)
                    pending.append(caller)
        return frozenset(result)
