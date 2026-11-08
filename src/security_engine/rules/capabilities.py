"""框架能力的有界词法传播；只解释参数/透明返回，不执行包装器。"""
from dataclasses import dataclass
from .bindings import expressions, field
from security_engine.semantics.limits import BudgetStop


ROLES = frozenset((
    'django.request', 'django.request.GET', 'django.request.POST', 'django.request.headers',
    'flask.request', 'flask.request.args', 'flask.request.form', 'flask.request.values', 'flask.request.json', 'flask.request.headers',
    'express.request', 'express.response', 'express.request.query', 'express.request.body',
    'express.request.params', 'express.request.headers',
))


def actual_slots(function, call):
    """明确位置/关键字绑定；展开、重复、缺参或复杂参数不会变成任意能力。"""
    args = call.args[1:]
    labels = call.labels or ('',) * len(args)
    if len(args) != len(labels) or len(args) > 128 or any(x in ('*', '**') for x in labels):
        return None
    positional, keywords = [], {}
    for label, value in zip(labels, args):
        if label:
            if label in keywords:
                return None
            keywords[label] = value
        else:
            positional.append(value)
    values, at, used = [], 0, set()
    for p in function.parameters:
        if p.kind in ('vararg', 'kwarg', 'rest', 'pattern'):
            return None
        if at < len(positional) and p.kind != 'keyword_only':
            if p.name in keywords:
                return None
            values.append(positional[at]); at += 1
        elif p.name in keywords and p.kind != 'positional_only':
            used.add(p.name); values.append(keywords[p.name])
        else:
            values.append(None)  # 默认值不被推测为框架对象。
    if (function.language == 'python' and at != len(positional)) or set(keywords) - used:
        return None
    return tuple(values)


@dataclass(frozen=True)
class CapabilityGap:
    function_id: str
    parameter: str
    origin: object
    reason: str


class CapabilityLinks:
    def __init__(self, bindings):
        self.b, self.gaps, self.proof = bindings, [], {}
        self.returning = set()
        # 安装的是私有解析辅助对象，不是向公共包或项目材料注册回调。
        bindings.capability_links = self
        self.calls = []
        for fn in bindings.program.functions:
            for stmt in bindings.statements(fn.body):
                for e in expressions(stmt):
                    bindings.budget.poll()
                    if e.kind in ('call', 'optional_call') and e.args:
                        if len(self.calls) >= 20000:
                            raise BudgetStop('framework_capability_call_population')
                        self.calls.append((fn, e))
        self.bind()

    def targets(self, call, caller):
        if caller.language == 'javascript':
            return self.b.js_links.targets(call.args[0], caller)
        return self.b.local_functions(call.args[0], caller)

    def bind(self):
        b = self.b
        base = dict(b.parameter_roles)
        derived = {}
        converged = False
        incoming = {}
        for _ in range(8):
            b.budget.poll()
            b.parameter_roles = {**base, **derived}
            incoming = {}
            edges = 0
            for caller, call in self.calls:
                b.budget.poll()
                targets = self.targets(call, caller)
                for fid in targets:
                    callee = b.functions[fid]
                    args = actual_slots(callee, call) if len(targets) == 1 else None
                    for i, p in enumerate(callee.parameters):
                        edges += 1
                        if edges > 100000:
                            raise BudgetStop('framework_capability_edge_population')
                        cell = b.resolver.cell(fid, p.name, for_write=True)
                        actual = args[i] if args is not None else None
                        role = b.qualify(actual, caller) if actual is not None else None
                        incoming.setdefault(cell, []).append((role if role in ROLES else None, caller, call, callee, p))
            updated, proof = {}, {}
            for cell, rows in incoming.items():
                values = {r[0] for r in rows}
                defs = b.definitions.get(cell, ())
                if cell in base or len(values) != 1 or None in values or len(defs) != 1 or defs[0][0] != 'parameter' or len(rows) > 32:
                    continue
                role = next(iter(values))
                updated[cell] = (role, '已纳入源码中所有已解析实参身份一致；动态/外部调用者、真实框架版本与路由仍需复核。')
                proof[cell] = tuple(sorted({(r[1].path, r[2].id, r[2].origin.file_sha256) for r in rows}))
            if updated == derived:
                derived, self.proof, converged = updated, proof, True
                break
            derived = updated
        if not converged:
            # 不把预算最后一轮误称固定点，也不留下可能被下一轮撤销的角色。
            derived = {}; self.proof = {}
            for _cell, rows in incoming.items():
                if any(r[0] in ROLES for r in rows):
                    r = rows[0]
                    self.gaps.append(CapabilityGap(r[3].id, r[4].name, r[4].origin, 'framework_capability_iteration_limit'))
        else:
            for cell, rows in incoming.items():
                if cell in base or cell in derived or not any(r[0] in ROLES for r in rows):
                    continue
                r = rows[0]
                reason = 'framework_capability_proof_budget' if len(rows) > 32 else 'framework_parameter_conflicting_or_unknown'
                self.gaps.append(CapabilityGap(r[3].id, r[4].name, r[4].origin, reason))
        b.parameter_roles = {**base, **derived}

    def return_role(self, call, caller):
        """仅单一return参数/静态字段的透明函数；不是执行函数体或推测任意返回值。"""
        key = (caller.id, call.id)
        if key in self.returning or len(self.returning) >= 16:
            return None
        targets = self.targets(call, caller)
        if len(targets) != 1:
            return None
        fn = self.b.functions[targets[0]]
        if fn.kind != 'function' or fn.unknowns or len(fn.body) != 1 or fn.body[0].kind != 'return' or len(fn.body[0].expressions) != 1:
            return None
        if any(p.default is not None for p in fn.parameters):
            return None  # 不把默认表达式求值/创建时副作用漏掉。
        node, names = fn.body[0].expressions[0], []
        while node.kind == 'field' and node.args:
            name = field(node)
            if name is None:
                return None
            names.append(name); node = node.args[0]
        if node.kind != 'name' or node.name not in {p.name for p in fn.parameters}:
            return None
        args = actual_slots(fn, call)
        if args is None:
            return None
        actual = args[next(i for i, p in enumerate(fn.parameters) if p.name == node.name)]
        if actual is None:
            return None
        self.returning.add(key)
        try:
            owner = self.b.qualify(actual, caller)
            result = '.'.join((owner, *reversed(names))) if owner else None
            return result if result in ROLES else None
        finally:
            self.returning.remove(key)

    def conditions(self, expr, fn):
        """把能力传播所用实际调用点身份附回既有模型条件，而非发布确定性运行事实。"""
        pending, conditions, seen = [expr], [], set()
        while pending:
            self.b.budget.poll()
            item = pending.pop()
            if item.id in seen:
                continue
            seen.add(item.id); pending.extend(item.args)
            if item.kind == 'call' and item.args and self.return_role(item, fn) is not None:
                for target in self.targets(item, fn):
                    origin = self.b.functions[target].origin
                    conditions.append('透明返回能力来自' + origin.path + '#' + target + '、SHA256=' + origin.file_sha256 + '；未执行函数体或验证外部调用者。')
            if item.kind == 'name':
                cell = self.b.resolver.cell(fn.id, item.name, self.b.scopes.get(item.id, fn.id))
                for path, call, sha in self.proof.get(cell, ()):
                    conditions.append('包装器参数能力由调用点' + path + '#' + call + '、SHA256=' + sha + '支持；仅为有条件静态关系。')
        return sorted(set(conditions))
