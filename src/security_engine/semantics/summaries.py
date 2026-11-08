# 私有跨函数固定点求解：被调者优先、调用上下文有界，效果／异常／证据与摘要语义变化分开处理。
"""Callee-first fixed-point summaries and a pure private analysis entry point."""

from dataclasses import dataclass, field, replace
from hashlib import sha256

from .ir import Program, SourcePermit, PrivateResult, Diagnostic, SemanticError, stable_id, EvidenceStep
from .domain import Value, State, HeapObject, ANY
from .limits import Budget, BudgetStop
from .bindings import Resolver
from .models import Registry
from .calls import CallGraph, CallOutcome, target_set
from .cfg import build
from .solver import solve, unavailable
from .transfer import combine, Place
from .versions import IR_VERSION, FLOW_VERSION


@dataclass(frozen=True)
class Summary:
    function_id: str
    context: tuple[str, ...]
    value: Value
    normal_effects: tuple[tuple[str, Value], ...]
    normal_heap: tuple[tuple[str, HeapObject], ...]
    may_throw: bool
    throw_effects: tuple[tuple[str, Value], ...]
    throw_heap: tuple[tuple[str, HeapObject], ...]
    returns_normally: bool
    must_overwrite: frozenset[str]
    reasons: frozenset[str]
    processing_state: str
    solve_key: str = field(default="", compare=False)
    proof_roots: tuple[str, ...] = field(default=(), compare=False)


@dataclass(frozen=True)
class ContextInput:
    function_id: str
    key: tuple[str, ...]
    arguments: tuple[Value, ...]
    entry: State


# 按语言参数槽位绑定位置／关键字／默认值；展开和缺参保留未知，不能把剩余实参任意分配。
def bind_arguments(function, arguments, labels, bounds):
    """Language-aware closed argument slots. Unknown expansions stay unknown."""
    if len(arguments) > 128 or len(arguments) != len(labels):
        return tuple(Value.unknown("argument_population") for _ in function.parameters), True
    positionals, keywords, expanded = [], {}, False
    for label, value in zip(labels, arguments):
        if label in ("*", "**"):
            expanded = True
        elif label:
            if label in keywords:
                expanded = True
            keywords[label] = value
        else:
            positionals.append(value)
    result, offset, used, mismatch = [], 0, set(), expanded
    for parameter in function.parameters:
        if parameter.kind in ("vararg", "rest"):
            value = combine(positionals[offset:], bounds).lose("rest_shape_unknown")
            offset = len(positionals)
        elif parameter.kind == "kwarg":
            value = combine([v for k, v in keywords.items() if k not in used], bounds).lose("keyword_shape_unknown")
            used.update(keywords)
        elif parameter.kind == "pattern":
            value, mismatch = Value.unknown("parameter_pattern_unknown"), True
        elif offset < len(positionals) and parameter.kind != "keyword_only":
            value = positionals[offset]
            offset += 1
            if parameter.name in keywords:
                mismatch = True
        elif parameter.name in keywords and parameter.kind != "positional_only":
            value = keywords[parameter.name]
            used.add(parameter.name)
        elif parameter.default is not None and parameter.default.kind == "literal" and parameter.default.atom is not None:
            value = Value.literal(*parameter.default.atom)
        elif function.language == "javascript":
            value = Value.literal("undefined", None)
            if parameter.default is not None:
                value = value.join(Value.unknown("default_evaluation_unknown"), bounds)
        else:
            value, mismatch = Value.unknown("required_argument_missing"), True
        if (function.language == "javascript" and parameter.default is not None and
                "undefined" in value.types):
            if parameter.default.kind == "literal" and parameter.default.atom is not None:
                default = Value.literal(*parameter.default.atom)
            else:
                default = Value.unknown("default_evaluation_unknown")
            value = default if value.types == frozenset(("undefined",)) else value.join(default, bounds)
        if expanded:
            value = value.join(Value.unknown("expanded_arguments_unknown"), bounds)
        result.append(value)
    mismatch = mismatch or (function.language == "python" and offset < len(positionals)) or bool(set(keywords) - used)
    return tuple(result), mismatch


# 解释边沿同一实参绑定关系分配，不把所有输入证据连到所有参数。
def bind_argument_steps(function, labels, steps):
    """Explanation slots follow the same positional/keyword binding, never all-to-all."""
    if len(labels) != len(steps):
        return tuple(() for _ in function.parameters)
    positional = [step for label, step in zip(labels, steps) if not label]
    keywords = {label: step for label, step in zip(labels, steps) if label and label not in ("*", "**")}
    expanded = tuple(step for label, step in zip(labels, steps) if label in ("*", "**"))
    result, offset, used = [], 0, set()
    for parameter in function.parameters:
        if parameter.kind in ("vararg", "rest"):
            chosen = tuple(positional[offset:])
            offset = len(positional)
        elif parameter.kind == "kwarg":
            chosen = tuple(v for k, v in keywords.items() if k not in used)
            used.update(keywords)
        elif offset < len(positional) and parameter.kind != "keyword_only":
            chosen = (positional[offset],)
            offset += 1
        elif parameter.name in keywords and parameter.kind != "positional_only":
            chosen = (keywords[parameter.name],)
            used.add(parameter.name)
        else:
            chosen = ()
        result.append(tuple(sorted(set(chosen + expanded))))
    return tuple(result)


class Engine:
    def __init__(self, program, permit, budget, registry):
        if type(program) is not Program or type(permit) is not SourcePermit or type(registry) is not Registry:
            raise SemanticError("closed_private_inputs_required")
        for unit in program.units:
            permit.require(unit.source)
        self.program, self.permit, self.budget, self.registry = program, permit, budget, registry
        self.resolver = Resolver(program, budget)
        self.graph = CallGraph(self.resolver.functions, budget)
        self.contexts = {}
        self.results = {}
        self.summaries = {}
        self.cfgs = {}
        self.evidence = {}
        self.diagnostics = []
        self.dirty = False
        self.dependencies = {}
        self.overflow = set()
        self.active = None
        self.pending_summaries = set()
        self.recursive_members = set()
        self.stop_reason = None

    # 上下文含有界调用串和实参签名，超过精确数合入overflow；仅继承实际调用状态中的祖先单元。
    def context(self, fid, args, caller_state, chain, argument_steps=()):
        fn = self.resolver.functions[fid]
        chain = tuple(chain[-self.budget.bounds.call_string:])
        signature = stable_id("sig", tuple((tuple(sorted(v.sources)), tuple(sorted(v.types)),
                             tuple(sorted(v.points)), tuple(sorted(v.functions)), tuple(sorted(v.init)))
                            for v in args))
        key = (*chain, signature)
        existing = [k for f, k in self.contexts if f == fid and k != ("overflow",)]
        if (fid, key) not in self.contexts and len(existing) >= self.budget.bounds.contexts - 1:
            key = ("overflow",)
            self.overflow.add(fid)
        # Keep current ancestor cells plus heap reachable by those cells/arguments.
        scopes = set()
        current = self.resolver.layouts[fid].parent
        while current is not None:
            self.budget.poll()
            scopes.add(current)
            layout = self.resolver.layouts.get(current)
            current = layout.parent if layout else None
        scopes.add(self.resolver.module(fid))
        inherited = tuple((k, v) for k, v in caller_state.store
                          if not k.startswith("$") and k.rsplit("#", 1)[0] in scopes)
        entry = State(True, inherited, caller_state.heap)
        for cell, value in self.resolver.initialization(fid):
            entry = entry.put(cell, value)
        for index, (param, value) in enumerate(zip(fn.parameters, args)):
            entry = entry.put(fid + "#" + param.name, value, "parameter:" + param.name)
            pid = stable_id("proof", fid, key, "parameter:" + param.name)
            old_proof = self.evidence.get(pid)
            incoming_steps = argument_steps[index] if index < len(argument_steps) else ()
            parent_steps = tuple(sorted(set(incoming_steps) | (set(old_proof.parents) if old_proof else set())))
            if old_proof is None:
                self.budget.graph(nodes=1)
            added = set(parent_steps) - (set(old_proof.parents) if old_proof else set())
            if added:
                self.budget.graph(edges=len(added))
            self.evidence[pid] = EvidenceStep(pid, fid, "parameter", param.origin, parent_steps, value.sources)
        if key == ("overflow",):
            entry = replace(entry, unknowns=entry.unknowns | {"context_widened"})
        old = self.contexts.get((fid, key))
        if old is not None:
            entry = old.entry.join(entry, self.budget.bounds)
            args = tuple(a.join(b, self.budget.bounds) for a, b in zip(old.arguments, args))
        value = ContextInput(fid, key, args, entry)
        if value != old:
            self.contexts[(fid, key)] = value
            self.dirty = True
        return value

    def effects(self, result, entry):
        normal = result.normal.join(result.returned, self.budget.bounds)
        def difference(state):
            return tuple((key, value) for key, value in state.store if not key.startswith("$") and
                         not key.startswith(result.function_id + "#") and
                         (dict(entry.store).get(key) != value or key in state.writes))
        return (difference(normal), tuple((key, obj) for key, obj in normal.heap if dict(entry.heap).get(key) != obj),
                difference(result.thrown), tuple((key, obj) for key, obj in result.thrown.heap if dict(entry.heap).get(key) != obj),
                frozenset(key for key in normal.must_writes if not key.startswith(result.function_id + "#")))

    # 局部partial或封存清除must覆盖保证；递归无完成出口不当作不返回的确定证明。
    def close_summary(self, ci, result, solve_key):
        if ci.function_id in self.budget.sealed:
            return Summary(ci.function_id, ci.key, Value.unknown(self.budget.sealed[ci.function_id]),
                           (), (), True, (), (), True, frozenset(),
                           result.reasons, "partial", solve_key)
        normal_effects, heap, throw_effects, thrown_heap, must = self.effects(result, ci.entry)
        value = result.return_value
        if result.processing_state != "complete":
            must = frozenset()
            value = value.lose("summary_partial")
        if ci.function_id in self.recursive_members and not (
                result.normal.reachable or result.returned.reachable or result.thrown.reachable):
            return Summary(ci.function_id, ci.key, Value.unknown("recursive_completion_unknown"),
                           normal_effects, heap, True, throw_effects, thrown_heap, True,
                           frozenset(), result.reasons | {"recursive_completion_unknown"}, "partial", solve_key)
        return_ids = {s.origin: s.id for s in self._statements(ci.function_id) if s.kind == "return"}
        roots = tuple(sorted(key for key, step in self.evidence.items()
                             if step.function_id == ci.function_id and step.operation == "return"
                             and key == stable_id("proof", ci.function_id, ci.key,
                                                 return_ids.get(step.origin, ""))))
        return Summary(ci.function_id, ci.key, value, normal_effects, heap,
                       result.thrown.reachable, throw_effects, thrown_heap,
                       result.normal.reachable or result.returned.reachable, must,
                       result.reasons, result.processing_state, solve_key, roots)

    def _statements(self, fid):
        pending = list(reversed(self.resolver.functions[fid].body))
        while pending:
            self.budget.poll()
            s = pending.pop()
            yield s
            pending.extend(reversed((*s.body, *s.alternate, *s.cleanup,
                                     *(x for h in s.handlers for x in h.body))))

    # 只对must_overwrite强替换，其他非局部效果弱合并；封存函数的旧干净摘要不能继续使用。
    def apply(self, request, summary):
        state = request.state
        for key, value in summary.normal_effects:
            state = state.put(key, value, weak=key not in summary.must_overwrite, bounds=self.budget.bounds)
        for address, obj in summary.normal_heap:
            state = state.object(address, obj)
        thrown = request.state
        for key, value in summary.throw_effects:
            thrown = thrown.put(key, value, weak=True, bounds=self.budget.bounds)
        for address, obj in summary.throw_heap:
            thrown = thrown.object(address, obj)
        if summary.processing_state == "partial":
            state = replace(state, unknowns=state.unknowns | summary.reasons)
        if ci_reason := self.budget.sealed.get(summary.function_id):
            state = self.unknown(request, ci_reason).state
            thrown = state
        return CallOutcome(summary.value, state, summary.may_throw, summary.returns_normally,
                           exceptional=thrown if summary.may_throw else None,
                           evidence_parents=summary.proof_roots,
                           summary_refs=(summary.solve_key + ":" + summary.function_id,))

    # 未知调用保守扰动可见非局部状态与堆并可能抛出，不当纯函数。
    def unknown(self, request, reason="unknown_callee"):
        state = request.state.havoc(reason, self.budget.bounds)
        for key, value in tuple(state.store):
            if not key.startswith("$") and not key.startswith(request.caller + "#"):
                state = state.put(key, value.join(Value.unknown(reason), self.budget.bounds))
        sources = combine(list(request.arguments), self.budget.bounds).sources
        return CallOutcome(Value.unknown(reason, sources), state, True, True, exceptional=state)

    def model(self, request, model):
        value = combine([request.arguments[i] for i in model.returns_from if i < len(request.arguments)], self.budget.bounds)
        if any(i >= len(request.arguments) for i in model.returns_from):
            return self.unknown(request, "model_arguments_missing")
        state = request.state
        for effect in model.writes:
            if effect.argument >= len(request.arguments) or any(i >= len(request.arguments) for i in effect.value_from):
                return self.unknown(request, "model_effect_arguments_missing")
            rhs = combine([request.arguments[i] for i in effect.value_from], self.budget.bounds)
            points = request.arguments[effect.argument].points
            if ANY in points or not points:
                return self.unknown(request, "model_alias_unknown")
            for address in points:
                obj = dict(state.heap).get(address)
                if obj is None:
                    return self.unknown(request, "model_receiver_missing")
                strong = effect.must_overwrite and len(points) == 1 and obj.singleton and not obj.escaped and obj.plain and effect.field is not None
                state = state.object(address, obj.write(effect.field, rhs, self.budget.bounds, strong=strong))
        guarantees = set()
        for guarantee in model.guarantees:
            if guarantee.required_argument < len(request.arguments):
                arg = request.arguments[guarantee.required_argument]
                if arg.types == frozenset((guarantee.required_type,)) and arg.init == frozenset(("value",)) and not arg.unknowns:
                    guarantees.add(guarantee.purpose)
        value = replace(value, guarantees=frozenset(guarantees))
        if model.unknown_effect:
            unknown = self.unknown(request, "declared_model_unknown_effect")
            value, state = value.join(unknown.value, self.budget.bounds), state.join(unknown.state, self.budget.bounds)
        return CallOutcome(value, state, model.may_throw or model.unknown_effect, model.returns_normally,
                           (model.revision,), state if model.may_throw or model.unknown_effect else None)

    # 分开处理获准模型、真实本地函数、挂起体和未知目标；暂缺摘要只延迟传播，不发布干净成功。
    def invoke(self, request):
        known, incomplete = target_set(request.callee, self.budget.bounds.call_targets)
        self.graph.record(request.caller, request.site, known, incomplete)
        outcomes = []
        for target in known:
            self.budget.poll()
            model = self.registry.get(target, self.resolver.functions[request.caller].language)
            if model is not None:
                outcomes.append(self.model(request, model))
                continue
            function = self.resolver.functions.get(target)
            if function is None:
                incomplete = True
                continue
            if function.kind in ("generator", "async", "async_generator"):
                kind = "promise" if function.kind == "async" else "generator"
                outcomes.append(CallOutcome(Value(types=frozenset((kind,)), resumable=frozenset((target,)),
                                                  unknowns=frozenset(("suspended_body_not_executed",))), request.state))
                continue
            args, mismatch = bind_arguments(function, request.arguments, request.labels, self.budget.bounds)
            steps = bind_argument_steps(function, request.labels, request.argument_steps)
            ci = self.context(target, args, request.state, (*request.context[:-1], request.site), steps)
            self.dependencies.setdefault(self.active, set()).add((target, ci.key))
            summary = self.summaries.get((target, ci.key))
            if summary is None:
                self.pending_summaries.add((request.caller, request.site, target, ci.key))
                # A provisional bottom is not published as clean. It only delays
                # caller normal propagation until a callee summary is available.
                outcomes.append(CallOutcome(Value(constants=frozenset(), init=frozenset()), request.state, False, False))
            else:
                self.pending_summaries.discard((request.caller, request.site, target, ci.key))
                outcomes.append(self.apply(request, summary))
            if mismatch:
                outcomes.append(self.unknown(request, "argument_binding_partial"))
        if incomplete:
            outcomes.append(self.unknown(request))
        if not outcomes:
            return self.unknown(request)
        normals = [o for o in outcomes if o.returns_normally]
        value = combine([o.value for o in normals], self.budget.bounds) if normals else Value(constants=frozenset(), init=frozenset())
        state = State()
        thrown = State()
        refs, proof_refs, summary_refs = set(), set(), set()
        for outcome in outcomes:
            if outcome.returns_normally:
                state = state.join(outcome.state, self.budget.bounds)
            if outcome.may_throw:
                thrown = thrown.join(outcome.exceptional or outcome.state, self.budget.bounds)
            refs.update(outcome.model_refs)
            proof_refs.update(outcome.evidence_parents)
            summary_refs.update(outcome.summary_refs)
        return CallOutcome(value, state if normals else request.state, thrown.reachable,
                           bool(normals), tuple(sorted(refs)), thrown if thrown.reachable else None,
                           tuple(sorted(proof_refs)), tuple(sorted(summary_refs)))

    def process(self, ci, solve_key):
        function = self.resolver.functions[ci.function_id]
        self.active = (ci.function_id, ci.key)
        if function.id in self.budget.sealed:
            result = unavailable(function, ci.key, self.budget.sealed[function.id], self.budget)
        else:
            try:
                cfg = self.cfgs.get(function.id)
                if cfg is None:
                    cfg = build(function, self.resolver, self.budget)
                    self.cfgs[function.id] = cfg
                result = solve(function, cfg, self.resolver, self.registry, self.budget, ci.entry,
                               ci.key, self.invoke, self.evidence, self.results.get(self.active))
            except BudgetStop as error:
                if error.reason in ("cancelled", "job_deadline"):
                    raise
                self.budget.seal(function.id, error.reason)
                result = unavailable(function, ci.key, error.reason, self.budget)
        self.results[self.active] = result
        summary = self.close_summary(ci, result, solve_key)
        old = self.summaries.get(self.active)
        if old != summary:
            if function.id not in self.budget.sealed:
                try:
                    self.budget.publication(function.id, old, summary)
                except BudgetStop:
                    result = unavailable(function, ci.key, "state_publication_limit", self.budget)
                    self.results[self.active] = result
                    summary = self.close_summary(ci, result, solve_key)
            self.summaries[self.active] = summary
            return True
        self.summaries[self.active] = summary  # new provenance is not a semantic publication
        return False

    def add_diagnostic(self, diagnostic):
        # Bounded metadata closeout also works after cancellation is latched.
        if self.budget.diagnostic_count < self.budget.bounds.diagnostics:
            self.budget.diagnostic_count += 1
            self.diagnostics.append(diagnostic)
        else:
            self.stop_reason = self.stop_reason or "diagnostic_limit"

    # 随调用图变化重算SCC并为递归轮次累计预留；结束将同一封存函数的各上下文统一降为未知partial。
    def run(self):
        invalid = {u.source.path for u in self.program.units if u.processing_state in ("failed", "not_run")}
        for function in self.program.functions:
            if function.path in invalid:
                self.results[(function.id, ())] = unavailable(function, (), "source_not_lowered", self.budget)
                continue
            arguments = tuple(Value.parameter("param:" + function.id + ":" + p.name) for p in function.parameters)
            self.context(function.id, arguments, State(True), ())
        try:
            changed = True
            while changed:
                self.budget.poll(force=True)
                changed, self.dirty = False, False
                epoch = self.graph.epoch
                for members in self.graph.sccs():
                    contexts = [self.contexts[k] for k in sorted(self.contexts) if k[0] in members]
                    if not contexts:
                        continue
                    recursive = self.graph.recursive(members)
                    if recursive:
                        self.recursive_members.update(members)
                    keep_iterating = True
                    while keep_iterating:
                        reservation = ()
                        if recursive:
                            try:
                                reservation = self.budget.start_round(members)
                            except BudgetStop:
                                for ci in contexts:
                                    changed = self.process(ci, "sealed") or changed
                                break
                        # An input/algorithm/model key, not a circular member-output hash.
                        solve_key = stable_id("solve", members, self.graph.epoch, IR_VERSION, FLOW_VERSION,
                                              self.registry.revisions, self.budget.bounds,
                                              tuple((ci.function_id, ci.key, ci.arguments) for ci in contexts))
                        local_change = False
                        for ci in contexts:
                            self.budget.poll()
                            local_change = self.process(ci, solve_key) or local_change
                        if recursive:
                            self.budget.complete_round(reservation)
                        changed = changed or local_change
                        keep_iterating = recursive and local_change and not any(f in self.budget.sealed for f in members)
                changed = changed or self.dirty or self.graph.epoch != epoch
        except BudgetStop as error:
            self.stop_reason = error.reason
            for key, ci in tuple(self.contexts.items()):
                if key not in self.results:
                    self.results[key] = unavailable(self.resolver.functions[ci.function_id], ci.key,
                                                    error.reason, self.budget)
            if self.program.units and self.program.units[0].functions:
                self.add_diagnostic(Diagnostic(error.reason, self.program.units[0].functions[0].origin))
        finally:
            self.active = None
        for fid in sorted(self.overflow):
            self.add_diagnostic(Diagnostic("context_widened", self.resolver.functions[fid].origin, (fid,)))
        if self.pending_summaries and self.program.functions:
            self.add_diagnostic(Diagnostic("summary_dependency_unresolved", self.program.functions[0].origin))
        # One shared Top closeout per sealed function invalidates every old
        # context view; no stale clean context survives a sibling hitting 64/8.
        closures = {fid: Value.unknown(reason) for fid, reason in self.budget.sealed.items()}
        for key, result in tuple(self.results.items()):
            if result.function_id in closures:
                self.results[key] = replace(result, return_value=closures[result.function_id],
                                            processing_state="partial",
                                            reasons=result.reasons | {self.budget.sealed[result.function_id]})
        for key, summary in tuple(self.summaries.items()):
            if summary.function_id in closures:
                self.summaries[key] = replace(summary, value=closures[summary.function_id],
                                              processing_state="partial", must_overwrite=frozenset(),
                                              may_throw=True, returns_normally=True,
                                              reasons=summary.reasons | {self.budget.sealed[summary.function_id]})
        results = tuple(self.results[k] for k in sorted(self.results))
        summaries = tuple(self.summaries[k] for k in sorted(self.summaries))
        partial = self.stop_reason or invalid or self.diagnostics or any(r.processing_state != "complete" for r in results) or any(
            u.processing_state != "complete" for u in self.program.units)
        diagnostics = tuple(d for u in self.program.units for d in u.diagnostics) + tuple(self.diagnostics)
        unknown_population = tuple(sorted(u.source.path for u in self.program.units if u.processing_state != "complete"))
        return PrivateResult(results, summaries, diagnostics,
                             tuple(self.evidence[k] for k in sorted(self.evidence)),
                             "partial" if partial else "complete",
                             tuple(f.id for f in self.program.functions), unknown_population)


# 显式私有库调用，不生成任务、运行批准、管理进程或公共提交回执。
def analyze(program: Program, permit: SourcePermit, *, budget=None, registry=None):
    """Explicit private library call; not a Job, CLI, runner or approval generator."""
    return Engine(program, permit, budget or Budget(), registry or Registry()).run()
