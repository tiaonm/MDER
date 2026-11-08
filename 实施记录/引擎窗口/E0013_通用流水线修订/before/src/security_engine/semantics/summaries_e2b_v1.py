# E2B具名派生保留旧IR／CFG／域／转移，差异限类型化求解键、完整控制停止捕获与元数据收尾。
"""Narrow D73 derivative: old IR/CFG/domain/transfer/solver are imported unchanged.

Delta is confined to typed solve keys, two exact control catches, complete-entry
try enclosure, and metadata-only stop closeout. No monkeypatch or cache restore.
"""

from dataclasses import replace

from security_engine.semantics.summaries import Engine as OriginalEngine
from security_engine.semantics.ir import Program, SourcePermit, PrivateResult, Diagnostic, SemanticError
from security_engine.semantics.domain import State, Value
from security_engine.semantics.limits import Budget, BudgetStop
from security_engine.semantics.models import Registry
from security_engine.semantics.cfg import build
from security_engine.semantics.solver import solve, unavailable
from security_engine.semantics.identity_bridge import solve_key

CONTROL_STOPS = frozenset(("cancelled", "job_deadline"))


class Engine(OriginalEngine):
    def __init__(self, program, permit, budget, registry, *, identity_inputs=()):
        self.identity_inputs = identity_inputs
        super().__init__(program, permit, budget, registry)

    # 状态／摘要发布遇取消或作业期限直接上抛，不能用替代摘要继续语义求解。
    def process(self, ci, key):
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
                if error.reason in CONTROL_STOPS:
                    raise
                self.budget.seal(function.id, error.reason)
                result = unavailable(function, ci.key, error.reason, self.budget)
        self.results[self.active] = result
        summary = self.close_summary(ci, result, key)
        old = self.summaries.get(self.active)
        if old != summary:
            if function.id not in self.budget.sealed:
                try:
                    self.budget.publication(function.id, old, summary)
                except BudgetStop as error:
                    # F01: do not write an alternative summary after a control stop.
                    if error.reason in CONTROL_STOPS:
                        raise
                    self.budget.seal(function.id, error.reason)
                    result = unavailable(function, ci.key, error.reason, self.budget)
                    self.results[self.active] = result
                    summary = self.close_summary(ci, result, key)
            self.summaries[self.active] = summary
            return True
        self.summaries[self.active] = summary
        return False

    # 只修改已知元数据、缺失结果和状态，不再调用solve/process/context等消耗性算法。
    def finish(self, invalid):
        """Finite metadata only: never call solve/process/context/close_summary."""
        reason = self.stop_reason
        if reason:
            for key, result in tuple(self.results.items()):
                self.results[key] = replace(result, processing_state="partial",
                                            reasons=result.reasons | {reason},
                                            return_value=result.return_value.lose(reason))
            for function in self.program.functions:
                if not any(fid == function.id for fid, _ in self.results):
                    self.results[(function.id, ())] = unavailable(function, (), reason, self.budget)
            for key, summary in tuple(self.summaries.items()):
                self.summaries[key] = replace(summary, processing_state="partial",
                                              value=summary.value.lose(reason), must_overwrite=frozenset(),
                                              reasons=summary.reasons | {reason})
        closures = {f: Value.unknown(r) for f, r in self.budget.sealed.items()}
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
        if reason and self.program.functions:
            self.add_diagnostic(Diagnostic(reason, self.program.functions[0].origin))
        if not reason:
            for fid in sorted(self.overflow):
                self.add_diagnostic(Diagnostic("context_widened", self.resolver.functions[fid].origin, (fid,)))
            if self.pending_summaries and self.program.functions:
                self.add_diagnostic(Diagnostic("summary_dependency_unresolved", self.program.functions[0].origin))
        results = tuple(self.results[k] for k in sorted(self.results))
        summaries = tuple(self.summaries[k] for k in sorted(self.summaries))
        partial = reason or invalid or self.diagnostics or any(r.processing_state != "complete" for r in results) or any(
            u.processing_state != "complete" for u in self.program.units)
        return PrivateResult(results, summaries,
                             tuple(d for u in self.program.units for d in u.diagnostics) + tuple(self.diagnostics),
                             tuple(self.evidence[k] for k in sorted(self.evidence)),
                             "partial" if partial else "complete", tuple(f.id for f in self.program.functions),
                             tuple(sorted(u.source.path for u in self.program.units if u.processing_state != "complete")))

    # 首次上下文构建也在停止捕获内；递归预留或发布遇控制停止后只走finish。
    def run(self):
        invalid = {u.source.path for u in self.program.units if u.processing_state in ("failed", "not_run")}
        try:
            # F04: unlike the original, initial context creation is INSIDE try.
            for function in self.program.functions:
                self.budget.poll()
                if function.path in invalid:
                    self.results[(function.id, ())] = unavailable(function, (), "source_not_lowered", self.budget)
                    continue
                arguments = tuple(Value.parameter("param:" + function.id + ":" + p.name) for p in function.parameters)
                self.context(function.id, arguments, State(True), ())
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
                            except BudgetStop as error:
                                # F01: no sealed process pass for cancellation/deadline.
                                if error.reason in CONTROL_STOPS:
                                    raise
                                for ci in contexts:
                                    changed = self.process(ci, "sealed") or changed
                                break
                        key = solve_key(members, self.graph.epoch, self.registry.revisions,
                                        self.budget.bounds, tuple(contexts), self.identity_inputs)
                        local_change = False
                        for ci in contexts:
                            self.budget.poll()
                            local_change = self.process(ci, key) or local_change
                        if recursive:
                            self.budget.complete_round(reservation)
                        changed = changed or local_change
                        keep_iterating = recursive and local_change and not any(f in self.budget.sealed for f in members)
                changed = changed or self.dirty or self.graph.epoch != epoch
        except BudgetStop as error:
            self.stop_reason = error.reason
            self.original_stop = error
        finally:
            self.active = None
        return self.finish(invalid)


# 构造器前置停止也返回明确未知总体及partial，不因没有求解结果而报告空成功。
def analyze(program: Program, permit: SourcePermit, *, budget=None, registry=None, identity_inputs=()):
    """Complete private entry enclosure; constructor stops are never empty success."""
    budget = budget or Budget()
    try:
        return Engine(program, permit, budget, registry or Registry(),
                      identity_inputs=identity_inputs).run()
    except BudgetStop as error:
        # No additional poll/transfer/summary work, only the already-known lower
        # bound and an explicit unknown population for every input file.
        return PrivateResult(tuple(unavailable(f, (), error.reason, budget) for f in program.functions),
                             (), tuple(Diagnostic(error.reason, u.functions[0].origin) for u in program.units if u.functions),
                             (), "partial", tuple(f.id for f in program.functions),
                             tuple(u.source.path for u in program.units))
