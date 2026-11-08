"""Persistent block-IN worklist. Temporary OUTs never consume publish tokens."""

from dataclasses import dataclass
from collections import deque

from .domain import State, Value
from .transfer import Evaluator
from .limits import BudgetStop
from .completion import ClosureReceipt


@dataclass(frozen=True)
class FunctionResult:
    function_id: str
    context: tuple[str, ...]
    cfg: object | None
    inputs: tuple[tuple[str, State], ...]
    normal: State
    returned: State
    thrown: State
    return_value: Value
    processing_state: str
    reasons: frozenset[str]
    publications: int
    closure: ClosureReceipt | None = None


def unavailable(function, context, reason, budget):
    value = Value.unknown(reason)
    return FunctionResult(function.id, context, None, (), State(), State(), State(),
                          value, "partial", frozenset((reason,)), budget.publications[function.id])


def solve(function, cfg, resolver, registry, budget, entry, context, invoke, evidence,
          previous: FunctionResult | None = None):
    inputs = dict(previous.inputs) if previous is not None and previous.cfg == cfg else {}
    pending, queued = deque(), set()
    blocks = {b.id: b for b in cfg.blocks}
    outgoing = {key: [] for key in blocks}
    for ordinal, edge in enumerate(cfg.edges):
        outgoing[edge.source].append((ordinal, edge))
    transferred, edge_receipts = set(), {}
    reasons = set(function.unknowns)
    for b in cfg.blocks:
        if b.operation is not None and b.operation.kind in ("opaque", "with", "class"):
            reasons.add("opaque_control_or_effect")

    def enqueue(key, state):
        old = inputs.get(key, State())
        joined = old.join(state, budget.bounds)
        if old != joined:
            budget.publication(function.id, old, joined)
            inputs[key] = joined
            if key not in queued:
                budget.queue(len(pending) + 1)
                pending.append(key)
                queued.add(key)
        elif old.definitions != joined.definitions:
            inputs[key] = joined  # display support only, not another publication

    try:
        enqueue(cfg.entry, entry)
        # A changed callee/model may alter OUT even when the caller IN is equal.
        for key in sorted(inputs):
            if inputs[key].reachable and key not in queued:
                pending.append(key)
                queued.add(key)
        budget.queue(len(pending))
        while pending:
            budget.transfer()
            key = pending.popleft()
            queued.remove(key)
            block = blocks[key]
            incoming = inputs[key]
            evaluator = Evaluator(function, resolver, registry, budget, incoming,
                                  block.scope, context, invoke, evidence)
            outcome = evaluator.statement(block.operation, block.role)
            transferred.add(key)
            reasons.update(outcome.state.unknowns)
            for _cell, value in outcome.state.store:
                reasons.update(value.unknowns)
            for ordinal, edge in outgoing[key]:
                budget.poll()
                if edge.kind in ("exception", "throw"):
                    candidate = outcome.exceptional
                    blocked = 'no_exception'
                else:
                    if not outcome.normal:
                        edge_receipts[ordinal] = (ordinal, False, 'abrupt_completion')
                        continue
                    if edge.kind == "true" and outcome.condition is False:
                        edge_receipts[ordinal] = (ordinal, False, 'false_condition')
                        continue
                    if edge.kind == "false" and outcome.condition is True:
                        edge_receipts[ordinal] = (ordinal, False, 'true_condition')
                        continue
                    candidate = outcome.state
                    blocked = 'bottom_state'
                edge_receipts[ordinal] = (ordinal, candidate.reachable, None if candidate.reachable else blocked)
                if candidate.reachable:
                    enqueue(edge.target, candidate)
        normal, returned, thrown = (inputs.get(x, State()) for x in
                                   (cfg.normal_exit, cfg.return_exit, cfg.throw_exit))
        implicit = Value.literal("null" if function.language == "python" else "undefined", None)
        if returned.reachable:
            value = returned.get("$return")
            if normal.reachable:
                value = value.join(implicit, budget.bounds)
        elif normal.reachable:
            value = implicit
        else:
            value = Value(constants=frozenset(), init=frozenset())
        if function.kind in ("generator", "async", "async_generator"):
            reasons.add("suspension_summary_partial")
        state = "partial" if reasons or value.unknowns else "complete"
        return FunctionResult(function.id, context, cfg, tuple(sorted(inputs.items())), normal, returned,
                              thrown, value, state, frozenset(reasons | set(value.unknowns)),
                              budget.publications[function.id],
                              ClosureReceipt(function.id, context, frozenset(transferred),
                                             tuple(edge_receipts[i] for i in sorted(edge_receipts)),
                                             not pending and not queued))
    except BudgetStop as error:
        if error.reason in ("cancelled", "job_deadline"):
            raise
        budget.seal(function.id, error.reason)
        # One bounded closeout. No transfer, IN publication, retry or convergence
        # claim is performed after this function's allowance is exhausted.
        return FunctionResult(function.id, context, cfg, tuple(sorted(inputs.items())),
                              State(), State(), State(), Value.unknown(error.reason), "partial",
                              frozenset((*reasons, error.reason)), budget.publications[function.id])
