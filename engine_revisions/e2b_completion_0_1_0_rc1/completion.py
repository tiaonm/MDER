"""Private, bounded worklist receipts. Processing is not runtime execution."""
from dataclasses import dataclass


@dataclass(frozen=True)
class ClosureReceipt:
    function_id: str
    context: tuple
    transferred: frozenset
    # Last evaluation of EACH outgoing edge of each reached block.
    edges: tuple  # (ordinal, enabled, exclusion_reason)
    queue_empty: bool


def closed(result, poll=None):
    """Fail closed on missing, stopped, mixed-context or incomplete receipts."""
    proof = getattr(result, 'closure', None)
    cfg = result.cfg
    if (type(proof) is not ClosureReceipt or cfg is None or
            result.processing_state != 'complete' or result.reasons or
            not proof.queue_empty or proof.function_id != result.function_id or
            proof.context != result.context or cfg.function_id != result.function_id):
        return False
    nodes = {block.id for block in cfg.blocks}
    if len(nodes) != len(cfg.blocks) or not {cfg.entry, cfg.normal_exit, cfg.return_exit, cfg.throw_exit} <= nodes:
        return False
    reached = {key for key, state in result.inputs if state.reachable}
    if (cfg.entry not in reached or reached != proof.transferred or not reached <= nodes or
            len(dict(result.inputs)) != len(result.inputs)):
        return False
    expected = {i for i, edge in enumerate(cfg.edges) if edge.source in reached}
    seen = set()
    allowed = {'no_exception', 'abrupt_completion', 'false_condition', 'true_condition', 'bottom_state'}
    for ordinal, enabled, reason in proof.edges:
        if poll is not None:
            poll()
        if type(ordinal) is not int or ordinal in seen or ordinal not in expected or type(enabled) is not bool:
            return False
        seen.add(ordinal)
        edge = cfg.edges[ordinal]
        if edge.source not in nodes or edge.target not in nodes:
            return False
        if enabled:
            if reason is not None or edge.target not in reached:
                return False
        elif reason not in allowed:
            return False
        elif reason == 'no_exception' and edge.kind not in ('exception', 'throw'):
            return False
        elif reason == 'false_condition' and edge.kind != 'true':
            return False
        elif reason == 'true_condition' and edge.kind != 'false':
            return False
    return seen == expected and all(e.source in nodes and e.target in nodes for e in cfg.edges)


def excluded_blocks(function_id, results, expected_contexts, budget):
    """Bottom only when every actual context has a completed fixed point."""
    actual = [result for result in results if result.function_id == function_id]
    if (not actual or len({r.context for r in actual}) != len(actual) or
            {r.context for r in actual} != set(expected_contexts)):
        return frozenset()
    excluded = None
    cfg = actual[0].cfg
    for result in actual:
        budget.poll()
        if result.cfg != cfg or not closed(result, budget.poll):
            return frozenset()
        reached = {key for key, state in result.inputs if state.reachable}
        bottom = {block.id for block in cfg.blocks} - reached
        excluded = bottom if excluded is None else excluded & bottom
    return frozenset(excluded or ())
