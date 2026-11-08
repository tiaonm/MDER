# 有限静态解释链保留缺口、截断和未知关系；没有返回路径不等于安全，也不是运行轨迹。
"""Finite static explanation, with honest gaps. No runtime trace or issue verdict."""

from dataclasses import dataclass
from collections import deque

from .ir import SemanticError, SourcePermit, Program, PrivateResult
from .lowering.common import private_origin_valid
from .versions import FLOW_VERSION


@dataclass(frozen=True)
class StaticPath:
    step_ids: tuple[str, ...]
    gaps: tuple[str, ...]
    complete_source_support: bool


@dataclass(frozen=True)
class Explanation:
    source_token: str
    function_id: str
    paths: tuple[StaticPath, ...]
    truncated: bool
    unknown_relation: bool
    kind: str = "static_possible_relation"
    algorithm: str = FLOW_VERSION
    runtime_trace: bool = False
    security_confirmation: bool = False


# 先核每个证据步来源和模型许可，再从实际return反向追到参数；循环、缺父件和摘要深度超限保留不完整。
def explain(result: PrivateResult, program: Program, permit: SourcePermit, budget, *,
            source_token: str, function_id: str, allowed_model_revisions=frozenset()):
    if type(result) is not PrivateResult or type(program) is not Program or type(permit) is not SourcePermit:
        raise SemanticError("typed_witness_inputs_required")
    sources = {u.source.path: u.source for u in program.units}
    for source in sources.values():
        permit.require(source)
    if function_id not in {f.id for f in program.functions}:
        raise SemanticError("witness_scope_mismatch")
    steps = {}
    for step in result.evidence:
        budget.poll()
        if step.id in steps:
            raise SemanticError("duplicate_evidence_step")
        source = sources.get(step.origin.path)
        if source is None:
            raise SemanticError("witness_source_unavailable")
        private_origin_valid(step.origin, source)
        if step.origin.kind == "anchor" and step.operation != "diagnostic":
            raise SemanticError("anchor_is_not_a_value_token")
        if not set(step.model_refs) <= set(allowed_model_revisions):
            raise SemanticError("witness_model_not_permitted")
        steps[step.id] = step
    roots = sorted(s.id for s in steps.values() if s.function_id == function_id and s.operation == "return"
                   and (source_token in s.sources or "*" in s.sources))
    pending = deque((rid, (rid,), (), 0) for rid in roots)
    paths = []
    truncated = False
    unknown = False
    while pending and len(paths) < budget.bounds.witness_paths:
        budget.poll()
        key, visited, gaps, depth = pending.popleft()
        budget.queue(len(pending))
        step = steps.get(key)
        if step is None:
            paths.append(StaticPath(visited, (*gaps, "missing_evidence_parent"), False))
            unknown = True
            continue
        gaps = tuple(sorted(set(gaps) | set(step.unknowns)))
        if "*" in step.sources:
            gaps = (*gaps, "unknown_dependency")
        if step.operation == "parameter" and source_token in step.sources and not step.parents:
            paths.append(StaticPath(tuple(reversed(visited)), gaps, not gaps))
            continue
        if not step.parents:
            paths.append(StaticPath(tuple(reversed(visited)), (*gaps, "unjustified_or_model_root"), False))
            unknown = True
            continue
        for parent in step.parents:
            budget.poll()
            if parent in visited:
                paths.append(StaticPath(tuple(reversed(visited)), (*gaps, "cycle_requires_summary"), False))
                unknown = True
                if len(paths) >= budget.bounds.witness_paths:
                    break
                continue
            next_depth = depth + int(bool(step.summary_refs))
            if len(visited) >= budget.bounds.witness_steps or next_depth > budget.bounds.explanation_depth:
                paths.append(StaticPath(tuple(reversed(visited)), (*gaps, "unexpanded_summary_or_path"), False))
                truncated = True
                if len(paths) >= budget.bounds.witness_paths:
                    break
                continue
            if parent in steps and source_token not in steps[parent].sources and "*" not in steps[parent].sources:
                continue
            pending.append((parent, (*visited, parent), gaps, next_depth))
            budget.queue(len(pending))
    truncated = truncated or bool(pending)
    # No returned path is not a safety finding. It can mean no matching static
    # dependency, missing coverage, no return, or an unrequested/partial region.
    return Explanation(source_token, function_id, tuple(paths), truncated,
                       unknown or result.processing_state != "complete" or any(p.gaps for p in paths))
