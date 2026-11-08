# 在D2上开放具名取消、期限和未知边；期限标记、执行状态与清理状态不可混成一个终态。
"""Closed D3 edge shapes; trusted factual guards remain owner-resolver duties.

This module grants no authority from caller booleans. The repository must resolve
the signed operation facts, cancellation latch, service deadline, fixed children
and committed closeout in its transaction before applying the checked CAS.
"""
from .d2_common import D2Error
from .d2_contract import (
    D2_EDGES, EXECUTION_TERMINALS, OBJECTS, TRANSITIONS, validate,
)


D3_EDGES = D2_EDGES | frozenset({
    "EXP_error", "EXR_error", "EX_cancel_request", "EX_cancel_sent",
    "EX_cancel_stopped", "EX_cancel_completed", "EX_unknown",
    "EXU_collect", "EXU_cancelled", "EXU_error", "DL_mark", "CL_fail",
    "EXRUN_cancel_requested", "EXRUN_cancel_pending", "EXRUN_execution_unknown",
})
_CLOSEOUT_EDGES = frozenset({
    "EXC_complete", "EXP_error", "EXR_error", "EX_cancel_stopped",
    "EXU_cancelled", "EXU_error",
})
_OPERATION_FIELDS = frozenset({
    "execution_state", "run_handle", "start_acknowledged_at",
    "confirmed_ended_at", "provider_state_raw", "last_queried_at",
})
_OPERATION_STATE_PAIRS = frozenset(
    (source, transition["to"])
    for edge in D3_EDGES
    for transition in (TRANSITIONS[edge],)
    if transition["dimension"] == "execution"
    and "attempt" in transition["subject_kinds"]
    for source in transition["from"]
) | frozenset({("preparing", "collecting")})  # Frozen D2 aggregate receipt.


# 校验边的起止及写集，已有开始／结束事实不得改写；返回前再次按冻结字典核完整新对象。
# 监督回执终态后禁止补改元数据，幂等重放须在外部返回原回执，而不是重做CAS。
def assert_transition(kind, before, edge, changes):
    """Validate the frozen edge, narrow write set and immutable/set-once fields.

    ExecutionOperation is only a mirror. Its repository additionally checks that
    the proposed state equals the same Attempt's current state; this shape check
    does not turn an operation receipt into a second execution-state authority.
    """
    if kind not in {"Run", "Task", "Attempt", "ExecutionOperation"}:
        raise D2Error("D3_TRANSITION_SUBJECT_DENIED")
    if not isinstance(changes, dict) or not changes:
        raise D2Error("D3_TRANSITION_FIELDS_DENIED")
    owner = "supervisor" if kind == "ExecutionOperation" else "orchestrator"
    validate(kind, before, owner)
    fields = {item["name"]: item for item in OBJECTS[kind]["fields"]}
    if set(changes) - set(fields) or "row_version" in changes:
        raise D2Error("D3_TRANSITION_FIELDS_DENIED")
    for name, value in changes.items():
        if fields[name]["mutability"] == "immutable" and before[name] != value:
            raise D2Error("CORE_IMMUTABLE_FIELD")
        if (fields[name]["mutability"] == "cas_set_once"
                and before[name] is not None and before[name] != value):
            raise D2Error("CORE_SET_ONCE_FIELD")
    previous_state = before.get("execution_state")
    next_state = changes.get("execution_state", previous_state)
    if previous_state in EXECUTION_TERMINALS and next_state != previous_state:
        raise D2Error("D3_TERMINAL_REOPEN_DENIED")

    if edge == "supervisor_receipt":
        if kind != "ExecutionOperation":
            raise D2Error("D3_TRANSITION_SUBJECT_DENIED")
        if set(changes) - _OPERATION_FIELDS:
            raise D2Error("D3_TRANSITION_FIELDS_DENIED")
        if previous_state in EXECUTION_TERMINALS:
            # A replay returns its immutable command/receipt outside this CAS.
            raise D2Error("D3_TERMINAL_METADATA_MUTATION_DENIED")
        if (next_state != previous_state
                and (previous_state, next_state) not in _OPERATION_STATE_PAIRS):
            raise D2Error("D3_OPERATION_MIRROR_STATE_INVALID")
    else:
        if edge not in D3_EDGES or kind == "ExecutionOperation":
            raise D2Error("D3_TRANSITION_NOT_OPEN")
        transition = TRANSITIONS[edge]
        if kind.casefold() not in transition["subject_kinds"]:
            raise D2Error("D3_TRANSITION_SUBJECT_DENIED")
        # 到期仅允许把空deadline_exceeded_at设置一次；不是把execution_state写成deadline。
        if transition["dimension"] == "deadline":
            # DL_mark is an independent marker, never an execution-state value.
            if (set(changes) != {"deadline_exceeded_at"}
                    or before["deadline_exceeded_at"] is not None
                    or changes["deadline_exceeded_at"] is None):
                raise D2Error("D3_DEADLINE_MARK_INVALID")
        else:
            field = "cleanup_state" if transition["dimension"] == "cleanup" else "execution_state"
            if before[field] not in transition["from"] or changes.get(field) != transition["to"]:
                raise D2Error("D3_TRANSITION_STATE_INVALID")
            allowed = {field}
            if edge == "EXQ_preparing":
                if kind == "Attempt":
                    allowed |= {"active_grant_id", "job_lease_ref"}
                elif kind == "Task":
                    allowed.add("active_attempt_id")
            elif edge == "EXP_running" and kind == "Attempt":
                allowed.add("started_at")
            elif edge in _CLOSEOUT_EDGES:
                allowed.add("ended_at")
                if kind == "Attempt":
                    allowed.add("completion_manifest_ref")
            if set(changes) - allowed:
                raise D2Error("D3_TRANSITION_FIELDS_DENIED")
    for name in {"started_at", "ended_at", "confirmed_ended_at"} & set(changes):
        if before.get(name) is not None and before[name] != changes[name]:
            raise D2Error("D3_NORMAL_FACT_REWRITE_DENIED")
    validate(kind, {**before, **changes, "row_version": before["row_version"] + 1}, owner)
