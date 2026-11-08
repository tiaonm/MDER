# 保留早期安全计划的显式拒绝入口；不是当前所有专用执行路由的总开关。
# 计划结构和适用性验证通过仍不等于有runner，因此本入口最终总是拒绝启动。
"""Admission boundary; stage 2 intentionally has no process-launch backend."""
from .contracts import fields, schema, identifier, sha, fail


# 核闭合字段、快照/计划摘要，以及非空且不重复的已登记引擎选择。
# 后续无条件EXECUTION_NOT_IMPLEMENTED是此历史入口的保证，不能因新增目录登记就删掉。
def admit(payload, snapshot, plan, registry):
    fields(payload, {"schema", "snapshot_id", "expected_plan_sha256", "engines"})
    schema(payload["schema"], "security-run-request/v1")
    identifier(payload["snapshot_id"], "snapshot")
    sha(payload["expected_plan_sha256"])
    if payload["snapshot_id"] != snapshot["id"] or payload["expected_plan_sha256"] != plan["sha256"]:
        fail("PLAN_CHANGED", "快照或适用计划已变化，请重新查看。", 409)
    selected = payload["engines"]
    if type(selected) is not list or not selected or len(selected) > 16 or any(type(item) is not str for item in selected) or len(set(selected)) != len(selected):
        fail("ENGINE_SELECTION", "请明确选择不重复的已登记引擎。")
    methods = {row["id"]: row for row in plan["methods"]}
    for engine in selected:
        registry.get(engine)
        if engine not in methods or not methods[engine]["applicable"]:
            fail("METHOD_NOT_APPLICABLE", "所选引擎不适用于当前计划，未创建任务。", 409)
    # Deliberately unconditional until a separately implemented runner owns
    # process identity, evidence, budgets and cancellation. Registration alone
    # can never activate execution, including a future adapter registration.
    fail("EXECUTION_NOT_IMPLEMENTED", "阶段2尚未接通执行服务，没有启动引擎或生成检测结果。", 409)
