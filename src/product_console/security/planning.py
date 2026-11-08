# 从既有快照和材料清单形成适用计划；这是纯数据投影，不探测环境，也不构建执行器。
"""Pure, source-bound plans. No environment probes or executor construction."""
import uuid
from .contracts import digest, encoded

VERSION = "security-applicability-plan/v1"


# 快照ID决定稳定计划ID；内容包含输入选择、材料清单、候选方法与明确缺口。
# 带intake_policy_version的快照使用v2并保留环境根；旧快照继续使用原v1形状。
# 对加入sha256字段之前的计划内容求摘要；execution_enabled=False和findings=None保留未执行语义。
def build(snapshot, inventory, registry):
    current = "intake_policy_version" in snapshot
    plan = {"schema": "security-applicability-plan/v2" if current else VERSION, "id": "sp-" + uuid.uuid5(uuid.NAMESPACE_URL, snapshot["id"]).hex,
            "workspace": snapshot["workspace"], "snapshot_id": snapshot["id"],
            "source_sha256": snapshot["source_sha256"],
            "selection_sha256": snapshot["selection_sha256"],
            "inventory": inventory, "methods": registry.candidates(inventory),
            "execution_enabled": False, "findings": None,
            "gaps": ["本阶段只形成适用计划，没有检查结果。",
                     "缺工具、规则包、实际环境或可靠预期时保持未就绪。",
                     "源码声明不等于已安装/已部署事实，材料中的指令不授权执行。"]}
    if current:
        plan["intake_policy_version"] = snapshot["intake_policy_version"]
        plan["environment_roots"] = list(snapshot["environment_roots"])
    plan["sha256"] = digest(encoded(plan))
    return plan
