# E2B配套工具 0.2.0-rc1（D75）

用于engine_protocol.semantic_revision1/0.1.1-rc1和E2B-D75/1的显式接线；旧D74工具和D69公共包保持原字节。

本轮依据用户“统一范围、连续修复并完成必要工程验证”授权，修复期间运行记录见runtime/d75各独立批次。保留所有失败、逐方法JSON/JUnit、原输入快照和真实Windows Job退出回执。

repair_checks只运行固定Windows工程组：公共闭包16、原公共96、E36纯工程、M8纯契约；6个旧导入probe和2个E probe分列、精确守卫。每组最多6批、120秒/批、512MiB/活动4；旧96的venv launcher实际PID使用20累计采样门，其他12。无网络、Docker、安装构建、模型或客户应用。诊断收集固定列表的相邻普通错误；正式run_once仍默认failfast。

正式R1入口使用e2b.acceptance.run/2，必须绑定source_scope_ref、准确用户原文、所有原件成员和E/M规范JSON摘要；没有默认phase或自授权模式。实际E字段仍为BridgeInputs的12字段，sink.create/ref/raw和公共原bytes事件。不是另一套wire，不动态猜字段或放行宽松dict。

R2仍须同组合R1通过和独立准确ENV/镜像/SBOM/许可/ABI原件；profile.runtime_ready=false不许当可运行镜像。48个E方法分36纯与12固定Linux原生，16个M方法分8纯与8真实生命周期，未运行项保留。原生12/生命周期8不由Windows工程通过补成绩。

公共修订只修外部原件内部local引用的所属精确header根；当前grant/commit、原始字节、record-kind及跨根拒绝保持。ACK/EOF不代表OS退出，函数返回不代表数据库提交，staging和commit始终分列。

所有版本和逐组成绩以D75最终交接为准；不得直接重放历史命令。新执行仍需当前具名范围，而非复用本轮已消费预算。
