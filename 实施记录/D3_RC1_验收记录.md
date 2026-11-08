# D3 期限、取消与竞争验收记录

日期：2026-10-22。结论：用户已确认的 [D3 最小候选](D3_实施选择.md) 已完成本地受控实现与逐项自测，未经正式独立复核。先完成模板 v1 冻结及三个旧 Run 的报告修订，再进行 D3；没有恢复旧开工包或扩大业务范围。

## 实际出口

最终真实批次为 [20261022T125545Z-12096f40/result.json](../runtime/d3/checks/20261022T125545Z-12096f40/result.json)，UTC `12:55:45.348414–12:56:23.536192`（北京时间 `20:55:45–20:56:23`）。10 组、107 项具名真实检查全部通过，五个独立 Run；检查名称逐一列在 [D3_验证明细.md](D3_验证明细.md)。

| 场景 | 实际事实与终态 | 本地报告 | 交付 ZIP |
| --- | --- | --- | --- |
| Run 总期限 | `/slow` 检查实际启动；服务端设置三级同一 `deadline_exceeded_at`，可信停止与证据提交后 `cancelled / cleaned`。`deadline_exceeded` 只是展示原因。 | [deadline](../runtime/d3/checks/20261022T125545Z-12096f40/reports/deadline/report.md) | [deadline.zip](../runtime/d3/report-v1/deadline.zip) |
| 不可达入口 | `127.0.0.1:18762` 的实际连接阶段超时，错误码 `SUPERVISOR_CONNECTION_TIMEOUT`；没有发出 HTTP、没有响应体，检查次数仍为 1。最终 `error / cleaned`，无期限标记。 | [connection_failure](../runtime/d3/checks/20261022T125545Z-12096f40/reports/connection_failure/report.md) | [connection_failure.zip](../runtime/d3/report-v1/connection_failure.zip) |
| 手动取消与取消先竞争 | 先锁存取消（序号 16），再取得真实晚到 200 和结束事实（序号 17）；最终 `cancelled / cleaned`，不能被 200 改成 completed，报告为“错误”。 | [manual_cancel](../runtime/d3/checks/20261022T125545Z-12096f40/reports/manual_cancel/report.md) | [manual_cancel.zip](../runtime/d3/report-v1/manual_cancel.zip) |
| 正常完成先竞争 | 已验签成功结束事实序号 19 先于取消序号 20，经 `EX_cancel_request → EX_cancel_completed` 保留取消未生效结果，再提交为 `completed / cleaned`。 | [normal](../runtime/d3/checks/20261022T125545Z-12096f40/reports/normal/report.md) | [normal.zip](../runtime/d3/report-v1/normal.zip) |
| HTTP 客户端超时对照 | 请求超时为 1 秒，Run 总期限为 10 秒；实际错误码 `SUPERVISOR_HTTP_TIMEOUT`，最终 `error / cleaned`，没有凭客户端超时设置 Run 期限标记。 | [http_timeout](../runtime/d3/checks/20261022T125545Z-12096f40/reports/http_timeout/report.md) | [http_timeout.zip](../runtime/d3/report-v1/http_timeout.zip) |

五个 Run 在准入时各自固定一个 Task、一个 Attempt 和一个 operation。每个 Run 的五层预算均实际结算 start=1、HTTP=2（一次 readiness 加一次正式检查），没有把探测算成第二项客户检查。

## 停止、事实与状态

控制层以服务身份、Scope、CAS 和幂等键锁存取消；同一事务中的取消记录立即阻止新动作。Supervisor 的原 operation 进度、停止接收和最终回执均经签名与完整主体绑定核验。执行状态由编排者依据这些事实投影，Operation 只镜像 Attempt。

外部验证器暂停了它自行启动并核实所有权的 Supervisor，目标仍实际活动。在取消已锁存但停止未确认的快照中，Run 仍为取消链非终态，target 占用与五层未结预算保留，第二 Run 冲突；随后恢复 Supervisor、采集真实晚到响应并按归属停止。终态事件引用已提交 Observation；原始四文件与 manifest 摘要一致后，才结算和释放占用。按钮、ACK、无响应和进程端口猜测都没有代替停止证明。

该实测覆盖 `cancel_requested / cancel_pending` 的责任保留。没有真实触发 `execution_unknown` 后恢复；其关闭危险动作、保留责任、回执幂等和恢复边守卫仅经组件反例验证，不把它列为本次真实恢复验收。

轮询等待参数与端到端时延分别说明：Supervisor 轮询等待为 50 毫秒，控制层期限 tick 等待为 100 毫秒；它们不是包含 TLS、数据库和调度在内的停止保证。本次期限样例在固定期限后约 0.400 秒标记超期，约 0.838 秒取得最终结束事实。这是同机受控实测，不推广为其他部署的硬时延上限。

## 组件、报告与版本

- [最终组件记录](../runtime/d3/component_checks.final.json)：134 项通过，失败、错误、跳过均为 0；包含旧 D2、报告以及 D3 契约、证据、监督和控制 resolver 的反例。组件测试与 107 项真实检查分别计数。
- 发布为 `0.3.0rc1`，29 个文件在首个 D3 目标执行前冻结；[归档](../releases/platform-0.3.0rc1/) 与 [基线](../runtime/d3/baselines/platform-0.3.0rc1.json) 保留，运行后完整集合与摘要未变。基线 SHA256 为 `3c397d642bc143b0358f4b75176bd27bec44b30eb42f32312716d2f52acab4cf`。
- 模板 v1 原字节不变，SHA256 为 `065f1260d212e75330432b8d89185213b97c1fdceb26664db59e40fdaf5d69d9`。D3 manifest 固定真实执行版本及基线；报告显示执行版、生成器版、模板版和实际生成时间。观察四值、判据、1/1 分母、非空缺口及相对链接沿用冻结骨架。
- [报告打包审计](../runtime/d3/report-v1/export_audit.json)：五份 ZIP 原样打包已生成报告与证据，每份六文件；移动、中文空格目录与解压后的相对链接均有效。交付以 ZIP 为准，原验证目录作预览和留档。
- D1、RC1、RC2、RC3、报告 RC4 归档均符合各自原基线；最终矩阵前后旧 D2 数据及 245 个旧文件摘要不变。未把新平台冒充旧冻结版本，也未把 D3 受控目标称作第二项目可移植性验收。

## 首轮失败保留

[首轮结果](../runtime/d3/checks/20261022T125111Z-2d799a68/result.json) 原样保留：41 项中 40 通过，手动取消样例尚未进入正式检查，监督回执为 `failed / SUPERVISOR_EXECUTION_FAILED`，验证器的后续资源收尾检查失败。该轮不是 D3 完成证据。

原验证器并发读取可变 journal。后来在独立临时目录 [复现](../runtime/d3/journal_sharing_probe.json) 到 Windows 普通读取句柄可令原子替换失败；新验证器改用数据库已验签进度和目标日志/真实动作作触发，避免该干扰源。原签名回执没有记录 Python 异常类型，不将隔离复现的 PermissionError 补写成原 Run 已直接观察的异常。

原失败 Run 随后经原可信失败回执提交为 `error / cleaned`，预算结算、占用释放、服务实际退出，另留 [followup_cleanup.json](../runtime/d3/checks/20261022T125111Z-2d799a68/followup_cleanup.json)。旧 result 不改成通过，错误不以取消覆盖。最终批次保存运行前验证器及 helper 源码快照和摘要，平台候选及基线保持同一版本未变。

## 留存与收尾

[数据库留存复查](../runtime/d3/database_lifecycle_checks.json) 实际执行“停止 → 重启 → 19 表摘要比对 → 最终停止”，全部摘要一致。采用管理员只读事务读取包含迁移表的快照，没有放宽运行角色权限。

数据库现累计 14 个 Run、14 个 Observation、56 个 committed Artifact；其中 D3 为 8 个 Run（首轮 3 个及最终 5 个），全部真实收尾。target 占用为 0，未结预留为 0，旧 D2 六个 Run 及证据保持原件。最终控制、Supervisor、目标和数据库相关七端口均无监听，自有临时盘符已移除，数据目录保留。[最终交付复查](../runtime/d3/delivery_checks.json) 的 21 项具名检查全部通过。

范围仅本机 Windows、受审查目标和固定五场景。没有新增安全方法、pytest/OpenAPI 执行器、重试、等待队列、前端、任意客户代码运行、Linux 隔离、正式独立复核或 AVR/CAT。实际人日未登记，不以工作日编号宣称三天交付。操作入口见 [D3_运行说明.md](D3_运行说明.md)，本轮变化见 [D3_修订记录.md](D3_修订记录.md)。
