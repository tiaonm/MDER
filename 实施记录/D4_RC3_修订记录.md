# D4 RC3 修订记录

2026-10-23；依据用户确认的 [本案窄复核补充](D4_已创建未启动_未知复核补充选择.md)。[确认原件](../runtime/d4/approvals/created-never-started-v1/confirmation.json) 保存答复及获批候选的原字节 SHA256 `6752e7a0e45091bd456e2048e822525aaada10206cbbf6ce8e53dea0cdd92714`。该批准不等于已执行核清或 D4 已完成。

## 改动范围与原因

RC2 首 Run 在 Docker 创建后因继承三个执行保留前缀的准备标签而成为 unknown，原容器从未启动。原八标签归属校验正确拒绝，原回执、journal、失败报告和冻结目录保留。外部准备标签修复见 [独立修订记录](D4_应用镜像准备标签冲突_修订记录.md)。

RC3 只增加一条保护配置中唯一原 operation 的管理核清路径：新 `d4_recovery_proof.py` 真实重建原 spec、核从未启动、耐久派发后非强制删除并签名；新 `d4_recovery_control.py` 核原 RC2 绑定及新 RC3 绑定，提交原四文件和独立管理证明，最终同一核心事务才创建 Observation/Artifact/索引、按真实取消事实合法收尾并结算/释放。只追加 `0005_d4_resolution.sql` 的一张 immutable 事实表；原迁移和原 unknown 不改，不补造原 ended 事件。

原随机 nonce 没有独立历史预日志；仅从受信 daemon 的原不可变 Cmd 取有界值，再交叉重算原 spec 摘要，此限制不隐去。正常八标签/PID 门禁不放宽。镜像执行保留标签在实际 create 前拒绝；准备检查放在 create_attempted 日志之前，已知准备拒绝不误作不明创建。

## 竞争、幂等与失败口径

管理命令仍只有原 Run、unknown 摘要、expected_version、幂等键。初次 CAS 必须匹配；原意图耐久后，复核期间仅允许真实取消对应的连续事件增量，最终再以最新真实版本 CAS。普通过期命令拒绝，同请求重放使用原证明，不再次删除或新增业务动作。证明或提交不完整仍保留责任；文件放置不等于核心提交。

原四文件中的 `checks=[] / nodes.started=0 / exit_code=null` 不改，空日志仍为明确不可用占位，没有 JUnit。新管理投影分列原执行版本、原 unknown、新签名事实与管理版本；正常客户模板 v3 及历史 v1/v2 字节不变。平台外 `run_d4_recovery.py` 导出单独“执行责任核清记录”，模板 `d4-management-record/m1`，显示真实 UTC、生成器源码 SHA、相对原证据及管理证明链接，ZIP 自包含；它不是新增测试结果或业务复测。

## 环境与验收边界

新正常执行采用 fresh RC3 Scope/证书及 `quality_d4_rc3`，原库和原基础链不搬版本。管理服务在另两个固定 loopback 端口与旧服务短暂共存；最终提交后旧 Control 正常 shutdown，再只对获批的原 Supervisor 完整身份实施 SIGTERM-only 退休，无强杀回退，不能绕过资源责任。外部工具及其验证见 [RC3 工具说明](D4_RC3_运行工具说明.md)。

组件、Linux 全文件快照、发布基线、真实原操作核清、两项目三入口及绑定复测分别记录。此修订记录写入时尚未应用原操作核清或执行真实项目，不把组件成绩迁给发布版，不从机器时间推算人时。后续实际结果追加如下。

## 实际执行追加（2026-10-23）

RC3 在 Kali 完成 348 项组件检查，零失败、零跳过；外部工具另 21 项通过。45 文件冻结基线 SHA256 为 `392bed8ac03e2ae6e40cab78299f5d4a936b8b26776e0b5d8541b6ebe8950722`。部署核对原 RC2 完整文件不变；仅向原库应用新 `0005`，新管理服务使用 18555/18556，均 cap-drop ALL，没有 CAP_SYS_PTRACE。

2026-10-22T19:13:36Z 的第一次真实管理复核未成功：10 项前置及负例通过，第 11 项最终提交检查失败，服务回 `D4_MANAGEMENT_PROOF_UNRESOLVED`。新管理 Supervisor 留下 `RECOVERY_NAME_ID_CONFLICT` 的签名 unknown。只读解码两份原 inspect 后确认，唯一容器字段差异是顶层 `Mounts` 三项排序；每项完整值完全相同。实际未产生 expected-binding、删除派发或删除回包，原容器未删除，原 Run 仍真实 cancel_requested / cleanup_failed，原锁和预算责任保留，原两服务未退休。客户端容器已正常退出，非强制移除并核 ID/名称均不存在。

这说明 348 项组件成绩没有覆盖 daemon 的真实挂载排列差异，不能宣称现场复核成功或 D4 完成。[顺序差异补充候选](D4_管理复核Mount顺序差异补充选择.md) 单独提出；确认前不重核、不新起真实项目。此次失败的客户端原结果位于指定 Kali 自有任务目录 `acceptance/recovery-rc3/20261022T191335Z-3392faff/result.json`，签名证明位于 `management-recovery/rc3-v1/supervisor-proof/0108da8f-7908-45fb-b21a-4b1845ab1124/proof-envelope.json`，只增不改。

本机已回收 14 个原件并逐 SHA 核对：[回收清单](../runtime/d4/management-failures/rc3-20261022T191647Z-4cd2b8f9/acquisition.json)。未把管理失败改写成原业务重跑，也未释放原占用。
