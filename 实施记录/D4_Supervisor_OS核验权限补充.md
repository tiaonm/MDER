# D4 Supervisor OS 核验权限补充（已撤回，不实施）

2026-10-23。仅涉及已确认的受信管理容器 profile，不新增平台执行入口、不修改冻结平台、业务预期或三 YAML。

**撤回结论：** 主实施者将额外的跨 UID `/proc/<pid>/ns/net` 读取误认为现有停止证明的必需条件。复核冻结源码 `LinuxProof` 后确认，它读取原 PID/stat、cgroup 与 cgroup.procs；监听由同 Scope helper 在原 SUT netns 读取自身 `/proc/net/tcp{,6}`，不需要 Supervisor 跨 UID 读该链接。以下保留原提案与真实失败事实以便追查，**不增加 CAP_SYS_PTRACE、不等用户确认，也不以该额外检查阻断 D4**。仍须实跑现有代码实际使用的 PID/cgroup/监听停止链，未完成项不称成功。

撤回说明发出后，用户的异步同意到达。该授权已收到但未使用；不因已有批准而实施不必要的权限扩大，继续原 profile。

时间说明：下文“当前没有项目 Run”等措辞属于撤回前的原提案现场。随后 RC2 首次接纳产生了标签冲突的未知 Run，另在 D4 进度和该事件原件中记录；它不改变本权限提案已撤回、未实施的结论。

## 实际缺口

已按 host PID / host cgroup 启动的受信 Supervisor，可以读取本批 UID 10001 标准库刺激的 `/proc/<pid>/stat`、`cgroup` 和 `task/<pid>/children`，但读取 `/proc/<pid>/ns/net` 得到 `PermissionError`。这不是第三方项目运行；刺激容器已核原归属、停止并移除。

[实测传输原件](../runtime/d4/environment/20261022T180013Z-supervisor-kernel-permissions-7ccfb485/transport.json)；guest 完整命令与原结果：`supervisor-kernel-preflight/5657f4eb/`。没有把 PID/cgroup 可读误写成网络命名空间核验也成立。当前没有项目 Run、未知操作、锁或预算需要修复。

## 最小候选

只在本轮持 Docker socket、处于不可信执行域之外的受信 Supervisor 管理容器增加 `CAP_SYS_PTRACE`，以满足跨 UID 的原进程/网络命名空间元数据读取。该能力本身包含宿主进程调试权限，不能声称为只读 capability；受信代码仍只按已核归属的原容器/PID读取 OS 事实，不调用 attach、注入、改内核限制或进入其他业务进程。

- 保留现有非 privileged、固定镜像/只读发布、host PID/cgroup 及控制秘密分界；不改宿主 sysctl、账户、文件权限或 VM 配置。
- Worker、SUT、helper、sdist builder 继续非 root、cap-drop ALL，不取得此能力、宿主 PID、Docker socket或控制秘密。
- 服务切换先由原 mTLS `/shutdown` 拒绝活动/未知责任，再核对停止及精确退役；保留原容器句柄、原 profile 和失败原件，新容器重新登记完整归属。不修改数据库事实来绕开停止核验。
- 变更后先重复本批非 root OS 元数据正例，实际核网络命名空间读取和真实收尾；再复核受信容器的实际 capabilities/untrusted 域仍无额外权限。失败继续停在环境缺口，不删守卫、不用 ACK 顶替。

该候选不增加通用调试功能、不接受任意 PID，不放宽业务网络或未知责任。原 30 项真实控制负例与原 28 项执行边界刺激保留原适用范围，不把它们移给调整后的 profile。确认前只继续不受影响的离线 wheel 镜像准备，不执行真实项目。
