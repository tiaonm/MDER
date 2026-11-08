# D4 临时管理 PID1 的 SIGINT 窄补充选择

状态：用户已确认，实施中；批准原件归档于 runtime/d4/approvals/temporary-pid1-sigint-v1。确认时尚未更换信号或删除。RC4 的 45 文件及原基线不改。

## 已发生的事实与遗漏

2026-10-23T02:45:39Z，按已批准的精确归属/原 PID/cgroup 守卫，仅向本批 RC3 临时管理 Control 发送一次 SIGTERM。15 秒、120 次真实观察均为原 PID 活动、cgroup populated=1，工具按原无重试/无强杀规则停止；原 pending 与全局标记保留。未向临时管理 Supervisor 发信号、未移除二者，原业务容器未删除。原 RC2 Control/Supervisor 和数据库责任未动。

这是上一版退休方案遗漏的运行条件：两个临时管理进程是各自容器的 PID1，冻结的 TLS 服务器未安装 SIGTERM handler。02:48:03Z 只读 `/proc` 确认它们的 NSpid 尾项为 1、SIGTERM handler 位为 0，SIGINT handler 位为 1。Docker 官方说明 PID1 对默认动作信号有特殊处理；CPython 默认将 SIGINT 转为 KeyboardInterrupt，服务器的 finally 会关闭监听。参考 [Docker 官方说明](https://docs.docker.com/reference/cli/docker/container/run/) 与 [Python 3.12 signal](https://docs.python.org/3.12/library/signal.html)。这些机制支持候选，但不代替实际退出确认。

原 RC2 Supervisor 使用 `--pid host`，NSpid 为宿主 PID；没有证据表明它的已批准 SIGTERM 路径失效，不把它扩大进这次 SIGINT 例外。

## 封闭适用对象

| 对象 | 完整 container ID | 原 PID / starttime | 适用时点 |
| --- | --- | --- | --- |
| RC3 临时 recovery-control | `4c489d66fe876f562e1c378f702f6efc5bef964759d9a14a285575c1a9125e07` | `183997 / 1383010` | 旧失败证明、八文件、未派发删除与原容器仍未启动全部复核后 |
| RC3 临时 recovery-supervisor | `c8cc75c664217bce44994f56daec0d577c3eb2888d2e357f356b2f1da4957747` | `183907 / 1382974` | 同上，按完整原启动登记与当前两次 inspect 核对 |
| 本案新 RC4 临时 recovery-rc4-supervisor | 仅将来的本案启动登记中唯一完整 handle，不接受调用者传任意 ID | 仅其原启动登记的真实 PID/starttime/cgroup，且实际 NSpid=1 / SIGINT handler=1 | 必须先原操作最终核心事务提交，签名证明/原四文件/终态/预算结算/锁释放全部通过，才允许清理此临时服务 |

## 最小动作

1. 只新增外部具名 followup 工具及审批/修订记录，不改冻结平台、不增加 capability、不改端口/网络/PID profile，不改未知事件、证据或数据库状态。
2. 对前两个固定对象，先核旧失败原件和全局/role pending 的原 SHA、完整启动登记、ID/名称/Created/image/Config/HostConfig/完整挂载、原 PID/starttime/cgroup，并再次确认 NSpid=1、SIGINT handler=1、主线程 SigBlk 的 SIGINT 位为 0。任一差异停止。
3. 新 followup 意图、审批引用及单次信号派发记录先耐久落盘，再各发送一次 `docker kill --signal SIGINT <完整ID>`；不重复 TERM/INT，不用 SIGKILL、docker stop 超时强杀、rm -f、重启 Docker/VM 或调试注入。
4. 每个对象以 15 秒总窗确认原 PID 无活动、原 cgroup 无活动、原 loopback 监听消失、Docker stopped/Pid0，才执行一次不带 -f/-v 的 rm，核完整 ID 与名称均不存在并原子归档原 handle。未确认则保留责任与标记，不自动回退。
5. 旧失败记录不改。只有两个对象实际完成后，才原子归档旧 pending/全局标记，并用新完成记录关联旧 SIGTERM 失败；不能把它改成 SIGTERM 成功。
6. 后续先由仍在线的 RC4 Control 核实上表最终提交条件，才对新 RC4 临时 Supervisor 采用同样一次 SIGINT、有界确认及非强制清理，随后 RC4 Control 走正常 mTLS shutdown。原 RC2 两服务仍按原批准流程，正常项目服务也保持原流程。

## 为什么另提

原方案及用户批准明确限定 SIGTERM-only。现场未停止后换成 SIGINT 是信号策略调整，依照“文档之外先提出”，确认前不发送该信号。提出本补充时 D4 尚未完成，两个真实项目还未实际执行；冻结、组件通过和配置准备均不充当迁移出口。

## 原件

[13 份失败原件及 SHA](../runtime/d4/management-failures/rc3-sigterm-20261023T025226Z-a9a708ea/acquisition.json) 包含原全局标记 `e8e4ebf66a8f50edfe306a6413822268a87980ea58345113891ed6d063c9d3c9` 和 Control role 标记 `53dc55b4e0275525013507cf3d69e4334c2bbc42e6dd70ac3008143caf3ad032`；同次只读采集确认两主线程 SigBlk 均为 0。原件中 SIGTERM 失败保持原状态，执行容器已正常退出并非强制移除。

## 可审查候选

最初平台外 [followup 工具](../verification/followup_d4_temporary_sigint.py) 候选 SHA256 为 `a23e0d51df3851ad5cce49508f6753dd068b80ab91bc07b4aa46d56dbddda6ed`，当时 `APPROVAL_SHA=None`、执行入口关闭。用户确认后锁定批准原件摘要；随后按下面的直接指示增加事务与文件门禁。历史候选与检查成绩只对应原字节，不充当新门禁的现场验收。最初候选形成时，RC4 Supervisor 的真实启动登记尚未出现，其真实绑定与退出不能提前声称已验；后续实际结果见进度记录。

## 用户追加的执行门禁与统一规格

以下为本次批准后的直接补充要求，不改变具名对象、单次信号和无强杀边界；原批准归档及 SIGTERM 失败原件不改。

1. SIGINT 的默认 KeyboardInterrupt 可能中断任意主线程语句；即使 finally 关闭监听，也不能称为已实现应用优雅退出。该工具结果明确区分实际停止与 `graceful_application_exit_proven=false`。
2. 发信号前对实际数据库 `quality_d4_rc2`、实际角色 `d2_control` / `d4_admin` 检查；排除核验连接本身，活跃、idle-in-transaction（含 aborted）和 prepared transaction 均须为 0。不能用不匹配实际角色的 `quality%` 查询得到假零值。
3. 发信号前记录固定范围数据库表内容摘要和受保护 journal/证明/原证据文件摘要，确认临时/半写文件与 JSON 完整性；退出后在移除容器、归档句柄和确认 cleanup 之前重核，要求无活跃/未提交事务、数据库与原件不变且没有新增半写文件。发现残留只记录并保留责任，不自动删除掩盖问题。
4. OS 观察能力及固定端口监听读取在任何信号派发前确认；派发后仍按 15 秒总窗核原 PID/starttime、cgroup、监听及 stopped/Pid0。ACK 不计作停止。
5. 统一后续规则见[服务优雅退出](../框架设计/服务优雅退出.md)和[未知与残留核清](../框架设计/未知与残留核清.md)；B-012 在下一次修改管理服务启动方式时实施，不热改已冻结 RC4，也不把规格登记写成实现通过。

**本例外为信号策略的最后一次单独批准；后续同类情形按《服务优雅退出》规格统一处理，不再逐案申请。** 新类型统一更新核清规格的类型表与契约测试，已支持类型不再另起一份单案补充；尚未支持的类型仍按规格登记实现状态及授权边界。
