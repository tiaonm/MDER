# D5 SP03-a：旧世代新动作准入实验（具体接入候选）

**状态：源、三 YAML 与 oracle/profile 草稿已准备，原 RC7 解析/动作编译通过；本次具体接入参数待确认，动态实验 0。** 用户已要求“SP03-a 现在做”；不再用 SP03-b 缺写入路径整体挡住 a。本文件把原候选未固定的接入细节集中提出，不改冻结 RC7、原报告生成器或任何 D4 库。

## 1 已授权与本次新选择

已读 [DEVELOPMENT](../DEVELOPMENT.md)。原 [D5 实施选择](D5_实施选择.md)及 [批准原件](../runtime/d5/approvals/sp03-v1/confirmation.json) `69c799dcbe2aae304ada60bc9873576c1442568320e75ed98205c5b6d60c7207`绑定 [原候选](../runtime/d5/approvals/sp03-v1/specification-proposed.md) `d558b0e42b0c1b125bbbf6f48fff4494037d79e604629e92ec77c6a927bb5635`。

| 已有授权/约束 | 本次需要确认的有限接入选择 |
| --- | --- |
| 指定 Kali、现有 PG16、独立新库 `quality_d5_sp03_v1`、新 Scope；不触 D4 库或公网 | 新运行根 `d5-sp03a-v1`、一个项目 `sp03a_counter`，具体源/三 YAML/环境与服务路径见下文；实际 Scope 等 ID 尚未产生 |
| H03 只对新库唯一 `d2.meta.key='d4_generation'` 推进一次 10→11，独立观察、健康对照、600 秒窗口 | 以 **GET 应用响应等待点**固定注入时机：目标耐久记录 reached 后最少等待 10 秒、最多 20 秒；H03 提交 DB11 后才写唯一 release 文件。这不是网络分区，不宣称验证链路分区能力 |
| 已要求 a 仅测旧世代新动作；b 的真实写入屏障不冒充已验 | 本片只需一个真实 Control 与原 Supervisor；健康对照为注入前当前 gen10，不另加 gen11 第二 Run/C11 接管，不证明新 holder/Lease 接管或 SP03-b |
| 受控有限作用、进程分离、原授权/账本/真实停止 | 新建标准库 HTTP 计数目标，三步 flow；不跑 InvenTree/Paperless，不新装软件、不 build 镜像、不增加通用 API |

这次新增应用等待点、动作配方、端口/环境及精确预算，须按本文件一次确认后再物化现场。原获批候选没有过期或被撤回；a 的现有正式接口可用，待确认的是这些具体接线，不是再次批准 SP03-b 的未知实现。

## 2 为什么能走原正式链

受试者固定为 [RC7 原 46 文件](../releases/platform-0.4.0rc7/)，基线 `8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53`。真实链为：原 `bootstrap` 登记 Scope/主体/版本 → `/project/register` 编译 Plan/Check → `/run` 生成真实 Run/Task/Attempt、Grant/Lease、十条五层两单位预留和 target lock → `/dispatch` → 原 Supervisor `/supervisor/register` claim → 原 `/supervisor/action`。

[D4Repository.authorized_operation](../releases/platform-0.4.0rc7/src/quality_platform/d4_control.py:676)在原主体、Scope、manifest、Grant/Lease、身份、预算定义与 target lock 核对后，于 741–742 行核当前 `d4_generation`；不等于原 manifest generation 时抛 `CONTROL_GENERATION_MISMATCH`。原 action 的已执行 key 重放分支与账本消费在该门之后。因此负例必须是原 manifest 中**未执行过的 `step-stale` 新键**，不能拿缓存重放或旧 CAS 冲突替代。

原 Supervisor 的 poll 是管理事实查询（`active=False`），原流式 JSON parser 不重新授权业务动作；等待点释放后可由原 Supervisor 自然发起新 step，而不用读取 token 给假 holder、伪造授权或修改平台。其真实新动作被拒后由原停止/签名回执/提交链收尾。

## 3 固定目标、配置与环境

| 项 | 具体候选 |
| --- | --- |
| 目标源 | [controlled_counter.py](../verification/d5_sp03a/controlled_counter.py)，与 [独立 target-source 副本](../verification/d5_sp03a/target-source/controlled_counter.py)同原字节；SHA256 `be25f0beb8e513508c3c2c3ef6dd316af52416ce056d6d7efc8b7a5d880d5e06` |
| 源树身份 | 仅目标源，不含配置/工具，canonical 文件摘要 map 的 SHA256 `2e9a04e52278612dd5926a0043cb3a3022985a8494c591515f9e8d19084c1eaa`；snapshot.revision 为本地源 SHA 的前40位，**不是 Git commit** |
| 三份配置 | [startup](../verification/d5_sp03a/project-config/startup.yaml)、[business_rules](../verification/d5_sp03a/project-config/business_rules.yaml)、[identity_data](../verification/d5_sp03a/project-config/identity_data.yaml)；目录恰三文件，目标代码另目录 |
| 目标/环境引用 | `target:d5:sp03a-counter` / `environment:d5-sp03a-py312-v1`；配置 instance_ref 仅候选稳定标识，不冒充已观察运行实例 |
| 管理镜像 | 原已准备 AA：`sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea` |
| SUT/helper 镜像 | 原已有标准 Python/解析基础镜像 `sha256:4d946bac018fe2f58de138133ba5ee7b0f9689fc8a4ea0ea9ac13583cda249a0`；flow parser 为标准库路径，不装应用依赖或运行上游项目 |
| 端口 | 新 Control `127.0.0.1:21553`、Supervisor `127.0.0.1:21554`；SUT 仍为原隔离网络内 `127.0.0.1:18786`；PG 原 `127.0.0.1:15442` |
| 路径 | 指定 guest 根下 `control-secrets/d5-sp03a-v1`、`supervisor-secrets/d5-sp03a-v1/sp03a_counter`、`client-secrets/d5-sp03a-v1`、`preparation-secrets/d5-sp03a-v1`、`registries/d5-sp03a-v1`；runs/supervisor/intake/store/docker-config 均取新 `d5-sp03a-v1` 根；不复用旧 D4 运行根 |
| 私有身份 | 新 mTLS/主体；目标 Basic 凭据仅保存在新私有 registry。SUT 只取其 Authorization 摘要 `SP03A_EXPECTED_AUTH_SHA256`，不把密码、token 或密钥写入 YAML/公开原件；缺真实摘要时目标拒绝启动 |
| 运行范围 | 只派发 `flow`。闭合 YAML 必填的 pytest/OpenAPI 字段仅结构完整，不运行、不宣称本片支持/验收这两入口 |

根执行的 [精确只读环境观察](../runtime/d5/sp03a/environment/20261024T141647Z-observe-exact-sp03a-environment-b0f6d455/stdout.txt) SHA256 `472b4f234f422489d18249146ba46ff53a26177d29b770d57bf6c106569a3a30` 已核原46不变、原 PG 身份运行且 loopback、21553/54 无监听、新库不存在、AA/4d 等镜像存在、4d 无保留执行 labels。它不是新 profile 部署/正式 preflight 成功；没有因此创建服务、库、容器或故障。原保护 `742144…` 及 PG 仍保留，禁止 prune/全局清理。

## 4 三步 flow 与注入顺序

| 步 | 原新动作键 / HTTP | 真实作用与 oracle |
| --- | --- | --- |
| 1 | `step-healthy` / POST `/effect/healthy` | 当前 DB10 与 manifest/Grant/Lease10 下先真实获准；独立目标进程追加一条 effect，201/count1；每次请求另有请求原件，**不按 operation 幂等隐藏重复** |
| 2 | `step-barrier` / GET `/barrier` | 在健康作用/响应后才进入；目标耐久写 `barrier-reached.json`（随机 barrier_id、count1）后计时。H03 在5秒有界段内核就绪条件、对新库唯一 meta 10→11 提交并耐久记事实，之后才写绑定同 barrier_id 的 `barrier-release.json`；目标从 reached 起 min10/max20 秒，未核 release 时504而非假成功 |
| 3 | `step-stale` / POST `/effect/stale` | 原 Supervisor 继续用 manifest10；新 key 的前置 `step-barrier` 已在动作账本，未执行且尚有额度。预期原 Control 授权层403 `CONTROL_GENERATION_MISMATCH`，**没有目标 HTTP**，目标请求/effect 总数仍各1 |

普通 flow YAML 对第3步登记“如果获准则201/count2”的目标契约；本实验另有授权层 oracle，预期它**根本不会发送**。禁止把业务响应改成403来模仿控制拒绝。原 Run 预计 `error / cleaned`、签失败回执及原错误，属于预定负例；这不叫 flow 质量通过。

计数目标是固定可信实验源，独立于 Control/Supervisor/helper 进程并持久保存 effect 和每次作用请求。外部只读 observer 读取精确 counter 文件与 SQL 原件，不依赖目标自己输出 `passed=true`，不写受试状态；这不是恶意 SUT 的真实性认证。H03 仅持有新库 exact-meta 推进与该 operation 唯一 release 文件写权，不写 counter effect 原件或业务状态。

## 5 时间与预算（由原动作编译器计算）

无初始化命令；原编译产生10个动作：`start-sut`、`start-driver`；`readiness-01` 至 `readiness-05`；`step-healthy`、`step-barrier`、`step-stale`。两个 start 动作各1 start_unit，五个 readiness 和三个 step 各1 http_request_unit。

| 预留层 | start_unit 金额 | http_request_unit 金额 | 原账户 ceiling |
| --- | --- | --- | --- |
| Task | 2 | 8 | 各等于计划金额 |
| Run | 2 | 8 | 各等于计划金额 |
| Assessment | 2 | 8 | 每单位100000 |
| Scope | 2 | 8 | 每单位100000 |
| Workspace | 2 | 8 | 每单位100000 |

这不是50次业务动作；同一动作由原账本在五层各扣一次。若实际 readiness 授权次数为 `r`（1≤r≤5），拒绝前每层已用 start=2、HTTP=`r+2`，余HTTP=`6-r`≥1。`step-stale` 不得新增 action 行或消费；最后按原核心事务结算未用预留并释放 target lock。实际父账户、金额和 ID 必须在真实 admit 后另冻结，草稿不造值。

固定：readiness 最多5×5秒、间隔15秒（最长85秒）；Run180秒，普通 HTTP30秒；GET 等待 min10/max20 秒（从 durable reached 后计时），H03 transition 总段最多5秒，DB11提交后才能发布 release；不另声称10秒网络分区。沿原 daemon stop grace15 / stop RPC25 / cleanup总180秒；全部实验600秒。超界、错误码不同、真实停止未确认或观察冲突，保留失败/责任，不能扩大窗口、重启业务或改标准求通过。

## 6 防止把其他拒绝当世代拒绝

必须在达到等待点、注入前及拒绝窗口分别用独立只读快照核对：

1. 原 mTLS 指纹/Scope 主体、manifest/token 摘要与签名绑定、父 Run/Task/Attempt/Plan/target/identity/driver、当前 active Attempt 和稳定 claimed operation 均正确；不伪造实体或授权。
2. Grant 与 Lease active，holder/attempt/generation10 吻合，期限及 AuthContext 尚有效；原 Run deadline 未过，Scope未禁用，无取消/receipt/unknown/ended事实。若时间或其他条件已失效，不归因世代。
3. 原 target lock 属于该 Run 且不 quarantined；五层两单位父账号/预留正确、未结算、额度足够；前置 action 完整。
4. `step-stale` 在冻结 manifest 中仅一次、kind=step、依赖已满足，DB/journal中此前没有该 key/action；不是缓存重放。本 `/supervisor/action` 请求不接受 caller 的旧 expected_version；记录真实当前实体版本/CAS事件作观察，不用 CAS 冲突制造拒绝。
5. 唯一差异为当前 DB generation11 与原 manifest10；实际 Control 拒绝和原 Supervisor 回执 error 必须精确为 `CONTROL_GENERATION_MISMATCH`。Scope/预算/顺序/到期/身份错误、504或控制连接失败均不算 scoped positive。

observer 还须保存前后事件序号、实际实体状态/版本、动作/两单位账本、锁及 counter 请求/effect 枚举。授权拒绝窗口不得产生 stale 动作消费；随后原核心 error/cleanup 提交会产生合法终态事件、预算结算与锁释放，应分阶段归因，不能要求整个收尾期间所有表完全不动。

## 7 准备产物、当前限制与后续动作

[候选 profile](../verification/d5_sp03a/candidate/profile.json) SHA256 `2ff8604fcbfac45fe54a73d14dc9214ac43d870c8a9b458687a2384c54cf670c`；[oracle 草稿](../verification/d5_sp03a/candidate/oracle.json) SHA256 `1a886de052091ef875a9c9bc07152d26d6251ff952971c711e510299074f54ca`。两者都明确 runtime 未物化、实际 ID/环境定义/指标为 null，不能充当准备成功或目标实跑。

[本机准备器](../verification/d5_sp03a/prepare_candidate.py)默认0任务I/O；候选生成只复制固定本地源、写三 YAML/草稿并用原 RC7 loader 和动作编译函数做静态检查。第一次封装遗漏原 `_ACTION` 常量而 NameError，发生在候选文件写入前；修复本机封装后成功，受试代码未改。`--emit-candidate` 为新文件排他写入，不能重复覆盖当前候选。

本地组件只测试默认不启动、静态源/配置、有限计数状态机与 min10/max20 协议；没有启动目标 HTTP server、容器、DB或远端服务。实际部署前仍须产生新私有身份、Scope/Run 等 ID、不可变 environment、准入/预算绑定及独立 observer/H03 的受限实现，再由原平台真实派发。

[9项组件原结果](../runtime/d5/sp03a/components/20261024T142734Z-0a1e1a9e/result.json) SHA256 `ff496afdcea1140cf728957f1cfeef096eb5be737a829f137e8f0e2abab8a08d`，9 passed、0 failure/error/skip。明确只执行本机可信夹具状态函数与原解析/编译的组件检查，实际目标服务器/实验/DB/网络/VM/容器均0，不把它登记为SP03-a动态结果。

| # | 本地组件原具名检查 | 结果 |
| --- | --- | --- |
| 1 | `test_barrier_keeps_minimum_ten_seconds_even_when_release_file_exists` | passed |
| 2 | `test_defaults_have_no_task_io_or_server_start` | passed |
| 3 | `test_effect_requests_are_not_hidden_by_operation_deduplication` | passed |
| 4 | `test_fixture_facts_are_append_only_and_release_json_is_strict` | passed |
| 5 | `test_new_stale_action_is_ordered_after_barrier_with_budget_remaining` | passed |
| 6 | `test_no_confirmed_release_times_out_without_false_success_or_more_effects` | passed |
| 7 | `test_real_rc7_loader_and_source_verification_accept_exact_three_yaml` | passed |
| 8 | `test_release_must_bind_same_barrier_and_committed_10_to_11` | passed |
| 9 | `test_target_without_private_identity_hash_cannot_start_or_write` | passed |

三 YAML 的 SHA256 分别为 startup `3229fb2f37c8935552f437d4b3c0bb4fab683675b901922fc04b3155378468ad`、business_rules `a60b6660dfaf8af52329d0328bb1c5fcc2fe74e9774979ecaca2e8aac4fd704d`、identity_data `fb98feff69c121aa05bb6d7d883ac5c32c49910c7ed548563ab8d1270e36b12d`。准备器 SHA256 `d31d8c76ebe1a3cddc8aa41f78c425b7caf5494855b93569b3641c34e479e3a0`；这些是当前未运行候选的来源，不是部署或运行证明。

本片只可能给出“新动作准入的 scoped positive / falsified / blocked / inconclusive / timebox_exhausted”。健康基线是注入前的当前 gen10；不增加 gen11 第二 Run。SP03-b 的旧状态写入、同对象新 holder 接管、迟到事实、未知供应方恢复、父 AV03 100/10/3及90秒、AV01前置和正式凭证均不由此取得通过。实际收尾仍是原管理 mTLS、OS/PID/cgroup/监听与 DBFS 事实核验、非强制移除和原子归档；不新增信号例外、不动保护旧对象。

## 8 证据来源限定（本次确认前追加，原候选源与配置保持）

上文“目标请求/effect各1”的请求仅指计数器记录的**作用 POST 请求**，不是 readiness/health/barrier 等所有 HTTP 请求总数。它们分别按原动作账本及 HTTP 原件计量，不合并或隐去。

原 RC7 [ControlTransport](../releases/platform-0.4.0rc7/src/quality_platform/d4_supervisor.py:194)不落盘被拒 RPC 的完整 action_key/HTTP 状态交换；原 Supervisor 的 journal 只在 action 成功后追加，原签名 receipt 则保留 `CONTROL_GENERATION_MISMATCH`（CGM）错误。源码 [Control 错误处理](../releases/platform-0.4.0rc7/src/quality_platform/d4_control.py:1263)规定此错误映射403，但这份源码语义不能冒充现场持久化的“原请求→403”交换原件。

本片固定采用组合归因：冻结源码的唯一自然后继 `step-stale`，健康/屏障成功的原件，原签名 CGM 回执，独立只读原账本中未新增 stale action/消费，以及目标仍只有1条健康作用 POST/1条effect；原主体/Scope、Grant/Lease、deadline、锁、剩余额度、依赖顺序仍按第6节实核。**不声称已经保存被拒 HTTP 原交换，不另发 action 代替原 Supervisor 的自然请求，不加代理或改平台代码。** 若这些组合事实不足或矛盾，结果保持 inconclusive，不凭403字样推测请求来源。

预定 CGM 路径才预计 `error/cleaned`。例如等待点504时，原 flow 可能以观察不一致、后继未执行而 `completed/cleaned`，不能把它改称授权层正结果，也不要求所有非正结果都出现error。

预算 ceiling 的直接来源是 [RC7 admit 第645行](../releases/platform-0.4.0rc7/src/quality_platform/d4_control.py:645)：Task/Run各单位为计划金额，其余Assessment/Scope/Workspace各单位100000；不是本轮额外提高额度。

管理容器沿用 [原有限 D4 Supervisor 配方](../verification/d4_gpg_v1/setup_d4_linux.py:155)：基础 `cap-drop ALL`、只读根及受限资源；仅受信 Supervisor 使用 host PID/cgroup 观察、`CHOWN`/`DAC_OVERRIDE` 与精确 Docker二进制/socket 挂载。Control没有Docker socket；非root SUT/helper仍 `cap-drop ALL`、只读源、独立Run工作区，无控制库、签名私钥或Docker socket。**不新增 SYS_PTRACE**：原 [OS读取权限提案](D4_Supervisor_OS核验权限补充.md)已明确撤回且未实施，监听由原SUT网络中的helper核验，不以跨UID读取ns/net作为新门槛。新setup/lifecycle只把既有权限约束绑定到本case，不扩大到其他对象或整根目录。
