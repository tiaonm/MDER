# D4 RC3 原操作复核设计建议（待用户确认，未实现）

> 以[《D4 已创建未启动：未知复核补充选择》](D4_已创建未启动_未知复核补充选择.md)为当前待确认候选；本建议是其前置审查材料，不是实施授权或已完成恢复记录。

日期：2026-10-23。本建议只说明真实首 Run 的窄管理恢复选择，供主实施者形成用户可审阅的决策草案。**恢复入口尚未实现、迁移或应用；未写核心数据库，未操作原目标容器或现有服务。** 为核对候选前提，已按主实施者明确限定执行一次原库只读快照，并核清本批临时查询容器收尾；具体原件、时间和限制见下文。现有 unknown、隔离占用、未结预算和无 Observation 的事实继续成立。[D4 实施选择](D4_实施选择.md) 没有批准 D4 恢复入口，[D3 补充](D3_未知恢复补充选择.md) 不自动适用，必须获得新的明确确认后才能实施。

## 1 仅此事件的固定边界

以下现场事实由主实施者只读核清，本建议未重新操作现场：

| 绑定 | 原值 |
| --- | --- |
| 原执行版本 / 原全文件基线 | `0.4.0rc2` / `e176b88268b6e1c62b1abb2c85d74c6b5409735fd89d3a646c4dc019b32b77de` |
| 原库 | `quality_d4_rc2`，保留原 Scope/主体/基础链，不移给 RC3 正常执行 |
| Run | `031c6914-9cf8-48ed-8b1b-de1d427d4156` |
| operation | `0108da8f-7908-45fb-b21a-4b1845ab1124` |
| 唯一派发 Action | `d1a27371-e58d-4187-9ddc-1c9807d4203f`，原 pytest 动作 |
| 稳定容器名 | `d4-66bbec13e1292680055cb2be25784cee0f4605c1` |
| 完整 container ID | `03c50f51a5fa0eb80e1126b2d3839a0c6e81ac8596d3cbcbeb84c0e084d434f1` |
| 原 Created | `2026-10-22T18:18:19.602013995Z` |
| 原 unknown | 签名错误 `DOCKER_OWNERSHIP_CONFLICT`；原 journal `create_attempted=true`、`start_attempted=false`、resources 为空；数据库 envelope canonical digest 为 `a66fbc753fc0b7f6c7e31b42db0d5d3f1c7467f398bb03ea3133af31671d0757`。 |
| 已观察实际状态 | `created / Running=false / Pid=0 / StartedAt 全零`；不能据此直接宣称已经完成核心收尾。 |

### 原库真实只读快照（不是恢复或业务重跑）

事务时间为 **2026-10-22T18:33:43.290909Z**；`transaction_read_only=on`、`transaction_isolation=repeatable read`，连接仅为原 `127.0.0.1:15442 / quality_d4_rc2 / d2_control`。仅选显式公开列，没有查询 `runs.token`、`outbox.payload` 或输出凭据文件内容。运行位置为用户指定 Kali，使用主实施者指定的可信管理镜像 `sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea`；只挂精确 db.json、固定查询脚本（均只读）和本批输出目录，未挂第三方源码或整根工作区。

| 项目 | 快照实际值 |
| --- | --- |
| Run / Task / Attempt | 三者均 `execution_unknown / cleanup_failed`，`row_version=5` |
| ExecutionOperation | `execution_unknown`，`row_version=3` |
| 原库所有未终结 Run | 仅本例 1 个；没有隐藏另一个未终结 Run |
| 取消 / progress / 正常 receipts | 均为 0；原 unknown 回执 `cancel_id=null`、`started_at=null` |
| target_lock | `d4-instance:96d25dae-832e-5341-b84c-db2b29ff839d`，归本 Run，`quarantined=true` |
| 五层 × 两单位 reservation | 10 条均 `settled=false`；五条 start 为 `amount=1 / used=1`，五条 HTTP 为 `amount=0 / used=0` |
| 对应 accounts | 每层 start `consumed=1 / reserved=0`，HTTP `consumed=0 / reserved=0`；没有剩余金额可退款，仍须合法结算并解除责任 |
| d4_actions | 仅上述原 pytest Action 1 条，单位 `start_unit` |
| Observation / observation_index / Intake | 均为 0 |
| 原 manifest canonical digest | `956ec53ed1fb79fdeb6081fb464bc71e5ad29a8b7f381daf07c79462852c908e`，与原 operations.manifest_digest 相等 |
| 原期限 | `2026-10-22T18:48:17.801079Z`；快照尚未到期，**不据此保证实际确认/应用时仍无取消** |

公开原件保存在 `runtime/d4/unknown-observations/20261022T183342Z-6b9d1541/`（guest 同批目录）。`output/database-snapshot.json` 原字节 SHA256 为 `ff854217b0bb1bfa3e2e7053fe56e047a37775e4a9c53f9d1f55f1f3baed1bd4`；`public-acquisition.json` 为 `d5ebc4fe688fb5165c9e908dcd88b5673b76d204aba451d7f8e781cd5ebae2f6`，登记 51 文件、143066 字节，回收后逐项核摘要。数据库 JSONB 的新序列化与其 canonical digest 已分名，不能把快照文件的格式/摘要冒称原始入站 JSON 字节。

本批查询容器完整 ID `6df202d9c11a4064c26f520232b5620189eaf6f9e7f18aea29fc738be06ccb91`，Created `2026-10-22T18:33:42.912457745Z`；核完整身份后观察正常退出、`Running=false/Pid=0/ExitCode=0`，原 PID `148622 / starttime=1151563` 已消失，才精确移除该查询容器并双向核 ID/名称不存在。`query-container-cleanup.json` SHA256 `75ef0ac223e6bcee6de5873031d7db00f4604769215b1a4338cd46d1257cad12`。这一收尾只属于临时查询容器，不能当作原失败目标已收尾。

同批 `public-service-handles.json` 仅记录现有 Control、Supervisor 的公开完整 handle、settings 路径和观察时的 PID/starttime；两服务都在运行，未调用其关闭入口、发信号或修改 handle。后续旧服务退出须另按下文经明确批准的边界处理。

根因是应用镜像继承三个 `quality-platform.d4.` 准备标签：`application-image-job`、`application-project`、`session`。正常 Backend 要求该保留前缀恰为八个执行标签，因此正确地拒绝了不匹配对象。不能通过忽略标签、按名称猜归属或放宽正常守卫来消除 unknown。

## 2 建议选择：只核清本案 created_never_started

候选只处理上述原 operation、Action 与容器，不扩为任意 D4 reconcile、任意 PID/容器管理或已运行资源的停止恢复。应由受保护的管理 profile 固定本事件允许列表，平台不得从 HTTP 请求接受镜像、命令、路径、mount、PID 或其他目标。

建议 operator 入口只接受原 Run ID、原 unknown digest、预期当前 row_version 和幂等键。后端从原库与保护的原件自行解析其余绑定；Supervisor 私有入口仅由已认证 Control 调用。跨 Scope、其他 operation、不同 Action、不同摘要或同幂等键异载荷均拒绝。

本次允许的管理动作只有：检查原 immutable image、按完整 ID 和稳定名称双向核对原 created 容器；全部归属/spec/从未启动证明成立后，**仅对该完整 ID 执行一次非强制 remove**，随后确认原 ID 和原稳定名均不存在。完整 inspect、动作前日志、原始返回及移除后复查均保留。不调用 start/create/exec，不发目标 HTTP，不注册或重试 Action，不获取新业务 Grant/Lease，不读取目标凭据。

若发现 Running、非零 StartedAt、RestartCount、Paused/Restarting、PID、原 spec/归属不匹配，或原 ID/稳定名出现不同对象，立即保留 unknown；不顺带停止它，也不采用一次新 snapshot 伪造已丢失的原 PID/starttime。本案没有原运行 PID 证明，不能在此候选内切换为“真实停止过的运行资源”分支。

## 3 原 image 标签与全部原执行 spec 的严格复核

只从原 manifest 的完整 `environment.image_digest` 取 image inspect，核 immutable ID 和原准备来源；不使用截断摘要或可变 tag。恢复允许的实际保留前缀标签必须**全等**于：

`原八执行标签 ∪ 原 immutable image Config.Labels 中三个具名准备标签`

准备标签的 key/value 必须逐字来自该原 image 配置，集合恰为三个已确认名称，不能与八个执行 key 重名，也不能多任何保留前缀标签。其他执行/标签异常仍拒绝。这是本案管理验证器的精确兼容规则，正常创建/归属验证继续保持原严格规则。

同时按原 RC2 冻结代码的 canonical/binding 口径逐项重算并核验：Scope/Run/operation/Action/role/profile、容器全 ID/稳定名/Created、Image 与 Config.Image、原 worker argv、环境 map、cwd、非 root UID/GID、只读 rootfs、capabilities、no-new-privileges、PID/IPC/cgroup/user/network namespace、网络集合、无额外 ports/devices/tmpfs/volumes、重启策略及次数、CPU/内存/swap/PID 上限、全部输入只读 mount 与唯一原 `/run-work` 可写 mount。不能从现有 inspect 直接复制一份“期望 spec”再自证匹配。

一个必须披露的原日志边界：原 journal 在 create 前只持久化 Action 与 dispatch 布尔，尚未保存成功 handle；worker 命令中随机 nonce 的独立预日志不存在。恢复必须按原 manifest/环境/Action/原 RC2 编译规则重建所有确定参数，**仅 nonce 从受信 daemon 保留的不可变原 Cmd 读取，限定原 64 位小写 hex 形状**；重新生成完整 argv/hash 与原 `spec_sha256` 执行标签交叉核对。原创建对象及其 daemon 配置属于受信管理边界，不能宣称有不存在的历史 nonce 记录。若此绑定不能成立，保留责任。

从未启动证明应是独立 `created_never_started` 变体：保护的原派发日志、无 start dispatch、原 running 回执不存在、精确容器 `Status=created/Running=false/Pid=0/StartedAt 全零/RestartCount=0/非 Paused/Restarting`、没有已创建的原进程/网络命名空间，并有归属核验后的非强制移除与双向不存在证明。明确进程及监听证明为“从未启动，因此无原执行进程/命名空间”，不伪造 PID/starttime 或用全宿主端口为空代替。

原 `validate_resources(resolved=True)` 要求非空原 PID/starttime，这是正确的正常运行证明门禁；不能让它接受空 PID 列表来兼容本案。恢复专用验证器在完整证明成立后解析该独立变体，正常回执 shape/守卫不放宽。

## 4 RC3 management-only 兼容运行形状

新的 RC3 全文件发布/基线和原 RC2 归档/基线分别只读核验，不能改 `__version__` 冒充旧版，也不热补丁 RC2。管理实例启动时明确分列：

- `management_platform_version/baseline`：实际执行复核/提交管理代码的 RC3 全文件发布及新原基线。
- `source_execution_platform_version/baseline`：原 RC2 发布与上述原基线，另核原 manifest、原 capability/grant 历史签名、原 registered foundation/plans/Action 和 unknown 回执摘要。
- 仅原 `quality_d4_rc2`、原 Scope/操作/容器允许列表和原 journal/intake/store；正常 RC3 执行使用另一套新 Scope/新库，不能混用。

management-only 服务在专用新 loopback 端口与原可信服务共存，不暴露 bootstrap、project register、admit/run、正常 dispatch 或 action，也不运行原 Operation 构造器/原执行线程。它只为此原 operation 提供受限检查、追加复核事实、证据提交及只读报告。原服务的 unknown 守卫持续阻止原 operation 的业务动作，manager 不前置停止旧 Control，也不清锁或转移业务执行权；任何并发期限/取消事实都须由最后 CAS/事务重新核对。

只有本案最终事实/证据/核心事务完成、重核原库无其他未终结 Run 后，才可经旧 Control 的原 `/shutdown` 正常退出。原 Supervisor 的历史 `cleanup.confirmed=false` 仍应保留，其原 `/shutdown` 会继续拒绝；不能改旧回执、绕过守卫或含糊称“交接”来默认停止。若用户明确授权退休该旧可信管理服务，可仅对同批公开 handle 中的**完整 ID/Created/Image/role/settings、原 PID/starttime/cgroup 全部再核一致**的原 Supervisor，执行一次 SIGTERM-only、有界等待并核原 PID/cgroup 已结束，再精确退休其 handle/容器；不允许 SIGKILL、处理目标容器或顺带停止其他服务。没有这一授权或无法确认则保留服务和责任，单列报告。这是原可信管理服务生命周期的额外具体授权项，不属于 created 目标容器的窄移除动作。

管理解析器沿用原 mTLS 主体及当前逐 Scope 管理授权；历史业务 Grant/Lease 已过期只表示不能再执行业务，不妨碍已认证管理模块收尾，但不接受失效主体自报管理权限。原 capability/grant 只作为父绑定历史事实核对，不续签、不重新授权或消费业务预算。对基础链仍调用同样严格的 `require_platform_binding`，传入**已核原 RC2 binding**，不把旧 foundation bootstrap 成 RC3。

## 5 追加事实、原证据及最终事务

建议在 RC3 增加一个只属于此管理流程的 append-only 停止复核事实存储，例如追加 `d4_stop_resolutions` 表，operation 必须引用现有 `d4_unknowns`；完整签名 envelope、原 unknown digest、原 manifest/Action/容器绑定、原执行 binding、新管理 binding、真实复核 UTC、原 inspect 摘要/证据引用及事实 digest 都必须保留。新表仅给运行角色 SELECT/INSERT，禁止 UPDATE/DELETE 等，并有 immutable trigger；原 unknown/receipt/events/Action/runs 输入均不修改，原 reservation 的 amount/used 不改写，只有最终合法核心事务才将其 settled 结算。失败管理尝试另保留原件，不写成成功事实。

新签名事实必须明确 `new_business_actions=0`、原错误/原 unknown 摘要、`created_never_started` 证明、管理移除及不存在观察。原回执的 started_at/status/error/resources/cleanup/intake 字节全部原样保留，不把它改造成一份“原本就已解决”的 failed 回执。不要把追加事实塞入正常 `receipt()` 再绕过 `D4_ORIGINAL_FACT_IMMUTABLE_NO_RECOVERY`；历史回执/重放数据不替换，交接后的管理报告分列原 unknown 与新核清事实，不能靠旧 normal dispatch 触发恢复。

原失败 intake 中的四个文件仍以原签名清单、原字节、原 Subject（包括原接收时间与 RC2 执行版）核验并提交。实际是 `observation.json`（`checks=[] / nodes.started=0`）、`pytest/execution.json`（`exit_code=null / worker_result_unavailable`）以及已明确不可用的空 stdout/stderr 占位；**没有 JUnit、没有已启动的检查，也不是 pytest 成功输出**。正式 Observation 只记录原检查未启动/准备错误，分母保持原输入，不补执行记录，不因恢复补出不存在的 JUnit/日志或重写 observation.json。复核事实与 inspection 原件以新的、单独来源引用绑定 CompletionManifest/管理证明；它不是原业务执行输出，不能悄悄加入或替换原 intake 清单。签名管理事实可作为与原 signed receipt 对等的受信事实记录，完整原件及其不可变引用必须随新管理报告可检查。

管理提交借用原 commit 的 session advisory lock，覆盖 intake 记录、同卷 stage/finish、最终 DB 提交这些分段；文件放置仍不等于数据库 commit。最终一个核心事务中核原主体/CAS/管理 fencing/未解决占用、原签名回执及新签名复核、全部原件可用后，才：提交原 Observation 与 ArtifactSet/CompletionManifest 的关联，走已冻结合法收尾边，镜像到 ExecutionOperation，结算原 reservation 剩余并释放原 target lock。失败、崩溃、事实不全或文件孤儿仍保留未知责任；重复同命令只能返回同一事实/观察，不重做业务或任意管理派发。

预算以原 `d4_actions` 为准：create 前已获准并记账的 start_unit 保留其消费，不因从未 start 而退款或删 Action；没有的新动作不记账，只释放实际剩余预留，五层与两单位逐行核对。本案快照实际剩余预留为 0；最终须将 10 条 reservation 正式结算，不能虚构退款。原失败、未启动检查数与分母不改。报告显示“原执行 RC2、原错误/unknown 历史、追加管理复核 RC3 及其 UTC/基线、当前已核清的最终状态”；旧报告原件不覆盖，当前责任只能在最终事实/证据/核心事务完成后解除。

## 6 合法状态边与复用的精确界限

18:33:43UTC 快照中无已锁存取消，四个核心执行实体仍为 `execution_unknown`；因此**当前推荐候选为 error 收尾**：本案原 `DOCKER_OWNERSHIP_CONFLICT` 与完整从未启动证明共同满足 G10 后，按 `EXU_error` 收尾为 error；cleanup_failed/pending 仅在完整清单与实际移除/归还证明满足 G18 后按 `CL_done` 处理，再核单子任务/单 Attempt 聚合。快照本身不满足这些未来动作与最终事务，现有状态不因此改变。

必须在用户确认和实际应用前重核状态：原期限线程可能后来持久化取消并使执行状态变为 `cancel_requested/cancel_pending`。`EXU_error` 只允许从 execution_unknown，不可硬套或先人为来回调状态。如果仅批准 error 分支，出现取消即阻断并先提出；若本次用户明确批准沿用已有取消分支，则按实际持久化取消/新可信结束事实的顺序，分别用已有 `EX_cancel_stopped` 或 `EXU_cancelled` 收尾，原失败原因仍保留。不得无说明地把 error 候选改为 cancelled。

可以复用 D3 的已验证 `update` CAS+事件、`subjects`、`assert_children`、`mirror` 与相应合法边；不能直接复用 D3 `reconcile` 的具体证明解析器：它要求原 D3 PID/create_time、原已有 cleanup.confirmed、取消绑定、固定 profile/producer 及四文件布局，与本案不同。也不能把正常 `_commit_once` 的 `receipts` 读取与 resolved resource 校验悄悄替换成原 unknown；需要只在 management-only resolver 中显式解析追加事实及其证据链，正常路径维持原规则。

## 7 新正常执行与验证出口

恢复入口、准备标签修正和其回归实现后，主实施者才正式升 RC3 并冻结完整新发布。后续正常 RC3 应从源头消除镜像上的执行保留前缀准备标签，并在真正 create 前核镜像标签，使错误在准备/入场阶段明确拒绝；不能放松八标签归属门禁。原 RC2 镜像及错误容器原件不改，不通过重标原镜像清除历史。

只有原 operation 的窄恢复实际完成、旧责任已按原账本核清后，才能在新库/新 Scope 建立绑定 RC3 的正常 foundation，按同一 RC3 发布目录与其原基线重跑两个项目三入口及绑定复测。原 RC2 真实失败不改为成功，原 RC1/RC2、旧数据库、来源和负例均保留；五包原双构建来源不冒称 RC3 重构建。

建议的必要验证：错误 Scope/operation/digest/Action、任意容器参数拒绝；准备标签额外/值变更/执行 key 冲突拒绝；任一 spec 改动拒绝；StartedAt 非零/Running/PID/重启/命名冲突拒绝；原未知/receipt/事件原字节不变；无新 Action/Grant/业务请求；created 移除派发不明继续责任保留；放置后 DB 失败仍 unknown/锁/预算不释放；同命令重放仅一个追加事实和 Observation；正常 RC3 不接受旧 RC2 foundation。实际项目成功、迁移出口及人时都不预填。
