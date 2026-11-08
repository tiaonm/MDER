# D4 RC4 修订记录

## 本轮统一退出规格与外部投影补正

- 用户追加要求已登记为[服务优雅退出](../框架设计/服务优雅退出.md)、[未知与残留核清](../框架设计/未知与残留核清.md)及 B-012；不再增加同类信号单案批准。规格登记不等于冻结 RC4 已实现统一 handler/init/journal。
- 具名 SIGINT 外部门禁增加真实角色事务检查、22 张业务表和两处迁移元数据摘要、有限 journal/证据 JSON 完整性与临时目录前后核对；SIGINT 仍不标作应用优雅退出。Control 实际停止/移除与其后句柄归档失败分别记录，不能通过重发信号修复文件归档。
- 外部管理报告生成器仅将复测栏的写死 RC3 改为实际 `__version__`，新源 SHA256 `66def402b7a6d23e68696722fab30e71f9c52643d0a9a321037c923658e0c6fb`。旧源 `2c66f0c576df2f9515882ca2d81b4b0089f0f74ca523bef2d169e8cf6bfdbcfc` 与投影核对留于 [tool-history](../runtime/d4/tool-history/run_d4_recovery/20261023T043929Z-before-rc4-report-projection/)；通过实际旧/新版本渲染核对，原执行 RC2、未启动及缺 JUnit 等事实不变。新文件部署于独立 `operator/recovery-client-rc4-v2`，只在管理客户端容器只读覆盖对应外部脚本，旧 guest 文件及冻结平台不覆盖。
- 本节不记录新的真实项目成绩。正常新库已迁移并 bootstrap，两个项目的同平台迁移出口仍待真实验收。

2026-10-23，依据用户确认的 [Mounts 顺序差异窄补充](D4_管理复核Mount顺序差异补充选择.md)。[新批准原件](../runtime/d4/approvals/mount-order-unissued-v1/confirmation.json) SHA256 `4890690cac0c0af72908a81a8a71a80a1bc9c4492217077a3f70373f346bfe94`，对应获批草案原字节 `6ff8f3a7c7f236b9a072aadba6aebc3914e25d2357b5998df21ba57464fdb522`。

## 问题、范围与实现

RC3 首次管理复核在删除前因两份真实 Docker inspect 的 Mounts 三项排序不同而误报身份冲突。RC4 仅将顶层 Mounts 按每项完整规范化 JSON 排序比较；保留重复项、项数和全部字段，其他字段及其他数组仍完整严格比较。前后两轮 ID 和名称的四份对象各自先通过原完整 spec、身份、未启动校验。原 CLI 字节和签名未知证明不重排、不修改。

新增回归覆盖真实换序正例、源/目标/读写/传播/重复项及身份/状态等变化在两阶段拒绝。没有放宽正常八标签、PID/cgroup、挂载、权限、网络、预算或证据提交规则。包版本与来源清单升 RC4；旧 RC2/RC3 发布和原基线保留，正常报告模板 v3 不变。

## 具名复核与生命周期

只允许原 Run `031c6914-9cf8-48ed-8b1b-de1d427d4156`、operation `0108da8f-7908-45fb-b21a-4b1845ab1124` 的一次具名重核。可信准备器先核 RC3 签名、八原件及 SHA、准确错误码、原四字段命令、删除派发缺席，再核同一原容器仍 created/Pid0/从未启动。新配置、新证明目录保留旧失败，既不复用旧 unknown 为 resolved，也不允许删除派发后结果不明的重试。

仅当前 RC3 自有临时管理 Control/Supervisor，按原登记的完整 handle、PID/starttime/cgroup 核准后 SIGTERM-only、有界确认退出，再非强制移除/原子归档；不以正常 shutdown 被拒冒充已核清。原 RC2 两服务、原数据库锁及预算责任继续保留，直到原操作最终核心事务提交后才按旧批准边界退休。管理服务不接收 Grant 私钥，Supervisor 不接收 DB/目标凭据；无新增 capability。

## 验证与限制

本地候选 24 项组件和外部正常环境工具 27 项检查分别留原件；本机临时文件权限失败保留，不当作 Linux 验收。原生 Linux 完整组件、真实管理复核、新库真实预检、两项目三入口与首项目绑定复测分别记录。任何中间失败、实际未执行、未确认清理均如实保留，不把旧版成绩移给 RC4，也不从机器时间推算人时。

此记录建立时尚未完成 RC4 原操作核清或两个真实项目执行。后续实际结果追加如下。

## 实际验证与冻结

RC4 完整 Linux 351/351、零跳过；外部工具夹具另 27 项满足。真实旧 spec 及已回收两份 Mounts 换序 inspect 的只读回归满足；[144 原件采集](../runtime/d4/components/component-rc4-20261023T023936Z-e1e8bc75/acquisition-20261023T024004Z-3365a5cf/acquisition-verification.json) 确认本机 45 文件与实测快照逐字节相同，容器正常退出、原 PID 结束后非强制移除。首批外部记录器的 JSON 尾部格式失败单独保留，没有改成成功。

已据该实测图冻结 [RC4 原基线](../runtime/d4/baselines/platform-0.4.0rc4.json)，SHA256 `9bd30e2f7e981ae06c33d2b789362f221705212b99743dfce9f07a5e42b6c390`。发布 45 文件、依据原件 ZIP、批准归档和正式冻结记录独立保存并部署到指定 Kali；guest 原 RC2/RC3 全图仍符合原基线。冻结不代表原操作或真实项目完成。

## 实际退休失败与未完成项

2026-10-23T02:45:39Z 向本批 RC3 临时管理 Control 发出唯一一次获批 SIGTERM；15 秒、120 次观察均仍为原 PID/starttime 活动、cgroup populated=1。工具按约定保留原 role/global pending 并停止，没有重复信号、强杀、rm，另一个临时管理 Supervisor 尚未收到信号。原 RC2 两服务、原业务容器和核心责任不动。[13 个原件及摘要](../runtime/d4/management-failures/rc3-sigterm-20261023T025226Z-a9a708ea/acquisition.json) 保留该失败。

现场两临时进程是 private namespace PID1，未安装 SIGTERM handler，SIGINT handler 存在且主线程未阻塞；原 host-PID RC2 Supervisor 不属于该情形。此前外部退休方案遗漏了该前提，详 [SIGINT 具名补充候选](D4_临时管理PID1_SIGINT窄补充选择.md)。确认前不换信号或清标记。

RC4 管理配置已在独立暂存 overlay 中通过旧签名八原件、原四字段命令和六份 live inspect 原字节核验；断网准备容器正常退出并非强制移除。该配置尚未发布到实际 profile、没有起 RC4 管理服务或重核原 operation。两个真实项目测试执行仍为 0，D4 迁移出口仍未完成。

## 本轮规格、真实门禁与后续候选（2026-10-23）

上述“尚未”是当时状态。04:47 UTC 原 RC2 operation 已由 RC4 管理分支按真实取消收尾；[58 项原验收及报告](../runtime/d4/final-public/20261023T044910Z-management-517243c0/originals/management/20261023T044739Z-ec677fe2/result.json)不改写原 unknown 或未执行事实。旧临时管理服务的 SIGINT 停止、DB/文件门禁及归档分别实证；实际归档失败、外部记录路径冲突和宿主 bytecode 污染/隔离也分别保留，详[进度](D4_进度.md)。

本轮已按用户指示固定两份统一规格、B-012、最后一次独立信号批准和执行前后 DB/临时文件门禁。实际角色为 d2_control/d4_admin，核实际库 quality_d4_rc2，不用 quality% 得假零；检查包含 active、idle/open/prepared、其他角色事务、22 表及两处迁移元数据、JSON 完整性与临时目录。SIGINT 只证明本案实际停止，统一 handler/init/journal 仍未实现。[本机原 RC2/RC4 完整图核对](../runtime/d4/specification-audits/20261023T053111Z-b9be70ab/result.json)为42/45文件与原基线一致；DEVELOPMENT.md仍60行。

随后 RC4 首个真实 pytest 已执行，但停止确认进入 unknown：[12 原件诊断](../runtime/d4/diagnostics/20261023T052309Z-inventree-pytest-originals-a8ffd371/README.md)确认 exit0 / JUnit 1 passed，原正式观察仍空，不能以此宣布整链完成。[首次停止诊断](../runtime/d4/diagnostics/rc4-first-unknown-readonly-20261023T051906Z-6410a03a/diagnosis.json)保留具体 stop 事实缺失与 CLI10/daemon15 的时限风险。现有 normal receipt 不能替换 unknown，D3 process 复核和 D4 never-started 入口均不能处理本次原件。

工作目录只准备 exec 完成后移除多余60秒保活的小修，HTTP helper 和活动 SUT 不变；未发布、未部署、未改RC4或原 YAML。[4 项新增回归](../runtime/d4/components/worker-completed-exec-20261023T052649Z-20e43ebb/result.json)满足，原RC4相同回归中3项预期失败；联合76项中75满足、1项Windows符号链接权限跳过，不冒充Linux验收。四个具名回归为：

1. `test_completed_pytest_durably_parses_then_returns_without_idle_stop_window`
2. `test_abnormal_original_exit_is_preserved_before_wrapper_returns`
3. `test_active_original_sut_lifetime_still_waits_for_original_command`
4. `test_http_helper_still_uses_original_namespace_loop_and_no_exec`

后续只在[统一核清规格第9节](../框架设计/未知与残留核清.md#9-container--stopped_removed-子型候选待确认未实现)登记 stopped_removed 与停止/最终清理时限候选，等待确认，不新建单案补充。原 cleanup_timeout_seconds=15 实为监听探针等待，不能声称是整体收尾总限；exec小修不足以解决活动 SUT/helper 的停止风险。D4 的三入口、绑定复测及第二项目同版出口仍未完成，旧失败不清零。

## 真实收尾具名检查（按回收原件逐项列出）

原件与输入摘要见 [64 文件清单](../runtime/d4/management-cleanup/20261023T053351Z-final-control-and-v5-08993389/acquisition.json)。18 项只读核心审计和14项现场停止检查属于不同对象与观察时间，不相加为 D4 业务检查数。临时 Control 只是停止，容器/handle/pending仍保留。

### 原核心只读审计：18 项

[原 result.json](../runtime/d4/management-cleanup/20261023T053351Z-final-control-and-v5-08993389/original-resolution-audits/20261023T044826Z-75ef861e/result.json)。

| 检查名 | 结果 |
| --- | --- |
| `actual_transaction_is_repeatable_read_read_only_runtime_role` | 满足 |
| `original_db_manifest_and_signed_unknown_are_unchanged` | 满足 |
| `one_resolution_one_observation_one_action_no_new_business_facts` | 满足 |
| `original_normal_receipts_and_progress_remain_zero` | 满足 |
| `original_event_prefix_is_unchanged` | 满足 |
| `cancel_then_resolution_service_sequence_and_original_unacknowledged_cancel` | 满足 |
| `four_core_entities_terminal_cancelled_and_cleanup_mirrored` | 满足 |
| `three_core_closeout_events_use_real_cancel_and_resolution_facts` | 满足 |
| `core_event_versions_are_contiguous_and_match_current_cas` | 满足 |
| `all_ten_original_reservations_settled_without_rewriting_consumption` | 满足 |
| `five_level_accounts_preserve_original_start_consumption_without_refund` | 满足 |
| `original_quarantined_target_lock_is_absent` | 满足 |
| `new_management_signature_and_source_execution_bindings_are_distinct` | 满足 |
| `original_intake_four_bytes_committed_once_without_junit_or_started_checks` | 满足 |
| `independent_management_proof_reference_and_all_signed_bytes_match` | 满足 |
| `observation_preserves_original_unknown_error_and_cleanup_history` | 满足 |
| `original_manifest_unknown_journal_raw_files_still_have_original_sha256` | 满足 |
| `source_rc2_and_management_rc4_full_release_maps_still_match_original_baselines` | 满足 |

### 最后临时 Control shutdown-only：14 项

[原 result.json](../runtime/d4/management-cleanup/20261023T053351Z-final-control-and-v5-08993389/operator-events/20261023T053208Z-ba475d51/result.json)。

| 检查名 | 结果 |
| --- | --- |
| `user_confirmed_original_section6_normal_mtls_shutdown` | 满足 |
| `fixed_original_temporary_control_and_port18555` | 满足 |
| `v5_supervisor_cleanup_and_archives_verified` | 满足 |
| `supervisor_id_name_original_pid_and_listener_absent` | 满足 |
| `full_original_control_spec_pid_and_cgroup` | 满足 |
| `host_listener_readable_before_shutdown` | 满足 |
| `live_original_run_committed_and_unknown_responsibility_released` | 满足 |
| `old_rc2_database_and_original_files_preflight_quiescent` | 满足 |
| `one_normal_mtls_shutdown_acknowledged` | 满足 |
| `original_pid_and_hierarchical_cgroup_ended` | 满足 |
| `loopback_18555_listener_absent` | 满足 |
| `exact_control_exited_and_daemon_pid0` | 满足 |
| `old_database_original_files_and_partial_write_gate_unchanged` | 满足 |
| `stopped_container_original_handle_and_pending_retained` | 满足 |

自动审批曾拒绝临时 Control 的关闭加删除/归档组合，原动作未执行。现按原批准第6条经同一审批通过的更窄正常 shutdown-only 完成，无信号、rm或归档；最终 stop_confirmed=true、cleanup_confirmed=false。
