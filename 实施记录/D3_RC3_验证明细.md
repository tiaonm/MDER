# D3 RC3 验证明细

本记录对应当前候选 `0.3.0rc3` 与 `d3-local-windows-v1`。**本批 5 个独立 Run、10 组、109 项真实检查全部通过。** 另一次针对原 RC2 unknown operation 的停止复核有 15 项真实检查，单独列出；它没有创建新 Run，不能将两次工作称为“五个 Run 的 124 项检查”。

## 1 来源与时间

- 最终矩阵原始记录：[result.json](../runtime/d3/checks/20261022T132531Z-b2084c09/result.json)。
- 开始 `2026-10-22T13:25:31.871244+00:00`；结束 `2026-10-22T13:26:11.756126+00:00`（UTC）；机器执行跨度 `39.884882` 秒。机器运行/等待不折算为实际人日。
- 当前平台冻结 29 文件；基线 SHA256：`d1bf268b289db475c4258eb637a458ff1ed01b8f23ca78a7c163c5f05a9a518f`。
- 运行前验证器源码：[verifier.executed.py](../runtime/d3/checks/20261022T132531Z-b2084c09/verifier.executed.py)，SHA256 `841f2f7c2f2a0b8f05b4ed925510ee935b0d9be314fb48b64932aadd2f0a46e1`。
- 运行前 D2 helper：[verifier-helper.run_d2_checks.executed.py](../runtime/d3/checks/20261022T132531Z-b2084c09/verifier-helper.run_d2_checks.executed.py)，SHA256 `54363f63c3cad9417d8de4f901aec585ac6e183a78b338a86b62fa6541d37d52`。
- 上述源码快照于 `2026-10-22T13:25:31.871244+00:00` 保存，在环境核对及服务/目标启动前完成。
- 真实检查使用独立 mTLS 身份、实际 PostgreSQL 事务与事实、原始进程/创建时间/监听归属、真实 HTTP、同卷证据提交、保留责任及预算结算。

## 2 五个独立 Run 与主出口

| 场景 | Run | Observation | 执行 / 清理 | 实际症状与顺序 | 报告与事实 |
| --- | --- | --- | --- | --- | --- |
| `deadline` | `b36c7818-ae5c-45a5-b4bd-8a33ccf6ec9c` | `67914fcd-fcfc-4fc4-a9e8-d04fac7bd336` | `cancelled` / `cleaned` | 2 秒 Run 期限；`SUPERVISOR_HTTP_INTERRUPTED`；期限标记 `2026-10-22T13:25:36.852664+00:00`；取消序号 27 < 结束序号 29 | [报告](../runtime/d3/checks/20261022T132531Z-b2084c09/reports/deadline/report.md) / [事实](../runtime/d3/checks/20261022T132531Z-b2084c09/deadline.facts.json) |
| `connection_failure` | `0a6fa686-75fe-4d72-956e-d985ad67a8e5` | `47ac2a1f-90ba-4807-9088-5b64b6430119` | `error` / `cleaned` | 不可达入口 `127.0.0.1:18762` 实际记录 `SUPERVISOR_CONNECTION_TIMEOUT`；未发送 HTTP、无正文；Run 期限标记为空 | [报告](../runtime/d3/checks/20261022T132531Z-b2084c09/reports/connection_failure/report.md) / [事实](../runtime/d3/checks/20261022T132531Z-b2084c09/connection_failure.facts.json) |
| `manual_cancel` | `375df189-f97e-4cf6-a137-6b9198b00dd1` | `8aa3a478-ce17-4054-8574-f742225aa8be` | `cancelled` / `cleaned` | `user_cancel`；真实迟到 HTTP 200；取消序号 33 < 结束序号 35；Run 期限标记为空 | [报告](../runtime/d3/checks/20261022T132531Z-b2084c09/reports/manual_cancel/report.md) / [事实](../runtime/d3/checks/20261022T132531Z-b2084c09/manual_cancel.facts.json) |
| `normal` | `92db1142-2fbb-4fca-b4f5-f01d75ab45c5` | `f1352f13-0ca6-460e-bd36-29b381453606` | `completed` / `cleaned` | 真实 HTTP 200；结束序号 37 < 取消序号 38；G12 记录取消未生效 | [报告](../runtime/d3/checks/20261022T132531Z-b2084c09/reports/normal/report.md) / [事实](../runtime/d3/checks/20261022T132531Z-b2084c09/normal.facts.json) |
| `http_timeout` | `9a154543-8a8b-41db-86e1-dba881f2ad67` | `43cf9179-563e-4f80-b20c-d1b02fe8750f` | `error` / `cleaned` | `SUPERVISOR_HTTP_TIMEOUT`；HTTP 请求超时 1 秒、Run 期限 10 秒；已发送 HTTP、无正文；Run 期限标记为空 | [报告](../runtime/d3/checks/20261022T132531Z-b2084c09/reports/http_timeout/report.md) / [事实](../runtime/d3/checks/20261022T132531Z-b2084c09/http_timeout.facts.json) |

前三行对应期限、连接失败与手动取消三个 D3 主出口；后两行分别是完成先竞争与 HTTP 请求超时对照。每个 Run 均为独立 Task / Attempt / operation；复核顺序来自控制事务持久序号，目标 stdout 只作受控触发，不作为完成先后权威。

连接失败与 HTTP 请求超时两行都在原失败回执已解决、证据尚未提交的窗口，用原 Supervisor token 请求一个新 `probe:2` 授权；实际返回 `OPERATION_ALREADY_ENDED`，动作表、预算和原回执摘要不变。该负例没有向目标发送额外 HTTP，也没有新增 Run。

手动取消 Run 具名覆盖“取消先、停止未确认责任保留、迟到 200”。验证器核对自身启动的 Supervisor 监听 PID/创建时间后，于 `2026-10-22T13:25:48.654699+00:00` 暂停，于 `2026-10-22T13:25:52.436531+00:00` 恢复。目标仍实际活动时，取消 ACK 已返回，三级执行仍非终态、target 占用及五层未结预留保留；恢复后只以原 operation 的真实采集及停止证明提交 `cancelled`。参见 [暂停/恢复记录](../runtime/d3/checks/20261022T132531Z-b2084c09/supervisor_interruption.json) 与 [责任保留时点事实](../runtime/d3/checks/20261022T132531Z-b2084c09/manual_cancel.pending-facts.json)。

本批最终 5 个 Run 均经证据提交后释放占用，每 Run 五层/两类预算共 10 条预留均结算。原 Control / Supervisor、启动器 PID 和目标监听实际消失，`cleanup.confirmed=true`。该结论对应本验证器结束时点；数据库最终停库由交付生命周期记录单独确认。

## 3 当前批次 109 项真实检查

以下分组、名称、状态、UTC 时间逐项抄录自本批 `result.json`。`passed` 指开发验收断言成立，不是目标业务质量/安全判定。

### 1 · `environment_and_frozen_release`

分组状态 `passed`；6 项。

| 编号 | 真实检查名称 | 状态 | 记录时间（UTC） |
| --- | --- | --- | --- |
| 1 | `real_postgresql16_and_approved_python` | `passed` | `2026-10-22T13:25:31.981015+00:00` |
| 2 | `candidate_exact_release_frozen_before_target_execution` | `passed` | `2026-10-22T13:25:31.984016+00:00` |
| 3 | `exact_five_scenarios_have_immutable_registered_plans` | `passed` | `2026-10-22T13:25:31.988015+00:00` |
| 4 | `control_independent_service_listener_belongs_to_launched_process` | `passed` | `2026-10-22T13:25:33.427651+00:00` |
| 5 | `supervisor_independent_service_listener_belongs_to_launched_process` | `passed` | `2026-10-22T13:25:34.463852+00:00` |
| 6 | `candidate_release_unchanged_after_all_five_real_scenarios` | `passed` | `2026-10-22T13:26:07.344738+00:00` |

### 2 · `scope_identity_and_legacy_preservation`

分组状态 `passed`；14 项。

| 编号 | 真实检查名称 | 状态 | 记录时间（UTC） |
| --- | --- | --- | --- |
| 7 | `runtime_role_has_no_superuser_or_role_creation` | `passed` | `2026-10-22T13:25:31.986015+00:00` |
| 8 | `valid_ca_unauthorized_certificate_cannot_read_report` | `passed` | `2026-10-22T13:25:34.508749+00:00` |
| 9 | `deadline_independent_run_admitted_with_fixed_scope_plan` | `passed` | `2026-10-22T13:25:34.814322+00:00` |
| 10 | `connection_failure_independent_run_admitted_with_fixed_scope_plan` | `passed` | `2026-10-22T13:25:40.161701+00:00` |
| 11 | `manual_cancel_independent_run_admitted_with_fixed_scope_plan` | `passed` | `2026-10-22T13:25:46.584073+00:00` |
| 12 | `normal_independent_run_admitted_with_fixed_scope_plan` | `passed` | `2026-10-22T13:25:55.725281+00:00` |
| 13 | `cancel_wrong_expected_version_is_rejected_before_latching` | `passed` | `2026-10-22T13:25:57.991973+00:00` |
| 14 | `operator_cannot_claim_private_service_deadline_reason` | `passed` | `2026-10-22T13:25:58.020356+00:00` |
| 15 | `supervisor_service_identity_cannot_issue_operator_cancel` | `passed` | `2026-10-22T13:25:58.121521+00:00` |
| 16 | `operator_cannot_cancel_existing_other_scope_run` | `passed` | `2026-10-22T13:25:58.338036+00:00` |
| 17 | `denied_cancel_commands_leave_entities_events_budgets_and_target_lock_unchanged` | `passed` | `2026-10-22T13:25:58.648775+00:00` |
| 18 | `same_cancel_key_with_changed_payload_is_rejected` | `passed` | `2026-10-22T13:25:59.424435+00:00` |
| 19 | `http_timeout_independent_run_admitted_with_fixed_scope_plan` | `passed` | `2026-10-22T13:26:01.798963+00:00` |
| 20 | `old_d2_scopes_events_evidence_reports_and_archived_releases_unchanged` | `passed` | `2026-10-22T13:26:07.314322+00:00` |

### 3 · `deadline_and_confirmed_stop`

分组状态 `passed`；7 项。

| 编号 | 真实检查名称 | 状态 | 记录时间（UTC） |
| --- | --- | --- | --- |
| 21 | `deadline_server_progress_order_is_bound_to_actual_signed_supervisor_facts` | `passed` | `2026-10-22T13:25:39.823455+00:00` |
| 22 | `deadline_single_start_check_attempt_and_bounded_readiness_are_budgeted` | `passed` | `2026-10-22T13:25:39.826249+00:00` |
| 23 | `deadline_trusted_signed_capture_and_confirmed_owned_stop` | `passed` | `2026-10-22T13:25:39.828821+00:00` |
| 24 | `deadline_run_task_attempt_have_correct_aggregated_terminal` | `passed` | `2026-10-22T13:25:39.832366+00:00` |
| 25 | `deadline_deadline_marker_is_separate_and_has_correct_reason` | `passed` | `2026-10-22T13:25:39.835215+00:00` |
| 26 | `deadline_original_pid_and_its_listener_are_actually_absent` | `passed` | `2026-10-22T13:25:39.839738+00:00` |
| 27 | `deadline_target_released_only_after_real_stop_and_commit` | `passed` | `2026-10-22T13:25:39.842306+00:00` |

### 4 · `connection_failure_without_deadline`

分组状态 `passed`；9 项。

| 编号 | 真实检查名称 | 状态 | 记录时间（UTC） |
| --- | --- | --- | --- |
| 28 | `connection_failure_ended_failure_rejects_new_probe_without_action_or_budget_change` | `passed` | `2026-10-22T13:25:43.817439+00:00` |
| 29 | `connection_failure_server_progress_order_is_bound_to_actual_signed_supervisor_facts` | `passed` | `2026-10-22T13:25:46.198840+00:00` |
| 30 | `connection_failure_single_start_check_attempt_and_bounded_readiness_are_budgeted` | `passed` | `2026-10-22T13:25:46.202148+00:00` |
| 31 | `connection_failure_trusted_signed_capture_and_confirmed_owned_stop` | `passed` | `2026-10-22T13:25:46.206960+00:00` |
| 32 | `connection_failure_run_task_attempt_have_correct_aggregated_terminal` | `passed` | `2026-10-22T13:25:46.210756+00:00` |
| 33 | `connection_failure_deadline_marker_is_separate_and_has_correct_reason` | `passed` | `2026-10-22T13:25:46.213852+00:00` |
| 34 | `connection_failure_original_pid_and_its_listener_are_actually_absent` | `passed` | `2026-10-22T13:25:46.222807+00:00` |
| 35 | `connection_failure_target_released_only_after_real_stop_and_commit` | `passed` | `2026-10-22T13:25:46.228435+00:00` |
| 36 | `connection_failure_records_actual_connect_error_and_unavailable_body` | `passed` | `2026-10-22T13:25:46.229102+00:00` |

### 5 · `manual_cancel_and_retained_responsibility`

分组状态 `passed`；7 项。

| 编号 | 真实检查名称 | 状态 | 记录时间（UTC） |
| --- | --- | --- | --- |
| 37 | `manual_check_trigger_has_signed_running_ownership_and_actual_check_authorization` | `passed` | `2026-10-22T13:25:48.516483+00:00` |
| 38 | `cancel_ack_is_not_stop_proof_while_real_target_is_still_active` | `passed` | `2026-10-22T13:25:49.181153+00:00` |
| 39 | `unconfirmed_stop_retains_target_lock_and_unsettled_five_level_liability` | `passed` | `2026-10-22T13:25:49.183924+00:00` |
| 40 | `second_run_conflicts_before_new_start_while_cancellation_is_unconfirmed` | `passed` | `2026-10-22T13:25:49.370147+00:00` |
| 41 | `same_cancel_command_replays_original_latch_without_new_cancellation` | `passed` | `2026-10-22T13:25:49.707074+00:00` |
| 42 | `latched_cancel_rejects_replayed_business_action_at_actual_action_endpoint` | `passed` | `2026-10-22T13:25:50.035747+00:00` |
| 43 | `cancelled_action_denial_does_not_add_debits_or_new_execution` | `passed` | `2026-10-22T13:25:50.348289+00:00` |

### 6 · `cancel_first_and_late_response`

分组状态 `passed`；8 项。

| 编号 | 真实检查名称 | 状态 | 记录时间（UTC） |
| --- | --- | --- | --- |
| 44 | `manual_cancel_server_progress_order_is_bound_to_actual_signed_supervisor_facts` | `passed` | `2026-10-22T13:25:55.417733+00:00` |
| 45 | `manual_cancel_single_start_check_attempt_and_bounded_readiness_are_budgeted` | `passed` | `2026-10-22T13:25:55.421111+00:00` |
| 46 | `manual_cancel_trusted_signed_capture_and_confirmed_owned_stop` | `passed` | `2026-10-22T13:25:55.423872+00:00` |
| 47 | `manual_cancel_run_task_attempt_have_correct_aggregated_terminal` | `passed` | `2026-10-22T13:25:55.426097+00:00` |
| 48 | `manual_cancel_deadline_marker_is_separate_and_has_correct_reason` | `passed` | `2026-10-22T13:25:55.427950+00:00` |
| 49 | `manual_cancel_original_pid_and_its_listener_are_actually_absent` | `passed` | `2026-10-22T13:25:55.434723+00:00` |
| 50 | `manual_cancel_target_released_only_after_real_stop_and_commit` | `passed` | `2026-10-22T13:25:55.437694+00:00` |
| 51 | `cancel_first_late_real_200_never_becomes_normal_completion` | `passed` | `2026-10-22T13:25:55.441611+00:00` |

### 7 · `completion_first_race`

分组状态 `passed`；10 项。

| 编号 | 真实检查名称 | 状态 | 记录时间（UTC） |
| --- | --- | --- | --- |
| 52 | `completion_first_waits_for_trusted_collecting_fact_before_cancel` | `passed` | `2026-10-22T13:25:57.677073+00:00` |
| 53 | `completion_first_cancel_same_key_replays_original_outcome` | `passed` | `2026-10-22T13:25:59.326606+00:00` |
| 54 | `normal_server_progress_order_is_bound_to_actual_signed_supervisor_facts` | `passed` | `2026-10-22T13:26:01.488296+00:00` |
| 55 | `normal_single_start_check_attempt_and_bounded_readiness_are_budgeted` | `passed` | `2026-10-22T13:26:01.489100+00:00` |
| 56 | `normal_trusted_signed_capture_and_confirmed_owned_stop` | `passed` | `2026-10-22T13:26:01.494155+00:00` |
| 57 | `normal_run_task_attempt_have_correct_aggregated_terminal` | `passed` | `2026-10-22T13:26:01.494155+00:00` |
| 58 | `normal_deadline_marker_is_separate_and_has_correct_reason` | `passed` | `2026-10-22T13:26:01.501851+00:00` |
| 59 | `normal_original_pid_and_its_listener_are_actually_absent` | `passed` | `2026-10-22T13:26:01.504099+00:00` |
| 60 | `normal_target_released_only_after_real_stop_and_commit` | `passed` | `2026-10-22T13:26:01.504099+00:00` |
| 61 | `trusted_completion_first_records_cancel_ineffective_and_uses_g12` | `passed` | `2026-10-22T13:26:01.514685+00:00` |

### 8 · `http_timeout_is_not_run_deadline`

分组状态 `passed`；9 项。

| 编号 | 真实检查名称 | 状态 | 记录时间（UTC） |
| --- | --- | --- | --- |
| 62 | `http_timeout_ended_failure_rejects_new_probe_without_action_or_budget_change` | `passed` | `2026-10-22T13:26:05.076355+00:00` |
| 63 | `http_timeout_server_progress_order_is_bound_to_actual_signed_supervisor_facts` | `passed` | `2026-10-22T13:26:07.047783+00:00` |
| 64 | `http_timeout_single_start_check_attempt_and_bounded_readiness_are_budgeted` | `passed` | `2026-10-22T13:26:07.051005+00:00` |
| 65 | `http_timeout_trusted_signed_capture_and_confirmed_owned_stop` | `passed` | `2026-10-22T13:26:07.054103+00:00` |
| 66 | `http_timeout_run_task_attempt_have_correct_aggregated_terminal` | `passed` | `2026-10-22T13:26:07.058696+00:00` |
| 67 | `http_timeout_deadline_marker_is_separate_and_has_correct_reason` | `passed` | `2026-10-22T13:26:07.062201+00:00` |
| 68 | `http_timeout_original_pid_and_its_listener_are_actually_absent` | `passed` | `2026-10-22T13:26:07.068117+00:00` |
| 69 | `http_timeout_target_released_only_after_real_stop_and_commit` | `passed` | `2026-10-22T13:26:07.070993+00:00` |
| 70 | `actual_http_timeout_keeps_run_deadline_unmarked` | `passed` | `2026-10-22T13:26:07.072764+00:00` |

### 9 · `committed_evidence_and_customer_report`

分组状态 `passed`；38 项。

| 编号 | 真实检查名称 | 状态 | 记录时间（UTC） |
| --- | --- | --- | --- |
| 71 | `deadline_final_receipt_alone_does_not_release_target_or_skip_evidence_commit` | `passed` | `2026-10-22T13:25:37.620029+00:00` |
| 72 | `deadline_four_committed_files_and_manifest_match_actual_bytes` | `passed` | `2026-10-22T13:25:38.251886+00:00` |
| 73 | `deadline_customer_report_has_template_metadata_limits_and_portable_links` | `passed` | `2026-10-22T13:25:38.253945+00:00` |
| 74 | `deadline_unavailable_response_body_never_gets_fake_empty_body_digest` | `passed` | `2026-10-22T13:25:38.258723+00:00` |
| 75 | `deadline_repeated_commit_preserves_original_observation_and_entity_counts` | `passed` | `2026-10-22T13:25:38.565577+00:00` |
| 76 | `deadline_identical_signed_receipt_replay_preserves_facts_and_terminal` | `passed` | `2026-10-22T13:25:39.351744+00:00` |
| 77 | `deadline_persisted_signed_progress_is_immutable_to_runtime_role` | `passed` | `2026-10-22T13:25:39.446681+00:00` |
| 78 | `deadline_persisted_cancellation_order_is_immutable_to_runtime_role` | `passed` | `2026-10-22T13:25:39.536509+00:00` |
| 79 | `connection_failure_final_receipt_alone_does_not_release_target_or_skip_evidence_commit` | `passed` | `2026-10-22T13:25:43.821440+00:00` |
| 80 | `connection_failure_four_committed_files_and_manifest_match_actual_bytes` | `passed` | `2026-10-22T13:25:44.572090+00:00` |
| 81 | `connection_failure_customer_report_has_template_metadata_limits_and_portable_links` | `passed` | `2026-10-22T13:25:44.577416+00:00` |
| 82 | `connection_failure_unavailable_response_body_never_gets_fake_empty_body_digest` | `passed` | `2026-10-22T13:25:44.582667+00:00` |
| 83 | `connection_failure_repeated_commit_preserves_original_observation_and_entity_counts` | `passed` | `2026-10-22T13:25:44.936723+00:00` |
| 84 | `connection_failure_identical_signed_receipt_replay_preserves_facts_and_terminal` | `passed` | `2026-10-22T13:25:45.725820+00:00` |
| 85 | `connection_failure_persisted_signed_progress_is_immutable_to_runtime_role` | `passed` | `2026-10-22T13:25:45.841307+00:00` |
| 86 | `manual_cancel_final_receipt_alone_does_not_release_target_or_skip_evidence_commit` | `passed` | `2026-10-22T13:25:53.306774+00:00` |
| 87 | `manual_cancel_four_committed_files_and_manifest_match_actual_bytes` | `passed` | `2026-10-22T13:25:53.953922+00:00` |
| 88 | `manual_cancel_customer_report_has_template_metadata_limits_and_portable_links` | `passed` | `2026-10-22T13:25:53.955584+00:00` |
| 89 | `manual_cancel_unavailable_response_body_never_gets_fake_empty_body_digest` | `passed` | `2026-10-22T13:25:53.960041+00:00` |
| 90 | `manual_cancel_repeated_commit_preserves_original_observation_and_entity_counts` | `passed` | `2026-10-22T13:25:54.282921+00:00` |
| 91 | `manual_cancel_identical_signed_receipt_replay_preserves_facts_and_terminal` | `passed` | `2026-10-22T13:25:54.955713+00:00` |
| 92 | `manual_cancel_persisted_signed_progress_is_immutable_to_runtime_role` | `passed` | `2026-10-22T13:25:55.043083+00:00` |
| 93 | `manual_cancel_persisted_cancellation_order_is_immutable_to_runtime_role` | `passed` | `2026-10-22T13:25:55.151847+00:00` |
| 94 | `normal_final_receipt_alone_does_not_release_target_or_skip_evidence_commit` | `passed` | `2026-10-22T13:25:57.658653+00:00` |
| 95 | `normal_four_committed_files_and_manifest_match_actual_bytes` | `passed` | `2026-10-22T13:26:00.063863+00:00` |
| 96 | `normal_customer_report_has_template_metadata_limits_and_portable_links` | `passed` | `2026-10-22T13:26:00.066959+00:00` |
| 97 | `normal_unavailable_response_body_never_gets_fake_empty_body_digest` | `passed` | `2026-10-22T13:26:00.070975+00:00` |
| 98 | `normal_repeated_commit_preserves_original_observation_and_entity_counts` | `passed` | `2026-10-22T13:26:00.381868+00:00` |
| 99 | `normal_identical_signed_receipt_replay_preserves_facts_and_terminal` | `passed` | `2026-10-22T13:26:01.038347+00:00` |
| 100 | `normal_persisted_signed_progress_is_immutable_to_runtime_role` | `passed` | `2026-10-22T13:26:01.124595+00:00` |
| 101 | `normal_persisted_cancellation_order_is_immutable_to_runtime_role` | `passed` | `2026-10-22T13:26:01.218536+00:00` |
| 102 | `http_timeout_final_receipt_alone_does_not_release_target_or_skip_evidence_commit` | `passed` | `2026-10-22T13:26:05.081674+00:00` |
| 103 | `http_timeout_four_committed_files_and_manifest_match_actual_bytes` | `passed` | `2026-10-22T13:26:05.725366+00:00` |
| 104 | `http_timeout_customer_report_has_template_metadata_limits_and_portable_links` | `passed` | `2026-10-22T13:26:05.729919+00:00` |
| 105 | `http_timeout_unavailable_response_body_never_gets_fake_empty_body_digest` | `passed` | `2026-10-22T13:26:05.735942+00:00` |
| 106 | `http_timeout_repeated_commit_preserves_original_observation_and_entity_counts` | `passed` | `2026-10-22T13:26:06.045522+00:00` |
| 107 | `http_timeout_identical_signed_receipt_replay_preserves_facts_and_terminal` | `passed` | `2026-10-22T13:26:06.689146+00:00` |
| 108 | `http_timeout_persisted_signed_progress_is_immutable_to_runtime_role` | `passed` | `2026-10-22T13:26:06.784237+00:00` |

### 10 · `owned_resource_cleanup`

分组状态 `passed`；1 项。

| 编号 | 真实检查名称 | 状态 | 记录时间（UTC） |
| --- | --- | --- | --- |
| 109 | `all_owned_services_targets_and_run_responsibilities_confirmed_finished` | `passed` | `2026-10-22T13:26:10.738634+00:00` |

## 4 原 RC2 unknown operation 的单独停止复核：15 项

原失败 Run 为 `4e3017bd-c03f-4598-8d8d-f03ee085b98d`，operation 为 `d4b8fb44-96af-4129-b180-2a317dc99316`。它的原始执行版本是 `0.3.0rc2`；本次停止复核生产者为 `0.3.0rc3`，未重跑目标。原 `receipt.json`、失败结果与既有事件保持原样，新的签名事实单独保存在 `receipt.stop-resolution.json`。

- 复核原始结果：[15 项复核 result.json](../runtime/d3/reconciliations/20261022T132417Z-0141150e/result.json)。
- 开始 `2026-10-22T13:24:17.250131+00:00`，结束 `2026-10-22T13:24:19.206172+00:00`（UTC）。
- 新 Observation：`8e05524f-23fa-4cc1-8eff-ee46a71c7266`；原 Run 最终为 `cancelled` / `cleaned`，占用释放，原 10 条预留结算。
- 自包含复核报告：[原 Run 的停止复核报告](../runtime/d3/reconciliations/20261022T132417Z-0141150e/report/report.md)；新事实及其摘要：[after-commit.json](../runtime/d3/reconciliations/20261022T132417Z-0141150e/after-commit.json)。
- 新独立回执文件 SHA256：`fde8f618c301a6937e7b078a2897460da6625bd5642456011ee70f451c649919`；数据库解析后回执摘要：`5995491992ca245bc8cc9ef5d99e36c7dacb42b325d99080ad1b53911d552a4a`。
- 管理复核没有新增 Run / start / 业务 HTTP，动作计数、已消费预算不变；重复同事实复核幂等。

| 编号 | 复核检查名称 | 状态 | 记录时间（UTC） |
| --- | --- | --- | --- |
| R01 | `original_unknown_receipt_bytes_and_signature_match_preserved_failure` | `passed` | `2026-10-22T13:24:17.286625+00:00` |
| R02 | `original_scope_unknown_and_quarantined_liability_are_retained_before_reconciliation` | `passed` | `2026-10-22T13:24:17.405365+00:00` |
| R03 | `operation_unknown_digest_is_bound_to_original_signed_receipt` | `passed` | `2026-10-22T13:24:17.407858+00:00` |
| R04 | `original_owned_process_and_listener_are_actually_absent_before_management_request` | `passed` | `2026-10-22T13:24:17.428028+00:00` |
| R05 | `resolution_preserves_original_capture_binding_and_execution_span` | `passed` | `2026-10-22T13:24:18.180279+00:00` |
| R06 | `fresh_resolution_metadata_binds_unknown_cancel_source_and_actual_utc_observation` | `passed` | `2026-10-22T13:24:18.182472+00:00` |
| R07 | `resolution_is_new_signed_failed_stop_fact_for_same_operation` | `passed` | `2026-10-22T13:24:18.185457+00:00` |
| R08 | `resolution_appends_one_real_reinspection_without_rewriting_old_cleanup` | `passed` | `2026-10-22T13:24:18.187531+00:00` |
| R09 | `new_resolution_is_persisted_as_verified_resolved_receipt` | `passed` | `2026-10-22T13:24:18.189530+00:00` |
| R10 | `management_reconciliation_does_not_start_or_send_business_actions` | `passed` | `2026-10-22T13:24:18.192329+00:00` |
| R11 | `resolved_receipt_still_requires_commit_before_terminal_release` | `passed` | `2026-10-22T13:24:18.192329+00:00` |
| R12 | `same_resolution_replay_does_not_repeat_os_reinspection_or_database_events` | `passed` | `2026-10-22T13:24:18.414788+00:00` |
| R13 | `original_run_and_children_commit_cancelled_cleaned_with_ended_proof` | `passed` | `2026-10-22T13:24:19.075329+00:00` |
| R14 | `only_original_unused_reservations_settle_and_target_lock_releases_after_commit` | `passed` | `2026-10-22T13:24:19.076906+00:00` |
| R15 | `all_prior_unknown_events_and_original_files_remain_unchanged` | `passed` | `2026-10-22T13:24:19.081919+00:00` |

## 5 历史失败、旧候选与组件回归

- [RC1 首批失败结果](../runtime/d3/checks/20261022T125111Z-2d799a68/result.json)：41 项中 40 项通过，收尾未确认；manual 尚未进入正式 check。原失败不改，追加收尾见 [独立 followup_cleanup.json](../runtime/d3/checks/20261022T125111Z-2d799a68/followup_cleanup.json)。
- [RC1 后续 107 项通过批次](../runtime/d3/checks/20261022T125545Z-12096f40/result.json) 及 [RC1 历史验证明细](../实施记录/D3_验证明细.md) 保留原名/原时间/原计数，未移作 RC3 成绩。
- [RC2 unknown 原失败结果](../runtime/d3/checks/20261022T130858Z-537b5d8f/result.json)：9 项中 8 项通过；监督控制查询及一次只读重查失败，原 operation 保持隔离占用和责任，原 result 仍为失败。其停止复核见本页第 4 节，未将原批次改成“109 项通过”。
- [RC3 组件回归原始记录](../runtime/d3/component_checks.rc3.final.json)：166 项，0 failures / 0 errors / 0 skipped，覆盖 D2/D3 契约、监督、证据、报告模板与窄恢复边界。这是组件层检查，独立于五个 Run 的 109 项和原 operation 的 15 项复核。

本地轮询耗时诊断与真实异常采集分开。轮询优化只缩小到待处理候选，不将采样耗时承诺为硬实时 SLA。当前真实验证仅为已批准 Windows 单机、固定 `/health`、4 秒 `/slow`、不可达 loopback 入口和原 operation 停止复核。Linux 隔离、任意客户代码、第二项目适配、安全方法、pytest / OpenAPI 执行器与正式独立复核仍未覆盖。
