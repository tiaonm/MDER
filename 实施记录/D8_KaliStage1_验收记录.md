# D8 原Kali Stage1 V 验收记录

记录时间：2026-10-25T16:46:39.343037+00:00；受控自测，未经独立复核。

## 范围与事实

按原已批准 d8-kali-v1 补齐执行/产证入口，固定192.168.199.130及原ED25519指纹，复用既存固定镜像。未扫描公网、未安装/拉取依赖、未改VM或全局网络。

新工具 d8-kali-0.1.0rc1，完整22文件；基线SHA256 `f66019a2e59e4f27df9d090d135212a414957777574f617ca8677beac17cec35`。

真实V批次 `d8-v-971f1776e6ca`：20正式＋1就绪，机器窗口约5.233秒。三轮旧Cookie重放均200，实际服务端active；统一值为“发现”，仅指本自建靶场的注销失效受控实验。

[V证据包](../runtime/d8/kali-v1/execute-356088351bfd/V.zip) · [回读审计](../runtime/d8/kali-v1/execute-356088351bfd/import-audit.json) · [冻结基线](../runtime/d8/baselines/d8-kali-0.1.0rc1.json)

ZIP SHA256 `3c13ea09099325a44c7c19a1e7d4287dfa365708c64d48136b278329e53449cd`。55封存成员逐值扫描；9后生/派生成员闭合来源核对；全包64成员做形态扫描，未做全包逐值比对。

## 具名现场与回读检查

| 检查 | 结果 |
| --- | --- |
| `frozen_source_and_baseline` | 新发布22文件与基线完整相符 |
| `pinned_ssh_identity` | 指定192.168.199.130、原ED25519指纹核验 |
| `secret_channel_before_login` | 独立network-none canary先验stdin秘密通道 |
| `actual_container_isolation` | 非root、只读源、能力/资源/cgroup、私有namespace与宿主哨兵实际门禁 |
| `formal_request_denominator` | 20正式/20计划，1就绪；仅1种方法1个V |
| `three_same_session_replays` | 三轮各自同旧会话，200+active，TTL内 |
| `audit_request_binding` | logout→replay序号5→6、10→11、15→16，逐请求关联 |
| `raw_recorded_time_display` | 报告直接引用原审计序号/UTC/会话年龄，客户端起点分列 |
| `literal_sealed_set` | 55封存成员与逐值扫描集合承诺相符 |
| `closed_postscan_facts` | 9后生/派生成员闭合核对，不冒称逐值扫描 |
| `whole_zip_shape_review` | 64全包成员形态扫描，2062处命中均可解释 |
| `manifest_and_links` | 64成员/206047展开字节；61相对链接，0断链 |
| `saved_physical_cleanup` | 3容器、6原PID、无活动cgroup/endpoint；非强制移除网络 |
| `old_artifacts_preserved` | 995旧保护文件摘要、35旧发布根与旧tools/d8_lab完整集合不变 |

## 离线检查

另有15项Actor边界及16项导出门回归通过，均为离线检查，不增加真实样例分母。

- `test_observed_missing_container_cli_response_is_admitted`
- `test_missing_response_for_another_resource_is_refused`
- `test_daemon_failure_is_not_resource_absence`
- `test_successful_empty_listing_is_not_missing_container_proof`
- `test_declared_spec_passes_offline_only`
- `test_control_credential_env_is_refused`
- `test_undeclared_socket_mount_is_refused`
- `test_shared_propagation_is_refused`
- `test_writable_source_is_refused`
- `test_host_network_is_refused`
- `test_added_capability_is_refused`
- `test_extra_device_is_refused`
- `test_immutable_mount_order_can_change_without_identity_change`
- `test_uncertain_stop_never_reissues_signal`
- `test_confirmed_stop_replays_fact_without_command`
- `test_complete_fixture_exports_with_three_layers_and_zero_real_runs`
- `test_missing_literal_receipt_refuses`
- `test_forged_cid_or_pid_cannot_replace_sealed_identity`
- `test_unknown_nested_closure_field_refuses`
- `test_edited_sealed_bytes_or_collection_set_refuses`
- `test_unclassified_member_refuses_even_with_unchanged_old_index`
- `test_caller_flags_cannot_unlock_or_override_report`
- `test_scan_then_append_is_detected_before_publication`
- `test_report_cannot_lie_about_full_package_literal_scan`
- `test_unexplained_base64_in_source_is_not_whitelisted`
- `test_frozen_contract_tamper_is_not_a_schema_extension`
- `test_fixture_cannot_be_promoted_by_origin_label`
- `test_missing_server_audit_exports_fixture_candidate_without_confirmation`
- `test_import_refuses_fixture_by_default_and_recomputes_when_explicit`
- `test_saved_result_with_new_manifest_cannot_replace_original_evidence`
- `test_f_case_without_embedded_confirmed_baseline_refuses`

## 停止与限制

保存的现场证据确认probe/target/collector三容器的init+worker共6个原PID退出、cgroup无活动、端点消失、ExitCode0、容器ID/name非强制移除，独享internal网络移除；目标数据库关闭且无pending事务，采集器释放内存秘密。远端责任锁与本地锁均在完成后归档；最终回读没有另发SSH或业务HTTP。

本窗口真实Kali V成功，没有收到新的平台安全访问拦截；这不代表全账号限制状态已获官方确认，也不将本地Windows旧成绩移算Kali。

用户随后要求先下载Windows Docker安装包。已停止进入Stage2：tools/d8_kali_stage2为不完整未冻结工作副本，四例批次入口尚未完成；新合并器依赖仍PENDING。N/F/I、绑定修复及原Kali最终统一包均未执行/未交付，完整D8出口尚未达成。

RC7、质量模板v4、旧基线及历史报告不动。仅实验室身份/隔离自测，不声明生产多租户、真实客户目标、原生Run或独立复核通过。

AI窗口：2026-10-25T15:45:02+00:00—2026-10-25T16:46:39.343037+00:00，约3697秒，含实现、等待、实跑、回读及用户后续下载安装包；用户人主动区间未知，不倒推、不补0。
