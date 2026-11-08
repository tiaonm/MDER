# D8 本地 Stage2 验收记录

> 展示后续修订：当前对外交付为[v3报告](../runtime/security-delivery/delivery-v3/report.md)/[ZIP](../runtime/security-delivery/delivery-v3.zip)，时间起点与README说明见[修订记录](D8_时间口径与导航_修订记录.md)。下文保留当时v2统计和原执行事实。

日期：2026-10-25，北京时间。**已确认的 `d8-local-windows-v2` 四例与统一安全旁页限定出口已完成。** 这是本机合成靶场自测，不是原 Kali 容器隔离验收、真实客户黑盒认证测试、独立复核、原生安全 Run 或完整 Q3。

已读 DEVELOPMENT.md，按用户确认的[本地 Stage2 选择](D8_本地Stage2_实施选择.md)实施；原 Stage1、RC7、模板 v4、旧发布与旧证据保留。没有 SSH/Kali/iwebsec/公网访问。

## 1 统一交付与真实结果

[统一安全报告](../runtime/security-delivery/delivery-v2/report.md) · [客户自包含 ZIP](../runtime/security-delivery/delivery-v2.zip) · [离线导出审计](../runtime/security-delivery/delivery-v2/export_audit.json) · [20项最终回读](../runtime/d8/continuation-checks/20261025T132356Z-c2d678d3/final-readback.json)

ZIP SHA256：`9285f1f717d2d05e281c6f0a95691e19ac6e6af3a1bb51591af55c3cf9521d76`。1684 成员，1190 相对链接、0 断链；1679 个源成员字节不变。对外发 ZIP；目录是展开读本，另有不在 ZIP 中的后生离线审计。不发送整个 runtime 或运行私有目录。

| 样例 | 统一值 / 原判定 | 三轮旧会话 HTTP | 退出后服务端状态 | 原报告 |
| --- | --- | --- | --- | --- |
| V | 发现 / 实验确认 | 200 / 200 / 200 | active | [报告](../runtime/d8/local-windows-stage2/batch-20261025T141828Z-36fff4a5/d8-v-8d6badeb8836/delivery/contents/report.md) |
| N | 本方法未发现 / 本方法未检出 | 401 / 401 / 401 | revoked | [报告](../runtime/d8/local-windows-stage2/batch-20261025T141828Z-36fff4a5/d8-n-9c902474763f/delivery/contents/report.md) |
| F | 本方法未发现 / 本方法未检出 | 401 / 401 / 401 | revoked | [报告](../runtime/d8/local-windows-stage2/batch-20261025T141828Z-36fff4a5/d8-f-b5b38604dcbf/delivery/contents/report.md) |
| I | 无法判定 / 证据不足 | 200 / 200 / 200 | 未交付（不补造） | [报告](../runtime/d8/local-windows-stage2/batch-20261025T141828Z-36fff4a5/d8-i-6483ff53d8c1/delivery/contents/report.md) |

最终批次：`batch-20261025T141828Z-36fff4a5`；同一冻结版本按 V→N→F→I 完成。80 正式＋4 就绪请求，机器窗口约 **13.328 秒**；能力分母为 1 方法、1 会话链路、1 合成账户、4 类样例，不是 80 项漏洞。F 绑定本批 V `d8-v-8d6badeb8836`，嵌入 V 原件不增加真实分母；只修 logout 撤销/提交，新连接读回 revoked，正常重新登录有效。

每轮实际重放距登录的秒数、TTL1800、匿名/一个固定错误口令对照及同会话关联均在原报告/原件。N 是正常参考，F 是独立实例的真实修复复测，不能同一次结果重复计数。

N 与 F 修复后的源码字节相同（冻结lineage中两项摘要相同），分别承担正常参考与从V派生的绑定复测；它们确实各自执行20请求，不冒称两种独立修复或两项方法。

I 的 scope 在启动前冻结 withheld；目标真实产生私有审计，外部管理端控制公开文件集合并核实际缺席。管理端保存闭合字段/源码/成员绑定证明；公开判定器没有读私有会话状态，HTTP 候选没有被样例标签、已存结论或声明升级。I 服务端状态明确未交付，不填 active/revoked/0。

## 2 冻结版本与事实保留

| 来源 | 完整文件数 | 原基线 SHA256 |
| --- | --- | --- |
| d8-local-0.2.0rc1 | 24 | `73d8dbed1834ef1f95e2831fa1ad0c911aff3f34d7a14a1476875fbd78cc4df3` |
| 最终 d8-local-0.2.0rc2 | 26 | `63144c61402f1c1cee57822eef53ba1d20ab5f20287f8c7e52489937fd7b9f66` |
| security-delivery-0.3.0rc1 | 5 | `d52397fbfadecd2bab01c2932929444aeb54cfeee65ad47e9c4c1c432bb99a85` |

解释器仍为已有 Python3.12.14 / SQLite3.53.1，exe SHA256 `ceabb31054d429f57cb3825775677eeaf0db35fdabbc5ff6aef661c037154b00`。没有安装依赖、改系统配置/权限或修旧 env/d2。

本窗口先以旧 RC4 新跑一次 V，20＋1请求且已交付；那次只是当前限制复验，不移算 Stage2。Stage2 RC1 的 V 已执行20＋1并完成物理收尾，却因报告闭合 view 漏字段而导出失败。原失败/原 null 计数不改，N/F/I没有在该版执行，也没有给原批次补 ZIP。

用户确认统一核清规格第10.2节后，仅追加 [physical_clean_export_failed](../runtime/d8/local-windows-stage2/batch-20261025T134602Z-5b0ba31e/resolution.json)，原字节归档锁，零新业务/HTTP/信号；不是处理执行状态 unknown 的通用恢复。新 RC2 补真实生产者→闭合报告字段回归后冻结，从 V 重新运行全四例。

因此本窗口实际共120正式＋6就绪 HTTP，其中最终有效四例80＋4；组件 SQLite 直接调用、准备、核清、合并和回读均不增加 HTTP。旧 RC4 V 与失败 RC1 V 不加入最终四例分母，不把重复运行算新能力。

## 3 三层保密门和真实收尾

| 样例 | 封存原件实际逐值扫描 | 后生/派生闭合字段与来源 | 原 ZIP 形态成员 |
| --- | --- | --- | --- |
| V | 57 | 8 | 65 |
| N | 57 | 8 | 65 |
| F | 119 | 8 | 127 |
| I | 56 | 8 | 64 |

逐值扫描由本例实际秘密持有者完成，未知/缺失字段递归拒绝导出；形态命中逐项解释，未解释为0，不能误写形态匹配本身为0。最终统一 ZIP 的全部1684成员及容器字节/元数据另做形态扫描；**没有做全包秘密逐值比对**。F 含 V 的安全原件副本，以上各行是覆盖集合，不相加为唯一原件总数。

原口令/Cookie仅内存与匿名stdin，HTTP是首次落盘前保密处理的观察，不是完整raw报文。账户验证库、可写会话库、私有审计和秘密不进入公开包；公开指纹不可作为凭据。

外部 Win32 实际回读原13进程（控制器＋四例各probe/target/collector）、12个命名Job、18768监听均已退出/消失；每例数据库真实关闭、无待事务/SQLite临时残留，私有目录实际销毁，batch责任锁已释放。Job只追踪成员，不配置强杀或CPU/内存/PID限额；容器域/网络/移除为not_applicable。

离线导出负例曾因默认沙箱临时目录写权限失败：12通过、2权限错误，不冒称14通过。经正常权限审批，同源14项通过；两具名空临时目录随后实际核空删除，有[收尾记录](../runtime/d8/continuation-checks/20261025T132356Z-c2d678d3/sandbox-temp-cleanup.json)，没有改ACL或清理其他目录。

## 4 具名组件与交付负例

26项方法/接入组件＋14项交付组件通过，源码集合与最终冻结版绑定；20项只读回读另列。它们不是60个真实样例，也不是独立复核。日志：[方法组件](../runtime/d8/continuation-checks/20261025T132356Z-c2d678d3/stage2-rc2-components.log)、[源码绑定](../runtime/d8/continuation-checks/20261025T132356Z-c2d678d3/stage2-rc2-components.json)、[交付组件](../runtime/d8/continuation-checks/20261025T132356Z-c2d678d3/merger-components-approved.log)、[合并器绑定](../runtime/d8/continuation-checks/20261025T132356Z-c2d678d3/merger-frozen-components.json)。

| 方法/接入组件名称 | 结果 |
| --- | --- |
| `test_caller_cannot_set_audit_mode_without_pre_start_scope` | 通过 |
| `test_caller_declared_audit_cannot_replace_actual_file` | 通过 |
| `test_delivery_control_cannot_replace_missing_server_evidence` | 通过 |
| `test_exact_repair_diff_changes_only_logout` | 通过 |
| `test_external_withheld_control_requires_actual_empty_public_set` | 通过 |
| `test_fixed_sqlite_revocation_commits_and_relogin_works_without_HTTP` | 通过 |
| `test_frozen_contracts_include_external_schema_and_field_sources` | 通过 |
| `test_inconclusive_report_keeps_reason_and_never_upgrades_candidate` | 通过 |
| `test_missing_external_control_is_not_a_boolean_pass` | 通过 |
| `test_missing_or_changed_lineage_refuses` | 通过 |
| `test_no_credential_can_be_encoded_in_control_unknown_field` | 通过 |
| `test_normal_sqlite_revocation_commits_and_relogin_works_without_HTTP` | 通过 |
| `test_private_output_missing_is_not_claimed_withheld` | 通过 |
| `test_public_set_digest_mismatch_refuses` | 通过 |
| `test_real_producer_result_can_render_through_closed_report_view` | 通过 |
| `test_repair_source_bytes_cannot_be_substituted` | 通过 |
| `test_resolution_refuses_changed_original_bytes` | 通过 |
| `test_resolution_refuses_path_outside_named_batch` | 通过 |
| `test_result_unknown_fields_recursively_refuse` | 通过 |
| `test_sample_label_does_not_change_evidence_verdict` | 通过 |
| `test_scope_change_after_delivery_decision_refuses` | 通过 |
| `test_source_name_cannot_select_arbitrary_file` | 通过 |
| `test_unknown_external_fields_refuse` | 通过 |
| `test_unknown_nested_member_fields_refuse` | 通过 |
| `test_v_sqlite_retains_actual_session_without_HTTP` | 通过 |
| `test_wrong_target_source_refuses` | 通过 |

| 交付组件名称 | 结果 |
| --- | --- |
| `test_absolute_evidence_link_refuses` | 通过 |
| `test_bound_relative_link_passes` | 通过 |
| `test_broken_relative_link_refuses` | 通过 |
| `test_changed_legacy_mapping_refuses` | 通过 |
| `test_changed_normalized_value_cannot_override_raw_verdict` | 通过 |
| `test_duplicate_sample_refuses` | 通过 |
| `test_fixture_cannot_enter_real_denominator` | 通过 |
| `test_four_real_samples_are_not_augmented_by_embedded_V` | 通过 |
| `test_mapping_preserves_eight_legacy_and_four_D8_edges` | 通过 |
| `test_relative_escape_refuses` | 通过 |
| `test_repair_from_unrelated_V_refuses` | 通过 |
| `test_report_cannot_claim_entire_package_literal_scan` | 通过 |
| `test_saved_finding_cannot_replace_I_missing_audit` | 通过 |
| `test_unknown_mapping_field_refuses` | 通过 |

## 5 具名最终回读

| 回读名称 | 结果 |
| --- | --- |
| `all_preexisting_release_sets_baselines_and_ZIP_bytes_unchanged` | 通过 |
| `all_new_execution_and_merger_releases_match_complete_original_baselines` | 通过 |
| `same_final_version_completed_four_real_distinct_samples` | 通过 |
| `all_four_packages_recompute_scope_originals_receipts_closure_result_report_and_manifest` | 通过 |
| `all_80_formal_and_four_readiness_requests_bound_only_to_fixed_loopback` | 通过 |
| `V_finding_N_F_no_finding_I_inconclusive_match_frozen_oracles` | 通过 |
| `actual_client_replay_ages_and_required_server_TTL_facts_are_preserved` | 通过 |
| `F_binds_same_batch_confirmed_stopped_V_source_lineage_and_originals` | 通过 |
| `external_I_delivery_control_matches_actual_absence_and_private_facts_do_not_upgrade_verdict` | 通过 |
| `all_four_real_secret_probes_and_three_coverage_layers_reverified` | 通过 |
| `external_Win32_confirms_13_original_processes_12_Jobs_and_listener_gone` | 通过 |
| `real_transactions_private_materials_temporary_files_and_batch_lock_are_clear` | 通过 |
| `formal_unified_ZIP_manifest_and_directory_preserve_exact_final_bytes` | 通过 |
| `all_1679_legacy_and_D8_source_members_are_byte_identical` | 通过 |
| `eight_old_mapping_edges_and_separate_units_remain_unchanged_no_fixture_or_retest_double_count` | 通过 |
| `all_1190_package_relative_links_resolve_without_absolute_paths` | 通过 |
| `entire_1684_member_package_has_actual_shape_scan_and_all_hits_explained_without_literal_claim` | 通过 |
| `failed_RC1_publication_and_approved_finite_lock_archive_are_distinct_unchanged_facts` | 通过 |
| `26_method_components_and_14_delivery_components_bind_exactly_to_final_frozen_sources` | 通过 |
| `two_named_sandbox_negative_test_temporary_directories_are_really_removed` | 通过 |

第1项核对本轮前899个受保护文件，含31套发布完整集合、基线及91历史ZIP；三套新发布另核完整基线。旧D6/D7统一包未变，新增汇编只复制原字节，不重新检测或改旧事实。

## 6 当前限制与下一轮边界

本窗口没有收到先前那种平台内容拦截；默认工具沙箱仍拒读Windows端口表/临时解包文件，经正常权限审批才能执行。只证明本次指定本地流程可用，不能声称账号所有限制或Daybreak权限已解除；历史反馈编号仍无官方恢复通知。

本地限定出口达成，不外推为原Kali容器隔离通过。Windows分页/崩溃转储、运行中信号/取消/崩溃与异常退出全矩阵、真实第三方认证迁移、黑盒确认、其他认证会话方法、独立复核、原生Run/B-014与质量安全同包仍未交付。旧SP03/fencing缺实现与暂停状态不变，不启动下一方法。

AI起止另见[工作时间账](工作时间账.md)；人的主动人时仍未知，不补0、不由AI/机器窗口倒推。8–14人日仍为预留，不用13秒机器时间修正人日估算。
