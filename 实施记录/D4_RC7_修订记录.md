# D4 RC7 修订记录（实施中）

本次属于D4既定迁移出口，按[实施选择第9节](D4_实施选择.md#9-原生-schema-文档大小差异与有限上限候选2026-10-23提出2026-10-24已确认实施中)实施已授权schema文档的有限上限调整。记录不等于冻结、真实项目完成或独立质量/安全复核；后续结果按实际批次追加。

## 批准与原故障

用户于2026-10-24确认“按第9节有限候选推进”。[确认原件](../runtime/d4/approvals/schema-document4mib-v1/confirmation.json)SHA256 `8c1c7921b819624cd86526b1d2c5d7fee436f02e75cc03550352eeab556c0fd2`绑定[原提案](../runtime/d4/approvals/schema-document4mib-v1/specification-proposed.md)SHA256 `0fd770dc6b827adfffe181ee5c02068950555d6888c51bb7346eed6d9418ee9d`。原proposal.json保留其登记时的pending状态；新的confirmation是后续批准事实，不覆盖旧记录。

RC6原生schema返回HTTP200、声明2,379,012字节，原2 MiB读取上限导致截断。原Run `3d1addb1-c9c5-4b93-b59f-7c4c90e00157`仍为error/cleaned，正式契约操作为0；[原故障与收尾](D4_RC6_修订记录.md)不改写、不转算新版。

## 本次边界

- 仅已授权schema动作使用封闭的schema_document用途，文档上限4 MiB；普通HTTP仍2 MiB，不根据URL、Accept或调用者提供的数值自行升限。
- 隔离解析、Supervisor读取、Control原件接入、证据stage/finish/verify及ZIP采集沿用同一完整原字节；证据例外仅kind=openapi且为原subject的`<task_id>/contract/source.json`或`source.yaml`。
- 普通响应、XML、日志、命令/JSON、解析输出及其他证据文件仍2 MiB；深度32、选中闭包4096节点、全文100000节点、总证据8 MiB/128文件等原限制不变。不裁剪、不重写原生契约，不改项目源码、锁、镜像、五包wheel、六YAML、readiness参数或业务oracle。
- 发布须形成新的完整RC7基线；两个项目从头使用同一最终冻结平台及原基线完成三入口，第一项目另有绑定flow复测。旧RC6成绩不转入RC7。

## 2026-10-24 08:44 UTC 开工现场

[只读核对](../runtime/d4/environment/20261024T084016Z-read-fixed-rc7-start-state-3ae2b94f/stdout.txt)确认guest上RC2/RC3/RC4/RC5/RC6各完整发布文件集合与原基线一致，分别42/45/45/46/46文件；原RC6基线仍为`803ee836a8a516f84e70ae044ee1b10d65045ddc7ac4a0abb16797d6c5ab7eb7`。固定管理端口18553/18554/18555/18557/18558均无监听，原PostgreSQL15442保留；当时guest尚无RC7发布。

本轮仅按既有普通退休规则处理原RC6 bootstrap：精确容器`c88c31c8ac73a283dd9a29d24a0a231868f2b86255f123c223ee04a7d8566f06`已自然exit0/Pid0，原PID/starttime终止核对满足后非强制移除并归档原句柄。[实际退休摘要](../runtime/d4/environment/20261024T084417Z-retire-exited-original-rc6-bootstrap-0cd4658c/stdout.txt)为stop_requests=0、signals=0、force=false，原事件为guest本轮根下`operator-events/20261024T084416Z-1e1bf600`。没有触碰历史stopped-only临时Control，也未停止数据库。

截至本截点，工作代码正在实现与组件验证，**RC7尚未冻结、真实项目执行为0，D4未完成**。不把代码版本字符串、纯夹具、既有故障收尾或旧版成绩当成冻结/迁移出口；实际人时未登记，不从机器时间推算。


## 2026-10-24 09:01 UTC：Linux验证与RC7冻结

本机初步批次[原结果](../runtime/d4/components/20261024T085001Z-292b87d1/result.json)中新增18项全部满足；该批总体146 passed、11个原证据测试受Windows沙箱原子移动限制报错、2个符号链接检查因权限跳过，不能作正式零跳过出口，原失败保留。

首个Linux完整批次的[首批176原件](../runtime/d4/components/component-rc7-20261024T085356Z-20000b93/acquisition-20261024T085456Z-b1ae943b/acquisition-verification.json)实际为平台424/424、外部64 passed加1 error；错误是外部组件包遗漏两份已批准输入原件，不是平台检查失败。原批次cleanup确认。只修正组件包的公共原件装载及对应测试路径，不修改平台规则，不抹去失败。

修正后新批次[178原件及map核对](../runtime/d4/components/component-rc7-20261024T085647Z-c0b6e058/acquisition-20261024T085836Z-0c326283/acquisition-verification.json)真实Linux平台 **424/424**、外部 **65/65**，均零失败、零跳过。组件域断网、非root、无数据库/控制秘密/真实项目挂载，自身自然退出后精确非强制清理；原件回收不是独立质量/安全复核。新平台三组模块为test_d4_schema_document_limits、test_d4_schema_evidence_limits、test_d4_schema_supervisor_limits，具名检查与原source快照均在该批次原件中。

[正式冻结记录](../runtime/d4/baselines/platform-0.4.0rc7.freeze-record.json)为46文件、原基线SHA256 `8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53`；实测map SHA256 `9484f7170873b710e5ee9b2eecc28797aa81f3a2361c6480a285df2550308ef1`。发布只复制成功实测输入的原46文件；[source-basis ZIP](../runtime/d4/baselines/platform-0.4.0rc7.source-basis.zip)SHA256 `ff3f05254f116791d8e7854a0b50367fae8fadd66e9bd19733b4e22de04c2eeb`。旧RC2至RC6发布/原基线保持，未重置旧基线。

外部准备/审计/采集器绑定实际新基线及文件数后，[21项具名纯检查](../runtime/d4/components/rc7-real-pin-tools-20261024T090043Z-33438a64/result.json)全部满足，0远端动作。至本截点RC7已冻结并部署，仍在新环境准备，**真实项目Run为0，D4尚未完成**；后续成绩须来自同一RC7与此原基线，实际人时仍null。


## 2026-10-24 09:57 UTC：第一项目完成，第10节导出完成，第二项目如实失败

原RC7与原基线自冻结后保持不变。新独立库 `quality_d4_rc7`、Scopes与环境准备已执行，真实预检30项满足。两次准备中的pending管理服务以正常mTLS收尾；其成绩不转算真实项目成绩。新环境仍使用原镜像、原五包wheel链、原源码/锁/六YAML以及15秒readiness间隔。

### 实际Run、报告与覆盖

[六份自包含ZIP报告索引](D4_RC7_报告索引.md)及[逐包原件回读](../runtime/d4/rc7-closeout-facts/20261024T095452Z-8982b765/local-report-readback.json)记录平台版本、模板v3、生成时间、原摘要、正式检查和核心/清理状态。只记录观察，不做质量/安全判定；不存在独立复核。

| 项目 / 入口 | 原Run | 正式结果 | 客户端与收尾 |
| --- | --- | --- | --- |
| InvenTree pytest | d1a91486-fa88-411b-96be-4b5e1ce34cff | 原JUnit `test_action` 1项passed，failure/error/skipped均0 | completed / cleaned |
| InvenTree OpenAPI | 4b8e6892-92a6-4da6-93f4-8c2bffe9eeda | 原生3.0.3完整源2,379,012字节；所选GET `/api/part/3/serial-numbers/` 1项观察一致 | completed / cleaned |
| InvenTree 库存盘点 | 40698012-01bf-4b86-84f5-81dbf74b6fdc | initial=1234、count=201、persistent=10，3步骤观察一致 | completed / cleaned |
| InvenTree 绑定复测 | 63885d81-3892-4c4b-bb23-b2960605fa5d | 同Scope绑定前次flow，原源码/配置/平台一致；3步骤观察一致 | completed / cleaned |
| Paperless pytest | 28f094bb-0d90-48ee-a72e-881b70473b71 | 原JUnit 1条testcase、errors=1、failures/skipped=0；缺gpg，**不是通过** | 工具记录completed / cleaned |
| Paperless OpenAPI | b314c105-2b1d-45e6-afa3-e9cd19226a02 | 初始化`migrate`退出1、`SUPERVISOR_INITIALIZATION_FAILED`；正式契约操作0 | error / cleaned |

InvenTree原三入口客户端108/108满足、绑定复测45/45满足；这些是客户端协议/状态/证据核对项，不能相加冒充产品正式检查数。Paperless原客户端32/33，批次successful=false、标签flow未执行。pytest的核心completed是完成工具记录接入，其JUnit错误仍完整进入客户报告，不把它写成测试通过。

完整schema source SHA256 `9fd22cf425207db2e0b3312495c291da8c6b815bbe7f272b8982bda864a4c0be`，从原采集到公开包字节相同；未裁剪、不重编码。第一项目[74项实际审计原件](../runtime/d4/rc7-closeout-facts/20261024T095452Z-8982b765/database-audits/rc7/first-project/20261024T092905Z-40f6676a/result.json)满足，包括完整发布、源码/六YAML前后、事件CAS、签名/原intake/提交证据、五层双单位账本、锁和绑定复测。审计v1先在批准版本守卫拒绝：第8节批准的历史proposed_version本来为RC6，外部工具误要求其为RC7；另版v2分别核对历史RC6批准与第9节实际RC7批准链，原件/平台/数据库不改。v2实际审计成功后仅外层summary白名单遗漏，随后读取同一审计原件恢复摘要，未再运行审计或业务。

### 第10节：字段定义与具体秘密分开识别

用户批准的[确认原件](../runtime/d4/approvals/schema-export-metadata-v1/confirmation.json) SHA256 `940cfe302b290aa45be62aefe982f6de71de3e24c42663f82d4b61af65cc18c6`、[原提案](../runtime/d4/approvals/schema-export-metadata-v1/specification-proposed.md) SHA256 `27ced96ac6eb207ae2f0b129a780b846c8c5825564daca251586b80ac1156d7e`单独保留。新增外部采集器 `collect_d4_rc7_public_v2.py` SHA256 `51d200d98715d8c97270d60e3e8e55197aae2469aa5dc94d4d1984c3adf73e84`，原v1仍保留。只在原manifest绑定的OpenAPI source、实际schema定义位置启用封闭元数据识别；JSON/YAML采用相同规则，YAML复用完整map核验后的冻结解析器。伪造example.properties不能把普通数据提升为定义；敏感字段实际值、非空示例/默认、嵌套秘密、私钥/Authorization/赋值和未知schema形状仍拒绝。原字节不脱敏或改写，不宣称扫描未命中即无秘密。

[15项具名外部检查](../runtime/d4/components/rc7-export-v2-fixed-20261024T092409Z-e9003c72/result.json)全部满足。实际采集第一项目三包及绑定复测包均成功、excluded_hash_only=0，原schema完整摘要不变。平台、原观察和数据库不因该报告修正而改写，也没有以重跑业务替代导出。

### 失败诊断与真实正常收尾

[固定原日志诊断](../runtime/d4/environment/20261024T094810Z-read-fixed-rc7-paperless-initialization-failure-44389389/stdout.txt)与原JUnit交叉确认缺失`gpg`。原`documents/views.py:192`导入`paperless.db`，其GnuPG类定义即运行原依赖初始化；原Dockerfile包含gnupg。尚未补包、换镜像或更改原源码/锁/oracle。新环境候选已写[实施选择第11节](D4_实施选择.md)，**待用户确认、实施0**。

[Paperless原两Run 33项收尾审计](../runtime/d4/rc7-paperless-failure-public/20261024T095317Z-4ef52235/originals/database-audits/rc7/paperless-gpg-failure/20261024T095004Z-4a95549df876/result.json)满足；[全六Run/两Scope 85项只读收尾审计](../runtime/d4/rc7-closeout-facts/20261024T095452Z-8982b765/database-audits/rc7/current-six-closed/20261024T095042Z-8301b69b209f/result.json)满足、unresolved=0。它们核对已发生事实的签名/账本/锁/证据，不放宽或满足正式七Run出口。OpenAPI失败新报告只调用原`/report`两次，唯一原证据为`<task_id>/observation.json`，正式检查0；没有补造HTTP、schema或新Run。失败采集[15原件/2ZIP](../runtime/d4/rc7-paperless-failure-public/20261024T095317Z-4ef52235/local-verification.json)原字节核对满足、无整件排除。

第一项目Supervisor的首次收尾在事务守卫拒绝，未派发shutdown、未留下pending；只保留安全错误字面量与日志摘要，没有终止会话。后续10次事务计数均0，原门禁再次满足后才派发唯一mTLS请求并退休。原拒绝原件保留；首次未保存事务明细，不能推断具体是哪一事务造成拒绝。当前Control与Paperless Supervisor最终各一次正常mTLS shutdown，前后数据库/完整文件摘要、临时目录、原PID/starttime/cgroup/监听均核验满足，非强制移除并原子归档句柄。原结果分别为[第一项目一次关闭](../runtime/d4/rc7-closeout-facts/20261024T095452Z-8982b765/operator-events/20261024T093842Z-df7444fb/result.json)和[当前两服务关闭](../runtime/d4/rc7-closeout-facts/20261024T095452Z-8982b765/operator-events/20261024T095329Z-1ddae643/result.json)，signals=0、force=false。bootstrap按原自然exit0事实退休，stop/signals=0。

[最终只读现场核对](../runtime/d4/environment/20261024T095651Z-verify-fixed-rc7-closed-management-state-33e24115/stdout.txt)：本轮四个管理容器/句柄及本轮pending标记均已消失，18553/18554无监听，原RC7完整46文件一致；PG继续运行，历史stopped-only临时Control原样保留。正常关闭不等于统一SIGTERM/SIGINT handler已实现，B-012仍未完成。没有新增扫描、VM/宿主配置变化或全局prune。

收尾窄工具的[6项本地具名验证](../runtime/d4/components/rc7-failure-closeout-20261024T095525Z-3b1f3300/result.json)满足，含真实factory/Ed25519/EvidenceStore对合成六Run的校验及篡改拒绝；这是本地夹具，不是PG/业务运行。首次直接测试的两个断言夹具问题和一次Windows沙箱临时目录原子移动错误均已记录，修正断言与显式工作区临时目录后6项满足，未因此修改平台。外部审计v2另有13项具名测试满足。

**出口仍未完成：第二项目OpenAPI/flow尚未成功，正式七Run迁移审计未执行。** 不称D4验收、P阶段完成或通用任意项目能力；第11节确认前不补系统环境。实际人时仍null，机器运行/审计时间在各原件中分列，不从会话跨度推算人时。

### 本次新增平台边界18项（逐行抄自成功Linux结果）

| 检查 | 结果 |
| --- | --- |
| `test_d4_schema_document_limits.SchemaDocumentLimits.test_document_parser_accepts_four_mib_but_response_comparison_stays_two` | passed |
| `test_d4_schema_document_limits.SchemaDocumentLimits.test_incomplete_schema_capture_retains_bounded_prefix_and_error` | passed |
| `test_d4_schema_document_limits.SchemaDocumentLimits.test_missing_or_ordinary_purpose_keeps_two_mib_even_for_schema_url_and_accept` | passed |
| `test_d4_schema_document_limits.SchemaDocumentLimits.test_raw_source_exception_does_not_enlarge_command_json_or_other_response_reads` | passed |
| `test_d4_schema_document_limits.SchemaDocumentLimits.test_schema_capture_accepts_exact_four_mib_and_hashes_original_bytes` | passed |
| `test_d4_schema_document_limits.SchemaDocumentLimits.test_schema_four_mib_plus_one_is_truncated_without_claiming_complete_document` | passed |
| `test_d4_schema_document_limits.SchemaDocumentLimits.test_unknown_purpose_numeric_limit_post_and_body_are_rejected_before_connection` | passed |
| `test_d4_schema_evidence_limits.SchemaEvidenceLimits.test_exact_json_and_yaml_source_roundtrip_at_four_mib_and_tamper_rejected` | passed |
| `test_d4_schema_evidence_limits.SchemaEvidenceLimits.test_kind_task_parent_spelling_and_path_cannot_masquerade_as_schema_source` | passed |
| `test_d4_schema_evidence_limits.SchemaEvidenceLimits.test_manifest_is_still_two_mib_and_total_includes_manifest_at_eight_mib` | passed |
| `test_d4_schema_evidence_limits.SchemaEvidenceLimits.test_ordinary_logs_xml_json_and_http_files_keep_two_mib_limit` | passed |
| `test_d4_schema_evidence_limits.SchemaEvidenceLimits.test_source_one_byte_over_four_mib_is_rejected_before_staging` | passed |
| `test_d4_schema_evidence_limits.SchemaEvidenceLimits.test_stage_and_finish_revalidate_source_size_parent_and_original_digest` | passed |
| `test_d4_schema_supervisor_limits.SchemaSupervisorLimits.test_complete_large_schema_original_bytes_cross_capture_parser_control_stage_and_verify` | passed |
| `test_d4_schema_supervisor_limits.SchemaSupervisorLimits.test_denied_schema_authorization_creates_no_command_or_capture` | passed |
| `test_d4_schema_supervisor_limits.SchemaSupervisorLimits.test_schema_action_requires_original_registered_request_and_entry` | passed |
| `test_d4_schema_supervisor_limits.SchemaSupervisorLimits.test_schema_at_four_mib_is_complete_but_one_extra_byte_is_explicitly_truncated` | passed |
| `test_d4_schema_supervisor_limits.SchemaSupervisorLimits.test_schema_looking_url_accept_and_caller_purpose_do_not_enlarge_ordinary_action` | passed |

### 第10节外部采集15项（逐行抄自原结果）

| 检查 | 结果 |
| --- | --- |
| `test_d4_rc7_public_v2.OriginalArchiveLimits.test_actual_credential_guard_is_retained_for_schema_source` | passed |
| `test_d4_rc7_public_v2.OriginalArchiveLimits.test_exact_original_json_schema_member_at_four_mib_remains_byte_and_link_verified` | passed |
| `test_d4_rc7_public_v2.OriginalArchiveLimits.test_kind_task_filename_and_http_group_cannot_obtain_schema_member_allowance` | passed |
| `test_d4_rc7_public_v2.OriginalArchiveLimits.test_other_archive_limits_are_unchanged` | passed |
| `test_d4_rc7_public_v2.OriginalArchiveLimits.test_schema_member_one_extra_byte_is_rejected` | passed |
| `test_d4_rc7_public_v2.SchemaMetadataPolicy.test_correct_manifest_schema_location_keeps_original_large_bytes_and_digest` | passed |
| `test_d4_rc7_public_v2.SchemaMetadataPolicy.test_example_or_arbitrary_json_properties_cannot_impersonate_schema_location` | passed |
| `test_d4_rc7_public_v2.SchemaMetadataPolicy.test_inline_operation_response_schema_is_a_recognized_definition_location` | passed |
| `test_d4_rc7_public_v2.SchemaMetadataPolicy.test_known_schema_property_definition_is_not_a_literal_credential` | passed |
| `test_d4_rc7_public_v2.SchemaMetadataPolicy.test_literal_default_example_or_examples_remain_rejected` | passed |
| `test_d4_rc7_public_v2.SchemaMetadataPolicy.test_nested_value_cannot_hide_inside_outer_schema_definition` | passed |
| `test_d4_rc7_public_v2.SchemaMetadataPolicy.test_private_key_concrete_authorization_and_assignment_in_description_are_rejected` | passed |
| `test_d4_rc7_public_v2.SchemaMetadataPolicy.test_unknown_keyword_format_or_invalid_type_does_not_receive_exception` | passed |
| `test_d4_rc7_public_v2.SchemaMetadataPolicy.test_wrong_kind_or_task_cannot_enable_metadata_context_even_for_small_source` | passed |
| `test_d4_rc7_public_v2.SchemaMetadataPolicy.test_yaml_source_uses_same_frozen_bounded_parser_and_credential_rules` | passed |
