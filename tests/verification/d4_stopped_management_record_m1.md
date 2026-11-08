# 已停止容器责任核清记录 · ${target}
自测（未经独立复核）· 只记录观察，不做质量/安全判定

目标：`${target}` · 快照 `${snapshot}` · 源版本 `${revision}`

## 1 原执行

Run `${run_id}`；原签名回执为 `unknown / ${original_error}`。原执行平台 `${source_version}`，原基线 `${source_baseline}`。

原 pytest 开始 `${started_at}` · 结束 `${finished_at}` · 耗时 `${elapsed_seconds}` 秒。
原命令退出码 `${exit_code}`（`${exit_reason}`）；原 XML 记录 ${junit_records} 项：通过 ${junit_passed} / 失败 ${junit_failed} / 错误 ${junit_errors} / 跳过 ${junit_skipped}。

上述是原 pytest/XML 的记录结果；原正式检查明细仍为 ${formal_checks} 条，原覆盖值没有补填，不代表整条执行链路完成或业务正确。

## 2 追加核清

证明类型 `stopped_removed`，复核 UTC `${observed_at}`。只读核对原已移除容器的完整归属、原 PID/cgroup、原监听事实及原证据；未发送信号、停止、移除或新业务 HTTP。

核心提交后的执行状态 `${execution_outcome}`；清理已确认，全部适用预算结算及 target lock 释放已由管理报告核验。管理成功不把原执行改为 completed；原 unknown、错误和签名保留。

## 3 原证据

[原证据清单](./${evidence_manifest}) · [原 execution](./${execution_path}) · [原 JUnit XML](./${junit_path}) · [原观察](./${observation_path})

[原 unknown / 回执](./original-unknown.json) · [原 manifest](./original-manifest.json) · [原 journal](./original-journal.json)

证据文件摘要（与签名原清单核对）：execution `${execution_sha256}`；JUnit XML `${junit_sha256}`。这不是一次新执行。

## 4 管理证明

[追加签名 resolution](./resolution.json) · [独立管理清单](./management/proof-manifest.json) · [核心管理报告](./management-report.json)

## 5 缺口

首次 stop 的完整诊断未记录，保持 `not_recorded_in_original`，没有事后回填。原 XML 的 1 项通过不能补成原正式 checks，也不覆盖未启动的 OpenAPI/业务流程、其他用例、质量/安全结论或独立复核。

## 6 复测

本次只核清原操作的责任，没有重跑业务。两个真实项目须另沿同一新冻结平台与原基线，从头运行三类入口及首项目绑定复测；本记录不计作这些 Run 的成绩。

---
原执行平台 ${source_version} · 核清平台 ${management_version} · 模板 ${template_version} · 生成于 ${generated_at}

核清基线 `${management_baseline}`；[生成器原件](./source/renderer.py) SHA256 `${renderer_sha256}`；[模板原件](./source/report-template.md) SHA256 `${template_sha256}`。
