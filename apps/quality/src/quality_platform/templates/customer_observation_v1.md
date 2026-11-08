# 检查报告 · {{target_name}}

自测（未经独立复核）· 只记录观察，不做质量/安全判定

目标：{{target_name}} · {{target_ref}} · 快照 {{snapshot_at}}

## 1 范围

目标快照：{{snapshot_id}}；源码版本摘要：{{revision_digest}}
环境：{{profile}}；身份：{{identity_ref}}

执行跨度（启动至收尾）：开始 {{started_at}} · 结束 {{finished_at}} · 耗时 {{elapsed}}

## 2 结果摘要

本报告执行 {{executed_count}} 项 / 当前已实现 {{implemented_count}} 项（{{coverage_scope}}）。
检查 1 项：观察一致 {{consistent_count}} / 观察不一致 {{different_count}} / 错误 {{error_count}} / 未执行 {{unexecuted_count}}

readiness 探测次数：{{probe_count}}；正式 HTTP 检查次数：{{check_count}}。探测不计为额外检查项。
覆盖口径来源：{{coverage_source}}。未实现能力和验收测试不计入此分母。执行数统计已提交观察中实际启动的检查，readiness 不计；未发出 HTTP 不等于检查未执行。没有已提交观察时，不推断未留存的外部动作。

## 3 检查明细

一致 = 状态码与所列字段全部相等，且本次实例绑定已核实；不做业务正确性判断。
判定值固定为：观察一致 / 观察不一致 / 错误 / 未执行。

| 检查 | 目标 | 期望 | 实际 | 判定（仅观察比较） |
| --- | --- | --- | --- | --- |
{{check_row}}

比较说明：{{comparison_reason}}。期望来源：受控 health 协议 / ExpectedSource {{expected_source}}。

## 4 缺口

未执行：{{unexecuted_gaps}}
不覆盖：{{coverage_gaps}}
本报告的“未执行”包含没有已提交观察的项，不据此推断外部动作没有发生。没有正式质量/安全判定，也未签发 AVR/CAT。

## 5 证据

{{evidence_section}}

## 6 复测对比

{{retest_section}}

## 运行与清理记录

{{runtime_section}}

---
执行平台 {{execution_platform_version}} · 报告生成器 {{generator_version}} · 报告模板 {{template_version}} · 生成于 {{generated_at}}
执行版本来源：{{execution_version_source}}。
模板文件摘要（SHA256）：{{template_sha256}}
