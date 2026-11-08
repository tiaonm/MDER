# 检查报告 · {{target_name}}

自测（未经独立复核）· 只记录观察，不做质量/安全判定

目标：{{target_name}} · {{target_ref}} · 快照 {{snapshot_at}}

## 1 范围

目标快照：{{snapshot_id}}；源码版本摘要（SHA256）：{{revision_digest}}
环境：{{profile}}；身份引用：{{identity_ref}}

{{environment_sources}}

执行跨度（启动至收尾）：开始 {{started_at}} · 结束 {{finished_at}} · 耗时 {{elapsed}}

## 2 结果摘要

{{coverage_section}}

{{summary_section}}

各单位分别计数，节点、JUnit 记录、契约操作和流程步骤不能相加。JUnit 记录不等于唯一用例或全部业务条件；退出码 0 不表示质量通过。
覆盖口径来源：{{coverage_source}}。readiness 不计正式检查。「执行」指检查已启动；连接失败时未发出 HTTP，但该检查仍计为已执行、判定为**错误**。没有已提交观察时，不推断未留存的外部动作。

## 3 检查明细

HTTP/流程的一致 = 状态码与所列字段全部相等；契约的一致限于已登记并完整支持的响应 schema；pytest 只记录工具退出与 JUnit 事实。三者均不做业务正确性判断。
判定值固定为：观察一致 / 观察不一致 / 错误 / 未执行。

| 检查（单位） | 目标 | 期望 | 实际 | 判定（仅观察比较） |
| --- | --- | --- | --- | --- |
{{check_rows}}

期望与事实来源：
{{source_section}}

## 4 缺口

未执行：{{unexecuted_gaps}}
不覆盖：{{coverage_gaps}}
本报告的“未执行”不证明外部动作没有发生。没有正式质量/安全判定，也未签发 AVR/CAT。

## 5 证据

{{evidence_section}}

## 6 复测对比

{{retest_section}}

运行与清理事实：
{{runtime_section}}

---
执行平台 {{execution_platform_version}} · 报告生成器 {{generator_version}} · 报告模板 {{template_version}} · 生成于 {{generated_at}}
执行版本来源：{{execution_version_source}}。
模板文件摘要（SHA256）：{{template_sha256}}
