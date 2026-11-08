# D4 RC2 修订记录（工作修复完成，正式发布及整体验证待补）

日期：2026-10-23。本记录属于已确认 D4 三入口、具名业务流程及绑定原 Run 复测的正链修复，依据 [开发手册](../DEVELOPMENT.md) §2.2、§3.2、§3.3 保留历史并记录报告投影变化。**当前只完成工作代码修复与 Control 组件回归，不能称 D4、RC2、Linux/PG 或两个真实项目已完整验收。**

## 1 发现的问题及实际影响

对已冻结 `platform-0.4.0rc1` 的 Control 正链和 `0001–0004` 迁移进行只读核对时发现：一个绑定已提交 baseline Run 的新复测 Run，在尚未提交自己的 Observation 时，`report()` 把当前 payload 置为 `{}`，仍无条件调用 `compare_observations(baseline_report, {})`。严格比较器要求当前 `checks` 是列表，因而返回 `D4_RETEST_RECORDS_REQUIRED`。

这会阻断本轮已批准的复测：外部验证器首次 `/commit` 尚未就绪时，只针对 `TRUSTED_RESOLVED_RECEIPT_REQUIRED` 有界等待，并读取 `/report` 核运行状态；原报告错误使它提前退出。普通不带 baseline 的首跑不受此特定问题影响。没有通过修改外部验证器、忽略错误或假造空检查来规避。

修复前归档文件 [d4_control.py](../releases/platform-0.4.0rc1/src/quality_platform/d4_control.py) 原字节 SHA256 为 `aa8942dcd1aad59b40e528910fcfb325bc0b7823685efec554b6588be69f86d8`。只在内存提取原纯比较器，以一条真实结构的 baseline 检查与 `{}` 调用，复现上述精确错误；没有数据库连接、VM 或目标执行，也未修改该归档。

## 2 最小行为修复

仅修改工作 [d4_control.py](../platform/src/quality_platform/d4_control.py) 的复测报告条件：保留既有 `baseline_run_id` 绑定，**本次已存在提交 Observation 后**才读取并比较原 baseline 与当前记录。

| 当前事实 | 报告行为 |
| --- | --- |
| 新复测 Run 正在准备/执行，尚无本次 Observation | 报告可读；继续显示原 baseline 引用，`comparison=None`；不生成当前观察、证据或比较结果。 |
| 本次 Observation 已提交 | 继续走原 Scope、父引用、签名回执、证据 subject/原字节核验及真实记录多重集比较，不删减既有校验。 |

没有改模板、schema、业务 oracle、检查分母、原项目源码或锁文件；没有新增 API、重试业务、未知恢复或新的执行能力。提交、目标锁、五层预算及证据写入事务未改。

## 3 具名回归与结果边界

新增两项到 [test_d4_control.py](../verification/test_d4_control.py)，均调用工作代码实际 `report()`、真实比较器和真实 Markdown 渲染器：

| 检查名 | 核对内容 | 本次组件结果 |
| --- | --- | --- |
| `test_pending_retest_report_is_readable_without_inventing_current_observation` | 待提交复测报告返回运行状态；无 Observation、证据或比较，`verified=false`；原 baseline 引用保留，复测栏可渲染。 | 通过 |
| `test_committed_retest_report_still_compares_actual_baseline_and_current_records` | 已提交报告确实向比较器传入各自原记录；一项观察变化得到旧 1/新 1、相同 0、移除或变化 1、新增或变化 1，当前报告 payload 不改。 | 通过 |

执行命令：

```powershell
& .\env\d2\Scripts\python.exe -X utf8 -B -m unittest discover -s verification -p test_d4_control.py -v
```

结果：**28 项 Control 组件检查全部通过，测试框架记录 0.252 秒，进程退出码 0**。这些是在本次工作修复上的组件结果，不是随后正式 RC2 全文件冻结后的全量成绩。报告回归使用明确的只读查询/回执 fixture 来隔离报告生命周期；其中 UUID 表列与 JSON 标识分别按真实返回类型建模，**不将 fixture 当成 PostgreSQL、认证、证据提交或目标执行事实**。测试模块已写明此限制。

同次静态核对覆盖正式 register/admit/dispatch/action/receipt/commit/report 与迁移列/约束/权限、UUID/Jsonb 适配、五层预算与目标锁、分段证据提交/subject、同 Scope 复测；除上述问题外暂未发现第二个具体可证缺陷。这是静态结论，不替代实际 PG/并发验证。工作迁移 `0001_d2.sql`、`0002_d2_constraints.sql`、`0003_d3.sql`、`0004_d4.sql` 仍与原 RC1 归档原字节一致。

本次工作 Control 文件 SHA256：`490f580ab8398900a4eab34025415816f7321350c5633b7d9cd090ab08b25101`；组件测试文件 SHA256：`80c9993e4ba5b45d97852df609f33e84c689df033daa4bf0444c59e33ef9d4a5`。它们标识本次核验的原字节，正式发布若有后续授权修复，应以新发布清单与对应验证原件为准。

## 4 发布、来源与尚未发生的验证

主实施者随后统一正式升级 RC2 的版本文件并建立**新的全文件冻结基线**；本修复任务没有升版本、覆盖旧基线或修改旧 release。RC1 归档、原数据库、原负例与依赖来源原件均保留。原 30 项 Linux/PG 负例属于原 RC1，不能移写为 RC2 成绩；此前五个精确 sdist 的成功双构建来源基线也保留原版本/摘要和实际发生时间，不冒称在 RC2 下重新构建。

截至本记录收尾，**两个真实项目执行数为 0**。以下事实尚未发生，本记录不预填结果：RC2 正式升号/新发布基线；Linux 全量组件重验；真实 PostgreSQL/mTLS/并发正负例；InvenTree 与 Paperless 的 pytest/JUnit、原生 OpenAPI 3.0.3、既定业务流程及绑定复测；真实清理、证据提交和交付报告。

后续必须使用同一正式冻结平台及该原基线完成两项目出口，第二项目仍只采用已确认三 YAML 与对应受信依赖环境，不能以功能修复或镜像准备完成替代迁移验收。人时未由本次组件机器耗时推算；后续只补实际登记或经用户确认的事后估算。

## 5 主实施者后续实测（2026-10-23）

正式升为 `0.4.0rc2` 后，在指定 Kali 对同一工作快照运行全部 D4 组件：**305 / 305 满足，0 跳过/失败/错误**。原件见 [Linux RC2 结果](../runtime/d4/rc2-preflight/20261022T180812Z/component-rc2-fef9a7c4/runtime/d4/components/20261022T180557Z-96f0f2c0/result.json)。该结果的完整 42 文件摘要与随后宿主/guest 正式只读归档完全一致。

[新冻结记录](../runtime/d4/baselines/platform-0.4.0rc2.freeze-record.json) 的原基线 SHA256 为 `e176b88268b6e1c62b1abb2c85d74c6b5409735fd89d3a646c4dc019b32b77de`。旧 RC1/旧原基线不变；新库 `quality_d4_rc2` 用于新 Scope/证书/基础链，旧 `quality_d4` 保留，不把绑定 RC1 的旧基础链挪成 RC2。

以上仍不是目标运行或迁移验收；实际 PG/mTLS、新项目 Run、一次绑定复测及第二真实项目出口另记后续具名事实。
