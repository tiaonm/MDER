# 下一项检查冻结计划 · Python SQL源码候选 v1.0.0

**状态：范围/版本/输入/预期已冻结，执行阻断，未启用。** 本文不是运行授权。机器计划：[D35_python_sql_flow_v1.json](D35_python_sql_flow_v1.json)，SHA256：`9290d9a882e748407277e1acfe037ed721556d093a65a8df81976c3cb8fa25eb`。需要变更时另出v2，不覆盖v1。

## 1 选什么，为什么选

下一项选 **Python SQL注入相关源码检查（SAST）**，重点是请求输入经过具名传播模型进入动态SQL执行调用的候选链路；不发送SQL请求，不运行被测应用，不把静态候选当作已确认漏洞。

原因：原D28有限OWASP静态子集已有明确的两个CWE-89漏项，HTTP头部闭环不能抵消它们。此次先补这项实际检测缺口，而不是继续增加登记表单或更换引擎。原5漏项、16.7%子集召回和实际项目准确率未知的旧记录保持，不先填写新成绩。

## 2 固定版本与输入

| 对象 | 固定值 |
| --- | --- |
| 当前平台 | 0.23.0rc1；本轮不改产品代码、默认规则或版本 |
| 引擎 | Semgrep CE **1.179.0**，Linux amd64 |
| 引擎仓库/manifest | `semgrep/semgrep@sha256:cab19964e6c93019934252a9cd591d9b27df1e5b5d1734b26f4069ae51c295f8` |
| config digest | `sha256:c361441b8fc8ab44d8e539b9adee2eb5ee3581c58b48accac1d138e2978e5a7e` |
| 既有隔离profile | `security-semgrep-linux/v2`，实际执行前仍须核准 |
| 首轮目标 | OWASP BenchmarkPython v0.1，提交 `f1291485808b66e20ddb6b01b10dc71b3df8c8ba` 的原4个CWE-89文件 |
| 标签依据 | 原 `expectedresults-0.1.csv`；SHA `6396f37c97cfd0c018db3d8750095ce6c678a083f83620cfb3e88fe27a46bb0c` |
| 原规则包 | `security-baseline/0.1.0`不改；规则文件SHA `da4b3497901ec4e90f8495b1b974a45d74dcc4e3b7f2d9eebe30f2d1d6e03578` |
| 拟实现的新独立包 | **python-sql-flow/0.1.0-rc1**；版本名已预留，但文件、许可清单及实际摘要尚未生成，不能当作已就绪制品 |
| 新规则位置预留 | `PY.SQL.REQUEST-TO-EXEC-002`、`PY.SQL.MODELED-FLOW-003`；尚未登记或执行 |

规则将使用Semgrep已有的数据流分析能力，不自写通用引擎；具名传播/封装模型不等于通用跨函数或跨文件分析。[Semgrep官方说明](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)用于方法设计，语法和能力仍须按固定1.179.0实际验证，不能借用其他版本或Pro能力。

目标来自[上游固定源码树](https://github.com/OWASP-Benchmark/BenchmarkPython/tree/f1291485808b66e20ddb6b01b10dc71b3df8c8ba)，不是新客户项目，也不是OWASP官方全量成绩。沿用原四个SQL单元，不按未来结果换样：

| 文件 | 原标签 | 原CSV行 | 文件SHA256 |
| --- | --- | ---: | --- |
| BenchmarkTest00099.py | 正例；原漏项 | 100 | `70a1ae553181b4ea78e6dec87c0c7ca73fdf1a9babbfeec062ea3465a8e64f8c` |
| BenchmarkTest00283.py | 正例；原漏项 | 284 | `bf968127a920a0a08989f45faeb2e61ffadf2ab23d46730b4ebd96c1c0929ab4` |
| BenchmarkTest00011.py | 正常对照 | 12 | `89c30b95eb2bfd6978be29cd0a7f883f006606ce5c958f0747e25e551ac2a7d1` |
| BenchmarkTest00012.py | 正常对照 | 13 | `fd90bac85ce2fe311dedb3372dc8ec4037dbe6de2d4955bcc89cdb56187cffd7` |

以上共4文件、6916字节；逐项路径、大小、标签及摘要已写入机器计划，并和本机原件/CSV原行核对。本轮没有运行这些文件或引擎。原GPL-3.0许可、CSV和源码保持；项目自编规则不得复制来源不明或分发条件未核的外部规则。

## 3 未来允许的运行范围

只有在缺失条件补齐、实际规则摘要再次冻结且用户明确批准执行后，才进入以下范围：

- 首次目标分析只纳入这4个Python源码文件；只读快照和显式登记的新包，不读取目标自带的执行配置。
- 另做原 `calibration/security-baseline-v1/sast.json` 的 **28单元/16源码文件**回归，保留原分层、标签和摘要。其中原有JavaScript仅作已有规则回归，不新增JavaScript能力或目标。
- 预算预留：候选包语法/模型验证、一次4文件分析、一次原28单元回归、一次具名运行取消；每次独立任务，失败和重试另留记录，不能静默重跑挑最好结果。
- 容器network=none、只读根及源码/规则挂载、非root65532、2 CPU、1536MiB、128进程、临时层256MiB、任务总时限300秒；实际参数由适配器核对，不能据此文档直接宣称隔离已生效。
- **应用启动0、目标HTTP请求0、数据库请求0、账号/凭据0、依赖安装0**；不启动Juice Shop、PyGoat、Benchmark应用，不拉取latest、自动Registry规则或自动升级依赖。
- 只检查源码，不做运行时SQL验证；CWE-78、弱算法、权限和其他方法保持各自原状态。

## 4 预期和判定

以下是未来验收门槛，**不是本轮结果**：

1. 两个原正例都应报告与CWE-89相符的源码候选；两个原正常对照不应报告该类候选。按单元而非告警条数计分，重复告警不能凑两个命中。
2. 只能依靠源码结构、实际输入/传播/调用模型判定；禁止以测试ID、固定行号或expected标签作为规则检测条件。
3. 缺文件、解析错误、超时、取消、跳过或缺传播依据记未完成/不可评价，不能记正常、修复或阴性。
4. 原28单元回归不得新增误报或让原已报告问题消失；其他原漏项仍显示，不能改原标签或原成绩。改进仅按新规则、新运行、新评价保存。
5. 固定4单元是定向补漏集合，不能据其结果推算真实项目准确率、OWASP全量能力或可利用性。
6. 若CE无法可靠表达所需传播模型，就留下未支持与原漏项，不按文件名写专用命中、不修改预期求通过。

## 5 必须保存的证据

- 输入来源、提交、文件清单/字节/摘要、上游CSV原行/标签/摘要、纳入/排除边界。
- 新规则完整字节、包版本/规则ID、来源/许可、摘要、适用模型、验证原件；工具版本、OCI manifest/config与运行时身份。
- 原stdout/stderr/退出码、解析/跳过/错误、完整JSON；每个候选的文件、行列、生产原件位置、引擎实际提供的数据流路径，不能补造路径。
- TP/FP/FN/TN/不可评价逐单元明细；自建模型、上游标签、实际项目和工程检查分开计分。
- 原任务/结果/规则摘要与新任务/来源/计划/规则的关系；规则变化和覆盖缺口并列，不覆盖旧记录。
- 原资源身份、真实running/停止请求/退出/移除、helper回执；正常重启回读与“不自动重跑”的事实。

## 6 目前阻断项，不能跳过

**目标、引擎版本、现有输入、运行边界、预期和证据契约已经冻结；实现和执行尚未具备。**

1. 新包文件、许可清单与实际摘要未创建；JSON中摘要明确为null，不能用预留版本名代替制品身份。
2. 具名包装器及ConfigParser/映射传播模型参考还未完成字节级核对；现有子集没有完整helper/应用上下文，不能猜包装器是否改变数据。对上游helper的网页读取未取得可核原件，后续必须从同一固定提交取得并登记，不换目标来凑结果。
3. 显式新包选择、适配器准入和新旧校准隔离尚未实现；原默认包不替换，新规则没有自动登记。
4. 新规则模型负例、固定版语法兼容、平台接线未验收；镜像目前只核已有本地准备回执，未在本轮启动或探测Semgrep。
5. 本轮没有下一项检查的执行授权；不得因HTTP验收通过自动放开。

## 7 你现在准备什么、去哪里找

**暂时不用下载新项目、安装依赖、准备账号或启动应用。** 原4文件和标签已经在：

`C:\Users\hegua\Documents\ChatGPT\测试\calibration\security-baseline-v1\third-party\owasp-python-f1291485808b66e20ddb6b01b10dc71b3df8c8ba\`

保留该目录、原CSV、LICENSE及本轮冻结计划，不编辑源码或标签。已有Semgrep1.179.0准备回执留在项目 `tools\security-engines\semgrep\1.179.0\prepared.json`；这不代替未来执行前的实际镜像核对。

用于后续迁移的PyGoat也已在：

`C:\Users\hegua\Documents\SecuritySamples\stage2-20261029-124207-b1afa15f\PyGoat-v2.0.1\`

其固定提交为 `c11e8429349cc05ff38564d3bf7ef09fb2411874`，原ZIP在同批 `archives` 中；**它不在此次首轮4文件运行范围内**。如果原材料丢失，再从[Benchmark固定源码树](https://github.com/OWASP-Benchmark/BenchmarkPython/tree/f1291485808b66e20ddb6b01b10dc71b3df8c8ba)或[PyGoat固定源码树](https://github.com/adeyosemanputra/pygoat/tree/c11e8429349cc05ff38564d3bf7ef09fb2411874)获取并核摘要，只解压、不运行，不用其他版本代替。

如只想手动确认材料还在，在项目根PowerShell执行以下**文件读取**即可，不会启动检查：
```powershell
Set-Location -LiteralPath 'C:\Users\hegua\Documents\ChatGPT\测试'
Get-Content -LiteralPath '.\规划\冻结计划\D35_python_sql_flow_v1.json'
$materials = '.\calibration\security-baseline-v1\third-party\owasp-python-f1291485808b66e20ddb6b01b10dc71b3df8c8ba'
Get-Item -LiteralPath "$materials\testcode\BenchmarkTest00099.py", "$materials\testcode\BenchmarkTest00283.py", "$materials\testcode\BenchmarkTest00011.py", "$materials\testcode\BenchmarkTest00012.py"
Get-FileHash -LiteralPath "$materials\expectedresults-0.1.csv" -Algorithm SHA256
```
正常应看到四个文件，CSV摘要与本计划一致；缺文件或不一致时保留原文件并反馈，不自行修改摘要或换版本。

## 8 下一步分工

由我实现独立候选规则包、显式选择/适配和模型负例，取得并核对传播模型参考，冻结**实际规则字节摘要**后再交接；你决定是否明确批准具名运行。现在你只需保留现有材料，**不需要手动运行新检查**。若目标/范围/预期要改，另出计划v2，不覆盖本版。

补齐实现时另建制品绑定回执，引用本计划摘要和新规则摘要；不要回填或覆盖机器计划中保留的null与未实现事实。
