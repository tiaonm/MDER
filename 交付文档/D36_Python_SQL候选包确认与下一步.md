# Python SQL候选包：先审查摘要，再确认运行

本轮只交付源码 **0.24.0rc1**，没有构建、重启平台或执行检查。浏览器现有静态资源仍是原构建，不能据它判断新入口缺失。**规则效果、固定引擎兼容性、取消及重启均尚未验收。**

## 1 已经写好的内容

| 内容 | 实现及边界 |
| --- | --- |
| `PY.SQL.REQUEST-TO-EXEC-002` | Flask请求读取、显式字符串传播、具名SQLite连接/游标、只观察SQL文本参数。绑定参数不作为SQL文本。 |
| `PY.SQL.MODELED-FLOW-003` | 另建固定request_wrapper，以及ConfigParser/字典同键单写传播模型。只描述规则意图，尚无实际命中证明。 |
| 原包保留 | `security-baseline/0.1.0`原文件和默认入口不变。新包携带字节相同的旧规则副本，仅28单元累计回归加载；不把两包重复告警算多个单元。 |
| 显式选择 | 新页面初始“未选择”；形成适用计划不会建任务。必须另勾选并提交v4。旧v3不自动升级，新资料不能误走旧包。 |
| 任务/证据 | 新请求v2绑定原导入计划、新选择摘要、制品摘要、资料摘要；原JSON、实际规则副本、绑定/选择原件、日志和退出回执分别保存。停止仍是请求，不直接当退出。 |
| 历史回读 | 历史v1沿旧读取器，新v2沿独立校验；不据当前安装包重新解释旧记录。新候选流路径只指向引擎原JSON；未提供则保留缺口，不合成路径。 |

包目录：`C:\Users\hegua\Documents\ChatGPT\测试\rules\python-sql-flow\0.1.0-rc1`。

新包manifest SHA256（整包文件目录及规则元数据的入口）：
`158e2e70b4f58ef74fc41f0ce7dfad81b05676786b8cd5ecc458b9a3972a3ea6`

新两规则 `rules.json` SHA256：
`df14e1a8b65438f37f9321126b02cdbf593b5cb4a83d6e86748df4ccc8368623`

原规则副本 `baseline.json` SHA256：
`da4b3497901ec4e90f8495b1b974a45d74dcc4e3b7f2d9eebe30f2d1d6e03578`

新制品绑定：`C:\Users\hegua\Documents\ChatGPT\测试\规划\冻结计划\D36_sql_artifact_binding_v1.json`，SHA256：
`025e75fcaec50e19f85cbafc47809f68d2a64b2ca5db94bf93b06174be558cfb`

绑定中 `execution_authorized=false`、`execution_enabled=false`，表示这份文件不是运行批准；版本名和字节一致也不等于规则有效。旧D35机器计划中的null、未实现事实保持原样。

## 2 预期和模型资料

| 独立资料ID | 单元/文件 | 新运行的预期，不是实测成绩 |
| --- | --- | --- |
| `python-sql-models-v1` | 16/16 | 自建4正例及12正常对照：绑定参数、常量、覆盖赋值、安全wrapper返回值、同键/不同键、不同section、非数据库execute、非匹配wrapper、容器读取后绑定。不能与上游成绩混算。 |
| `python-sql-four-v1` | 4/4 | 原00099、00283应有相关候选；原00011、00012不应有。原CSV行/标签与四源码字节不改。 |
| `python-sql-regression-v1` | 28/16 | 原已报告单元不消失、不新增误报；新SQL候选按原单元匹配。原16自建与12上游单元仍分层，旧成绩不重写。 |

新登记文件在 `C:\Users\hegua\Documents\ChatGPT\测试\calibration\security-baseline-v1\d36-sql-*.json`；模型只作为静态资料，**不要运行/导入模型Python文件**。

原四文件及CSV仍在：
`C:\Users\hegua\Documents\ChatGPT\测试\calibration\security-baseline-v1\third-party\owasp-python-f1291485808b66e20ddb6b01b10dc71b3df8c8ba`。

固定helper已从[相同OWASP提交](https://github.com/OWASP-Benchmark/BenchmarkPython/tree/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/helpers)获取原字节/许可证，另外保留[CPython 3.12.10 ConfigParser参考](https://github.com/python/cpython/blob/v3.12.10/Lib/configparser.py)及许可证。来源/摘要见包内model-contract.json及制品绑定。参考不进入扫描输入；db_sqlite参考模块有顶层建库操作，绝不导入。Semgrep设计参考[官方数据流文档](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/advanced)，当前文档不是1.179.0兼容性实测。

## 3 你现在要准备什么

**不用再下载项目、准备账号、安装项目依赖或启动应用，也不用自己运行本轮测试。** 保留上述资料、原准备回执及Docker本地固定Semgrep镜像即可：

- Semgrep CE1.179.0、Linux amd64。
- 镜像：`semgrep/semgrep@sha256:cab19964e6c93019934252a9cd591d9b27df1e5b5d1734b26f4069ae51c295f8`。
- 原准备回执：`C:\Users\hegua\Documents\ChatGPT\测试\tools\security-engines\semgrep\1.179.0\prepared.json`。回执不代表当前镜像已实际核对。
- Docker CLI原位置：`D:\Docker\Desktop\resources\bin\docker.exe`。未来运行前须核对本地镜像，不自动拉取或更新。
- PyGoat/NodeGoat不进入这次首轮范围；不需要启动Juice Shop、数据库、HTTP代理或任何目标应用。

只想自行查看制品字节时，在PowerShell执行以下文件读取命令即可；它们不启动平台或检查：
```powershell
Set-Location -LiteralPath 'C:\Users\hegua\Documents\ChatGPT\测试'
Get-FileHash -LiteralPath '.\rules\python-sql-flow\0.1.0-rc1\manifest.json' -Algorithm SHA256
Get-FileHash -LiteralPath '.\rules\python-sql-flow\0.1.0-rc1\rules.json' -Algorithm SHA256
Get-FileHash -LiteralPath '.\规划\冻结计划\D36_sql_artifact_binding_v1.json' -Algorithm SHA256
```
正常应与第1节三项摘要一致；不一致时保留文件并反馈，不改常量、标签或冻结摘要求通过。

## 4 确认后怎么走

下一步建议你回复：**“确认按D36冻结摘要，先做新包语法、接线与16模型验收；通过后再交我确认四单元运行，不启动应用。”** 这是下一轮具名授权，**本轮没有执行**。

顺序和失败出口：
1. 先核本轮源码基线和实际制品摘要、旧结果保护；具名授权后才构建前端、核固定引擎、本地平台版本切换及运行7个工程用例。模型资料不作为Python程序导入。没有引擎回执不记兼容通过。
2. 引擎先在16模型范围验证规则语法与模型意图。失败/解析事项/超时/缺实际流路径保留原件，不换规则版本、标签、目标或模拟数据凑成绩。需要修订规则时另版重冻摘要，再确认。
3. 模型核对后，再由你确认原四单元；达标目标2正例命中、2正常不报，按单元而非告警条数计分。
4. 随后明确批准原28单元累计回归、1次运行中取消、必要重启回读。正常、取消各有任务；取消须观察running后请求，再核原容器退出/移除；重启只回读，不自动重跑。没有实际观察不写通过。

将来如你选择自己操作，**以下也必须放在确认之后，不要现在执行**：
```powershell
# 在项目根目录。仅构建本地前端，不启动目标。
& 'C:\Program Files\nodejs\node.exe' '.\frontend\build.mjs'
# 工程用例，不执行Semgrep或目标应用；本轮尚未运行。
& '.\env\d2\Scripts\python.exe' -X utf8 -B -m unittest verification.test_d36_python_sql -v
# 若原平台仍为0.23.0rc1，先按原实例版本显式停止；失败保留回执，不强杀不明进程。
& '.\env\d2\Scripts\python.exe' -X utf8 -B -m product_console stop --expected-version 0.23.0rc1
& '.\env\d2\Scripts\python.exe' -X utf8 -B -m product_console start
```
正常应启动源码0.24.0rc1平台，而不是显示旧版。版本、环境或旧责任不符时先停在该错误，不运行prepare迁移、不清空runtime；由我核对具体回执再处理。

确认并切换后，在平台安全页面“准确性与覆盖评价”登记 `python-sql-models-v1` 的固定对照材料（不运行），点击“查看校准来源与执行入口”。在“独立Python SQL规则包”选择0.1.0-rc1，点击“形成新包适用计划（不运行）”。应看到16源码、新包/选择/制品摘要以及未验收提示，任务数不增加。勾选并点“明确提交本次新包检查”才建任务；不要点旧默认包入口。正常任务最终应有原JSON/日志/规则副本/选择与绑定/退出回执；是否达标由新评价记录判断，不能凭completed判断模型全过。

## 5 仍然缺什么

- 固定Semgrep语法、多语句传播与f-string模式实际兼容性；16模型、四单元、28回归均未运行。
- CE无通用跨函数/跨文件及别名分析保证；采用赋值限定和显式单键模型，不宣称CE具备Pro索引敏感能力。重复写入/动态键/未列字符串操作仍为缺口。
- UI构建、v4实际准入/证据/取消/重启尚待下一轮验收；本轮没有新的停止清理或重启成绩。
- 原5漏项与原16.7%子集召回继续保留；真实项目准确率仍未知。定向四文件或自建模型通过，也不能推出通用安全能力。
