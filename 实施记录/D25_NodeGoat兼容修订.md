# D25：NodeGoat 锁文件兼容与错误展示修订

2026-10-29（Asia/Shanghai）。候选源码 **0.16.0rc2**。这是用户要求的局部修复，不进入阶段4；AI只阅读、修改源码及说明，未执行测试、语法检查、构建、引擎、数据库或服务操作。实际修复效果仍由用户运行确认。

## 1 故障事实与目标

- G-EXEC / G-EVIDENCE / G-SECURITY：让固定版本NodeGoat的既有依赖输入可以经过明确的兼容适配提交给OSV，并展示真实失败原因，而不是被二次JSON解析错误遮住。
- 用户提供截图对应任务：`st-f960871cc7d25fc4a960233b5eac083d`。
- 只读核到该任务原件：退出码127，`stdout.json`为0字节；`stderr.log`报告`dependencies.npm.dependencies.dezalgo.resolved`是布尔值，不能解码到Go字符串。
- 原锁文件`lockfileVersion:1`，该组件`version:1.0.3`、`resolved:false`。原件SHA256：`b6df7d869c22ff138db3f4c428283beee5d69c7ef971f4fb1074bf0d27fc8225`。
- 该任务原清理回执记录退出已确认、Job活动进程为0、证据保留。这是该回执的历史事实，不是本轮重新启动或验证服务的结果。
- 原失败任务、快照、导入源文件与原计划均未修改；旧错误不会在历史任务中被补写成新结论。

## 2 修复方式及边界

1. **窄兼容而非改项目**：仅在依赖对象的`resolved`字段严格等于布尔值`false`时，从新任务的引擎副本中省略该元数据。视为下载位置未知，不填公共仓库URL、不改组件名/版本、integrity、开发属性或依赖关系。不修改`requires`或包表中的版本字符串。
2. v1/v2嵌套依赖对象及v2/v3包表分别遍历；不对整个JSON做字符串替换。其他错误类型（如`resolved:true`或数字）不静默修补；重复键、超出结构/变更预算等仍拒绝。
3. 原始输入仍在新任务`work/<原相对路径>`保存。**普通输入直接使用这份文件，不再复制**；只有确实发生兼容变更的锁文件，才另存`engine-inputs/<原相对路径>`。不复制整个项目，不在本轮新增备份/临时文件清理机制。
4. 每个新任务增加一份`input-compatibility.json`，记录原件/实际引擎输入的路径、大小、摘要、兼容策略及逐项JSON Pointer。启动前和退出后核摘要，实际参数绑定引擎输入，结果来源仍绑定原件摘要；原始OSV JSON不改写。
5. 准备面板在用户开始前说明兼容处理及来源缺口。兼容后仍标部分覆盖，不把下载位置缺失推作公共组件来源，也不声称完整依赖提取或实际安装已获证明。
6. 先检查引擎退出码，再处理JSON。退出码127等执行失败优先显示有限长度的实际日志原因；0/1但输出为空或不是JSON也明确报失败。退出码1且有有效公告结果的原行为保留。完整`stderr.log`仍按原字节保存。
7. 适配器登记为`osv-adapter/v2`，新内部规格`osv-specification/v2`；注册表使用同一描述符，避免登记与实现版本分离。旧任务不会自动升级或重跑。

兼容选择依据为实际原件及固定上游源码，不声称`resolved:false`是npm规范保证的形式：[npm旧锁文件格式](https://docs.npmjs.com/cli/v6/configuring-npm/package-lock-json/)、[OSV 2.7.0固定依赖](https://github.com/google/osv-scanner/blob/v2.7.0/go.mod)、[对应SCALIBR提取逻辑](https://github.com/google/osv-scalibr/blob/5be78a00e3c2/extractor/filesystem/language/javascript/packagelockjson/packagelockjson.go)。该提取逻辑还会根据下载位置分类来源，因此省略元数据的来源缺口必须保留。

## 3 文件与保留策略

修改范围：
- `product_console/security/adapters/osv.py`：兼容、准入说明及错误优先级。
- `product_console/security/tasks.py`：原件/副本绑定、兼容清单、摘要核对及新错误保存。
- `product_console/security/catalog.py`：同源描述符登记。
- `product_console/__init__.py`、`frontend/src/security/SecurityWorkbench.jsx`：候选版本rc2。
- `frontend/src/security/OSVTasks.jsx`：兼容清单下载名称。
- `verification/test_d25_osv.py`：追加修复相关工程用例，**未执行**。
- 本说明及D25交接中的修订提示。未改全局规划和旧验收成绩。

修改前代码只备份一批，未备份整个项目：
`C:/Users/hegua/Documents/ChatGPT/测试/runtime/d25/repairs/nodegoat-rc2-before-7c8f89010d4d4ea5983424af1a9cd599/`。
`manifest.json`列最初7份文件，`catalog-before.json`列随后补入的注册表原件；均含修改前摘要。回滚前须先停止平台并确认没有后续编辑，不自动覆盖主线的新工作。

任务证据长期保留仍会增长；本轮只消除不必要的输入重复，不自动删除旧任务。归档与按规则清理属于后续独立工作，不能以清理为名改写已保存失败。

## 4 用户在哪里执行、执行什么

打开普通PowerShell，后面的命令都在同一个窗口逐条执行；任何一步报错就停在该步反馈，不继续后面的动作。

```powershell
Set-Location -LiteralPath 'C:\Users\hegua\Documents\ChatGPT\测试'
$python = 'C:\Users\hegua\Documents\ChatGPT\测试\env\d2\Scripts\python.exe'
$runner = 'C:\Users\hegua\Documents\ChatGPT\测试\tools\security_stage3.ps1'
```

### 4.1 正常停止目前的rc1

```powershell
& $python -X utf8 -B -m product_console stop --expected-version '0.16.0rc1'
```

预期`ok:true`，HTTP已停止；该命令明确核原rc1身份，不伪造版本或退出。若实际已运行rc2，则应使用`& $runner -Action Stop`，两种停止命令不连续盲试。遇到版本不符、仍有任务活动或清理责任待核时，保留错误反馈，不删除记录或强行结束进程。

### 4.2 构建页面并启动新候选

```powershell
& $runner -Action Build
```

预期`Built same-origin materials and security workbenches.`且没有报错；然后才执行：

```powershell
& $runner -Action Start
```

预期`ok:true`、HTTP运行。打开[本地安全页面](http://127.0.0.1:18769/security)，按Ctrl+F5，页面候选版本应为`0.16.0rc2`。本修复不改变数据库结构或固定OSV制品，**不必重新Prepare/InstallTool，不必重新导入，也不运行npm install或重新生成锁文件**。

### 4.3 由用户重新执行NodeGoat

1. 选原NodeGoat快照，点击“刷新执行条件”。依赖原件摘要仍应是第1节的值；条件说明应出现`resolved:false`兼容及来源缺口。
2. 旧失败任务仍显示失败，原日志和空输出保持不变。
3. 确认没有其他活动/待核任务后，重新勾选在线确认，点击“开始依赖检查”。这是一次**新任务**，不恢复或覆盖旧任务。如页面显示“继续同一次请求”，先按页面按钮结束本页请求标识，保留服务器原件，再明确发起新请求。
4. 正常完成的预期：新`st-`任务，组件与公告JSON可下载；有兼容缺口时解析状态为`selected_inputs_partial`，退出已确认且资源已释放。公告数量不预写，零匹配不能证明项目安全。仍失败时应显示引擎实际原因，而不是用空输出的JSON异常掩盖它。
5. 下载“输入兼容与原件映射”、原始OSV JSON、原始运行日志、组件与公告记录及退出与清理回执；反馈新任务ID及结果。原件映射中`source.sha256`仍为原始摘要，`engine_input.sha256`允许不同；变化列表只应包含对应`resolved:false`元数据。
6. NodeGoat新任务收尾后，再由用户对原PyGoat快照做一次回归；其普通输入不应生成额外兼容副本。两份结果分开保存，旧结果保留。

可选工程检查也只由用户执行：

```powershell
& $runner -Action Check
```

这些工程用例不启动OSV、不访问网络或数据库，也不是实际引擎有效性的证明。本轮没有执行它们。

## 5 验收与下一步

| 项目 | 本轮事实 |
| --- | --- |
| 根因 | 已只读核到任务日志及具体布尔字段 |
| 修订 | 候选代码与操作说明已写，人工源码阅读 |
| 工程检查/语法检查/构建 | 未执行 |
| 固定引擎实际兼容、组件/公告结果 | 待用户新任务原件 |
| 新任务停止、清理、重启回读 | 待用户实测，不沿用旧回执补通过 |
| 下一步 | 先收NodeGoat修复反馈和PyGoat回归；阶段3仍未验收完，不自动进入阶段4 |
