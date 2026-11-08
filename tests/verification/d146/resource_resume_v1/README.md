# D146 资源管理接续工具

版本：`d146-resource-resume/0.1.0-rc1`。只修启动管理与原生任务资源责任的归属；产品仍为 `0.36.0rc4`，引擎仍为 E19，规则、预期、10阶段及分析scope保持原字节。

## 处理边界

- 准确SHA私有加载冻结R3；只扩展绑定路径、schema、自引用保护三处常量。
- 原300项源码/2282项输入及原LAUNCHER_CHANGED门保留，旧R3绑定作为叶原件；不得改旧失败结果。
- 原任务、helper与health核验先执行。仅最终集合加入管理员责任适配器核验的准确5项启动管理意图；任何未知意图仍阻断。
- 启动5次仍计预算；已消耗47次不归零。旧carry的100.702秒及R3本次6.172秒继续由原同HOME墙钟账累计。
- 启动命令缺完整逐命令wall，因此按5条准确意图首末时间差加最后info的30秒期限向上取整，另收费233秒（保守预算占用，不是实测耗时）；每个协调器只计一次，14400秒上限不变。
- 不构建/拉镜像，不启动平台或目标，不调用产品AI；4GiB/5000ms及磁盘门不变。

## 冻结及运行

由M准备并核实管理责任闭合材料后，在项目根目录执行冻结器；冻结器不运行引擎、Docker或服务：

```powershell
& .\env\d2\Scripts\python.exe -I -B -X utf8 .\tests\verification\d146\resource_resume_v1\freeze.py
```

冻结器只读取显式闭合引用，备份并更新根目录现有 `Run-Semantic-Acceptance.cmd`，不新建启动入口。调用者须在函数返回后另存stdout，不能预先把活动日志纳入绑定。

实际运行仍由用户从资源管理器手动启动同一个CMD，正常关闭不用的Codex窗口后按键继续；本工具不会替用户关闭任何程序。失败原件保留，不盲目重试。新绑定路径是 `runtime/d146/r3/resource-continuation/actual-binding.json`，旧 `runtime/d146/r3/actual-binding.json` 不修改。
