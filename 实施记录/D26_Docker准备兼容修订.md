# D26 Docker准备流程兼容修订

2026-10-29，Asia/Shanghai。侧边对话中用户提供两张错误/界面截图，随后明确要求“那你就修复吧不用经过我了这个问题”。本轮只修此故障，G-EXEC/G-EVIDENCE；不执行测试、构建、下载重试、Docker、平台启停或引擎，不修改全局Docker/凭据设置、镜像版本或旧结果。

## 原故障与依据

用户的PrepareEngine批次`runtime/d26/tool-preparation/88d4c77211c747c7a896b5900e90ae1e/`：本地时间22:06:37，pull管理命令退出1；stderr为启动`docker-credential-wincred.exe`时报告`Not enough quota is available to process this command`。管理原件记录退出确认、Job活动0、采集完整；不是Semgrep检查结果，也不能从此断言daemon已经可达。

源码把Docker CLI放入原OSV的单进程Job，`ActiveProcessLimit=1`；Docker又会在空配置时自动发现Windows凭据助手。这两个设计存在直接冲突，日志与之吻合。Docker界面打开/节能状态不能修复这项脚本兼容问题。本轮没有另跑复现实验，保留用户原失败。

官方依据：[Docker默认凭据行为](https://docs.docker.com/reference/cli/docker/login/#default-behavior)、[CLI配置加载源码](https://github.com/docker/cli/blob/master/cli/config/config.go)、[ContainsAuth分支](https://github.com/docker/cli/blob/master/cli/config/configfile/file.go)、[Windows Job进程上限](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_limit_information)。源码行为核对不代替本机CLI实测。

## 精确改动

- 候选版本**0.17.0rc2**。`WindowsJob`只增加闭合profile参数：原默认`scanner-single-process/v1`仍为1进程，OSV调用不变；Docker显式用`docker-management/v2`，最多4进程，仍768MiB、禁止breakaway、最后句柄关闭时结束Job。不是取消限制，也不改系统配额。
- 每次DockerCommands只在自己的`docker-config/config.json`写入明确的Docker Hub匿名记录，`auths`包含Hub地址但无用户名、密码或token，credsStore为空、credHelpers为空。**仅写auths={}仍会回落发现wincred，所以没有采用空配置目录。** 配置在命令前后按固定字节核对，既有冲突配置拒绝、不会覆盖或读取用户全局配置。
- Job上限分离是管理进程兼容措施，不是为自动访问系统凭据放行；公共固定镜像采用匿名查询，需登录或遇限流时保留错误，不自动登录、借用凭据或切换来源。
- 准备成功必须同时确认根进程/采集结束、整个Job活动进程为0、输出完整；有残留子进程或未知清理不能因为Docker退出0就发布成功。
- `DockerCommandError`保存退出码、具体stderr摘要、采集/Job事实及原件位置，CLI直接显示可读错误；对明显授权头/token/URL密码作摘录脱敏，完整原日志原样保留。本轮不把所有失败只压成一条汇总错误。
- 新准备回执记录凭据策略与管理profile；Semgrep镜像、8条规则、计划、任务schema及既有制品摘要不改变。前端只更新候选版本字样，无界面功能扩展。

变更前9份涉及源码/说明备份及原失败5文件摘要清单位于`runtime/d26/repairs/docker-preparation-before-533db13757ec4c50b8f5a05ce05748b9/manifest.json`；原失败目录、快照、计划、已存任务、镜像和全局Docker设置未编辑。

## 状态：代码修订，尚未执行验收

增加`verification/test_d26_docker_preparation.py`的8项可选工程检查，分别覆盖默认单进程、Docker有限profile、未知profile拒绝、匿名配置、不接纳修改配置、具体错误/原件引用、子进程残留不能通过、诊断摘录脱敏。**本轮未执行**，原12项Semgrep工程用例也未重跑。单元用例本身不调用Docker/Windows Job或引擎，不能代替实际pull与清理。

因此当前结论是“已修改具体冲突及错误反馈”，**不是准备已经成功，也不是下次绝不报错**。网络、daemon可达、镜像下载及实际运行仍以用户新回执为准。人工投入未知，不以机器/会话时间补记人日；未冻结新发布。

收尾只进行人工源码阅读和文件原件核对：原失败5份文件的SHA256与修改前备份清单一致；OSV仍调用未指定profile的默认单进程Job。没有执行任何工程用例、模块导入/语法检查、服务或引擎来补记通过。

## 你接下来怎么做

先不要删除原失败目录、改Windows配额、登录Docker或重装Docker Desktop。在项目根目录PowerShell，原PrepareEngine命令可直接重新执行，因为每次CLI都会新读代码并另建准备批次，不会自动重试旧批次：

```powershell
Set-Location -LiteralPath 'C:\Users\hegua\Documents\ChatGPT\测试'
$runner = 'C:\Users\hegua\Documents\ChatGPT\测试\tools\security_stage4.ps1'
& $runner -Action PrepareEngine
```

预期：有新批次路径，准备成功时`prepared:true`、`ready:true`；若失败，这次应直接列出具体错误与`diagnostic.management_directory`，原stderr仍可查。AI没有替你重试。截图中的Docker Desktop保持打开；若随后出现引擎连接/网络问题，那是新的具体失败，保留新输出处理，不把本修订当这些条件已通过。

**准备成功后、开始源码检查前，要让平台加载rc2。** 若当前服务为0.17.0rc1，逐条成功后再下一条：

```powershell
& 'C:\Users\hegua\Documents\ChatGPT\测试\env\d2\Scripts\python.exe' -X utf8 -B -m product_console stop --expected-version '0.17.0rc1'
& $runner -Action Build
& $runner -Action Start
```

页面Ctrl+F5后预期0.17.0rc2。已停止或版本不符时按实际生命周期回执处理，不强杀、不删owner；原脚本StopPrevious绑定的是0.16.0rc3，不能用于停止正在运行的0.17.0rc1。无需数据库迁移、重新导入项目或安装样本依赖。后续两项目检查继续按[D26原操作](D26_用户运行与验收.md)进行，本轮没有扩大测试授权。

若你选择自行运行新增8项纯工程检查，项目根目录另行执行：

```powershell
& 'C:\Users\hegua\Documents\ChatGPT\测试\env\d2\Scripts\python.exe' -X utf8 -B -m unittest verification.test_d26_docker_preparation -v
```

预期8项及OK仅来自所写用例定义，AI未实跑；原`-Action Check`仍只运行原12项Semgrep工程用例，不偷偷加新的执行范围。
