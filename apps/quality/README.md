# 新平台最小代码基线

## 迁后目录导览（2026-11-04）

当前质量底座维护代码位于 `apps/quality/`，Python 包仍名为 `quality_platform`，包内 `src/`、`contracts/` 和模板的相对关系保持。项目入口见[统一文档索引](../../docs/README.md)、[开发指南](../../docs/开发指南/README.md)和[当前规划](../../docs/规划/规划.md)。

| 要查的内容 | 当前工作区位置 |
| --- | --- |
| 质量底座代码与本目录入口 | `apps/quality/`；`run.py`、`d2.py`、`d3.py` 位于本目录 |
| 工程检查的维护副本 | `tests/verification/` |
| 原冻结源码、基线及运行原件 | 项目根下 `releases/`、`runtime/`，位置和字节保留 |
| 历史选择与验收记录 | [实施记录](../../实施记录/) |

下方 D1、D2、D3、D4 的版本、命令和基线示例按各自历史范围保留；其中 `platform/...`、`verification/...` 是当时的目录写法，不是迁后可直接复制执行的命令。需要回读或操作历史版本时，应先定位该次原冻结发布及原配套基线，按其实施记录执行。不要仅把命令改成 `apps/quality/...` 后继续套用旧基线，也不要为适配当前维护目录覆盖旧基线。这次目录整理没有新增目标执行或质量验收。

## 原版本实现与运行说明

当前 `0.4.0rc5` 是按已确认 `../../实施记录/D4_实施选择.md` 、`../../实施记录/D4_已创建未启动_未知复核补充选择.md` 和 `../../实施记录/D4_管理复核Mount顺序差异补充选择.md` 实现的 D4 候选。最小增量为 pytest/JUnit、OpenAPI 3.0.3 响应检查及声明式顺序流程；仅用于本轮测试，不扫描公网。完整冻结以平台目录外的原基线为准，实际验收状态以外部运行记录为准；文件或组件存在不代表真实项目验收完成。两个项目必须使用同一冻结目录与原基线，分别运行三入口并保留一次新 Run 复测，不能以功能实现代替迁移出口。

RC5 另按已确认《未知与残留核清》§9：增加只读 stopped_removed 追加核清，保留原 RC4 unknown 与 intake；exec 完成后自然退出。普通 CLI10、daemon宽限15、stop RPC25、监听探针15及最终cleanup总限180秒分别冻结，失败诊断只增不改。统一管理 handler/init/journal 仍依 B-012 后续实施，不能用本次核清声称已交付。

D4 服务入口为 `python -B -m quality_platform.d4_control --settings <控制私有配置>` 与独立进程 `python -B -m quality_platform.d4_supervisor --settings <监督私有配置>`。只有本机 mTLS，运行/派发/取消/提交/报告由现有授权主体调用；Supervisor 无控制库或 Grant 私钥，不可信 Worker/SUT 无这些材料或 Docker socket。原始 JUnit/OAS/流程解析在非 root 受限执行域，原字节摘要与收尾事实相互绑定。`acknowledged/pending` 是派发状态，不能充当终态或证据提交。

RC3 的一次性管理模式另按上述具名补充：只处理保护 profile 中唯一原操作，分别验证原执行和新管理的完整发布基线，真实核对已创建但从未启动的原对象；原 unknown/回执/输入保留，新签名证明和管理报告独立追加，最终核心事务成功后才解除责任。没有通用重试或任意容器管理入口；正常执行的八标签与 PID 门禁保持，准备镜像的执行保留标签在 create 前拒绝。原 RC1/RC2 归档及其真实失败原件保留。

D4 的 `startup.yaml`、`business_rules.yaml`、`identity_data.yaml` 与已准备环境都在平台外；正式入口不安装依赖。准备及自测工具位于外部 `verification/`，默认说明模式，`--execute` 才有副作用；不能将未准备环境或未批准源码构建当作可执行目标。三类真实结果分别采用相应证据形状，二阶段提交后才有 Observation 与可移植证据包。报告 v3 保留原 v1/v2，显示四种观察值、各自分母、非空缺口、复测及上游/本地依赖来源拆分；只记录观察，不签发质量/安全结论。

上一版 `0.3.0rc4` 仅修订报告投影：新增模板 v2，澄清“检查已启动”和“HTTP 已发出”的区别。其完整目录与原基线在 `../../releases/` 和 `../../runtime/reports/` 保留。D3 的 109 项真实矩阵及 15 项停止核清仍归 `0.3.0rc3` 与其原执行版本；D4 不承接这些执行验收。后续执行须先匹配对应发布/基线，不能以当前工作目录冒充旧冻结版。

下述 D3 实现说明对应按 `../../实施记录/D3_实施选择.md` 确认的范围；其真实执行验收归 RC3 归档。`d3.py` 提供固定五场景的准入、投递、取消、证据提交及报告入口；`d3_control` 依据服务 UTC 与不可变服务事件裁决期限/取消顺序，独立 `d3_supervisor` 提供真实进程、HTTP 和停止事实。期限仍为独立标记，取消 ACK 不等于停止，未知活动保留占用与预算责任。实际完成状态以 D3 验收记录为准，候选代码存在不代表已执行验收。

D3 使用独立本地测试身份和 Scope、同一项目实验数据库的追加迁移；D2 旧 Scope、运行、证据和归档保持原件。原 D1/D2 与报告 rc4 的源码及各自冻结基线在 `../../releases/` 留存；D3 不以旧基线核对新增发布目录。目标和声明式三 YAML 位于发布目录外。控制/监督仅监听 loopback 18543/18544，受控目标 18761，不可达对照入口 18762；没有新增安全靶场、重试或专业判定。

原操作停止核清另按已确认的 `../../实施记录/D3_未知恢复补充选择.md`：operator 调用 `d3.py reconcile --run-id <原Run>`，控制层转交独立 Supervisor，对原 unknown 的 PID/create_time 和监听作新的真实复核。新签名事实单独追加，绑定原回执摘要及已锁存取消；原 unknown 文件与事件保留，不重启目标、不重试业务。复核不完整仍保留未知责任；证据提交后才结算和释放。历史执行版本与新复核生产者版本分别记录。开发流程遵循项目根目录 `../../DEVELOPMENT.md`。

新报告使用包内 `templates/customer_observation_v2.md` 的模板 v2 骨架，原模板 v1 文件独立保留，模板采用 `{{}}` 占位并随发布冻结。正面展示实际目标与快照、执行跨度、期望 / 实际观察、非空缺口及复测栏；只记录观察，不做质量 / 安全判定。正文摘要与证据文件摘要分别命名。四种观察值固定为“观察一致 / 观察不一致 / 错误 / 未执行”，摘要显示本报告执行数与当前已实现 HTTP 检查能力数。页脚区分历史执行平台、当前报告生成器、模板版本/摘要及实际生成时间，缺少历史来源时明确未提供。

Markdown 链接相对导出包根目录，布局为 `report.md` 加 `evidence/<run_id>/manifest.json` 及任务四文件。模板 v1 冻结后不原地改字节；报告骨架变化另建版本。报告投影或验收口径变化须遵循 `../../实施记录/修订记录约定.md`。

本轮已有运行的客户包由外部 `verification/export_report_v3.py --execute` 只读导出；数据库需先启动。它读取经 Scope 授权的 committed 记录，核验旧验收记录与原执行版本来源，复制并核对原证据，生成三个独立目录及 ZIP；交付以 ZIP 为准，目录用于本地预览，`--check` 可离线核对两者一致。不要把新报告写入 committed 证据目录，或只保存 Markdown 而丢掉包内证据。历史 v1/v2 报告、证据与基线保留；本报告修订不新增目标执行。D3 接入另按确认后的实施选择执行。

下列 D2/D1 使用说明按各自归档版本保留。原 D1 v0.1.0 的 12 个文件完整保存在 `../../releases/platform-0.1.0/`，与原冻结摘要匹配；下列 D1 命令说明属于原版本。D2、报告及 D3 增量分别冻结新版本，不把新目录称为原 v0.1.0 未变。

D2 使用独立 Python 环境、真实 PostgreSQL、mTLS 网关、独立 Supervisor 及本地 ObjectStorePort；只执行现有 loopback `/health` 的一次正式检查，readiness 探测另列并计量。启动/探测/检查均需 Grant、Lease、世代与五层配额核验；重复回执不授权第二次发送。

在已准备环境中通过 `env/d2/Scripts/python.exe -B platform/d2.py` 调用 `run`、`dispatch`、`commit`、`report`；分别传入 `--settings runtime/d2/client-secrets/settings.json`。`run` 另传 `--idempotency-key`，其余传 `--run-id`。控制与监督服务命令为 `control` / `supervisor` 加各自 settings；它们只有 loopback mTLS 入口。迁移及初始化使用单独管理员，运行角色无 DDL；Supervisor 无数据库或 Grant 私钥配置。

使用外部 `verification/setup_d2_environment.py`、`prepare_d2_profile.py` 准备受控环境；原始记录、密钥、YAML、证据、报告均在发布目录之外。不要删除、改写已有证据或复用旧基线。D2 验收状态与全部逐项证据见 `../../实施记录/D2_验收记录.md`（实际检查完成后生成）。这里不声称 D3、第二目标、Linux 隔离、独立 S3、正式 AV 或质量/安全判定已经交付。

## D1 v0.1.0 留存说明

原依据为框架 v1.3 与规划 v0.2 第3.0节，登记来源及摘要见 [sources.json](sources.json)。迁后维护入口为[框架设计](../../框架设计/项目框架设计.md)与[当前规划](../../docs/规划/规划.md)，当前文档不能替代原版本来源。

从空目录建立，不解压或复制旧开工包。当前仅推进D1：受控Python HTTP API的启动配方、正确实例健康检查、进程与监听端口归属、初始化与停止。D2/D3的业务事务、Observation提交和取消状态不在本次实现范围。

发布目录固定为本目录；被测目标、三个项目YAML、Python环境、日志及校验结果分别放在目录之外。首次运行前使用规划提供的`check_project_portability.py`冻结完整文件集合和SHA256；后续修改代码需新版本与重新验证。

用户已确认新建最小Python标准库HTTP目标及`d1-local-windows-v1`，见`../../实施记录/D1_实施选择.md`。本地操作员使用准备好的Python3.12.3、PyYAML6.0.3、psutil5.9.8；启动前核对锁定版本，不安装目标依赖。

## 冻结与运行（历史命令）

在本工作区根目录执行。先创建目录，再使用规划自带工具冻结完整发布文件集合；已有基线不能覆盖：

```powershell
New-Item -ItemType Directory -Force runtime/d1/baselines
python 规划/tools/check_project_portability.py freeze --platform-root platform --baseline runtime/d1/baselines/platform-0.1.0.json --forbid-marker d1_http
python 规划/tools/check_project_portability.py check --platform-root platform --baseline runtime/d1/baselines/platform-0.1.0.json --project-config project-configs/d1_http --forbid-marker d1_http
```

一条命令启动，输出本次实例标识、进程身份、OS监听信息和健康观察。保留命令输出中的`instance_id`用于后续查询与停止：

```powershell
python platform/run.py start --config project-configs/d1_http/startup.yaml --runtime-root runtime/d1 --baseline runtime/d1/baselines/platform-0.1.0.json
python platform/run.py status --instance <instance_id> --runtime-root runtime/d1 --baseline runtime/d1/baselines/platform-0.1.0.json
python platform/run.py stop --instance <instance_id> --runtime-root runtime/d1 --baseline runtime/d1/baselines/platform-0.1.0.json
```

尖括号替换为真实实例UUID。初始端口为18761；被占用时拒绝启动，不接管或终止原进程。平台和目标源码目录中的Python缓存写入均关闭，日志和进程记录放在运行目录。

## 配方与信任边界

仅接受`startup/v1`：当前Python解释器、`-B`加单个已核对SHA256的Python脚本、外置工作目录、空环境引用、127.0.0.1及声明端口、固定`GET /health`、进程内初始化、按本次所有权终止的停止策略。YAML拒绝未知/重复字段、别名、自定义tag、过深输入与非有限值；项目配置目录必须恰含三个声明式YAML。

健康返回的实例标识、目标引用、PID与初始化状态需同时匹配；OS进程创建时间、解释器、命令、工作目录及监听PID也必须匹配。自报PID或别人的200响应都不构成成功。停止只核验并终止本次进程，使用PID复用保护；超时/身份不明时记录未确认，不按端口杀进程。

这是受信本机操作员运行已审查示例的D1工具，不对不可信配置/代码授执行权，也不声称Windows宿主已具隔离能力。命令和脚本摘要是可复核配方，不是身份或授权凭证；D2业务启动前仍须实现真实Scope、Grant、Supervisor与数据库原子target占用。

## 结果范围

外部`verification/`保存配方边界检查和D1真实进程检查入口。实际报告位于`runtime/d1/`，需与进程状态、日志及冻结基线一起查看。当前仅一个受控目标，不能据此声称已验证第二项目适配或Linux执行。

技术接口依据Python3.12的subprocess与http.server、PyYAML的安全加载、psutil的进程身份与TCP观察接口。没有新增平台数据库或前端。
