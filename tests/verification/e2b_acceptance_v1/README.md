# E2B配套工具 0.1.0-rc1

**D74作者制品：尚未导入、自检、构建、发现方法或运行。** 不以本说明提供运行许可；不因为存在run_once而自动执行。

**当前不能进入R1。** E0005因CR-E0005-01停止在16/25文件、BE001—018共18/48方法仅编写；预期/index/五个方法模块等尚缺。公共验证器对外部B2原件内部local引用的所属根解析存在源码级冲突，未运行复现。不能补默认值、只验现有子集、删除引用或改M适配器绕过。M的18文件完成不等于E2B整体完成。

本目录只负责批准材料、独立资源/命令计量、原字节与OS退出观察；E负责语义处理/公共工件。原公共包、E0004、D66和历史只读。不是生产扫描入口、不调用模型、不执行被分析应用。

## 准确阶段

- R1：显式导入/版本/类继承，E36纯方法，M8纯契约；最多两次已冻结身份探针，不调用native lowerer。Windows3.12.3、活动4、阶段512MiB、总180秒＋清理5秒，原生累计采样阈值4/12/4、总20。
- ENV：另批D66及准确环境100/80，不能借本工具自动运行或构建。
- R2：真实镜像/许可/SBOM/ABI及E/M实际摘要再次确认后，原公共96、旧E36、新E48及M8实际生命周期；串行11容器以内、1GiB/2CPU/PID64、Docker100计量槽、总1200秒。均非当前权限。

`run_once.py`不提供不带批准记录的试跑/自检模式。外层、监督器、阶段和worker-bootstrap都是显式内部模式，每次核原批准和输入身份，入口无默认phase；一次性claim阻止重放。预期故障只在固定BM009—016中独立实例运行。

## M/E非wire交接

M材料工厂读取**受M批准原件摘要约束**的bootstrap，不从worker的stdin授予信任；构造实际公共 `TrustedAdmissionContext` / ModelInputs / SourceEntry / BoundedReader及owned artifact sink。工作流Job/cancel/event仅使用D69 wire1.1.0-rc1。

E已在部分作者制品中提供 `security_engine.semantics.bridge_types.BridgeInputs` 和 `worker.run`；以双方实际源码及交接冻结文本接口，**不动态猜字段、不宽松dict fallback、缺字段不自造信任**。实际字段不一致时保留接口缺口，R1/R2不能通过修改运行输入临时兼容。

已按E正在编写的实际源码改为：`AdmissionMaterial`封装Job/manifest/计划/来源/模型/预算等公共类型；`BridgeInputs(material, source_entries, reader, context_provider, expected_implementation_sha256, producer, sink, event_sink, cancel_reader, now_utc, monotonic, stream_id)`，调用 `worker.run(inputs)`，返回 `WorkerOutcome`。Sink使用 `.create(reference, raw)`，event_sink接收原始公共事件bytes；不把OS退出或commit放进WorkerOutcome建立信任。当前只是文本接口对齐，最终还须与E实际摘要重核，未导入或证明兼容。

profile镜像入口仅M的worker-bootstrap模式，随后显式调用E；没有可信原件就拒绝。源材料只读挂载，输出绑定本批owned持久目录，scratch可tmpfs；不能假设tmpfs证据退出后还在。

## 运行批准材料（现在不存在可运行的一份）

将来由M在新runtime批次保存：精确用户确认原文、phase/R1或R2、D73预算原件SHA、E25/M18实际成员、解释器/实际镜像、实际case inventory、two probes原字节、ENV实际回执（R2必需）。当前profile/materials锁`runtime_ready=false`，镜像摘要null，不能直接当作runtime plan。

M私有run plan为 `e2b.acceptance.run/1`；approval为 `e2b.acceptance.approval/1`。二者是本地运行记录，不是另一个公共协议、签名认证或生产准入。`receipts.load_run`定义封闭字段和引用校验，实际运行前才由具名批准物化；不手写空批准来试跑。M18/E25的运行成员摘要采用按POSIX路径排序的紧凑规范JSON成员数组；E交回的16文件TAB行摘要另列，不能直接互换。R2还须绑定**同一实际E/M成员**已通过的R1原件，以及独立ENV原件；本轮两者都没有生成。

原公共96自带六个固定隔离导入探针，仅在R2-P允许；新E的BE002为两条独立文件入口向量，R1-E/R2-E各自另批一次，不借旧六探针放宽E额度。文件探针源码SHA与参数均从准确inventory核对；不能执行未知脚本或环境覆盖。

## 原件、限制与失败

每条指令先持久预留计量、记录原argv和owner，再执行；失败不退额度/自动重试。Popen保持类继承接口，未知脚本/环境覆盖被拒绝。Windows阶段Job在恢复线程前附加限制，Linux使用准确容器ID/owner标签观察，ACK/EOF不是退出。所有stderr/stdout保存原字节，超采样阈值不截断；阶段树内存不是整机峰值。

R2的每worker七槽实际映射为create→inspect-created→start→wait→inspect-exit→collect→remove；原计划的logs由固定M bootstrap原FD持久捕获，不另发logs调用，腾出的槽用于启动前核原容器ID/owner。11×7仍为77；四条预检、16条取消/硬停止预留和三条最终owner观察预留保持Docker≤100，不用于构建/拉取/重试。全部后续生命周期命令用create返回并一次绑定的原64位ID，不追随可变名称。

Linux实际资源取自M bootstrap在导入E前保存的/proc/meminfo和cgroup-v2原读数，先留原件再判硬限制及内存门。启动握手、两秒软取消、五秒硬停止和十秒退出观察都计入冻结case/batch与独立清理边界，不因为等待而加预算；不把Docker配置或CLI次数当真实PID计数。强制/异常退出可能没有最终峰值，保持unknown并与原ID退出/移除事实分列，不能补造回执。

正常、取消、无poll、EOF无退出、非零退出、遗留子进程、坏工件均独立实例。中性故障worker只验证监督，不冒充真实引擎效果。无法确认原资源退出/移除保持unknown，禁止候选暂存；数据库commit始终不在本工具能力中。

16个精确方法在case_inventory.json；当前仅已编写，**未发现/运行，不记通过**。E48及原96/36单列，不能合成一个安全覆盖数字。已有历史不迁移删除，结果另批只增不改。

## 下一出口

先另批冻结公共闭包解析的最小修订计划，保留D69旧41文件及E部分16文件；确定所属header根传播、原字节/当前grant/commit/跨根拒绝的正负例、独立新版本/白名单/预算。再为E给出准确的“现有16修改/其余9新增”增量授权，并更新受影响的M绑定/探针材料。不能重复下发“25全新增”，不能现在运行R1、ENV、R2或进入E3。用户无需另找项目、密钥或手动跑检查。
