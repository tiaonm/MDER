# E1验收工具 0.1.0-rc1（D60作者交付）

**已编写，未导入/语法自检/运行。** 当前没有新worker、实际wheel校验、H8/公共100/E1 80成绩或清理通过。用户本轮只批准12文件作者工作，不批准执行此入口，包括帮助、dry-run或工具自检。

目标为G-EXEC/G-EVIDENCE/G-PLAN/G-ADAPT：给已冻结E1建立可追溯的工程运行/证据/退出入口，不替代平台安全分析、模型/规则或E2语义算法。不修改E1/B1/旧资料，不开启平台/目标应用。

## 1. 文件职责

| 文件 | 实现 | 不代表什么 |
|---|---|---|
| manage.ps1 | 根目录/显式参数门，调用已存在host Python，观察其退出码 | 不安装、开服务、改全局环境 |
| collect_once.py | 标准库host编排、真实取件/静态成员核对、最小上下文、Docker生命周期、worker ABI/具名方法收集 | 没有默认执行或provider入口 |
| receipts.py | 字节身份、严格JSONL/具名清单、失败锁存、一次marker、归属/退出门 | 非第二套B1或真实授权签发器 |
| test_supervision.py | D59的8个具名纯监督契约方法 | 未运行；非188个引擎方法或真实取消专项 |
| execution_profiles/e1_engineering_v1 | Dockerfile、两依赖hash lock、预算profile、告知范围 | 配置存在不等于镜像/隔离已验 |

四个Python文件、一个PowerShell文件、README、四个环境文件，共10核心文件；D60实际记录及交接另2文件。没有支持脚本、额外fixture/初始化文件、依赖安装或根版本修改。旧DEVELOPMENT/路线不在本轮白名单，保持原字节，由D60交接补充作者状态。

## 2. 真正运行前的门

先由用户确认D60实际核心绑定，再明确允许哪些阶段和准确次数。只有作者确认不能执行S2；新worker产生后，再确认其实际绑定才能执行100/80。

host入口仅三种Phase：

| Phase | 将来显式执行内容 | 上界/后续 |
|---|---|---|
| Materialize | H8一次→资源/版本→两准确wheel/至多一次父镜像取件→单次构建归档→ABI容器一次 | Docker≤24；不顺带100/80 |
| Public100 | 同一实际worker上的原公共100一次 | Docker≤12；不自动接E1 |
| Engine80 | 实际Public100通过回执＋同一worker上的原80一次 | Docker≤12；不运行E2或旧回归 |

manage.ps1保留D59计划接口并增加三个必要的执行绑定参数：AuthorBindingSha256、ApprovalFile、ApprovalSha256。缺失即停，不生成默认批准。Plan固定为D59环境计划；非Materialize必须有实际MaterializedBinding；Engine80必须有真实PublicReceipt。每个RunId只能首次创建，失败也不删除marker重用。

启动位置为 C:/Users/hegua/Documents/ChatGPT/测试/ 的Windows PowerShell。入口完整路径：

C:/Users/hegua/Documents/ChatGPT/测试/verification/e1_acceptance_v1/manage.ps1

本轮不给可误运行的未绑定命令。下一轮具名批准后，M按真实审批记录的文件SHA组装准确命令，不要求用户自己猜值、写假approved字段或手动重跑。

## 3. 审批输入是外部信任边界，不是工具自批

ApprovalFile只能位于 runtime/e1_acceptance_v1/approvals/，须由M/操作员在真实用户具名批准后登记，工具不创建它。命令行ApprovalSha256必须与其原字节相符；D60作者绑定为JSON规范字节SHA，见实际记录/交接。字段闭包如下：

| 字段 | 要求 |
|---|---|
| schema | e1-tool-execution-approval/1 |
| source_kind | operator_recorded_explicit_user_message |
| user_message_sha256 | 真实用户批准消息的记录SHA，不用模型输出代替 |
| author_binding_sha256 | 本轮实际10核心绑定 |
| d59_sha256 | 固定432b459ea21279d937c9d914f4476fb56ace1be3bb2e41124ff831e91c717b70 |
| phases | 仅本次获准Phase，无多余/重复 |
| run_ids | 本次Phase到准确RunId，Engine80须关联获准Public100 RunId |
| materialized_binding_sha256 | Materialize时null；100/80时为用户选定的真实物化文件SHA |

该记录是可信操作员向本地工具传入的授权事实，**不是工具凭一个JSON就证明用户身份或独立授权**。同机有任意写权的主体不在此记录的密码学认证保证内。脚本检查范围/身份并留引用，不把approved=true当授权。

worker-suite分支只供同一工具委派：要求host创建的launch.json和一次marker；无匹配委派不进入方法。它不是用户绕过host审批/资源门的另一条入口。

## 4. 实际处理与证据

- 所有native调用使用参数数组、shell=False、隐藏控制台；原始stdout/stderr按字节分别存，受限队列/流式写入，不依平台默认中文编码。镜像归档走独立有界二进制流，不把1GiB归档缓存在RAM。
- JSONL每行严格UTF-8/LF、≤64KiB，拒绝BOM、重复键、截断/多JSON/未知事件、错Run/suite/seq及重复/缺失方法。不会扫描花括号猜JSON。
- 精确加载D59清单的8/100/80个具名方法，不递归发现其它测试；H8、公共100、E1 80分列。正常负例由assertRaises等正常完成才算该方法通过，真正失败/skip/xfail/异常成功即停，后项not_run。
- subTest失败锁存，不能被parent success覆盖。公共100另核7正14负字节及3位置子例；41 schema/111导出、子例和方法分母不混加。
- host真实单调时钟：普通方法5秒、非方法窗口15秒；H8 60秒、ABI30秒、公共300秒、E11200秒。fixture固定时钟不能延长host截止。保进程创建不可中断/晚回执事实，超界不补按时通过。
- child写subject-result只是字节产物。host必须观察准确CID/labels/image、创建配置、实际cgroup/uid/只读root、真实退出码/OOM/原ID移除；缺任何一项不能accepted。
- 只停止/移除本次准确归属CID，软2秒/5秒硬停处理/10秒退出观察；有限一次停止序列，不广泛搜杀或prune。迟到/失败/未知分列，原始文件、marker、失败与归档保留。
- 工程输出限额为逻辑计数/有界流及250ms目录观察，不能冒充文件系统物理配额已经部署；额外的生产native硬隔离/持久提交/重启另验。

将来输出根为 runtime/e1_acceptance_v1/准确RunId/。包含scope、原始命令/字节日志、逐方法/subcase/JUnit、失败原件、worker bytes-only结果、host实际退出/移除、工件身份与closeout。没有实际方法时不生成空JUnit冒充通过。Materialize另留wheel/notice/组件、最小上下文、实际image/config/归档manifest、ABI与materialized-binding。

## 5. 资源、依赖与实际支持的宿主profile

当前只实现既有Windows CPython3.12.3 host观察器＋**已经运行的本地Docker Desktop/WSL2 docker-desktop** profile；新worker始终Linux/amd64、CPython3.12.16。CLI/server/buildx精确版本未来取实际原件，不从网页版本或旧D57推断。

G0先核本地npipe、实际engine及existing default docker driver，再核Windows≥4GiB可用RAM、WSL Linux≥2GiB MemAvailable、Docker数据文件系统/工作区空间。先列已经运行的distribution，只有docker-desktop存在才读取/proc/meminfo和DockerRootDir的df；不启动停止的distribution或Docker服务。Hyper-V/remote/其它宿主、数据目录在该namespace不可见时明确blocked，不自动切环境/改参数。

方法依据来自D59及只读官方文档：

- [WSL基本命令](https://learn.microsoft.com/en-us/windows/wsl/basic-commands)：只读running列表和对已运行distribution取内存/磁盘事实；未执行这些命令。
- [Python3.12 subprocess](https://docs.python.org/3.12/library/subprocess.html)：参数数组、原字节管道及退出；OS创建/daemon内部动作不由普通超时回执自动证明停止。
- Docker/pip来源与精确wheel/父身份沿D59原件；实际取件、安装、cgroup及notice从未在D60执行。

worker固定2 CPU、1GiB（swap总额同1GiB）、PID64、uid/gid65532、只读root/no-network/drop-all/no-new-privileges，无端口。只给本次evidence bind及128MiB scratch；无socket/home/DB/密钥。每次工程派发都重新核资源，不继承上轮可用状态。

标准库与两个准确native wheel之外无新增第三方Python依赖。SBOM式组件/文件清单标读取范围，不称认证SBOM、完整法律意见或从.so恢复上游源码commit。缺actual installed Python/wheel/OS告知就停止，不把源码notice伪造为包内文件。

**下载计量待执行前明确：** 两wheel由客户端逐字节核并限流式长度；Docker父镜像的128MiB预算按固定manifest的压缩材料计，daemon内部重取/完整传输流量不可由CLI可靠归属，记录unknown，不声称已测网络总流量或内部重试0。若要求严格on-wire上界，当前路径不能证明，需另定取件方式后才能物化，不能由本版自动降低判据。

## 6. 版本保护与下一步

read gate核D59本体及准确固定源码/材料；动态DEVELOPMENT/路线不作为E代码永久一致性条件。最小上下文只含76源/资料、M工具和必需冻结元数据，不复制整个项目/旧runtime/env；E窗口合法新增E0003不会使该基线失效。

本轮仅10核心＋2 D60文档。8个H方法已写、执行0；新环境100/80、wheel/ABI/notice、worker、真实退出与清理全未验。禁止根据本README说“通过”或自动执行。下一步先确认实际作者绑定及将来取件计量口径，再单独批准Materialize的准确范围；它完成后交真实worker摘要，再批准100/80。E2准备不需等这些操作，但不得改冻结E1/B1。
