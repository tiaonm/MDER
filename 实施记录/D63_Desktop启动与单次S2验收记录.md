# D63：Desktop启动与单次S2验收记录

日期：2026-11-01（Asia/Shanghai）；M。实际根：C:/Users/hegua/Documents/ChatGPT/测试/。

## 1. 结果：启动前置未完成，S2没有开始

**本轮未完成用户要求的Desktop/Linux就绪及S2。** 启动准备逻辑发现同名Desktop进程后跳过了真正启动，随后180秒内没有观察到Linux引擎管道，准备进程退出1，按失败即停结束。

这不是“已成功打开Docker但S2失败”，也没有证明Docker安装、WSL、内存或项目代码有故障。**本轮Desktop实际启动命令0次，S2入口0次，Docker CLI 0/24，H8没有重跑。**

目标码G-EXEC/G-EVIDENCE/G-ADAPT/G-PLAN，仅为冻结E1取得真实工程环境。平台仍0.25.0rc2；D60交接绑定92a124707bb89397fbc604419f1e9f3b0c8bf5fed46539469602b43c210309ef及核心71c7ccc8ae5d6286315b73f46a6adb8ad634b9626c46964dab4f5931d2500e0a身份一致，代码/判据未改。

用户明确批准助手启动现有Desktop及Linux引擎，再追加一次D60原范围S2；原消息/批准/保护见[输入](../runtime/d63/s2/d63-s2-20261101-e9592d50e72f/input-identities.json)与[任务卡](D63_Desktop启动与单次S2任务卡.md)。本次Run为 `d63-s2-20261101-e9592d50e72f`；批准没有被解释为可以失败后修复、重启或重新运行。

## 2. 实际观察与判据

| 项目 | 原件/观察 | 状态与边界 |
| --- | --- | --- |
| D60输入身份 | 12份制品及核心/固定引用相同 | 文件身份相符，不是本轮测试 |
| 准确安装文件 | D:/Docker/Desktop/Docker Desktop.exe 存在，FileVersion4.96.3.244472，SHA 6df366e10e81f03e3f7fe77beafb175793a4aa0e4144493693d228e11b16212b | 仅安装文件身份，不证明运行实例 |
| 同名进程 | 启动前记录Docker Desktop PID3084、14000，两者Path均null | 仅名称/PID，**未核准确exe路径、会话与归属** |
| 启动命令 | 准备脚本因同名进程存在跳过Start-Process | 实际调用0，不能记已启动 |
| Linux就绪 | 在一次180秒窗口被动观察所选dockerDesktopLinuxEngine命名管道，没有出现 | 前置未就绪，实际等待180889ms |
| 准备退出 | 工具session17117最终观察退出码1；startup result保留RuntimeException/原消息/ScriptBlock行37 | 是M准备窗口到期，不是Docker应用stderr |
| 结束进程名观察 | 后续仅限Desktop/backend名称查询为空 | 不证明原PID的准确资源生命周期或全机已清理 |
| 新S2/H8/资源预检 | 没有本次tool runtime目录或started.once标记，Materialize未派发 | 各0；不生成空JUnit |
| 依赖/构建/归档/ABI | 都未进入 | 取件0、build0、ABI容器0，worker绑定null |
| 公共100/E1 80 | 明确排除 | 均未运行，不移用D61或D57成绩 |

D61旧H8的8/8作为历史保留，不算D63新成绩。本轮批准的24条Docker调用未使用，也不自动留到下一轮续跑。

## 3. 已确认的准备缺口与未知根因

**已确认的M侧缺口：**启动脚本把“存在同名进程”当成“准确安装实例已经启动”，未在Path不可取得时区分unknown。于是虽然有明确的启动批准，实际没有发出新的启动命令，只做了等待。这一门不能支持“助手已打开现有Desktop”的结论。

下一版启动准备应先核准确路径/会话/可观察身份；不可核时保留未知，不能以同名直接放行。实际启动须记录准确exe、一次调用、launcher PID/时间及相关启动原件，再以所选Linux服务的真实事实确定就绪；不能通过改D60期望、切context或假回执求通过。

**尚未查明：**为何之前出现同名进程、之后未再查到，以及Linux服务为何没有就绪。本轮没有真实Desktop新启动stderr、后端API回执或本次时段的host错误原件，不能把它写成“Desktop已启动后崩溃”“WSL坏了”或“内存不足”。

日志位置也分开保留：当前执行环境LOCALAPPDATA指向sandbox包内AC目录；只查那个位置不能代表实际操作员日志。随后只读补查 C:/Users/hegua/AppData/Local/Docker/log/host 的最近12个文件元数据，最新写入为2026-10-31T11:03:35Z，早于本次窗口；没有拿旧日志内容补成本次故障证明，未读取完整配置或秘密。见[日志元数据](../runtime/d63/s2/d63-s2-20261101-e9592d50e72f/operator-log-metadata.json)。

首个准备失败原件：[desktop-start-result](../runtime/d63/s2/d63-s2-20261101-e9592d50e72f/desktop-start-result.json)。开始观察：[desktop-before](../runtime/d63/s2/d63-s2-20261101-e9592d50e72f/desktop-before.json)；停止后的只读回执：[startup-read-only-closeout](../runtime/d63/s2/d63-s2-20261101-e9592d50e72f/startup-read-only-closeout.json)；[逐阶段机器结果](../runtime/d63/s2/d63-s2-20261101-e9592d50e72f/observed-result.json)。这些原件未覆盖，也没有制作假S2 closeout或假应用崩溃原件。

## 4. 停止、保护和未执行项

准备过程180秒到期后已退出，没有重新启动Desktop、执行Docker命令或进入S2。没有由助手启动的新app PID/daemon、没有创建工程容器或监听端口，因此本轮容器停止/移除不适用，不称生命周期验收通过。未关闭、广搜杀死或重启全局Desktop/WSL/旧资源，未审全机资源；只报告本次实际观察。

执行前及收尾前989份已知旧文件相符。收尾仅更新DEVELOPMENT1.1、路线当前检查点/判据并追加D63；两份原字节先留本轮before。最终987份保持、2份预期动态变更，见[保护回执](../runtime/d63/s2/d63-s2-20261101-e9592d50e72f/preservation-end.json)。冻结D60/E1/B1、E0003、D61/D62和旧规则/模型/结果/失败不改；不复制工程、不删除/压缩/迁移/prune。

未修改settings-store、默认context、WSL内存或安装/服务配置；没有安装、构建、取件、项目import/自检或测试运行；没有启动平台或目标、调用模型、A1/A2/容量、专项取消/重启、E2作者、其它聊天/子代理/Git。D62的33文件/36方法依旧只是等待用户批准的作者范围，不因本轮环境授权生效。

人工人日未知，无独立人工复核；本轮只有主机准备观察和文档/文件记账，不将准备等待时长当工程测试时长或性能结论。

## 5. 下一步

先修正**M的启动准备判断**，不要再把未核路径的同名进程当成准确Desktop已启动；这不需要修改E1/B1或D60测试判据。下一次获准动作应明确：按准确安装路径实际启动一次并保留launcher/本次日志，Linux就绪后才派发一轮独立S2，失败仍停、不自动重试。若先只定位启动问题，则不混跑S2。

本轮已经停止，不自行修后重试或消费未用Docker额度。无需重装Docker、改WSL资源、删历史、买云、提供密钥或重传项目；缺少的是可确认的启动与就绪事实。后续仍按真实S2成功后交实际worker摘要，再另批100/80。E2A作者批准与此环境线独立。

本轮 [实际结果绑定](../规划/冻结计划/D63_S2_execution_result_binding_v1.json) 绑定准备证据、报告和保护记录，不包含不存在的worker或S2成绩。
