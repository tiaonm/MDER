# D79：重开Codex后的进度与接续说明

2026-11-02，M窗口；工作根：`C:/Users/hegua/Documents/ChatGPT/测试/`。本文件是续接入口，不是新一轮测试通过证明。

**给用户：进度已落盘。你自行退出、重开桌面应用，再回到此聊天说“按D79接续，先检查内存，够了继续原生验收”即可。若新开聊天，附上本文件的完整路径。现在不运行验收、不启停Docker，也不删除旧结果。**

## 1. 产品主线和当前停点

产品仍是对交付项目／获准材料理解、规划适用安全检查、受控执行、保存证据并支持修复复测；不把工具自测或材料登记当成实际客户检查能力。第二版的自研引擎、AI回环、经验库和规则发布仍沿D52路线，双中心原目标保留；这次接续只是引擎原生工程验收，不调用模型或扩大检查范围。

**已完成统一闭包修复和Windows工程验收；当前被宿主内存门挡在Linux环境物化之前。** 没有原生12项或真实生命周期8项通过成绩。内存是首个现实阻断，不代表后面的环境、镜像和运行前置已经全部就绪。

| 已完成且保留的事实 | 对应记录 |
|---|---|
| D75新公共闭包16/16、原公共96/96、E纯工程36/36、M纯监督契约8/8 | [D75交付](D75_统一闭包修复与下一步.md)、[完整记录](../实施记录/D75_验收记录.md) |
| D75正式R1导入／E36／M8通过，原进程树退出和句柄关闭、输入无漂移；重复方法不重复计数 | [R1原结果](../runtime/d75/R1-01/result.json) |
| D76真实宿主D66适配32/32、环境H8 8/8通过；此H8不是待验生命周期8 | [D76记录](../实施记录/D76_验收记录.md) |
| D76资源门实测可用2.75GiB＜4GiB，失败和退出原件保存，没有进入取件／构建／ABI | [D76结果索引](../runtime/d76/native-acceptance-20261101-v1/partial-result.json) |
| D77没有确认闲置的额外VM；D78没有确认可停的项目Node／Python服务，停止0 | [D77](D77_虚拟环境核查与内存说明.md)、[D78](D78_后台核查结果与下一步.md) |

**未完成：**固定依赖取件、环境镜像构建与归档、ABI／SBOM／安装后许可材料、同环境B1原生100与E1原生80、E原生12、M真实生命周期8。这些不由Windows通过、H8通过或历史工具身份核对补成绩。

## 2. 准确基线，不能覆盖旧版

- 组合：`E2B-D75/1`。
- 新公共：`engine_protocol.semantic_revision1/0.1.1-rc1`，wire `1.1.0-rc1`，`B2-D75/1`；旧D69公共包只读保留。
- E桥：`security-engine-semantic-bridge/0.1.0-rc2`，私有核心 `e2b-core/0.1.1-rc1`；E旧交接不因M修复自动变成E已运行。
- M：`verification/e2b_acceptance_v2`，`e2b-acceptance/0.2.0-rc1`；环境工具为`verification/e1_acceptance_v2`，旧D74/D60不改。
- [D75源码与结果清单](../runtime/d75/closure-repair-20261101-v1/final-source-and-results.json)：47成员规范绑定`2e3d43d0539e5c1cd016694aac8c46649b790aee291fe3c7422f0aeb7bd491ac`；该清单原字节SHA256为`865fba449732297d1cf725e5f628b6f4d0719996c18238ebe25adfa333ff166f`。
- [D66环境工具15成员绑定](../规划/冻结计划/D66_S2_adapter_binding_v1.json)原字节SHA256：`49527d8c91d2ce64ddaec98dd34de1dab95cbf090d9b087b2f63ac3dc7487728`。
- 本轮已逐件比较上述62成员，大小／SHA均相符；身份比较不是新测试通过。新公共、E、M的分组摘要继续从D75清单读取，不混用E历史TAB绑定与规范JSON绑定。

## 3. 重开前内存基准：只用于比较

最近一次实际观察是北京时间2026-11-02 00:08:15，来源为[D78按归属内存快照](../runtime/d78/project-process-relief-20261101-v1/memory-by-owner-20261102-v1/result.json)，不是本轮重新测量：

- 宿主总可见约15.80GiB，可用3518058496字节，约3.276GiB。
- Codex／ChatGPT及工具工作集汇总约4.729GiB，专用驻留约1.729GiB；Docker宿主工作集约0.892GiB；WSL约1.507GiB。
- 工作集汇总可能重复计算共享页面；Private Bytes是提交量，不能充作全部驻留内存。WSL的专用驻留未取得，不把缺值当0。
- 应用归属不能划分到单个聊天；数量多、CPU低或没有TCP监听，均不证明闲置。一次快照不证明内存泄漏，也不保证重开能释放多少。
- [控制台归属观察](../runtime/d78/project-process-relief-20261101-v1/consolehosts-20261102-v1/result.json)的`linked_to_this_inspection`误用了共享应用祖先，**已作废，不用于判当前聊天或停进程**；说明见[追加勘误](../runtime/d78/project-process-relief-20261101-v1/consolehosts-20261102-v1/attribution-clarification.json)。原件保留不覆盖。

## 4. 重开后的顺序：M负责执行，用户不用找新材料

1. 从上述准确工作根进入；先读`DEVELOPMENT.md`、本文件及D75／D76记录。不复制工程，不另找副本，不继承旧PID或旧命令剩余额度。
2. **先只读检查真实Windows宿主的可用物理内存。** 新快照保存新目录，记录时间、字节、退出及应用进程归属；与上节比较时说明共享口径，不能把旧值当新值。可取三次短时样本，记录全部值，不循环挑一次过门。
3. 最低门仍为4294967296字节（4GiB）；建议余量不是另加硬门。未达到就保存阻断，不启动构建或原生用例，不自动结束工具／应用进程，不降低门槛。
4. 达到门槛后，沿原整项授权新建执行批次，登记准确来源、预算、输出目录和保护清单；保持宿主4GiB、Linux可用2GiB及原磁盘门。先只读确认原来Docker Linux引擎、context和builder仍匹配；**若引擎未就绪，报告，不自动启停或修Docker。**
5. 核D75／D66源身份仍相符，继续D66新版环境链的Materialize。原Adapter32成绩保留，没变源码不为凑数无条件重复；Materialize按其冻结入口自带的H8与资源门实际执行。固定依赖、一次该批构建归档、ABI、SBOM和许可材料均须真实原件闭合。
6. 环境成功后，同实际镜像依次完成原生B1 100、E1 80，原始结果、镜像身份和清理回执分列；不以旧D57／作者样例替代本环境成绩。
7. 准备并核实M原生监督所需的实际镜像、source-set和当前工程Job材料，然后运行E原生12与M生命周期8。E入口如要求整组48，可包含36个纯工程重复，但必须分层列出36＋12，不能把重复算新增。所有原生入口及ENV前置仍须实际成立。
8. 核原资源身份、退出、移除、占用释放和旧材料不变，交付逐方法结果、日志／JUnit、证据与清理记录；没有通过的不补成绩。

**当前M原生profile仍为`runtime_ready=false`，镜像／SBOM／许可回执是null；真实M工程source-set／Job bootstrap未交付。** 它们是原整项内尚需完成的接线，不是可直接运行的现成回执。不得只改布尔放行，不把E工程fixture提升成真实M材料；不得用模拟ABI／解析器或宽松字段替代冻结接口。F03保守累计预留、F05解释缺口等仍保留，不自动宣布生产准入或完整集成通过。

## 5. 续接时的关键工程入口

- 宿主Python：`C:/Users/hegua/Documents/ChatGPT/测试/env/d2/Scripts/python.exe`，3.12.3。
- 环境入口：[manage.ps1](../verification/e1_acceptance_v2/manage.ps1)，阶段Materialize→Public100→Engine80；**必须显式传绝对Plan路径**`C:/Users/hegua/Documents/ChatGPT/测试/规划/冻结计划/D59_E1_environment_acceptance_plan_v1.json`，避免D76默认中文路径入口问题。
- 新执行审批和RunId由M按本次真实原文与范围登记，审批原文SHA只哈希准确原文；范围关联另列，不修改旧已消费审批，不伪称用户签署了后生成摘要。
- 既有Docker CLI预期路径`D:/Docker/Desktop/resources/bin/docker.exe`；本地context／builder／node均为`desktop-linux`，driver为docker，endpoint为`npipe:////./pipe/dockerDesktopLinuxEngine`。这些是待复核身份，不是重开后已就绪事实；原宿主受限视图会重定向LOCALAPPDATA，涉及真实宿主观察时用明确宿主权限，不伪造环境变量。
- 固定Linux/amd64、Python3.12.16；base image为`python@sha256:623674a14ef93d052bb9b0de4dbf5f28eb578a35263838941cc8aa43213c1487`；wheel为tree-sitter0.25.2、tree-sitter-javascript0.25.0、grammar ABI15，准确大小／SHA／许可见[原材料锁](../execution_profiles/e2_semantic_bridge_v2/materials.lock.json)及D59计划。不得临时换版本、重装Desktop或改变builder来凑通过。
- M入口及冻结约束：[验收README](../verification/e2b_acceptance_v2/README.md)、[profile](../execution_profiles/e2_semantic_bridge_v2/profile.json)。运行命令需等实际镜像、审批和输入引用齐全后由M填准确实参，不让用户复制含假摘要／占位引用的命令。

## 6. 原整项授权、预算与不做事项

用户本轮准确原文及来源摘要已保存至[D79范围记录](../runtime/d79/reopen-checkpoint-20261102-v1/scope.json)。**当前只保存，不检查新内存、不测试、不退出应用；重开后的“内存够则继续”是同一原生验收事项，不需要再逐步申请普通小修。** 无常驻守护或应用重开自动任务；用户回来发送接续消息后才继续。

原整项范围与上限见[D76 scope](../runtime/d76/native-acceptance-20261101-v1/scope.json)：续接时新批记录，整体60分钟、Docker调用最多240、镜像构建最多3、每组普通修订批最多6；工具自身更紧的上限仍生效（Materialize最多24、Public100／Engine80各最多12、M原生批最多100）。串行容器1个、1GiB／2CPU／PID64；原生worker网络none、只读根、按各自冻结UID、获准输入只读和持久证据目录。不是按每次失败无限重置额度。

失败先停该批并保存原件，不自动重放同一命令；已授权的普通工程问题在原范围内另版、留前后摘要及新批证据后继续。触及检查范围、规则／预期、重大依赖、资源上限、无法核实原件或全局环境修复时，才停下来沟通。旧失败Run不覆盖、不重用。

- **Docker保持：**不启停／重启daemon，不更改Docker／WSL内存、context／builder或安装；不动已有非本轮容器、镜像、WSL数据。门槛满足后的原生验收仅按原批准范围使用既有引擎，停止／移除只针对本轮准确归属资源，不做全局清理。
- **旧结果保持：**规则、模型、快照、日志／JUnit、失败原件都只读；不删除、压缩迁移、prune、reset或注销WSL，也不靠删缓存腾内存。
- **不扩范围：**不启动平台或客户目标应用、不调用模型、不运行A1/A2／容量任务、不增加客户安全检查或专项平台重启，不派发其它聊天／子代理。
- 暂停期间没有新常驻任务；先前D76已有实际退出回执，D78核查自身Python已退出。本轮没有操作Docker，不能冒称重新确认了Docker实时状态或重开后已清理完毕。

## 7. 保存位置与恢复方式

本轮[实施记录](../实施记录/D79_验收记录.md)；保护前清单与两动态入口原字节在`runtime/d79/reopen-checkpoint-20261102-v1/`。本文件和动态指针保存后做文件身份／链接核对，不是软件验收。旧材料不改，活动VHDX未哈希，不宣称Docker运行数据完全逐字节静止。

可直接发回的接续语：

> 按C:/Users/hegua/Documents/ChatGPT/测试/交付文档/D79_重开Codex后接续说明.md恢复进度。先检查真实宿主内存，达到4GiB后沿D75/D66/D76原范围继续Linux环境和原生12／生命周期8验收。不要启停或重配Docker，不删除旧结果；普通工程修复同项推进，重大范围或资源问题再沟通。
