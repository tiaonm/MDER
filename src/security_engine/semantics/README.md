# E2A私有语义内核（作者制品，未运行）

目标码：G-PROFILE / G-ADAPT / G-EVIDENCE，服务G-PLAN与G-SECURITY。客户可见变化只有**可交接的私有作者制品**，没有启用公共功能、确认安全结论、测试成绩或发布。

## 身份与职责

- 根：C:/Users/hegua/Documents/ChatGPT/测试/。
- 组件：security-engine-semantics/0.1.0-rc1；IR e2-semantic/1；flow e2-flow/1；组合 E2A-D62/1。
- 用户批准D62实际绑定：46aab232faa80c95b76e7ab2306c89399be07a318aad24a7de0b6564b16c9265。
- 精确作者范围SHA：ea0580112eca26e8c27c3efcaa2a450435c7135401068c9d4b605256c12c573f。
- 接收现有E0002绑定9d20d953a3095308a4125d8756d5742406f600c2676cf4878ba329778804e62f。不重做E1，不改变security-engine根版本、B1-D56/1、engine_protocol 0.1.0-rc1 / wire 1.0.0-rc1。
- M负责真实准入、冻结公共包、作业/撤回/提交与隔离环境；E只实现本33文件内私有库和良性作者资料。S2不是本次作者前置，但仍不是环境验收通过。

本目录不是第二套协议：没有Job/wire DTO、JSON接口、错误码家族、公开工件、CLI、worker、网络、数据库、平台注册或正式模型发布。私有dataclass与异常不接受未知wire的dict fallback。L19—L21/T08明确没有新增。

## 输入与显式入口

M先取得当前许可的不可变SourceUnit及原始字节/PreparedSource/SourceView，随后构造当前内存SourcePermit。绑定值必须精确一致；同hash不授予跨workspace、project或snapshot权限。数据类型本身不验证真实授权，测试里的合成许可尤其不是授权回执。

1. lowering.python.lower(source, permit, budget) 或 lowering.javascript.lower(source, permit, budget) 独立解析原字节。
2. Program(tuple(units)) 保留语义函数、模块初始化体、导入/导出及未知项。
3. summaries.analyze(program, permit, budget=budget, registry=approved_private_registry) 返回PrivateResult。
4. witness.explain(result, program, permit, budget, source_token=..., function_id=...) 有限展开静态说明。
5. invalidation.make_stamp / invalidate / eligible 提供显式许可的内存对象失效与重绑；不自行寻找缓存，不接线公共入口。

上述函数本轮均未调用。纯库在未来显式调用时才加载解析器或执行抽象分析；它**不执行被分析源程序**。不伪造index Job来取得语义输入，不用E1公共节点猜表达式，不打开目标宿主路径。工程测试帮助器只在未来单独运行时读本目录外的获准良性JSON资料。

## 文件与实现分层

| 文件（均在C:/Users/hegua/Documents/ChatGPT/测试/security_engine/semantics/下） | 私有生产/消费关系 |
|---|---|
| versions.py、__init__.py | 声明私有作者版本；不改根版本 |
| ir.py | 原位/表达式/语句/函数/SourcePermit/PrivateResult不可变类型 |
| lowering/common.py、lowering/__init__.py | B1原位复用、SourceView身份、显式准入检查与有界builder |
| lowering/python.py、lowering/javascript.py | 原始树/CST→独立语义IR；本轮没有保留或调用native树 |
| bindings.py | Python cell/global/nonlocal、JS var/let/const/TDZ/block、内存静态模块解析 |
| cfg.py | 语句块、表达式求值边、正常/异常/return/break/continue与completion专属finally |
| domain.py、transfer.py | 有限may域、must保证、heap对象、强弱更新、按序抽象求值与未知effect |
| calls.py、summaries.py | receiver/alias候选、含UnknownCallee目标闭包、迭代Kosaraju调用SCC、callee-first摘要 |
| solver.py、limits.py | 持久block-IN工作表、跨上下文共享计数、封顶未知收口及协作轮询 |
| models.py | 无可执行载荷的具名声明效果；精确适用/许可/撤回；仅中性合成测试资料 |
| witness.py | 原位/许可/模型引用核对、静态依赖路径及断链/自循环/展开缺口 |
| invalidation.py | 实现/源码/集合/模型/配置/入口条件、反向依赖失效及当前引用重绑 |

## 支持子集与明确未知

- 顺序赋值、分支join、有限常量布尔剪枝；while/do/for/for-each、break/continue/loop-else；JS switch贯穿和label；try/handler/else/finally分开。
- 按源语言绑定位置/关键字/字面default；rest/展开/复杂pattern保partial。捕获读当前cell，不永久复制创建时字面量。
- 静态数据对象/数组、已知键/未知键、引用别名；仅唯一新鲜、非escaped、plain对象的静态字段可强更。重复allocation site退singleton。字段深度随引用值携带，别名不清零；超深转unknown。
- 调用候选来自词法、值流、授权内存导入和精确M外部绑定；不按“同名函数/成员”直接选目标。未提供模块/动态导入/不明receiver不搜索磁盘或npm。
- 开放函数入口的环境绑定、模块初始化顺序不是已执行事实，静态fallback带ambient_binding_assumed/模块条件；不据此声称全程序初始化已证。
- getter/proxy/重载、动态scope、类与装饰器、复杂with/except*、JS非闭合coercion、复杂字符串/正则/JSX等保opaque/effect/partial或显式失败，不吞节点冒充complete。
- generator调用只产生挂起对象；async/await与恢复过程的时序、共享对象外部变化和调度均unknown/partial，不模拟事件循环或声称运行轨迹。
- JS有限数值超过安全整数/非有限值、Python过大/非有限字面量不假装精确；运算不能闭合时丢保证并保异常/副作用未知。
- 源码解析失败保unknown_function_files及不可用结果，不把函数分母记为精确零。部分lowering的已识别函数是下界，不代表未识别分母消失。

PrivateResult的complete仅为此有界私有抽象处理状态，**不是规则命中、漏洞确认、无漏洞结论、运行验收或全语言健全性证明**。实现尚未经导入、语法检查或测试，原生API兼容性也未测。

## D62精确计数与封顶

- 每函数（含模块初始化）全job共64次发布：严格改变的joined block-IN槽及function-context summary槽。不可达→首次可达、首次摘要各1；同批改变两槽算2。临时OUT、相等值与显示provenance不另计。
- 全部上下文、图epoch、SCC变化共用同一函数ledger。第65次发布前封顶，已有上下文一并失效为共享Top/partial收口，不再执行免费transfer/重新起算；发布数字不超过64。
- 递归SCC按每成员沿袭最多8个**已启动**轮；开始前全成员预留，中断不退。完整轮另列。图拆分/重并不重置。
- 解释展开根深度0、最多5；不是跨函数求解深度限制。call-string长2；每函数最多7精确+1 overflow上下文；overflow合并输入并记partial。
- 常量8、points-to16、来源64、每对象静态字段32、字段路径3、调用目标128（**包含**UnknownCallee）。
- 文件5000，单件2MiB；源码inventory与实际重复解析工作各累计100MiB。相同文件重复解析再次计工作，不重复扣同一inventory。M可用Budget的initial_inventory/initial_parse_bytes/initial_nodes/initial_edges接入**同job已实际发生**的E1工作；旧job不收费给当前job，不凭缓存摘要伪造工作。
- 函数10000、每函数CFG块4096/操作16384（IR物化与CFG操作共用保守累计额度）、pending100000、transfer1000000、诊断10000、查询路径8/路径步256；通用树遍历深度256（不同于摘要解释深度5）。
- 图节点500000/边1000000采用**保守累计预留**而非回收后重新发额度，可能早于D62峰值上限产生partial，不可能据native树释放增加第二份额度。M如要求精确live峰值，须另批修订与实测，不能在交接中写成已测等价。

20分钟job、单文件parse+lower5秒、100毫秒或1000项轮询是协作预算。native调用、初始化/分配停顿、1GiB/2CPU、pids64、页/日志/控制/证据/磁盘上限、2秒soft/5秒hard/10秒退出观察仍需M独立supervisor。Budget不是OS硬隔离、原生可中断性或取消ACK/退出/提交回执。所有性能/峰值/大样本容量未知。

## 原位、witness与循环

源码token用B1非空SourceSpan；EOF/缺失点用DiagnosticAnchor；合成块用derived+premises，不制造假token。Unicode/BOM/CRLF保原字节坐标。anchor不当value来源。

证据逐件核当前scope、源码SHA、原位及获准模型。引用断链/缺原件/未知来源/自循环/展开截断均显式缺口。控制环、递归调用SCC可以合法存在，但不能据此放行循环自支持证据。没有返回路径不推出安全；存在路径也仅static_possible_relation，runtime_trace/security_confirmation恒否。部分捕获、heap与模型解释可能不形成完整路径；不靠同名、CWE或文字补链。

## 内存cache约束

缓存对象与实现/源码集合/语言/模型修订/算法上限/入口条件/依赖Stamp共同绑定，M还须明确私有digest、已提交provenance和合法祖先许可。缺依赖覆盖不复用摘要；源码集合变动失效候选闭包，callee/捕获/default/模型变化反向失效。

eligible只返回允许重绑的单位与完整摘要候选，**未与公共worker或自动恢复求解器接线**。M仍须提供当前对象、引用闭包和未复用单位；没有缓存则真实全量lowering。没有持久化、冷重启命中率、跨权限同hash复用或E1公开投影反构。

## 原创资料与36方法

资料根：C:/Users/hegua/Documents/ChatGPT/测试/verification/security_engine_v2/fixtures/。semantic_cases.json保存原创良性小源码；semantic_expectations.json保存字面/手算预期；semantic_fixture_index.json记录精确字节/SHA与资料来源。SEMANTICS_README.md说明独立性和未执行。

六个模块：lowering 6、cfg 7、domain 8、solver 2、calls 8、incremental 5，共36个精确test_sd方法。语言、变体、预算与负例属于subTest/断言，不能扩充具名方法成绩。没有skip替代unknown断言；SD35调用的是实际B1正例/拒绝验证，不是B2 mock成功。

本轮只是方法源码编写：没有发现/收集/运行，未运行不等于通过，36不代表已通过36。期待值不由被验组件结果、常量、另一个工具一致性或旧测试成绩生成。同AI作者不称独立人工复核。

## M下一步

优先完成CR-E0003-02/03的真实公共语义包/分型工件/证据闭包，另批E2B接线；CR04按上述口径安排独立运行验收；CR05机器anchor、CR06正式模型、CR07持久cache、CR08公共worker均未关闭。E0002旧环境/native事项仍由M协调。依赖只沿D58：CPython3.12.16、tree-sitter0.25.2、tree-sitter-javascript0.25.0/ABI15，本轮未安装或确认存在。

收到E0004身份后，只能记作者交付接收。后续执行测试/安装/构建/服务/模型/公共集成均需用户另批，本窗口交回即停，不进E3。
