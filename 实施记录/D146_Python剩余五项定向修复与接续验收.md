# D146 Python剩余五项定向修复与接续

目标：G-ADAPT / G-SECURITY / G-EVIDENCE / G-RETEST。承接用户“测试已完成，继续做”，与E并行修未闭合的真实Python链路；不把编写材料、简单模型或工程检查当真实效果通过。

## D145实际结果（本轮输入，不回写原件）

运行`runtime/d145/run-20261107-192613-615005/`：两Job完整完成，效果`targeted:effect_mismatch`，不是内存不足、派发失败或139异常。21份源码及1份明确XML输入均沿冻结身份。

| 分层 | 原D144 | 本D145 |
| --- | --- | --- |
| Python预期正例 | 0/6报告 | 1/6报告 |
| JS预期正例 | 2/6报告 | 6/6报告 |
| 总正例 | 2/12报告 | 7/12报告 |
| 正常对照 | 6项无额外候选 | 6项无额外候选 |
| 缺口区域 | 2处有gap | 2处有gap |

8条候选覆盖7个单元；登录两来源不能算两单元。JS文件读取候选虽然同位置/准确`fs.readFile`模型及实际来源成立，仍为`partial_static`，不称完整证明。20项正式结论仍unknown，precision/recall null；15/20观察匹配不是漏洞准确率。

原10漏项修齐5，剩余准确单元均为Python：`dsvpwa-sql-id-text`、`dsvpwa-sql-password-text`、`dsvpwa-shell-domain-text`、`dsvpwa-user-path-file-read`、`dsvpwa-user-url-fetch`。已过的直接HTTP path链与JS六处必须保留。

原270+2057引用、812处证据引用及指针已回核；旧CHECKPOINT未改，D144前像保全。两容器退出0、无OOM、移除和缺席证据闭合；20个helper原件完整且当前原世代均已退出；D租约实际不存在。详细只读回执见`runtime/d145/readback-20261107-192613-01/`。

## 连续修订安排

- E：独立`e0017-i3`代码增量，准确父D145主组成SHA `5124ef75abb73ab646b007a4a27523060a7124ce880ed8f62ce61ff50c6e401c`。优先沿0.2.4-rc1原规则/模型字节，只修真实实例/参数/有限dispatch及求值闭包；新作者代码与正负例另目录，不修改E0016/旧组成。
- M：平台0.36.0rc2、显式选择/准确组成/证据接线；Python完整原5源+XML先核原10个观察，效果未齐则不浪费派发Node和后组。已经完成且相同输入/方法/协调器签名的结果仍逐证回核，不重跑；不同方法不得借旧成绩。
- Python齐后，再统一本轮两项目观察、E新增正负资料、E0016原25、旧12/28/20以及未曝光资料首次独立评价。full-effect只读复用本轮同签名两Job，不重复执行。
- D145的新增25、旧12/28/20、full-effect和独立20均**未执行**，不继承为通过。两份新材料仍可用于首评，原预期不变，须绑定E0017新实际摘要后再首次分析；不向E公开材料或标签。

## 原范围与资源保持

原4GiB宿主门、Linux 2GiB、单文件5000ms、C/D各2GiB保持；不构建或拉取镜像，不启目标/平台、不调产品AI、不扩来源容量。D145已用20条Docker及38.75秒计入D145+D146累计1600（含120清理）/14400秒，`runtime/d146/carry-budget.json`绑定实际意图和原账，不清零。

修改前已将17份宿主/前端/登记文件原像存入VersionStore `d146-host-before/0.36.0rc1`并逐字节读回。M新旧前端12项与一次构建已通过，材料生产/冻结器5项纯工程通过，均非原生效果验证。旧运行、失败、规则和冻结检查点保留。

当前E已从真实原件定位：open/urlopen已进入sink但主参数仅未知；execute两处身份仍未闭合；多个run的第二形参仍无请求角色。正在修真实角色传播，不重复加已绑定sink、不把缺诊断当未求值。普通边界内连续推进，准确新制品齐备后才实际派发。

## 实际制品与当前接续点

E0017已封存：manifest 32320字节/SHA `4fc584265dfcb8428ab82796eca66923907ba1a8b192b1fade469bb81c8f315f`，增量ZIP234451字节/SHA `d4942502babc5ef555e5d04906ee25be4ba040ab43aeff18a8f9709cacfc5103`；71成员、5生产代码前像已核。4规则/68模型准确旧字节不变，未新造同字节规则版本。新主组成SHA `92966d1a13f51184916a5f084b22aaaffc42be1223f19c165c7c03c68f1f2576`及三兼容组成已真实登记，默认/生产未迁移。E新作者77、旧作者140/77均轻量，不作原生效果成绩。

M44项工程集中通过，另2条显式组语言映射（同批7方法）通过；新旧前端12项及一次构建通过，实际私有配置/诊断2项通过，101份真实Job输入构造通过且临时输入已删除。源码真实五项仍未复测；12新作者/原25/旧12+28+20/独立20未运行。CR-E0017-02只接受显式语言映射，逻辑路径未加组前缀、六组不合并、原源码/case预期不改，notes发出时请求保留原字节。

最终绑定`acde2811ec1b483fc54745a55e4c7d1d6873e281d64d3d06d2baa12f3f4c2e59`，280文件/2067输入及8阶段预期已回核。D1452327引用中2322原路径字节未变，5份获准活动宿主文件原像在CAS闭合，无非预期变化。旧结果/失败/冻结CHECKPOINT未改。中文维护注释要求已登记DEVELOPMENT§2.3，说明用途、输入输出、关键流程、边界及设计原因；已冻结旧件不为补注释改字节。

最终真实RAM386428928字节（约0.36GiB）低于4GiB；C约21.20GiB、D约40.23GiB仍满足磁盘门，累计Docker20、wall38.75秒不重置，未派发D146原生。原唯一CMD已由Explorer独立打开，PID25512/父22480/IsProcessInJob=false，子进程仅conhost，停在Python之前。保存工作、正常退出所有Codex，保持本CMD/Docker/代理，回该CMD按键；不要再双击。跑完重开先读打印的runtime/d146/run-*/result.json及Python early-effect和收尾。冻结检查点不覆盖，后续另增回读。

## 用户执行后的只读回查：201034-e7815b

本次`runtime/d146/run-20261107-201034-e7815b/result.json`为blocked_resource、phase空、退出2。资源预检可用4055715840B（约3.78GiB），比原4294967296B少239251456B（约228.17MiB）；源码/原生检查尚未派发，不是五项再次漏报。没有run-native目录、launch-intent、容器回执或management意图，新Docker0、累计仍20，无新增资源责任。

280+2067冻结引用、旧CHECKPOINT及唯一CMD掩码全匹配，132项证据索引的大小/SHA匹配。旧结果/失败及准入标准未改。只读回执在`runtime/d146/readback-20261107-201034-01/`；重开后的实际可用内存约3.008GiB，进程只读观测在`current-memory-after-block-01.json`，未停止任何程序。

接续须先释放至少约0.5GiB额外余量（不要停Docker/WSL/代理），关闭已经完成的旧控制台，再打开同一唯一CMD一次；保存并退出所有Codex后，回新暂停控制台按键。此后仍按原Python效果门、累计预算及精确签名执行，不自动盲重试，不改规则/预期。新代码中文维护注释约定继续有效。本轮未启服务/目标、未调产品AI。

## 第二次真实运行回读：201917-843c3b

用户实际运行 `runtime/d146/run-20261107-201917-843c3b/result.json`，状态 `targeted:early_effect_mismatch`、退出1；不是资源门拦截。Python原5份源码＋获准XML完整Job执行成功、容器退出0，但原6个正例仍仅直接HTTP path到shell一项有候选，SQL id/password、shell domain、用户路径文件读取、用户URL获取五项均未报告。3个normal未出现额外候选，1个gap区域有缺口；10项正式结论unknown，不能把观察匹配换算成准确率。

E17确实改变了公共调用关系：`find`、状态码及类型读取出现unique关系，`get_content`由unknown变为两个可能目标；但内层`lesson/execute`仍unknown，`Attack.execute`到`run`仍只识别基类目标。实际模型激活清单与E16相同。这是部分关系改善，不证明必要来源已传入；不能依据缺失诊断事件推断某节点未执行。详见 `runtime/d146/readback-20261107-201917-01/调用关系变化.json`。

Python效果门按计划在Node前停止；Node目录及launch均不存在，后续新12、原25、兼容12/28/20、full-effect和独立20全部未运行。本次新增11条管理意图（2健康＋9 Python），D145+D146累计31/1600，不能归零。CID退出/移除/缺席、helper原世代退出、D临时租约删除均闭合；280＋2067冻结引用、227项证据索引及331处证据引用回核无异常，原CMD与冻结CHECKPOINT未改。

只读回读 `runtime/d146/readback-20261107-201917-01/verification.json` SHA256 `3ed2d94a86052945906925604880eea2a2c9e8eb6eaf4b38117c83a3702705b5`。原D145结果、第一次RAM阻断和本次失败原件均保留。M已沿直接协调约定把真实原件与断点交给E：先证明实际首次身份/值丢失点，原件不足则提出最小诊断，不再用简单作者例通过替代真实效果。必要修订仅另版新增，E0017/公共契约/旧规则和预期只读；新增代码须中文维护注释。当前同一版不再盲重跑，不要求用户再次启动CMD。本次回读与协调未执行新的原生、Docker、服务、目标或产品AI；未读取独立保留资料。

## 同轮集中修复R2：实际根因与M接续准备（尚未原生验）

E只读证明准确父`rules/python_dispatch.py`的`_registry_safe`仅按`Attribute.attr`识别实例集合，真实模块`dsvpwa.attacks`与集合`attacks`同名时会误触别名/参数逃逸拒绝。这是确定的通用身份缺陷，但原件未保存完整私有IR、现诊断有截断，不能提前称实际第一门或五项唯一根因。M接受E0018另版修词法/接收者身份，真实逃逸、遮蔽与unknown拒绝仍保留；同时仅用现有私有诊断白名单增最小门状态，原配额不扩大，不改公共wire或原规则。真实HTTP解析已携带具名来源，业务`handler.params`实际变未知的证据与这个静态缺陷分开记录。

M已新增R2组合/协调/输入生产/冻结工具及专属工程例，固定准确D146父414成员和四包原字节，不改R1工具。组合26、协调12、准备9项纯工程通过；新旧前端显式选择18项及一次前端构建通过。协调首批纯fixture漏projects导致失败已保留，第二批补工程fixture后通过，未改真实预期。实际连续账生产者与消费者互认通过：31先行意图、3份wall/闭合结果、72.35899999993853秒，1600/含120清理和14400秒不清零。

修改前18份活动宿主/前端/唯一CMD原像已存VersionStore并逐字节读回。当前仅前端E18显式选择及对应构建产物已改，未登记E18宿主制品、未改默认/生产准入或唯一CMD。E0018实际manifest/ZIP/映射未齐，未组合、未正式生成phase-plan或实际绑定、未运行新原生/Docker；不能把47纯工程与18前端检查当真实修复通过。R2作者接续见`runtime/d146/r2/AUTHOR_CHECKPOINT.json`；近期实际RAM约3.64GiB仍低于4GiB。E交回后先核实际身份和最小私有诊断接线，再冻结一次新方法；先完整Python原10观察，全齐才Node及后组；不足内存仍仅改原唯一入口，当前不要重跑E17。旧原件及已冻CHECKPOINT不改。

## R2实际接入及冻结完成，真实效果待用户独立运行

E0018封存manifest 25146B/SHA `0cc9cbd1cdcb83be32cebd69adfd09e576941b762aa1e7bc1c04bb9af88e1e28`，ZIP151284B/SHA `b0ff04b8e9987eb35589f16e377fc2c6bdafb2c61a9dfccc91d84fb489a864c4`，48成员及唯一生产前像全部准确互认。仅`python_dispatch.py`新43526B/SHA `fb1bd8ea74b567de58cc975ce509456a63509a65f1e1e7133e40bb2529d1e88b`；继承原4规则/68模型、typed配置/ABI、worker/collector。E新作者28、旧77/140/77纯核通过及3批失败均保留，不能据此称真实五项恢复。

M四组成已真实新增并显式登记，主SHA `8ef32ddc1e12fb245db876efbbc4ad6dc447f751036bab4b8fd629aca1ce545b`；平台0.36.0rc3，默认安装和生产准入不变。M47集中普通宿主检查通过（首次AppContainer禁止硬链接导致4工程错误，原件保留，不改判据）；前端18与构建、实际typed/诊断桥接2通过。109份真实计划输入/RuleJob/inventory构造及互认通过，不是109次引擎执行；882份约1.06MiB临时输入已按准确私有目录核验删除，清理回执保留。旧2347引用中2341原路径字节不变，6个获准活动文件原像在CAS准确闭合，旧结果/失败未改。

新实际绑定 `19a95030a3190cc479cd2188c8d26d43e40caca958c984bf81dc6a01cd217ffc`，289代码/2170输入，九层及四组成已由真实`verify_binding`只读回核。层次为原两项目20观察→E18新8→E17原12→E16原25→旧包12/28/20→同签名原20只读复用→未曝光20首评；Python原10观察必须先全齐，才派发Node。新保留集seal在任何E18输出前准确绑定，未给E材料或标签。共享累计仍31/1600、72.359/14400秒；原4GiB/5000ms及其他资源/预期不改，新原生/Docker均0。

原已完成旧CMD（PID5292/准确创建时间）仅有conhost子进程，已核后退出，避免原地更新脚本使旧批处理误读。同一唯一`Run-Semantic-Acceptance.cmd`已原地改R2入口，旧入口字节已备份，无新增启动器。一次自动打开尝试仍在Codex Job内，已记录并只退出此新暂停CMD（PID40532），未派发Python、未触碰Codex/Docker/WSL/代理，不声称独立启动成功。近期RAM约2.83GiB，故由用户**先保存并退出全部Codex，保持Docker/代理，再从文件资源管理器双击原CMD，按键运行**，不降低内存门。跑完重开先读`runtime/d146/r2/run-*/result.json`、真实early-effect及清理；不是要求再次批准相同修复范围。准确接续`runtime/d146/r2/CHECKPOINT.json`；旧冻结检查点和新AUTHOR_CHECKPOINT均保留原字节。

## R2用户运行210647-e3353e：新增SQL候选，原冻结效果仍未通过

本次完整Python5源＋XML Job成功、容器退出0，无内存拦截或引擎执行异常；顶层状态`targeted:early_effect_mismatch`、启动器退出1。实际候选由1增至2：原直接HTTP path到命令候选保留，SQL id新增来源`http.server.request.parameters.id.0`到105行`sqlite3.cursor.execute`的同span明确模型候选。公共关系为`model_supported_static`、本候选无gap且真实`rule_source`路径成立，属于可核进展，仍不是确认漏洞或正式准确率。

冻结`runtime/d145/target-requirements.json`对SQL只列`sqlite3.connection.execute`和`dbapi.cursor.execute`，没有实际更具体的`sqlite3.cursor.execute`。因此SQL id为`candidate_observed=true`、`accurate_candidate_ids=[]`、`observation_matches=false`；严格效果仍1/6，不能擅自改旧允许表、API标签或补记通过，也不能说这项仍然没有候选。该API合同差异单列，由M后续核对并另版明确。另4处SQL password、shell domain、用户路径读取及用户URL获取仍无候选；3个normal无额外，1个gap区域有缺口，10项正式结论unknown。

有界门诊断seq1–6实际记录aux、IR、模块、构造闭合及registry guard接受、发布，seq10记录dispatch收敛；E18必要误拒修订确有生效证据。E17→E18公共调用67项变化，模型激活新增6项。但producer summary仍`dropped=18225/truncated=true`；collector未丢不表示生产者完整。捕获的StaticHandler另一registry拒绝不能直接归因于余4漏项，缺事件亦不当未执行。Node及后八阶段均未派发。

本次新增Docker11、共享累计42/1600，实际wall28.343秒（共享约100.702秒）。289＋2170绑定、236索引/340引用、证据指针、唯一CMD及新旧检查点回核无异常；原容器退出/移除/缺席，全部原helper世代已退出，D租约已删除且实际不存在。旧D145/D146各次结果、失败和检查点未改；本次回查无新原生/Docker、服务、目标或产品AI调用，也未读取新独立材料。

只读回执：`runtime/d146/r2/readback-20261107-210647-01/verification.json`，SHA256 `337bf3dec43f2dd2606db2e9e2255cff4d455a24f0afde41a6a1b24702bc43ab`；检查点另以`checkpoint-identity.json`核原SHA。M已把真实四漏项及API合同差异交E仅作只读定位，不派新代码/规则/测试、不发新版本。本轮不改预期或旧合同，不再让用户盲重跑同一启动器；下一步先核API映射和四项真实断点，再合并必要修订。

## E后续只读诊断已接收并独立核对

说明：`实施记录/引擎窗口/E0018_Python真实断点后续/E0018_R2只读诊断说明.md`，13255B，SHA256 `dc7c310ddb1fd5f950daca44336fa1fd8e28f5989b04a8419e48a3ff975afd1b`。M另只读核准确R2组成、四份输出原件及关键绑定/求值/transfer实现，身份和机制与E说明一致，无新测试或运行。

确认的共同代码缺口：已证明的HTTP查询参数`.get`整体被绑定为来源，但求值器固定返回无容器地址的字符串抽象值；后续`[0]`不能保留该返回承载与来源，普通field转为未知。四处真实源码都有此形状，且相应usage缺口一致；然而现有截断日志只保留路径读取链的具体参数状态，不能把另三处推导写成逐节点实测，更不能预先宣布单修即四项全齐。SQL id直接下标的来源已形成候选，不应重复修原已生效registry门或已有sink。

下一集中修复的边界应是**已证明查询参数的get返回与索引传递**，而非给四个问题各加专用规则、放宽所有dict.get或将unknown改字符串。实际默认值须区分字符串`'/'`、列表字符串及缺键None，保留默认/来源两路、索引类型/越界、重赋失效、正常/异常及证据依赖；join类型与path/URL使用门不放宽。预计可以另版私有实现完成，公共schema及0.2.4规则字节不必变；若设计转为新增规则返回形状字段，则须单独明列，不能偷改同包。

M仍独立负责SQLite具体API与原冻结允许表的合同差异；旧表/false结果不改，不让E伪装实际API。当前仅完成诊断接收，未开始E19作者、未增加版本/检查/模型调用，预算仍42/1600；旧E18、R2实际绑定与检查点均保持。本条不要求用户再运行启动器。

## R3集中修复进行中（用户批准“那就开始吧”）

G-ADAPT/G-SECURITY/G-EVIDENCE/G-RETEST。E已获准确R2父414成员，另版`e0019-i3`修已证HTTP查询参数get返回承载及索引；默认字符串、列表、None分别处理，保留未知/异常/重赋/来源与默认两路，不动旧0.2.4规则字节、公共wire或worker。当前作者材料尚未封存，不能说真实四项通过；E提示旧作者中直接将parse_qs列表传open的可能契约矛盾，须原样执行并保实际结果，未执行不报失败，不为保旧分数强转字符串。

M另写`tests/verification/d146/r3/api_mapping.py`和独立合同，仅为原两SQL正例/targeted与full-effect登记具体`sqlite3.cursor.execute`，要求同span的精确模型绑定及完整实际来源；不重写真实API，不扩大独立/兼容判据。17项工程通过，实际R2 SQL-id原件只读回放为legacy=false/新映射true、正式unknown；SQL-password原件仍无候选，两侧false。这不是E19执行成绩，旧表和旧false原件保持。官方Python3.12与PEP249依据列入合同，新解释另版有明确摘要。

M新薄组合、连续协调、生产/冻结及显式前端已编写；阶段将按原两项目→E19新模型→E18原8→E17原12→E16原25→旧12/28/20→同结果复用→未曝光20分列。预算42意图/4份wall/约100.702秒已实际产消互认，1600/120清理/14400秒及4GiB/5000ms不清零。18份活动文件原像已CAS读回；组合26、准备9、映射17、原协调12集中64工程通过，新增合同依赖闭合1项另过，前端24与一次构建通过，均非新原生效果成绩。第一次新准备纯fixture变量名错误及API JSON空格互认失败原件保留，修订只改新工具。

R3实际E制品、四组成、宿主最终SHA及全绑定尚待交回，不安装或拉取镜像，不启平台/目标、不调产品AI；新原生/Docker0，唯一启动器尚未改R3。合同6个实际读依赖须显式闭合进新绑定，历史绑定仍leaf。不为省流程降低判据，也不为等待小动作再开一轮：E作者、M接线并行，实际身份齐后先Python定向，再必要后组；资源不足沿原启动器由用户独立运行。


## R3实际制品接入、工程互认与最终冻结完成；原生效果仍待验

2026-11-07；G-ADAPT/G-SECURITY/G-EVIDENCE/G-RETEST。E19增量manifest `ff09b9984738e2f7aa28e75963fb41ccba54683a45493f0750d4f380abb79783` / ZIP `9dbe164ec0aa97891d6999fa12115fac9f20c9930635901e1c68f2ed84a32eab` 62成员、四生产映射及父414件准确互认。已证HTTP参数get/索引承载另版实现，不将普通dict.get/unknown强改来源或字符串。原4规则68模型、公共wire、typed配置、ABI、worker/collector保持。新作者57过，旧E18 28/E17 77/E15 77过；旧E16实际136/140，四项直接把参数列表传open的历史作者假设不兼容原样保存，绝非全面兼容，且不豁免原25项native。参数别名经未知cookie后仍unknown，未宣称真实四项全修复。

M四组成/显式登记已完成，主 `14866e1b1197ce32626e40149b43da603274252bc8e7822dba34c1a82b1b7151`，平台0.36.0rc4/e0019-i3，默认安装与正式准入不迁移。实际producer新增parent_bytes由v3另版exact5/8字段门核实后复用原完整ZIP/role/前像校验，不改E19或v1；31组合检查含该扩展正负例，合并本轮70工程、24前端选择和一次前端构建通过。E19实际typed/诊断桥2/2通过；119份真实计划输入构造与实际RuleJob/inventory/worker边界互认通过，不是119次引擎分析。仅本轮私有临时992文件/1235008字节在逐件核验后删除，清理回执留存，旧来源和结果不动。

SQLite具体cursor API只由新映射合同在原两SQL正例/targeted与full-effect解释，旧requirements/legacy false不回写。R2 SQL-id实际原件回放可获新映射支持，SQL-password仍false；不当E19效果。6个合同实际依赖均进入输入闭包，独立和兼容判据不加该映射。10阶段为原两项目20观察→E19新10→E18原8→E17原12→E16原25→旧12/28/20→同结果原20只读复用→未曝光20；完整Python原10观察先齐后Node，不盲重派已完成同签名任务。

最终绑定 `89aaad3e0ab5d852d8998e82031261cbfd3f0134288e51bbad3f2e1712090be9`（300代码/2282输入）经实际verify_binding只读回核，四组成/全部scope/预算/映射依赖及唯一CMD masked摘要闭合。旧2459引用中2453原路径不变、6活动宿主获准变更在CAS有原字节；18原像、4旧run共1035证据成员、原3检查点均保持。CMD随后更新前的原字节另存launcher-before.bin并准确核旧SHA306a8675…；未开新启动器或自动窗口，未停止任何程序。

共享累计仍42/1600、约100.702/14400秒（含120清理预留），4GiB/5000ms及其它原资源判据不变。本轮新native/Docker/构建镜像/目标/平台/产品AI均0。最终正常宿主可用RAM约0.62GiB，因此不越门运行；用户保持Docker/代理，保存并正常退出全部Codex，再从资源管理器双击同一个根目录Run-Semantic-Acceptance.cmd，在暂停处按键。不要从Codex自动派开或同时多开。跑完重开读取runtime/d146/r3新result、Python early-effect及原资源退出/移除/D临时清理记录；失败仍保原件，不改预期求过。

准确接续为runtime/d146/r3/CHECKPOINT.json；先前AUTHOR_CHECKPOINT仍保当时事实。机器等待与人工人日分开，人日未知；当前不能记原四漏项、完整通用性或正式安全确认已完成。无需新API密钥或新项目资料。


## 2026-11-08：用户首跑未派发，修正M的启动管理责任分类

用户运行`run-20261108-023048-6026f7`，结果为`D145_PRIOR_RESOURCE_UNKNOWN`、phases空、resources_released=false；在内存门之前停止，不能解释为源码检查或E19规则失败。M确认是自己的接线遗漏：5条独立Docker启动管理记录虽已计入累计47，却放在R3管理目录中，没有进入旧资源归属枚举。原D144门只识别run任务/health，末尾又全递归比较所有management意图，因此差集恰好这5条。

M没有删除/移动这些记录、扣预算、伪造native helper/PID/Job回执或改旧false结果。正常宿主两次完整观察无docker.exe且无读取错误，固定原5命令argv、22份原件/输出、退出/Explorer重开及明示的旧工具回显转录一起形成附加分类。新`d146-resource-resume/0.1.0-rc1`只在原门末集合纳入精确这5条；真实native/helper/health失败及任何第6孤立意图仍阻断。旧100.702秒与本次6.172秒照计，5条启动命令仍累计47；启动管理缺逐命令wall，另按首末意图加末条30秒期限向上收费233秒，明确是预算上界而非实际耗时。

专项19+22共41项纯工程通过，独立审查无阻塞。新绑定`991fa5baa833c7f803662e6775c95c3c16dbbd462fc0754e1b901f708c00d186`（306代码/2314输入）经真实消费者、原资源门及原4GiB/磁盘预检通过；原R3绑定`89aaad3e…`及全300/2282原件、4份检查点保持。仅完成且无Python子任务的旧CMD pid51804/原创建时间在核对后退出，同一个根CMD备份后原地接线，无新启动器。产品0.36.0rc4、E19算法、4规则68模型、scope及预期均未改；这次改变仅为验收工具资源归属修订。

## R3修订接线后的真实复验：两项恢复、一项回退，整组仍未通过

M按原scope从同一CMD --agent实际执行一次`run-20261108-024109-f4d9ab`。native Python Job `run-native-targeted-5c7f00951e`完成，容器退出0；5份Python输入及XML原字节一致，覆盖为1 complete/4 partial，保留真实缺口，不说全部代码已分析。未出现内存、5秒或新启动故障。早效果仍不匹配：6正例3项精确匹配，原HTTP path到命令保留，用户路径读取和URL获取两项新增具名来源候选；3normal无额外，1gap有观察，正式全部unknown。raw共4条候选，但docs边界的那条属于gap，不能写成4/6或已确认漏洞。

剩余真实差异：shell-domain、SQL-password未报；SQL-id在E18已有同span的sqlite3.cursor.execute/source候选，本E19反而消失，是回退。两SQL新精确API映射均没有新接受项，不能再把本次无候选归因于旧API允许表。其余两候选的rule_source/token/Origin/模型摘要、末sink参数区间及公开model_bound调用证据经只读核验一致，仍不是动态漏洞确认。Node和后续全部模型/兼容/独立组未派发，不继承作者成绩或豁免原native25。

证据及清理回核：新binding306+2314全门、311份不同证据size/SHA一致；单一CID create→exited0非OOM→rm0→精确ls空，11个helper原PID/创建时间代际均退出，D临时租约当前不存在。native顶层资源投影重复同一receipt两行，按CID/原意图去重，不能计成两个容器或18个project helper。新增管理调用11，累计58/1600；计量总375.858秒（实际旧/新运行wall142.858加233管理上界），原4GiB/5000ms/磁盘门不变，平台/目标/产品AI启动0，未新拉取或构建镜像。

真实结果：runtime/d146/r3/run-20261108-024109-f4d9ab/result.json；效果对比runtime/d146/r3/readback-20261108-024109-01/effect-comparison.json（SHA0491429f9031633a18191406c2b85b5d81937e7bb14b834a48704345578c629c）；资源回核同目录resource-verification.json（SHAc25ab3c8d815ba1e80e2e856bf2f8a158a8bd5ae44db72f3f9257337c0804764）。新检查点runtime/d146/r3/resource-continuation/CHECKPOINT.json，旧失败/检查点不覆盖。

E0020已接到准确416成员父与真实输出，优先修SQL-id回退及domain/password数据流，仅另版私有作者与正负例。已回报实际SQL carrier建立后，未知属性读/membership比较使carrier失去身份；仍须保plain身份与精确内建只读协议边界，自定义contains/descriptor/逃逸不默认放行。内诊断截断照记，未把代码推断或作者通过写成新原生通过。当前不要盲目重跑同一E19入口，等真实必要增量交回由M继续；无新材料或API需求，人工人日未知。


### D146 E20准确接入及11月8日真实复验（031526）

G-ADAPT/G-SECURITY/G-EVIDENCE/G-RETEST。E20八件准确manifest4ac6b07f…/ZIPc058695d…（104成员）与父416件已核；四组成主4db5e9e1…，平台0.36.0rc5，新319+4211绑定3d093113…及真实消费者/资源门通过。新工程29+组合18+映射15、前端30及一次构建通过，均不代替效果；E作者83/83、E16历史4失败分列，原native25未豁免。

M同scope实际run-20261108-031526-e86651完成Python5源+同XML：正例4/6（SQL-id恢复、HTTP/path/URL保持），normal3无额外/gap1另列；domain/password仍漏、正式unknown、4partial/1complete。Node及后组未派。精确CID/11helper原世代/D租约闭合；69/1600、419.483秒含233管理保守占用一次，4GiB/5秒不变。563引用中562当前一致，1宿主stdout587→941追加，旧index不改并存同SHA恢复前缀/当前整件，不能写全原路径一致；原生/绑定/资源原件保持。

第一次冻结历史描述/当前引用混淆失败原件保留；独立前像证明仍核原18CAS与六准确after。E现只读核两实际断点，不盲重跑当前入口。旧规则/版本/结果/失败/检查点保留；无目标/平台/产品AI/镜像构建拉取/扩容。接续[结果与接续](../runtime/d146/r3/engine-continuation-e0020/readback-20261108-031526-01/结果与接续.md)及该STORE/CHECKPOINT.json；人工人日未知。


### D146 E21两机制已接入，真实验收待独立释放内存

2026-11-08；G-ADAPT/G-SECURITY/G-EVIDENCE/G-RETEST。E21库普通值/能力分离与透明super字段元数据五件准确增量（60成员，manifest50b391…/ZIP1ed200…）接主aa6f1598…及三旧包角色，产品0.36.0rc6；原4规则68模型、worker/ABI、旧来源/预期/失败保持。新作者45、旧E20 83通过；相同12链在父仅两目标正例失败、增量全过，旧E16四作者不兼容不改、不豁免native25。M集中71、前端32及构建一次通过，均非真实效果成绩。

最终333+6040绑定32f21430dcfc9d34f66647c7a1b34527b9fcd9ecf58daf5c2337da9d073bae67及12阶段实际产消/旧资源门通过；RAM3.42→3.39GiB未达原4GiB，因此新原生/Docker0、E21效果仍待验，不能移用E20的4/6。原唯一CMD已原地更新，用户Explorer独立启动后退出全部Codex/保控制台Docker代理再按键一次，先原两链精确观察齐再后组；新模型6的path/rule/line判据与说明性notes分列，do_REPORT不误计preview。累计69/1600、419.483秒含233一次、4GiB/5000ms不变；未启目标/平台/AI/镜像构建拉取或扩容。当前/稳定角色不晋级，当前引用/未验材料保留，旧stdout追加差异不改。接续[运行交接](../runtime/d146/r3/engine-continuation-e0021/运行交接.md)及同目录CHECKPOINT.json；人日未知。


### D146 E21用户161127运行只到Docker健康门，源码效果仍未评估

2026-11-08；G-EVIDENCE/G-RETEST/G-ADAPT。用户真实内存约5.92GiB已过原门；首条health docker info因dockerDesktopLinuxEngine管道不存在exit1，只有1helper/无源码Job/launch-intent/CID或候选，因此不是E21 0/6或两项效果失败。333+6040冻结绑定/原唯一CMD、669引用668原件一致；helper原世代退出、D租约/owner/清理闭合，无本轮stdout追加。预算69+1=70/1600，本轮24.859秒、累计444.342秒含233一次，4GiB/5000ms不变。

只读日志证实Asia/Shanghai10:42:56整程序Quit/menu、10:43:01后端exit0，发起人未知，不能推断Codex关闭所致；C Junction仍D:/Docker/Desktop，二exe大小/SHA与上轮相同，未见本次路径缺失。M文件/内存消费者回核不是Linux在线证明，续跑前需补实际引擎可用确认。先恢复Linux引擎，再同E21原入口续既定范围，不改规则/模型/预期、不盲跑。旧版本/结果/失败/检查点保持，本次无新增Docker/检查/启停或模型。详见[回读结论](../runtime/d146/r3/engine-continuation-e0021/readback-20261108-161127-01/结论.md)及同目录CHECKPOINT.json；人日未知。
