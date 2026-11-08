# 公共语义组件 0.1.0-rc1

**D69仅作者交付，未导入、构建、自检或运行验收。** wire为1.1.0-rc1，基线B2-D68/1。实际文件身份与下一步确认以[本轮交接](../../../交付文档/D69_B2公共包交接.md)为准，不引用旧公共100或E1/E2成绩代替本包验收。

## 接入用途与边界

显式导入`engine_protocol.semantic`，获得语义Job、非null计划/预期、当前准入、分型事实、原字节位置、覆盖分母、跨事实集引用、严格事件及停止回执的同一套契约。B1根十八文件、版本、导出和index专属schema不改；不能把analyze放进旧index Job。

本包不是语义求解器、worker、supervisor、模型服务或数据库。E0004私有算法没有因此被修改或验过；F01/F02以及真实解析器/资源/退出/提交仍须另版处理。导入不读schema或目标文件、不创建子进程、不联网、不安装或自动注册。首次显式调用验证器才有界读取本包schema和明确委托的固定B1 schema。

依赖只有CPython标准库与固定B1：package0.1.0-rc1/protocol1.0.0-rc1/schema index `9abb3c14de4101580f53eb106338a17251c769402e9f87c4c6725b7ebef9b157`。无需pip、Docker、native、平台或模型。本次未证明运行兼容；计划中的纯公共包验收使用既有`env/d2` CPython3.12.3，不能替代D58 CPython3.12.16/Linux/native验收。作者没有导入第三方代码；新增Python/材料由M原创，B1及已有良性fixture只读引用、原许可和发布权不被重新授予。

## API及输入类型

所有wire值必须经过封闭schema验证；`SemanticRecord`为不可变结构存储，不是认证或准入令牌。原始dict只作为待验证的准确wire输入，任何字段缺失或未知schema均拒绝，没有宽松dict fallback。

| API | 准确责任 |
| --- | --- |
| `schema_catalog()` / `schema_document(id)` | tuple形式40个schema ID；后者返回规范UTF-8文档bytes，固定本地解析，无远程resolver |
| `validate(id,value)` / `decode(id,bytes)` | 封闭字段、严格类型、当前wire、集合排序、数值atom等结构约束，返回SemanticRecord |
| `canonical_record_id(seed)` / `scope_seed_digest(seed)` | 明确类型的seed；只排序声明的集合，保留程序/context顺序，不接受私有repr |
| `make_object_ref(...,scope,producer)` / `make_artifact_ref(...)` | 准确schema/身份/字节摘要；`wrap_ref`附显式family，不获得读取权 |
| `verify_ref_bytes` / `verify_record_ref` / `require_read` | 字节、body/schema/ID/scope与当前M grant/commit各自核对 |
| `validate_semantic_job` | D68的具名参数全部显式提供；`model_descriptors`使用ModelInputs(descriptors,effects)，不能遗漏模型集合 |
| `validate_model_bundle` | 冻结空集合或完整声明模型/effect；当前允许、撤回、许可与适用语言，不执行模型代码 |
| `encode_page` / `verify_directory` | 精确分页/目录/producer身份、当前attempt、规范ID及实际字节；只使用M提供的BoundedReader |
| `verify_semantic_bundle` | manifest/plan/seed/coverage/population、launch producer及来源闭包；并非实际退出或原子提交 |
| `population_plan` / `validate_coverage` | 先保存获准文件人口，再核状态分区与已知/未知分母；不据空结果报100% |
| `validate_origin` / `validate_evidence_closure` | B1原位、分型来源、静态证据DAG及逐边摘要展开；静态可能关系不升级运行确认 |
| `SemanticEventStream` / `encode_event` | attempt＋stream独立seq、strict JSONL及终态；EOF不是退出 |
| `SemanticCancellationLatch` / `validate_checkpoint` | 取消锁存、nonce/期限/完整人口分区与计数；不吞并控制原因 |
| `finalization_decision` | 只给StagingDecision；`commit_authorized=false`永不变；缺OS事实保留unknown |

### M可信上下文不从worker输出构造

`TrustedAdmissionContext`由M注入：now/current_binding、trusted_plan/capability摘要为**实际记录正文SHA**；allowed/withdrawn模型集合也使用descriptor正文SHA。grant、committed工件、trusted_license/deviation集合使用**完整family wrapper的规范摘要**；相同正文SHA不能跨scope获得权限。祖先snapshot必须单独列入，commit状态也独立于grant。

候选release只在明确批准的工程计划中使用；production需要admitted与工程/集成资料。精确依赖、源集、模型/预算/许可全部保留版本。累计图账与live共享峰值分开：匹配之外不得放行；本包仅支持另行明确批准的工程累计偏差，不默认接受E0004口径或加大上限。

### 非wire材料载体

- `SourceEntry(path,language,inventory_entry_ref,content_ref,raw_bytes=None)`：M显式提供获准原文；可通过`source_bytes`参数传原字节，或在该项携带原字节，以支持跨snapshot同路径的不同文件。没有隐式路径读取。
- `ModelInputs(descriptors=(),effects=())`：专门表达D68 Job接口所需的完整模型资料。空tuple仍配有实际空bundle，省略bundle会失败。
- `LegacyFactsetMaterial(header_ref,header_bytes,artifacts)`：原B1 ObjectRef与完整原ArtifactRef/bytes。校验准确目录/页/记录及完整运输闭包，不换protocol/producer/job。不把旧索引候选升级成精确B2证明步骤。
- `ExternalFactsetMaterial(header_ref,header_bytes,directory_bytes,members)`：跨job B2原件及当前grant/commit。实际seed、页和记录都要闭合，不接受只给外部ID或dict的替代材料。
- `PopulationMaterial(document,source_inventory,units,source_entries,source_bytes,previous_documents,external_records,external_source_entries,expected_producer)`：M提供当前/历史人口与源材料；非文件人口必须与实际记录对应。完整bundle必须有`expected_producer`（准确M launch身份），不让worker自报producer通过。
- `PopulationUnit`：dimension/key/source_path/processing_state/semantic_unknown/record_id。函数包括模块体；未知函数总量不填0，overflow占8槽之一，未知callee占128之一。

`population_plan`返回独立、确定身份的**输入文件人口修订**（`population.<digest>`），不是伪造输出factset。其entries_ref固定完整旧source inventory，保留所有未开始文件；后续语义事实人口须追加修订/关联，不把成功输出当初始分母。

`validate_evidence_closure`在D68具名参数之外提供可选`source_bytes`显式字节参数；不用它时SourceEntry必须自带所需原字节。仍缺原件则拒绝位置支持，不猜坐标、不制造index Job。静态witness最多8路径/256步，解释根0、进入callee摘要加1、最多5；缺精确transition保留缺口。

## 工件、资源与停止

页为规范对象＋一个LF；单行含LF≤64KiB、页≤1MiB/2000条。控制对象≤1MiB、总流≤8MiB；原文BOM/CRLF保留，wire不接受BOM/CRLF。目录支持单件JSON与JSONL；跨页ID/路径不重复，最终header/result/目录不进入自身成员，避免自引用。

目录回执只说明声明成员的检查。bundle按保守上界计目录、根与附带人口/seed/coverage；同一root同时已在目录中时可能被保守重复预留，更早拒绝不代表实际文件更大。**M必须另外计量所有实际收集文件、scratch/stderr、原进程与native资源**；不能据包内计数宣称OS峰值或退出已验。OS目标和64发布/8启动轮/深度5仍沿D62，不增加容量。

回执没有落盘/提交副作用。worker finished、取消ACK、schema通过或静态完整都不是OS退出/资源移除。FinalizationContext必须由M提供真实进程退出、清理观察、证据检查等独立事实；即使eligible为true也只是可暂存，不获得数据库提交权，且不会重启或自动重跑。

## 错误和下一层验收

18码见`errors.py`：schema/version/scope/input/reference/integrity/uncommitted、plan/capability/model/withdrawn、budget/provenance/cancel/unknown/task/origin/state均分开。只转换固定B1协议错误，不宽泛捕获BudgetStop或外部回调控制异常；原退出和失败材料由M外层保存。

本轮96方法、12正/24负固定字节及12段675字节良性源码都只编写。没有语法、导入、兼容或运行通过。下一步须用户确认实际包/工具/fixture摘要与一次纯工程验收范围；不要现在运行测试命令，不启动E2B/E3、S2、100/80/36、A1/A2或模型。参考[方法计划](../../../规划/冻结计划/D68_B2_case_plan_v1.json)。
