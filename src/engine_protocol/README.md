# engine_protocol 0.1.0-rc1 · B1-D56/1

wire：`1.0.0-rc1`；规范字节：`se-canonical-json/1`。**D56只写并冻结，尚未导入、运行或验收。** 平台仍0.25.0rc2，没有连接平台、安装本包或批准E1。这里是实际制品，不是已经生产可用的声明。

## 1. 用途与边界

M维护唯一公共协议，E及未来M适配器消费同一准确版本。当前完整交付index所需的共享字节/引用/位置、输入准入、事实/索引/覆盖工件、事件与取消契约，不实现parser、CFG、数据流、安全规则、模型Broker、数据库、runner或发布系统。其余六种任务无启用schema，明确拒绝，不收宽松payload占位。

只依赖Python标准库，按Python3.12环境编写；解释器实际兼容尚未执行。导入不读schema/输入、不注册、不联网/起进程；首次**显式调用**校验时读取随包固定schema，核index与各定义摘要并缓存该准确进程内版本，不热更新追随latest。读取目标资料只收调用者提供的bytes/受限reader，本包不打开源码路径或写任何输出文件。

## 2. 调用层级：不要把schema通过当授权

| 层级/API | 真正做的事 | 不证明什么 |
| --- | --- | --- |
| canonical_bytes / loads_canonical | 有界严格字节、标量/重复键/数值/规范化 | 不验证业务对象或授予权限 |
| decode(schema_id, raw) / validate(schema_id, dict) | 明确schema、封闭字段/严格类型，返回深只读ValidatedRecord | validate不能恢复调用者此前丢掉的重复键/原始字节；原生输入不能先宽松json.loads再声称做过严格准入 |
| validate_inventory / validate_manifest | 清单闭合、纳入/排除、路径碰撞、源身份/profile关联 | 字符串路径检查不证明宿主无symlink/junction/硬链接或替换竞争；M实际打开/收集仍须隔离 |
| validate_index_job / require_read | 从M的显式可信context核scope、批准、就绪、grant、commit与祖先缓存例外 | context不是worker字段，更不是用hash签发权限；M未来认证服务须提供真实事实 |
| prepare_source / validate_span / span_from_view | 原字节UTF-8/BOM/CRLF、坐标、文件SHA；逐行映射 | 不执行源码，不证明parser或语义分析正确 |
| index_coverage_plan / validate_coverage | 固定总体和文件/阶段/能力格分母，纳入状态及缺口闭合 | 不证明解析器已执行；不输出项目安全分数 |
| verify_index_bundle | 完整读取页、逐记录校验、前向引用/定位/作用域闭包、原件与Envelope/coverage关联 | 不独立证明AST/静态关系正确，不提交DB，不核进程/资源退出 |
| EventStream / CancellationLatch / validate_checkpoint | 单Job流身份/连续seq/唯一终态、严格LF、取消锁存和检查点 | ACK/finished不是退出/移除；finalization_decision只是待置于M事务内的纯转移，不实现耐久锁/恢复 |

TypedDict是精确字段的静态类型，不是运行时验证构造器。所有外部对象要走对应decode与上下文校验；ValidatedRecord只是结构结果，没有“已授权/已验证漏洞/当前ready”写权。可通过`as_dict()`取得独立可写副本，不能直接修改内部payload。

## 3. 实际输入与固定化选择

- AnalysisManifest不含自身摘要，Job的manifest_sha256指完整规范字节；旧source清单原字节ref、新SourceInventory与Manifest分开，不重算旧结果。
- ObjectRef、ContentRef、ArtifactRef、InventoryEntryRef、LocalRecordRef是不同类型。所有读取都由准确grant约束；工件存在/hash相同不等于committed或可跨workspace读取。
- Job的index_options.previous_factset_ref显式null或准确ObjectRef；缓存根/成员必须M已提交并再次授权。verify_previous_factset只核输入根，不宣称缓存有效；E还要按源码、前端、分析器、依赖失效与重映射。
- stream_id是M的不可变launch参数，显式传EventStream/未来worker，不由E生成；没有在已批准Job中偷偷加宽松字段。control逻辑根固定为control/cancel.json，schema只描述只读信号，不携宿主路径/命令。
- 三层事实保留，但index只接受syntax与deterministic_inference的具名索引来源；不启用AI假设/model origin、CFG/传播关系或安全观察。
- node/edge/index/diagnostic页分别闭合；每页≤1MiB/2000记录，行含LF≤64KiB。验目录只有全部成员和实际记录读完才返回receipt；不会用声明记录数或空reader“通过”。图内前向引用用两遍有界页读取处理，只保ID/范围等索引，不一次性缓存全部record字典；实际内存/性能仍未测。
- B1索引Scope树和推导前提禁止自支持/循环；这不禁止以后E2的调用图/SCC，后续语义格式需另明确。
- 空源可用source_file，EOF缺失点用DiagnosticAnchor；不用null span或[0,0)伪造token定位。非UTF-8、声明冲突、裸CR布局不静默转码。

## 4. schema与限额

`schemas/index.json`登记41个准确schema ID（含内嵌组件），逐定义SHA和definitions.json原字节SHA；versions.py另固定index字节SHA。顶层Job/事件/profile必须有准确schema/protocol_version；嵌入的绑定、记录、来源等组件只在其指定上下文解释，不是可任意派发的顶层任务。

实际schema使用Draft2020-12的封闭子集；内置解释器仅支持随包实际使用的关键词，未知词汇/远程$ref拒绝，不冒充通用JSON Schema实现。schema_document提供带本地$defs闭包的文档，不访问元schema网址。结构schema与跨对象/字节/时序的语义校验分别保留，不能只跑其中一层。

硬上界来自D55：清单类Manifest/SourceInventory/Directory/Coverage/Envelope/Checkpoint≤16MiB，Job/其他控制对象≤1MiB；文本≤16KiB、深度≤32、安全整数且bool不当int。页和事件另有更小上界。实际新增细化为成员≤16384、覆盖单元≤20128；Envelope/Checkpoint/Coverage等列表属于工件清单，不要求塞入事件行。上界不是本次运行授权或容量保证。

## 5. 使用入口（只作接口说明，D56未执行）

```python
from engine_protocol import decode, validate_manifest, validate_index_job

# raw_manifest/raw_job由M的受控、已捕获通道提供，不能自行取任意文件。
manifest = decode("se.analysis_manifest/1", raw_manifest, max_bytes=16 * 1024 * 1024)
job = decode("se.engine_job_index/1", raw_job)
validate_manifest(manifest.as_dict(), inventory)
accepted_shape = validate_index_job(
    job.as_dict(), manifest=manifest.as_dict(), inventory=inventory,
    policy=policy, budget=budget, capability=capability,
    frontends=frontends, context=trusted_M_admission_context,
)
```

示例是调用约定，不是命令或可独立执行的假服务；上述对象必须由未来M应用层真实提供。没有context/许可/就绪/预算就不派发；API密钥和供应商SDK不进入本包。

## 6. 交付和以后验收

固定源/字节oracle与专属用例见同项目`verification/engine_protocol_v2/`。全部已写未执行，无新JUnit、测试通过数、兼容或生命周期成绩。实际版本/全文件SHA在D56绑定中；不要改本冻结版本后仍沿用其摘要。后续若需修复，另版记录差异与失败原件。

下一步先获得具名工程验收授权，才在准确版本上运行专属用例；不包含OSV/Semgrep/ZAP、A1/A2、目标启动、平台启停或模型。E1仍由用户另批，P0前端/worker制品、许可、资料、资源和模型等未决不因本包存在而放行。
