# security_engine — E1 源码事实与索引库

版本：`security-engine/0.1.0-rc1`；私有语法 IR：`e1-syntax/1`；私有索引：`e1-index/1`。

**当前状态：仅完成作者交付，尚未导入、解析、构建或运行验收。** 这是第二版后续安全分析、AI 研判与规则积累共同使用的源码事实底座；不是已有安全规则的替代品，也不因本次编写而启用到平台。80 个专属方法及其良性资料已编写，执行数为 0。

## 1. 固定依赖与职责

沿用 D58 精确冻结，不使用范围依赖或自动升级：

| 组件 | 固定身份 | 用途与边界 |
|---|---|---|
| 公共包 | `engine_protocol/0.1.0-rc1`，wire `1.0.0-rc1`，`B1-D56/1` | 直接消费公共类型、授权、schema、原位、分页和事件校验；未复制公共 wire |
| Python | CPython **3.12.16**，目标 `linux/amd64` | 标准库 AST；显式选择 Python 3.8—3.12 语法，属于 best-effort 语法限制，不承诺旧解释器语义兼容 |
| JS 绑定 | `tree-sitter==0.25.2` | 真实原生解析器，不用正则代替语法树 |
| JS grammar | `tree-sitter-javascript==0.25.0`，ABI **15** | JavaScript、ESM、CommonJS、JSX；不接受 TypeScript |

精确 wheel 文件、发布方 SHA、基础镜像 manifest/config 与许可来源见只读的 `规划/冻结计划/D58_E1_dependencies_v1.json`。本轮没有下载轮包、基础镜像层或生成自定义 worker；本库的版本检查不能替代轮包实际字节、许可、ABI 和运行环境验收。现有 Windows CPython 3.12.3 不是这个新 worker，不修改它，也没有取消精确解释器门。

`tree-sitter` 固定绑定源码表明：字节串输入会忽略 progress callback；因此前端采用**可调用只读字节输入**并传入 progress callback，协作观察取消/期限。该做法来自固定版本的[官方 parser.c](https://raw.githubusercontent.com/tree-sitter/py-tree-sitter/e2a5b21449c30c6a4fb49a55567a4699c3271f10/tree_sitter/binding/parser.c)，不是本轮实测结果；原生调用仍须由 M 的硬期限及进程隔离兜底。节点字段参考固定版本的[官方 node-types.json](https://raw.githubusercontent.com/tree-sitter/tree-sitter-javascript/44c892e0be055ac465d5eeddae6d3e194424e7de/src/node-types.json)。

## 2. 模块与真实处理

- `source.py`：仅按已授予的引用读取 manifest 成员；核原字节大小/SHA；拒绝编码不符。BOM、CRLF 的视图规范化后，仍映射回原始 UTF-8 字节、行及 byte column。未知语言不会借视图工具被提升为 JS 支持。
- `ir/syntax.py`：内部不可变语法项、作用域、绑定、导入、导出、调用和诊断；源身份及确定性 ID 不混入运行 ID。没有另写 SourceSpan 或公共协议。
- `frontends/python.py`：真实 AST、函数/类/异步/推导式/词法绑定、相对与别名导入、调用候选；只解析，不执行模块、装饰器或目标语句。
- `frontends/javascript.py`：真实 Tree-sitter 遍历、词法/var 绑定、ESM 与字面 CommonJS 导入导出、JSX 语法、调用候选；ERROR/MISSING 转诊断，不当空成功。
- `index/project.py`：manifest 内模块、作用域、符号、导入和静态调用关系；跨文件仅做可说明的词法关系。缺失/外部/动态接收者、重绑定、星号导入、条件绑定、歧义及循环均保留原因，**不按名字相同就断言精确调用**。
- `index/dependencies.py`：版本/语法/实现/依赖内容键、反向依赖失效、受授权的私有内存解析复用；文件集合增删保守地全失效。实现或依赖改变不复用旧解析。
- `boundary.py`、`artifacts.py`、`worker.py`：仅 `index` 任务，B1 输入准入、覆盖分母、真实 NDJSON 页面/目录/摘要、工件、检查点与事件；未开放其它任务。
- `limits.py`：协作计数、期限、取消锁存与有限收尾；不伪装成宿主资源监管器。

不做 CFG、数据流、调用 SCC/摘要、安全规则执行、AI/经验库/评估、项目启动、HTTP 请求、动态检查、平台/数据库/界面或发布准入。E1 的导入循环处理不等于 E2 的调用图 SCC。

## 3. M 接线接口

外部仅使用已冻结 B1 对象，不接受项目提供的命令、模块名或插件函数。

1. `boundary.RawInputs` 持有 job、manifest、inventory、policy、budget、capability 和 frontend descriptor 的精确规范化**字节**。
2. `boundary.Launch` 持有 M 提供的 `ep.AdmissionContext`、`ep.ArtifactContext` 及不可变 `stream_id`。授权/时钟/提交/发布状态不能由材料自行声明。
3. `worker.run_index(raw, launch, *, source_reader, artifact_reader, stage, event_sink, control_reader, clock=None, previous_cache=None, cache_context=None)` 是纯库调用，不是 CLI 或服务。
4. `source_reader(ref, limit)` / `artifact_reader(ref, limit)`：M 提供按引用的受限只读字节；引擎先核 read grant，随后核实际字节。不自行打开宿主路径或跟随项目外链接。
5. `stage.create(relative_path, bytes)` 必须排他创建；`stage.read(relative_path, limit)` 只读不可变已暂存原件。M 所有的路径、持久提交和保留责任不由 E 偷接管。
6. `event_sink(canonical_event_bytes)` 接收 B1 验证的事件字节。`control_reader()` 返回 `(canonical_control_bytes_or_None, trusted_now_utc)`；控制包不是普通目标输入。
7. 返回 `Result` 含已校验结构的 envelope/artifact ref，以及仅供可信 M 内存使用的 private cache、reused/invalidated 路径。`staged_bytes_only_not_process_exit_commit_or_production_admission` 不是运行退出或持久提交回执。

本包顶层仅导入版本常量；解释器门、native 版本/ABI 和输入处理在显式函数入口进行。未提供自动执行入口、安装器、容器控制、宿主路径读取器或生产授权生成器。工程支持资料里的合成授权只供未来专属用例，不能用于真实目标准入。

## 4. 原位、证据和未知边界

- 公共 token 位置来自非空原字节 SourceSpan；EOF/缺失节点使用公共 `DiagnosticAnchor` 进行内部位置验证，不伪造长度为 0 的 token。
- **CR-E0002-01（未接受）**：B1 DiagnosticRecord 的 origin 暂无 anchor 变体。导出 EOF 诊断时采用真实 file origin，并在 message 明示 `anchor.offset/line/column_byte`；不加未定义字段。未来要机器可读 anchor，须 M 接受 CR 并另版公共包。
- 公共诊断按“文件＋处理阶段”归组，保留计数、原因与首个位置；私有 IR 保留更细的解析项。不能宣称公共报告列出了每一处解析错误位置。
- B1 索引 key 有长度界限，使用带类型的确定性摘要 key；完整路径/名字保留在源 origin/节点，不从哈希反推源码。
- 候选目标最多 128 个，premises 最多 160 项；超过则明确未解析，不把截断集合标为精确。重新导出/模块解析深度有上限。
- Python 赋值别名、运行期装饰器结果、JS 动态属性、任意 receiver、package exports/npm 完整解析、类型语义均不在本轮证明范围；未知保留为候选/未解析，不能自行补值。
- 引擎生产者调用 B1 bundle 校验，只证明本轮真实字节与投影结构闭合，不是独立证明解析正确、漏洞存在或运行结束。

## 5. 缓存与重启

公共旧 factset 只有在 M 明确提供跨 job grant、提交状态及所需 lineage 后，才按真实目录逐页读完并核摘要。匹配 SHA 不会自动颁发读取权限。

复用的私有 IR 是 **M 持有的不可变内存对象**，须另有 `CacheContext.allowed_private_digests` 许可；公开 factset 没有足够私有绑定信息，不能从它猜造私有 IR。当前源码仍重新读字节、核 manifest；复用只减少解析，输出原位重新绑定新 snapshot。重启后私有对象不存在即正常全量解析，不宣称跨进程恢复命中。

## 6. 资源与停止责任

固定 D58 上界：1 GiB memory、2000 mCPU、总计 20 分钟、单文件解析 5 秒、协作取消观察 100 ms、5000 文件、单文件 2 MiB、总源 100 MiB、50 万节点、100 万边、4096 工件、512 MiB 证据、1 MiB stderr、8 MiB 控制输出、0 网络/模型请求/自动重试。可以下调，不自动提高。内部遍历深度 256。

这些数字是预算/作者约束，**不是本轮测得的容量**。M 还须落实 read-only root、非 root/无额外权限、无网络、PID/磁盘/内存/CPU/native 硬期限、原进程退出/移除及磁盘持久化。本库没有替 M 证明这些条件。

取消已观察后锁存；结束输出有最多 2 秒的协作收尾。输出/通道/硬终止失败仍可只留下不完整工件，不虚构正常终态，不自动重试/删除；M 必须保留碎片、退出码及未知责任。迟到取消与提交竞争、真实进程生命周期、重启回读仍须独立具名验收。

## 7. 交付与后续门

实际文件集合、摘要、自引用排除和未执行记录以 `实施记录/引擎窗口/E0002_E1实现与实际摘要.md` 及 `交付文档/引擎窗口/E0002_E1交接.md` 为准。未修改公共包、旧规则、历史、平台/根依赖或路线。

下一步先由用户确认 E0002 **实际绑定**；再由 M 准备单独的物化与验收计划：精确轮包/新 worker 制品、许可/SBOM、实际 ABI、公共包在新解释器上的验收和 E1 80 方法及日志/失败保留。安装、构建、自检、导入或执行均须新一轮明确批准，不能借本 README 自动进行。不进入 E2。
