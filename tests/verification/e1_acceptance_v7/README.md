# E1 ENV工程工具 0.2.4-rc1：实际镜像身份与归档适配

D84新增独立版本，派生自D82的0.2.1-rc1；旧工具、B1/E1、规则、预期与失败原件均不改。作者状态与实际执行成绩分开，当前结论见D84记录，不从本说明补通过。

## 修复范围

真实Docker 29.9.2的image inspect.Id是目标清单摘要，而不是配置摘要。D84旧批因此在构建前拒绝，实际基础镜像清单和配置字节分别仍符合D59固定摘要。不能改固定摘要或只用标签放行。

- image_identity.py读取实际docker save归档，不解包到文件系统。核OCI目标/清单/配置的原字节摘要及大小，逐层核存储字节、解压后diffID和实际inspect的RootFS链。
- 同时支持当前OCI gzip/未压缩层和旧Docker未压缩归档；未知压缩、歧义目标、多平台、链接、重复/越界成员均拒绝。原归档1GiB界限不提高，解压累计也限1GiB。
- 基础镜像依旧精确固定为D59清单623674…1487与配置37ccb5…bc05；worker核实际build IID、metadata、inspect及保存字节。不把本地OCI清单说成已发布到注册表。
- 容器创建仍使用同一实际目标ID；原CID/标签、创建时目标、已验证配置及可用的实际manifest描述符分别核对。不将不同概念的两个摘要强行比较，也不接受任意另一个镜像。
- 真实资源、只读namespace观察、审批、取消退出、日志、失败保存及逐方法判据不降低；Windows4GiB、Linux2GiB与原磁盘门保持。

本包27源码/配置/资料成员，实际绑定为规划/冻结计划/D85_E1_span_ENV_binding_v1.json的原字节SHA，排除绑定自身。新增24项纯正负例保留生成的良性材料；这是工程校验，不是新客户安全能力或真实ENV通过。另有旧32适配、16资源方法沿新包名回归；H8在Materialize内执行。公共100/E1 80仍是原D59清单，不增删方法。

## 显式执行与范围

阶段仍为Adapter32→Materialize→Public100→Engine80。工具不自动串行后续阶段、不自动重试；M可依用户已批准整项范围，在前置全过后显式派发。每阶段新Run/新审批，不覆盖失败；必要普通工程修复独立版本后续验，不冒称同一源码已通过。

运行入口manage.ps1或同一collect_once.py --host-phase显式CLI；准确根、绝对D59 Plan、D84实际作者SHA、外部审批及其实际SHA都必须提供。审批位于runtime/e1_acceptance_v7/approvals/；100/80必须绑定真实materialized-binding，80另核真实Public100原件。

仍仅用现有宿主CPython3.12.3、本地Desktop/WSL2的desktop-linux引擎与builder；不启停或重配Docker、安装宿主依赖、复制整仓/秘密/历史到worker。固定Linux amd64、Python3.12.16、tree-sitter0.25.2、JS grammar0.25.0不变。取件按固定压缩材料计；Docker传输和内部重取unknown，不补0。

Materialize原上限24 Docker命令/1200秒、一次构建；100与80各12命令；原生worker串行1、1GiB/2CPU/PID64、无网络、只读根/获准输入、持久证据。只停止移除本轮精确CID，不碰旧镜像和其它运行。全部结果保存在新runtime批次，实际退出/移除未核实就不提交通过。

## 依据

- 本地原件：D84旧Materialize实际inspect输出、同一基础镜像只读save归档；前者不是配置字节证明，后者逐字节校验后才闭合。
- [Moby实际实现](https://github.com/moby/moby/blob/master/daemon/containerd/image_inspect.go)提供设计参照，不冒充已获取本机精确commit源码；本次精确v29.9.2 tag网页未取到，不作本机源码匹配证明。
- [OCI配置与diffID定义](https://github.com/opencontainers/image-spec/blob/main/config.md)、[清单定义](https://github.com/opencontainers/image-spec/blob/main/manifest.md)。

这些来源不替代本轮实际构建、ABI、100/80或E原生12/M生命周期8具名成绩；生产准入与旧F03/F05缺口仍保持。

## rc2：当前BuildKit实际元数据

rc1实际构建/归档已成功且worker原字节闭合，但当前build metadata没有containerimage.config.digest，只有实际target descriptor及digest。rc1因额外假设拒绝，保留原件。rc2要求build IID、digest和准确descriptor与实际inspect/已验证归档相互匹配；若config.digest实际存在仍必须精确匹配。两种证明都缺失或不一致仍拒绝，不把缺字段补值。新加4项工程正负例，固定依赖/100/80/资源与清理判据不变。

## 0.2.4-rc1：公共包身份不随工程工具升版

上一批真实ABI已过，Public100派发后在方法开始前发现旧工具把B1 PACKAGE_VERSION误写成工程工具版本，导致正常的冻结B1被拒绝。新public_identity.py仅依据已哈希固定的D56包0.1.0-rc1/wire1.0.0-rc1/B1-D56/1及准确导出/路径核身份，工具版本独立。新增8项专属身份正负例，不修改B1或原100方法。旧失败、实际容器退出/移除与已过ENV独立保留，不回填为本版成绩。

## D85：单文件跨度修订制品

e1-span/0.1.0-rc2修订制品仅改变SourceUnit.span的非空/有序/类型/视图边界前置检查，保留EOF anchor。原security_engine/source.py、B1、原100/80源码和预期全部只读，基础API导出仍0.1.0-rc1以保持原契约；不能把新制品当原E0002字节通过。

source_revision.py只接受准确单文件源映射：宿主先核旧源码与修订源码；构建context时保留旧原字节到明确baseline路径，并将新源码作为正常security_engine/source.py文件投影。新作者绑定/context/image/运行原件同时记录修订制品版本、来源、目标及各自摘要。worker在导入前同时复核新文件、原字节与原用例清单；不改sys.modules、不运行时替换类、不跳过摘要、无宽松fallback。

新增8项跨度正负例及16项源映射契约，在显式生产形态的独立最小context中运行；不作为原80通过。最多追加2个新修订批/2次构建，原Docker总额240不变；原100/80必须在同一实际新镜像中逐项重做。只运行本轮固定工程材料，不启动平台/目标/模型或E2/M原生组。
