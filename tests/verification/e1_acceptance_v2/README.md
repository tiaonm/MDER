# E1工程工具0.2.0-rc1：显式本地构建器适配

**D66作者交付，尚未导入、语法校验、运行方法、取件、构建或ABI。** 编写32项适配方法，H8独立8项；旧公共100/E1 80仍沿原清单，不继承任何成绩。当前没有新worker。

## 1 本版解决什么

- 把D60的隐含当前context、隐含builder和写死default，改为准确绑定现有 `desktop-linux` context/builder/node与本地Linux命名管道。
- 所有Docker调用显式携带同一context，inspect按准确builder名读取，build带同一 `--builder`；核driver=docker、单节点、endpoint、running与linux/amd64，不放行任意名称或remote。
- 用D65真实stdout的原字节回放编写正负例；采用 `buildx inspect [NAME]` 的文本格式，不假设inspect支持JSON格式参数，不bootstrap、不create/use、不改全局选择。
- 同步修正显式context前缀对本次创建责任识别、超时unknown及旧原件操作回读的影响；不把argv固定下标当无前缀命令。
- 资源观测每项先存投影再判门；不足时保留真实数值，不再只留末尾异常。Windows4GiB可用、Linux2GiB可用及磁盘门、worker2CPU/1GiB/PID64等不降低。

选择与限额见 [profile](../../../execution_profiles/e1_engineering_v2/profile.json)，实际制品范围见 [D66绑定](../../../规划/冻结计划/D66_S2_adapter_binding_v1.json)。旧 `verification/e1_acceptance_v1/`、旧profile和D60全部只读，不把本版成绩回填旧版。

## 2 代码、输入与版本

`collect_once.py`、`receipts.py`、`test_supervision.py`及recipe复用旧版结构并独立版本化；`adapter.py`为无进程创建的确定性选择/投影/命令识别模块。新目录不是另一套B1 wire，不修改engine_protocol或security_engine。

本版AuthorBindingSha256使用D66实际JSON绑定文件的**原字节SHA**。与D60 Markdown内JSON的规范化摘要口径不同，不得互换。绑定排除自身，固定15个新源码/配置/资料成员及原D59/B1/E1引用；上下文只复制准确成员和原固定最小资料，不复制整仓或E2新内容。

`case_inventory.json`只扩本工具32方法并把原8个H方法映射到本版包名；公共100和E1 80的原方法清单与预期不变。`fixtures/`的D65原件是回放输入，不是本轮或未来环境已就绪的证据。

## 3 可选阶段与批准

| Phase | 内容 | 单次上界 |
| --- | --- | --- |
| Adapter32 | 标准库确定性正负例及真实文本回放，不启动Docker | 32方法、120秒、Docker0 |
| Materialize | H8一次、真实宿主预检、固定依赖、一次build/archive、一次ABI及原资源退出/移除 | Docker最多24，墙钟1200秒 |
| Public100 | 同一实际worker上的原公共100 | 单独批准、Docker最多12 |
| Engine80 | 同一worker的Public100通过后原80 | 单独批准、Docker最多12 |

入口为当前目录 `manage.ps1`，必填Phase、RunId、D66作者摘要、准确外部审批文件及其原字节SHA，Plan仍指原D59。审批只允许位于 `runtime/e1_acceptance_v2/approvals/`，结构仍为 `e1-tool-execution-approval/1`，由M登记真实用户批准；Adapter32/Materialize的materialized_binding_sha256为null，100/80必须提供实际worker原件，Engine80另须原Public100回执。

每个Phase用新RunId/排他marker，不自动进入下一个阶段、不自动重试。将来若用户一次明确批准“Adapter32通过后Materialize一次”，外部M监督先核32逐方法/退出，非全通过就不派发S2；工具本身没有隐式链。不要以帮助、dry-run、导入或当前README作为本轮执行授权。

## 4 宿主、证据与未决

只支持已运行的现有Windows CPython3.12.3＋真实用户宿主Docker Desktop/WSL2；拒绝LOCALAPPDATA被重定向的受限启动，不自行修Docker、起WSL、换builder或改资源。新worker仍Linux/amd64、CPython3.12.16、tree-sitter0.25.2与JS grammar0.25.0及原hash lock，无新依赖。

未来输出在 `runtime/e1_acceptance_v2/RunId/`，保存原字节、事件、逐方法、JUnit、退出、失败和原ID移除。预检分阶段保context、engine、builder与资源投影；不把部分预检文件当完整preflight通过。活动VHDX与历史数据不删除，marker/失败保留；CLI退出不代替daemon操作结束，unknown仍保留责任。

未验：本版语法/32方法/H8、当前可用内存、DockerRootDir在已运行WSL命名空间内的可见性、实际归档层格式、wheel/notice完整性、ABI与真实退出/移除。宿主隔离/ACL或精确材料不满足时仍停止，不猜数据路径或降低门槛。下载仍按固定压缩材料计，Docker完整传输/内部重取unknown；新物化身份为local image/config＋Docker archive/manifest，不伪造OCI发行摘要。

## 5 静态资料来源

[Docker inspect](https://docs.docker.com/reference/cli/docker/buildx/inspect/)说明可指定builder名称；[build选择](https://docs.docker.com/reference/cli/docker/buildx/build/#override-the-configured-builder-instance---builder)及[context inspect](https://docs.docker.com/reference/cli/docker/context/inspect/)支持显式选择/读取。文档只支持接口设计，不证明本机新代码兼容通过；本机既有格式依据D65原件。
