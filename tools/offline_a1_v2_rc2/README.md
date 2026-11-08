# offline-a1/0.2.0-rc2：严格分帧小修订

D51 仅实现和冻结，**尚未执行工程52或新版A1**。平台源码仍为0.25.0rc2；本目录是独立工具版本，旧`tools/offline_a1_v2`不变，D50工程32通过/A1未接受的事实不回写。

## 修订内容

- `framing.py`：固定Linux单配置原生输出允许点+LF及零新增目标+LF记录，然后必须是单一UTF-8 JSON对象。正数新增目标不在范围，直接拒绝；不查找第一个花括号、不清洗任意日志。
- 边界：stdout≤512KiB，进度前缀≤4096字节、≤64记录、最多1个完成文件点，额外目标0。纯JSON允许无进度；BOM/CRLF进度、非法计数、截断、多对象、重复键、非有限数、尾随垃圾均拒绝。普通元校验CLI只允许纯JSON，不沿用原生进度协议。
- `verdict.py`：先验证原始stdout/stderr的base64与SHA、完整捕获，再按角色分帧。原3正常/13原生规则诊断身份与位置/6元校验组合/15实际路径/17顺序命令及清理判据不变。进度点不是已处理覆盖证明。
- `owner.py`：另存原始流、记录和`framing.json`字节偏移/长度/SHA；分帧失败保存`framing-error.json`。最终结论仍由完整原件及清理事实独立求值。
- `test_engineering.py`保留原32项预期；只换新工具和输入锁位置，材料读取显式引用旧29份YAML原字节，不重新生成。`test_framing.py`新增F01–F20，6正14负，含D50原始190字节回放、工程完整17记录正例及缺覆盖负例。
- `run_engineering.py`按原32/新20分组输出52项日志、用例与JUnit；同次新绑定的52项全过才允许A1，不能使用D50旧32回执。所有入口默认不执行，仍需用户确认实际摘要和具名预算。

## 已冻结输入和未执行边界

输入锁：`verification/offline_a1_v2_inputs/0.2.0-rc2/input-lock.json`。
真实回放：同目录`replay/expected.json`；原流副本190字节，原件及失败保留，回放不会把旧A1改为通过。
绑定：`规划/冻结计划/D51_offline_A1_rc2_actual_artifacts_binding_v1.json`。
主机依赖、固定镜像、原13规则、29YAML、3/2/8/6 schema组、15显式路径和隔离强度均保持；5份镜像侧代码加入framing模块。

新20项变体作为具名用例内subTest，不另增分母。除真实历史回放外使用工程合成数据，不是新的原生观察或目标源码检查。工程52与A1都待验；默认失败即停、无重试，不自动开启A2。

## 待确认后才使用的入口

在项目根目录PowerShell，确认实际绑定完整SHA后，先执行一次工程52：

```powershell
& .\env\d2\Scripts\python.exe -X utf8 -B -m tools.offline_a1_v2_rc2.run_engineering --execute --confirm-binding-sha256 '<已确认的D51完整SHA>'
```

仅同绑定52项无失败/错误/跳过后，使用该次真实`result.json`绝对路径执行一次A1：

```powershell
& .\env\d2\Scripts\python.exe -X utf8 -B -m tools.offline_a1_v2_rc2.owner --execute --confirm-binding-sha256 '<同一D51完整SHA>' --engineering-receipt '<该次工程result.json绝对路径>'
```

当前禁止运行以上命令。未来一次A1最多17条顶层原生命令（3正常+13预期拒绝+1元校验CLI），必要资源管理另留原件；不虚算CLI内部进程。停止/失败仍须核原资源退出、移除、完整ID不存在及helper无未知。新结果只增不改，失败不自动换参数或再试。

## 已知缺口

新分帧和52项尚无执行成绩；D50只有首个正常命令，不能证明其余16条或整个新方法兼容。若实际协议、原生rule_id/位置或覆盖不满足冻结要求，仍按失败保存，不由本地预期补值。本次不进行A2、容量、构建、平台启停、目标启动或任何其他回归。
