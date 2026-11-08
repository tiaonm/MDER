# E20 连续接线工具

工具版本 `d146-engine-continuation/0.1.0-rc1`；拟产品 `0.36.0rc5`、方法 `e0020-i3`。这里是必要接线和工程验证，不是安全效果已通过。

## 不变边界

- 执行HOME仍为 `runtime/d146/r3`。新plan/材料/绑定位于其 `engine-continuation-e0020` 子目录；不生成新预算账。
- 旧carry为42次/100.702秒；R3失败6.172秒、已执行E19的35.984秒与233秒管理保守占用继续累计。目前58次/375.858秒；4GiB、5000ms、磁盘门和1600/14400总预算不变。
- 内部管理授权仍引用89aa首跑和exact5闭合材料；外层新方法另引用991fa资源绑定，二者不得混成同一个身份。
- 原生launch/helper/health检查全部保留。只追加准确五项管理闭合，未知orphan继续拒绝。
- 六个明确M宿主路径允许changed子集；每项必须有准确CAS前像、VersionStore来源及当前after。其余旧306+2314成员不变，旧绑定保持原字节。
- 唯一根CMD保留，冻结前备份后原地更新，真实masked摘要仍核；不新增启动入口。

## API与前置条件

1. `tools/native_i3_followup_v4/compose.py` 固定父E19的14866摘要/416成员及原worker/四旧包。真实E20 manifest/ZIP尚未提供时不能组合、登记或冻结；作者范围仅 `engine_revisions/e0020_parameter_identity_rc1/`。
2. `prepare.main(engine_manifest_ref, method_refs, root=...)` 接收实际三字段manifest ref和准确四角色安装ref。旧源码、case与分母全部复用原字节，原E19十模型另名 `e0019-models`；E20模型仅实际材料存在时生成。独立20项只另封方法metadata，不读正文推导标签。
3. `freeze.main(host_transition_ref, root=...)` 核本轮plan、候选和前像后冻结新绑定、更新原CMD。调用者应在函数返回后保存stdout，不将活动日志自绑定。
4. `runner.make_coordinator()` 及 `verify_binding(sha)` 可作纯身份回读；真实执行仅沿本轮M授权与资源门。没有新方法同签名完成Job不能回用旧E19成绩，full-effect只复用本轮targeted同Job，不fallback派发。

## 阶段

targeted → E20新模型（可省）→ E19原10 → E18原8 → E17原12 → E16原25 → compat12/28/20 → 同Job full-effect → 原独立20。

Python早效果不齐就停止，不为保分母跳Node或伪造通过；原25 native不因作者用例差异被豁免。不启动目标、平台或模型，不构建或拉镜像。所有旧结果及失败原件不改。
