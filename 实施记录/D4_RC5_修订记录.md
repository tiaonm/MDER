# D4 RC5 修订记录

状态：已获用户确认，实施中；尚未冻结、部署或验收。原RC4发布、原基线和全部失败原件保留。

## 范围与授权

依据统一《未知与残留核清》§9，不再另建单案补充。用户确认原件为 [confirmation.json](../runtime/d4/approvals/stopped-removed-v1/confirmation.json)，SHA256 `7679ab5369560b55779501a9c24b370bed10ad081272ee23c5022a05d30a785d`；获批规格原字节SHA256 `f61a01222135101f45a573c382944dfe042dc4d4fc7ae7fa6240c3ab4b2875c0`。

- 增加容器 `stopped_removed` 只读复核，原操作不start/stop/rm/发信号，不重试业务；追加独立签名resolution，原证据、CAS/取消序号、Observation/index、预算及锁在原核心事务收尾。
- exec在命令/解析产物写完后自然退出；普通CLI10、daemon宽限15、stop RPC25、监听探针15、最终cleanup总限180秒，各以绝对deadline约束客户端退出与采集。第一次停止失败诊断有界持久保留。
- 不改项目源码、原锁、业务oracle或三YAML；不增加检查项、公网扫描、权限、信号例外或五层消费预算。
- 两真实项目必须在同一新冻结平台与原基线从头跑三入口及首项目绑定复测，不能移用RC4诊断或组件成绩。

## 原始事实与接入

[完整manifest/journal/unknown/公钥](../runtime/d4/stopped-originals/20261023T065343Z-b90ab257/acquisition.json)只读回收；manifest为PG JSONB规范化UTF-8+LF物化，原HTTP字节没有补造。原journal SHA `c01b3ab2bd67f808692c2b7678aa0022a0ff0f97aa9cd077e81d00d585036ba1`、unknown原字节SHA `79c1c4320b75548518e4fdc967c474f84c524b61c109212fdb4161c7c627b885`保持不变。此次只读时Run为cancel_requested/pending/row_version7；收尾分支以真实DB事件序号为准。

原RC4临时Control已停止但其container/handle/pending保留，不重试此前被拒的删除/归档组合。新管理profile选独立loopback18557/18558，仍原Scope、原RC4授权主体和证书，原执行/新管理版本与基线分列；正常新版本保持原18553/18554。统一管理handler/init/journal仍为B-012，不冒充本轮实现。

## 验证与未完成

实现与针对组件由各原字节记录；完整Linux快照、正式冻结、真实只读核清、核心提交审计、两项目与最终退出仍待逐项追加。未满足/未执行不得写通过；机器时间不推算人时。

## 2026-10-23 07:36 UTC 阶段追加：冻结与原操作核清已完成，D4 继续进行

以下为后续真实事实；前文实施中状态按当时记录保留。RC5 的[正式冻结记录](../runtime/d4/baselines/platform-0.4.0rc5.freeze-record.json)绑定完整 **46 文件**及原基线 SHA256 `693d28f0584d76791b518d0632a72aadf33074328d8ae955a560140703054b1e`。对应[Linux 原件](../runtime/d4/components/component-rc5-20261023T071527Z-58c90ea5/acquisition-20261023T071653Z-5967ec5c/acquisition-verification.json)中，平台组件 **397/397**、外部工具 **33/33** 满足，均零跳过；本批容器自然退出及精确非强制清理确认。首次冻结在来源归档前缀断言处失败、未写平台文件或基线，另保留[原失败](../runtime/d4/baselines/platform-0.4.0rc5.freeze-attempt-failed.json)，不改写为成功。

冷构造预检的[第一批失败](../runtime/d4/environment/20261023T072929Z-cold-stopped-rc5-services-edc87560/stdout.txt)发生于实际隔离形状核对：Docker 在 host PID 模式自动附加 `SecurityOpt=label=disable`，外部验证器未接纳这项固定事实。没有调用管理 API、业务或发信号；该预检进程随后自然退出 2，另经[精确非强制退休](../runtime/d4/environment/20261023T073124Z-retire-naturally-ended-cold-worker-6686fbb1/stdout.txt)确认收尾，原失败保留。修复仅在平台外按角色核对允许的精确 SecurityOpt；[v2 两角色结果](../runtime/d4/stopped-resolution-public/20261023T073351Z-59e3552f/originals/operator-events/20261023T073225Z-b1d57e53/cold-preflight-summary.json)均 `constructed=true / worker_exit_code=0 / cleanup.confirmed=true`，实际构造 `d4_recovery_proof` 与 `d4_recovery_control` 后自然退出。这不是 DB、TLS、管理路由或业务执行验收。

07:32:47–49 UTC，[真实管理客户端](../runtime/d4/stopped-resolution-public/20261023T073351Z-59e3552f/originals/acceptance/stopped-removed-rc5/20261023T073247Z-14959fb5/result.json)执行退出 0，**56/56 具名检查满足**，机器耗时 2.221130166 秒；不是 59 项。原 Run `a4cb226f-6fd3-4360-aa84-12cfee1edca3`、operation `71417056-0b45-4911-96a0-e35dd8e46a38` 的 `stopped_removed` 只读证明完成，管理提交后为 `cancelled / cleaned`，原业务执行没有重复。真实 `cancel_seq=2 < resolution_seq=3`；Run、Task、Attempt 各沿 **CAS 7→8→9** 追加 cleanup 与取消终态，ExecutionOperation 同步原回执及新 resolution 镜像，不补造原执行回执。

[执行后只读审计](../runtime/d4/stopped-resolution-public/20261023T073351Z-59e3552f/originals/stopped-resolution-audits/20261023T073308Z-after-2ac37610/result.json) **14/14 满足**，采用原库 `quality_d4_rc4`、运行角色、READ ONLY repeatable-read 事务。逐项包括：

1. 实际事务只读级别、原库及运行角色。
2. 原 manifest 与已签名 unknown 不变。
3. 唯一 resolution、Observation/index、intake 与原业务 action。
4. 原事件前缀、actions/progress/receipts 与取消事实不变。
5. 真实取消序号、三个核心实体连续 CAS 及 Operation 镜像。
6. 十条 reservation 已结算、五层原 start 消费不退款。
7. 原隔离 target lock 已释放。
8. 新管理签名与原 RC4/新 RC5 基线分别绑定。
9. 原五份 intake 字节和缺失检查保持原样。
10. 五个 committed Artifact/ObjectVersion 的原字节摘要。
11. 独立十二文件管理证明包与签名摘要。
12. Observation/Completion 保留原错误、cleanup 历史及空正式判定。
13. 原 manifest/unknown/journal 原字节 SHA256 未变。
14. 原 RC4 的 45 文件与 RC5 实际完整文件集合仍符合各自原基线。

原五文件已原字节提交，正式 `checks=[]`、`nodes.started=1`，`coverage.pytest={errors:null,failures:null,records:null,skipped:null}` 未回填。原 XML 的一项 passed 仍只是原工具事实与独立管理说明，不变成已执行正式检查；原第一次 stop 的缺失诊断也没有补造。原 unknown 及全部失败历史保留。

[251 个公开原件清单](../runtime/d4/stopped-resolution-public/20261023T073351Z-59e3552f/acquisition.json)已回收；[自包含管理 ZIP](../runtime/d4/stopped-resolution-public/20261023T073351Z-59e3552f/originals/acceptance/stopped-removed-rc5/20261023T073247Z-14959fb5/management-record.zip)的 SHA256 为 `fd5a91ac08354fd43ca3d6e90ed1492856a52058b80bcb3d933d0530caa0bc63`。回收核对、客户端检查、核心审计与组件成绩分列，不相加冒充检查覆盖或独立复核。

截至此阶段，新正常 RC5 已完成[私有 profile 准备](../runtime/d4/environment/20261023T073523Z-read-rc5-profile-result-8c54e884/stdout.txt)、[新库创建](../runtime/d4/environment/20261023T073549Z-read-rc5-database-result-8c1e1d96/stdout.txt)及[五迁移](../runtime/d4/environment/20261023T073624Z-read-rc5-migration-result-c522c3cd/stdout.txt)，正常 RC5 业务执行仍为 **0**。后续须继续同一 RC5/同一原基线的三入口、首项目绑定复测及第二项目；本记录不宣布 D4 完成，不填写或推算人时，也不把组件与原操作核清作为跨项目出口。
