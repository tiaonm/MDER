# D4 RC6 修订记录

记录截点：2026-10-23 08:12 UTC。**RC6 已冻结并准备新输入，尚未执行业务；D4 出口未完成。** 本记录不改架构、规划或已确认的实施选择，RC5 及全部失败原件保留。

## 范围与授权

用户已确认 [D4 实施选择 §8](D4_实施选择.md) 的完整候选：[确认原件](../runtime/d4/approvals/readiness-v2/confirmation.json) SHA256 `391a55e8f3b1862a81e76dc25569a173076ca3d36c5f8214741d30bc8b61fa5c`，绑定[获批原文](../runtime/d4/approvals/readiness-v2/specification-original.md) SHA256 `c2db70356f1d465cee9700801dc442f448173bb2c39e3fa0aaba3bf54c8f70ef`。

本次只修小块日志增量采集及失败时的完整性标记，并将两项目现有 readiness 间隔由 2 秒改为 15 秒。仍最多 5 次、单次超时 5 秒，原 Run 期限 1800 秒；不增加 HTTP 次数、五层预算、权限、依赖、检查项或自动重试。不使用 `--skip-checks`，不放宽原 pytest、OpenAPI 闭包或业务 oracle。新独立库、Scope 和运行根的后续准备与执行须另留真实记录。

## RC5 故障与原报告收尾

RC5 的首批只有两个 Run：pytest `a32c74a4-afc8-4651-bf54-8b2ee2d6ca0b` 为 `completed / cleaned`，原 JUnit 为 1 passed；OpenAPI `4ae11fc3-b555-4632-bddb-282470c84f29` 为 `error / cleaned`，错误 `SUPERVISOR_READINESS_FAILED`，五次 readiness 均 `WORKER_CONNECT_FAILED`。未取得原生契约、未执行正式契约操作，flow、复测和第二项目均未执行。原观察中的正式 `checks=[]` 保持原样。当前证据不能断言日志采集缺陷是应用未监听的唯一原因，也不能保证延长间隔必然成功。

原验证器在完成状态守卫处停止，未导出失败 Run 报告。平台外固定导出器仅两次调用原 `/report`，使用冻结 RC5 的原渲染器导出新投影；没有新 Run、派发或提交，原核心状态、Observation 和证据字节前后不变。[导出结果](../runtime/d4/rc5-readiness-failure-public/20261023T080952Z-e9ec181c/originals/report-exports/rc5/failed-readiness/20261023T080239Z-92bcb192/export-result.json)保留 `formal_run_accepted_as_completed=false`。

[公开原件核对](../runtime/d4/rc5-readiness-failure-public/20261023T080952Z-e9ec181c/local-verification.json)已收回 **15 个原文件、2 个自包含 ZIP**，无秘密整件排除；两 Run 的原 signed receipt/journal 另存，ZIP 各含完整原 intake/manifest，包内相对链接及全部文件摘要逐项核对。

| 原报告包 | SHA256 |
| --- | --- |
| [RC5 pytest](../runtime/d4/rc5-readiness-failure-public/20261023T080952Z-e9ec181c/originals/acceptance/rc5/inventree/20261023T074605Z-d0d9c390/pytest-a32c74a4-afc8-4651-bf54-8b2ee2d6ca0b.zip) | `f83e6385db323008fea776003969975ec288d30b5be80878eb22c297fa02f81d` |
| [RC5 OpenAPI 失败报告](../runtime/d4/rc5-readiness-failure-public/20261023T080952Z-e9ec181c/originals/report-exports/rc5/failed-readiness/20261023T080239Z-92bcb192/openapi-4ae11fc3-b555-4632-bddb-282470c84f29.zip) | `d4ad86c1552111fa0d280aa23f5cf43f36d21c49f63c6bc5b8060331ab2e8114` |

[原故障批次只读 DB 审计](../runtime/d4/rc5-readiness-failure-public/20261023T080952Z-e9ec181c/originals/database-audits/rc5/readiness-failure/20261023T075613Z-6d43d1ff305e/result.json) SHA256 `955e62ae4426685ce465be1feff861208d352a46d1b2f19467cf63e7ab5f8aea`，**33/33** 满足，证明这两个原 Run 的状态、账本、锁及证据一致。它不是首项目 4 Run 或最终 7 Run 出口审计，原固定出口守卫未改。

随后 RC5 正常 Control 与 InvenTree Supervisor 各走一次正常 mTLS shutdown，原 PID/cgroup/监听结束后精确非强制移除并归档句柄：[实际结果](../runtime/d4/environment/20261023T080255Z-retire-closed-rc5-failed-readiness-pair-4dc95503/stdout.txt)确认 `cleanup_confirmed=true / shutdown_requests=2 / signals_sent=0`。原事件位于指定 guest 本轮根下 `operator-events/20261023T080256Z-b622d921/{control,supervisor-inventree}`。未强杀、未全局 prune，原库及原业务事实保留。

## 实现与针对验证

Worker 原先以 `BufferedReader.read(65536)` 读取子进程管道，小输出可能等到满块或 EOF 才可见。本次改用 `read1(65536)` 及时保存已有原字节，保留每流大小上限；启动/读取失败时不再把空输出标成完整。命令结束、非零退出、截断与采集错误仍分别记录，未新增日志解释器或项目专用脚本。

修复前的[针对失败](../runtime/d4/components/worker-streaming-before-20261023T080401Z-401f28e3/result.json)原样保留；修复后的[针对结果](../runtime/d4/components/worker-streaming-after-20261023T080425Z-242fc9b0/result.json)与[57 项具名索引](../runtime/d4/components/worker-streaming-after-20261023T080425Z-242fc9b0/named-checks.json)为 **57/57 满足**，未使用网络或执行第三方项目。其检查包括进程仍活跃时小块及时落盘、两个流独立边界、截断与读取失败完整性、原非零退出、正常空输出以及既有 Worker/Supervisor 生命周期。

首次完整 Linux 批次 `component-rc6-20261023T080651Z-f253b4ab` 因外部组件 runner 漏登记新增测试模块而在白名单守卫处拒绝：[原 stderr](../runtime/d4/components/component-rc6-20261023T080651Z-f253b4ab/acquisition-20261023T080812Z-79b5a2c3/originals/runtime/components.stderr)、[原失败结果](../runtime/d4/components/component-rc6-20261023T080651Z-f253b4ab/acquisition-20261023T080812Z-79b5a2c3/originals/result.json)保留。该批正式组件执行数为 0，不能计入通过；原 shape 只读检查单列。容器自然退出 1，原 PID 结束及精确非强制移除确认，`cleanup.confirmed=true`。

外部白名单登记修正后，以新批次 `component-rc6-20261023T080858Z-8864eb8d` 执行：[164 原件回收核对](../runtime/d4/components/component-rc6-20261023T080858Z-8864eb8d/acquisition-20261023T081000Z-5ceb6a39/acquisition-verification.json)确认平台 **406/406**、外部工具 **44/44** 满足，均零跳过。具名组件结果与原日志在该回收包中，不以旧批次成绩替代；本批执行进程自然退出 0，原 PID 结束、Docker Pid0 及精确非强制移除确认。原创建未启动/挂载顺序输入的只读形状核验亦单列；没有 Docker 恢复或真实项目执行。

## 冻结与项目输入

[正式冻结记录](../runtime/d4/baselines/platform-0.4.0rc6.freeze-record.json)对应完整 **46 文件**；[冻结核验](../runtime/d4/baselines/platform-0.4.0rc6.freeze.json)未命中两项目标记。只读发布位于 `releases/platform-0.4.0rc6`，旧 RC5 目录与原基线保留。

| 绑定 | SHA256 |
| --- | --- |
| [RC6 原执行基线](../runtime/d4/baselines/platform-0.4.0rc6.json) | `803ee836a8a516f84e70ae044ee1b10d65045ddc7ac4a0abb16797d6c5ab7eb7` |
| [实测平台完整 map](../runtime/d4/components/component-rc6-20261023T080858Z-8864eb8d/tested-platform-map.json) | `7efcda7153c195c1f81d0a81900cd2a26901592a80b4f825d47981fb7f51c645` |
| [宿主来源归档](../runtime/d4/baselines/platform-0.4.0rc6.source-basis.zip) | `7fc9f16557dd9947d19dc81cd83c6dd25eff9bae832e0dc97f02185f7d7a9e3f` |
| [新六 YAML 输入基线](../runtime/d4/input-baselines/readiness15-v1.json) | `fe901e0fcaaf2c7ce866912478e6c1140f2996eb59985ba5ea7fdab02306c532` |

两项目仍各三个声明式 YAML；新输入保存在 `verification/projects/d4-readiness15/`，仅两份 `startup.yaml` 的 `readiness.interval_seconds: 2→15`，其余四份原字节不变。旧六文件不覆盖，初始数据、用例、业务/契约预期及原上游源码/锁/镜像不调整。

[指定 guest 的输入准备结果](../runtime/d4/input-preparations/rc6-20261023T081123Z-60e6af33/transport-result.json)实际退出 0，保存新六文件与原输入摘要，`old_inputs_unchanged=true / changed_yaml_files=2 / unchanged_yaml_files=4`；新 pending registry SHA256 `762483185b147cd4e8e6a81964b5c39d0aedea24867ff321e3c463ca4b2dbb24`。该步骤只沿用并核对登记的源码摘要字段，明确 `source_tree_rehashed=false`，**没有重新计算两项目全树摘要**；不能把字段未变写成新一轮全树实测。没有启动容器或写数据库，pending 不等于环境已准备好或项目已接纳。

## 尚待执行与限制

截至本记录截点，RC6 真实业务执行 **0**。后续仍须在同一 RC6/同一原基线及固定新输入下，完成新独立环境的真实预检、第一项目三入口和绑定 flow 新 Run 复测，随后立即以相同平台及原基线完成第二项目三入口，核对每 Run 原事实、五层预算/锁、全文件及源码输入前后摘要和真实收尾。RC5 的 pytest 成绩不转算 RC6；组件、故障收尾和报告重导均不代替这些出口。

只使用已指定 Kali，本轮不扫描公网、不扩权限或依赖、不自动重跑未知业务。报告只记录观察，不作独立质量/安全判定。本轮实际人时仍为 `null`（未登记）；机器时间保存在各原结果中，不据此推算人日。**D4 继续进行，未宣布完成或独立复核。**

## 2026-10-23 08:35 UTC 追加：readiness已越过，原 schema 因大小截断

以下覆盖前文08:12截点的“尚未执行业务”，不改当时记录。[RC6 首项目原批次结果](../runtime/d4/environment/20261023T082745Z-read-rc6-three-entry-outcome-63f39b71/stdout.txt)现有两个 Run：pytest `80c0c429-44b8-4434-9a4c-9e4bce1245f5` 已完成；此处没有重算其原 JUnit，不补写具体 passed 数。OpenAPI `3d1addb1-c9c5-4b93-b59f-7c4c90e00157`、operation `9631ee6f-155d-4d79-b4c8-848d20ec2ced` 为 `error / cleaned`，签名执行错误 `SUPERVISOR_CONTRACT_SOURCE_UNAVAILABLE`、cleanup确认。流程、绑定复测和第二项目均未执行；本批仍失败，不能将两个 Run 写成三入口通过。

[原 action及日志摘要](../runtime/d4/environment/20261023T082843Z-read-fixed-rc6-failure-codes-and-hashes-1f9139af/stdout.txt)确认三次初始化、SUT/helper启动、第2次readiness满足后派发1次schema请求；所选契约操作与比较均为0。SUT已有非空增量日志，下列仅为原文件事实，不把日志内容解释为原生契约通过：

| 原日志 | 字节数 | SHA256 |
| --- | --- | --- |
| stdout.log | 1797 | `00932eb7199d0e3be725b92f89a5480c8918de53bd08f6f433e4ddc0d03279c0` |
| stderr.log | 1507 | `8c5f6291bd6b3c5fa8776bf60b594ccb8a339c97fc44cb74e7feddd381e5b1dc` |

[固定schema四文件诊断](../runtime/d4/environment/20261023T083323Z-read-fixed-rc6-schema-capture-3ebd6b58/stdout.txt)显示原 `GET /api/schema/?format=json`、`Accept: application/json`，HTTP200/JSON，声明 Content-Length **2,379,012**；实际捕获 **2,097,152** 字节、`body_complete=false`、`WORKER_HTTP_BODY_TRUNCATED`。这是RC6已冻结的2 MiB正文上限触发；不是新的路由、身份或就绪故障。没有取得完整schema，也未进入其解析或所选响应闭包验证，不能用该截断前缀补造完整source文件或契约结果。

[故障收尾只读审计](../runtime/d4/environment/20261023T083512Z-audit-fixed-rc6-schema-size-failure-af4ff158/stdout.txt)实际退出0，33项满足、unresolved=0，绑定原 manifest SHA256 `f60531546ac7349c1a1eade9a2850625cf7a70c7c1b0753a1191a2b27d081971`；guest审计原结果SHA256 `fc7ae26c3638e760b8d26eea82363778e42f38aed0e945a7952f3986ee3752a9`。这是原两Run故障收尾核对，不满足首项目4Run或最终7Run出口，原验收守卫未放宽。

仅将“原生schema文档2→4 MiB”的[精确候选登记于实施选择§9](D4_实施选择.md#9-原生-schema-文档大小差异与有限上限候选2026-10-23待确认未实现)：用途由已授权schema action确定，采集/隔离解析/原source证据及导出全链一致；普通HTTP/XML/日志/JSON2 MiB、闭包深度32/4096节点、全文100000节点和证据总8 MiB/128文件均不变。当前**待确认、实施0**，没有改RC6原基线或输入、没有应用4 MiB或重发请求。即使批准，仍须新RC7/新DB/Scope及两项目同版从头运行；不能保证完整原生闭包受支持，其他不支持差异须再提出。**D4仍未完成，实际人时仍null。**

## 2026-10-23 08:42 UTC 追加：原件回收、XML核对与本批服务退休

[本批公开原件核对](../runtime/d4/rc6-contract-size-failure-public/20261023T084112Z-593c45b3/local-verification.json)已回收 **15个原文件、2个ZIP**，无秘密整件排除；逐项验证原字节摘要、ZIP声明成员及包内相对链接，未重写原件。采集器明确 `signatures_verified_by_collector=false / database_commit_verified_by_collector=false`；这是原件回收，不是新增独立验签、DB核验或独立复核。

[原pytest ZIP](../runtime/d4/rc6-contract-size-failure-public/20261023T084112Z-593c45b3/originals/acceptance/rc6/inventree/20261023T082318Z-66854979/pytest-80c0c429-44b8-4434-9a4c-9e4bce1245f5.zip) SHA256 `be97a0a4bae80f5ae927a4c8004c0cdd22e89044b33114026795861f6dfff19a` 的[本地XML只读核对](../runtime/d4/rc6-contract-size-failure-public/20261023T084112Z-593c45b3/junit-readback.json)现已完成：原 XML SHA256 `9b9157c1199de24a6715448ff9c9091f9319300bc2b2c9da1ee1062ae0b10ae0`，仅1条 testcase `StocktakeTest.test_action`，failure/error/skipped均0。此项补充前文尚未核XML的缺口，只属于该原RC6 Run；不转算未来版本或扩大到上游完整测试。

失败OpenAPI Run继续保持 `error / cleaned`、正式操作0。固定外部导出器两次只读调用原 `/report`，采用原冻结渲染器，生成[新的失败报告投影](../runtime/d4/rc6-contract-size-failure-public/20261023T084112Z-593c45b3/originals/report-exports/rc6/failed-contract-size/20261023T084059Z-926c9532/export-result.json)，不新Run/派发/提交、不重跑业务、原事实不变。[自包含失败ZIP](../runtime/d4/rc6-contract-size-failure-public/20261023T084112Z-593c45b3/originals/report-exports/rc6/failed-contract-size/20261023T084059Z-926c9532/openapi-3d1addb1-c9c5-4b93-b59f-7c4c90e00157.zip) SHA256 `ca59c08e019bc2cfe950fde0576099bb0bce9b88c6c652cdffaf57bcf387b5db`，保留原schema四文件的截断事实，不补造完整source或契约观察。

[本批原DB审计](../runtime/d4/rc6-contract-size-failure-public/20261023T084112Z-593c45b3/originals/database-audits/rc6/schema-size-failure/20261023T083512Z-e2483886c79f/result.json)原字节已回收，**33/33满足**、`unresolved_scoped_runs=[]`；这是原两个Run故障收尾的一致性核对，不是首项目4Run/最终7Run出口，不能以采集或报告重导新增验收成绩。

08:41:24 UTC，本批正常Control与InvenTree Supervisor经原身份/责任门禁各走一次正常mTLS shutdown，原PID/starttime、cgroup及监听结束、DB/文件前后门禁满足后，精确非强制移除并归档handle。[实际退休结果](../runtime/d4/environment/20261023T084124Z-rc6-schema-failure-retire-7034660b/stdout.txt)为 `cleanup_confirmed=true / shutdown_requests=2 / signals_sent=0`；原事件在指定guest根下 `operator-events/20261023T084124Z-0caec817`。这证明本批服务的实际停止与退休，不宣称统一信号handler或完整应用优雅退出能力已实现。

PostgreSQL保留；RC6 bootstrap已自然停止，其句柄尚未退休，不能写成已清理。旧RC4临时Control仍为已停止但保留container/handle/pending的状态，本次没有触碰。**D4未完成：flow/绑定复测/Paperless仍为0，§9继续待确认、实施0，实际人时仍null。** 未重发schema或应用4 MiB上限，不以本次收尾宣布D4验收完成。
