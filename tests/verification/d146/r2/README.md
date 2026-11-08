# D146-R2 协调器

本目录只做E0018接续，不修改D146/R1、D145、原资料或预期。实际引擎制品、宿主登记、计划、来源和唯一启动入口仍由M封存。

## API

- `make_coordinator(root=ROOT)` 返回私有模块：`validate_plan`、`verify_binding`、`load_core`、`freeze_oracles`、`execute`等原方法可调用。
- CLI：`runner.py --binding-sha256 <M实际冻结摘要>`。没有准确摘要或实际组成时不运行；本次作者验证不调用该CLI执行路径。
- 产品`0.36.0rc3`，主候选`e0018-i3`，四规则包原字节不变；兼容候选为`e0018-i3-compat15/14/13`。
- 新HOME为`runtime/d146/r2`；binding使用`d146-r2-acceptance-binding/1`，plan使用`d146-r2-phase-plan/1`，顶层最终结果使用`d146-r2/1`。

计划层次：`targeted → new-models（若E18另有材料）→ e0017-models → e0016-models → compat15 → compat14 → compat13 → full-effect → independent`。仅`new-models`可省；full-effect按ID引用同targeted scope，不能缺件后回退派新任务。

## 保留的执行与证据边界

准确SHA加载旧D146协调器，再由其加载准确D145方法。保留Python完整5源＋XML的早效果门及完整两项目scope签名；已完成Python Job不因漏报改称执行失败，效果未齐不派Node。新方法身份和R2入口SHA追加进签名，E17成绩不能借给E18；复用也重核原件和早效果。原typed/notes/普通判据不变，raw、normalized和诊断不加R2字段。

资源继续4GiB、每文件5000ms、Linux2GiB、C/D各2GiB，累计1600 Docker含120清理预留、14400秒，零构建、拉镜像、目标/平台启动或产品AI。

carry JSON使用`d146-r2-carry-budget/1`，严格字段：`schema, source_homes, excluded_homes, frozen_Docker_commands, frozen_wall_seconds, intent_refs, wall_refs, closed_result_refs, maximum_Docker_cumulative, maximum_wall_cumulative_seconds, cleanup_reserve, reset_allowed`。旧来源为D145和D146但排除R2；须绑定31条真实意图、3份wall及其结果，保留旧阻断的墙钟。旧72.35899999993853秒只进carry一次；R2每次真实运行墙钟另累计。Docker总数递归D145＋D146，已包含R2，不能再次加R2。

## 尚未验的内容

纯工程例不能证明E18算法修复、真实原生效果、宿主兼容或生产准入。本目录不读取新独立材料正文；最终E18制品、四组成、完整scope/实际绑定及真实验收回执均待M交接。
