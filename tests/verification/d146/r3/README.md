# D146-R3 协调接续

`make_coordinator(root=ROOT)` SHA加载准确R2协调器，再沿其既有R1/D145监督逻辑建立私有实例。实际执行、prepare及资源HOME统一为`runtime/d146/r3`，不修改旧默认模块或原件。产品`0.36.0rc4`，主候选`e0019-i3`，四包原字节保留。

API：`validate_plan`、`verify_binding`、`load_core`、`freeze_oracles`、`execute`由返回模块提供。CLI仍为`runner.py --binding-sha256 <M实际摘要>`；本轮作者阶段不调用执行路径。plan/binding/top分别使用`d146-r3-phase-plan/1`、`d146-r3-acceptance-binding/1`、`d146-r3/1`。

阶段：targeted、new-models（可省）、e0018-models、e0017-models、e0016-models、compat15/14/13、full-effect、independent。旧分母、源码、guard/typed/notes保持；full-effect只回读targeted同scope/方法/映射签名的任务，缺件不重新派发。

只有targeted/full-effect及其Python10项早效果使用获准SQL API解释映射。plan与targeted scope必须含`api_mapping_contract_ref`，full-effect引用同一scope；签名另绑定映射合同及实现摘要。通过适配器`api_mapping.target_observations`保留legacy判据，映射后grade另列，不改`precise_candidate`或旧requirements。独立、模型、兼容阶段不开此映射；Python效果未齐时保已完成Job及原件，不派Node。

资源沿4GiB、5000ms、Linux2GiB、C/D各2GiB，累计1600 Docker含120清理预留、14400秒，零构建/拉取/目标/平台/产品AI。carry严格字段沿R2，schema另为`d146-r3-carry-budget/1`；来源D145+D146，仅排除r3，纳入R2已有42意图及4份墙钟，旧总100.70200000004843秒只加一次。总count递归已含r3，不另加R2或R3。

本目录纯工程结果不证明E19已修复真实源码；实际制品、映射合同、四组成、host/唯一CMD及绑定由M封存，真实原生结果另记。本目录不读取新独立源码或标签正文。

E19作者快照已接收：新57项通过；原E18 28、E17 77、E15 77通过，原E16为136/140，四项历史作者假设不兼容原样保留，不能写成全面兼容。这个分类不豁免原25项原生材料或更改其断言。参数别名经未知属性访问后仍可保持unknown，真实原四漏项必须由新运行判定。

低内存时只原地更新根目录同一个`Run-Semantic-Acceptance.cmd`。用户保存并正常退出全部Codex后，从文件资源管理器启动该CMD；保留Docker和代理。M不再尝试由Codex启动一个可能继承其Job的窗口，也不自动关闭程序。跑完重开读取`runtime/d146/r3/run-*/result.json`及同批原件、资源记录，不能只看启动器退出码。
