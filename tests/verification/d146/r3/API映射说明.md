# D146 r3 SQLite cursor API验收映射

服务G-ADAPT/G-EVIDENCE/G-RETEST。新增方法`sqlite-cursor-acceptance/0.1.0-rc1`只适用于`targeted/full-effect`的两个既有Python SQL正例；这是验收接口补充，不是算法修复或历史重新通过。

## 依据与边界

[Python 3.12 Cursor.execute](https://docs.python.org/3.12/library/sqlite3.html#sqlite3.Cursor.execute)接受SQL语句及独立绑定参数。[Connection.execute](https://docs.python.org/3.12/library/sqlite3.html#sqlite3.Connection.execute)是创建cursor并调用其execute的便捷入口，两者不是同一个API身份。[PEP 249 Cursor方法](https://peps.python.org/pep-0249/#cursor-methods)提供DB-API cursor协议依据，不能据此认可任意同名方法。

只新增`sqlite3.cursor.execute`＋准确模型`e-dev.sqlite-query`的接受条件；原Connection/DBAPI允许表、case标签、所有旧false原件不变。还须同path/span的公开`model_bound`、原规则/模型SHA、真实来源路径与逐步原字节定位闭合。未知/假设API、错误模型、空来源或不在原case区域均不接受。原生执行和完整产物闭包仍由原监督器核验，本模块不能替代它们。

## 接入

`contract_reference(root)`返回新JSON合同三字段引用。`target_observations(project, report, normalized, requirements, *, phase, root=ROOT, contract_ref=None)`返回兼容原入口的逐项列表；两个SQL行以`observation_matches/accurate_candidate_ids`给新判据，同时分列`legacy_observation_matches/legacy_accurate_candidate_ids`及`api_mapping`依据。不修改report、候选实际API、原requirements或磁盘旧结果。Python beforeNode早观察也须明确phase=targeted；full-effect传原requirements但只复用本轮真实Job。独立评价、旧包、模型及其他case不扩展。

实际R2旧候选仅用于只读工程回放，不充当E19新执行成绩。E19真实使用时另核显式登记新revision与准确父组成；规则/模型原字节保持。当前工程交付没有运行任何源码分析、原生、Docker、服务、目标或产品AI。
