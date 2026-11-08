# 安全合并器v2：D8离线分组接线

版本0.2.0rc3。复用且核验原冻结合并器0.1.0rc1的完整6文件及原D6/D7两包；保留八条旧映射及D8四条映射。质量v4、RC7及原包不改。rc1断链、rc2夹具可被误计入统一值的预览及原基线保留；本版修正夹具统计，总表补D8并链接包内实施进度，仍不生成正式合并包。

摘要schema升级security-sidecar-summary/v3，映射仍v2。夹具行normalized_code/normalized_verdict为null，报告统一值为“—”；原判定与fixture_evaluation只供夹具回读。组denominator/counts只统计controlled_run；真实分母0时四个counts均null，不补0、不冒充未执行结论。夹具个数单列；真实/夹具混合输入也不能将夹具计入真实统计。

新增来源先由冻结D8离线工具重算scope/HTTP/审计、逐值回执集合、真实收尾的声明绑定、派生schema/来源及实际包形态，再渲染既有格式的D8分组。已存result或true布尔不能替代原件。默认拒绝offline_fixture；组件演练必须显式AllowOfflineFixture并在报告正面列真实样例0。

本版出口是离线报告/规范化预览，不发布新的正式合并ZIP，不把夹具视为实际D8。正式统一交付仍需真实D8运行及整体包门；所有输入只读，预览输出为全新runtime/d8子目录，缺件、源改变和超界均失败。共享300秒/16MiB/4096成员上限保持。

入口Invoke-SecurityMergeV2.ps1要求本工具和D8离线工具各自基线。生产D8源还须给出其原冻结producer release/baseline，不能借本工具制造执行事实。
