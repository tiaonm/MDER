# B-017安全旁页合并器0.1.0rc1

只离线汇编固定摘要的旧delivery-v3和新B-017原件，不访问目标或公告源。
原D6/D7/D8全部成员字节及12条映射边保留，新增b017_blackbox分组，不改RC7/质量模板v4/原生Run。
使用冻结release和完整基线；dependencies.lock.json必须在冻结前绑定B-017生产者完整基线。
入口 merge.py --workspace <根> --baseline <本版基线> --source-archive <B017 ZIP> --source-sha256 <SHA256> --output <新的runtime/security-delivery目录>。
先复算B-017原件、派生精确字节、秘密覆盖与形态，再生成相对链接/manifest/README及全包形态审计。
每种来源的目标、时间和计量单位分列；HTTP候选保持无法判定，不引入黑盒漏洞确认或安全阴性结论。
旧包没有新执行；本包形态扫描不是全包秘密逐值扫描。Docker API级收尾不等于VM内独立OS或应用事务核验。
