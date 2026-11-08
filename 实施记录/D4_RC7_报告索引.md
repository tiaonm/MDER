# D4 RC7 报告索引（阶段交付，D4未完成）

平台 **v0.4.0rc7**，原基线 `8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53`，报告模板 **v3**。自测、未经独立复核；只记录观察，不做质量/安全判定。分享下表完整ZIP，报告与相对路径证据一起保留。

| 目标 / 入口 | 实际观察 | 核心 / 清理 | 完整证据包 |
| --- | --- | --- | --- |
| target:d4:inventree / flow | 观察一致3 | completed / cleaned | [40698012… ZIP](../runtime/d4/rc7-final-public/20261024T093958Z-normal-d0a6aa2f/originals/normal/inventree/20261024T090659Z-78d67280/flow-40698012-01bf-4b86-84f5-81dbf74b6fdc.zip) |
| target:d4:inventree / openapi | 观察一致1 | completed / cleaned | [4b8e6892… ZIP](../runtime/d4/rc7-final-public/20261024T093958Z-normal-d0a6aa2f/originals/normal/inventree/20261024T090659Z-78d67280/openapi-4b8e6892-92a6-4da6-93f4-8c2bffe9eeda.zip) |
| target:d4:inventree / pytest | 观察一致1；JUnit 1项、errors=0 | completed / cleaned | [d1a91486… ZIP](../runtime/d4/rc7-final-public/20261024T093958Z-normal-d0a6aa2f/originals/normal/inventree/20261024T090659Z-78d67280/pytest-d1a91486-fa88-411b-96be-4b5e1ce34cff.zip) |
| target:d4:inventree / 绑定复测 | 观察一致3 | completed / cleaned | [63885d81… ZIP](../runtime/d4/rc7-final-public/20261024T094114Z-normal-39b6ea0a/originals/normal/inventree/20261024T091638Z-8618fc1a/flow-63885d81-3892-4c4b-bb23-b2960605fa5d.zip) |
| target:d4:paperless / pytest | 错误1；JUnit 1项、errors=1 | completed / cleaned | [28f094bb… ZIP](../runtime/d4/rc7-paperless-failure-public/20261024T095317Z-4ef52235/originals/acceptance/rc7/paperless/20261024T093947Z-56fd63a4/pytest-28f094bb-0d90-48ee-a72e-881b70473b71.zip) |
| target:d4:paperless / openapi | 正式检查0；初始化失败 | error / cleaned | [b314c105… ZIP](../runtime/d4/rc7-paperless-failure-public/20261024T095317Z-4ef52235/originals/report-exports/rc7/failed-paperless-initialization/20261024T095306Z-258857f7/openapi-b314c105-2b1d-45e6-afa3-e9cd19226a02.zip) |

InvenTree 已完成三入口与绑定flow复测。原生schema完整2,379,012字节，SHA256 `9fd22cf425207db2e0b3312495c291da8c6b815bbe7f272b8982bda864a4c0be`；与原件一致，没有裁剪或改写。

Paperless pytest 的“核心completed”表示收到了工具记录；其原JUnit为1项错误，不能解释为测试通过。OpenAPI初始化失败，未取得schema、未执行所选契约操作，标签流程尚未运行。其新ZIP仅重展原 error/cleaned 事实，未创建新Run或补造HTTP证据。

当前六Run/两Scope的85项只读审计满足，仅属于已发生事实的收尾一致性；不满足正式两项目七Run出口。[本地逐包回读原件](../runtime/d4/rc7-closeout-facts/20261024T095452Z-8982b765/local-report-readback.json)列原摘要、JUnit、schema及检查名称。下一步见[D4实施选择第11节](D4_实施选择.md)的有限环境候选。
