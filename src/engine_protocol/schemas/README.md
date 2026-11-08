# B1实际schema目录

版本：wire1.0.0-rc1，包0.1.0-rc1，B1-D56/1。**文件已写，尚未运行schema/工程验证。**

- definitions.json：Draft2020-12根文档及41个封闭$defs，包括index完整输入/输出与内嵌组件，不含AI/学习/评估任务payload。
- index.json：wire schema ID→definition名/规范定义SHA，另绑定definitions.json原字节大小/SHA、包/协议版本；它自己的原字节SHA固定在versions.py，无循环自摘要。
- schema_registry.schema_document(id)显式返回对应闭包；不自动访问外部URL、寻找新文件或宽松跟随未知版本。

内置校验支持：type（严格bool/int）、const、enum、properties/required/additionalProperties、items/长度/uniqueItems、整数/字符串上界、pattern、oneOf/anyOf/allOf及本地$ref。定义内未知关键词拒绝；不是通用schema插件执行器。日期真实日历、行列/hash、scope/权限/commit、覆盖关系与时序须继续走对应上下文API。

41包含内嵌组件，不表示41类检测能力。schema通过不等于实际授权、引擎能力正确或运行结束。所有后续消费者须绑定D56实际文件身份，不复制一套wire，不按目录是否存在推定兼容通过。
