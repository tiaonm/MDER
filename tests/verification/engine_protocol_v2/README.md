# B1专属工程资料与用例（D56已写未执行）

本目录只对应engine_protocol/0.1.0-rc1及wire1.0.0-rc1，不包含E引擎用例、校准/保留集或任何实际目标运行。没有执行过import、语法、schema或unittest；测试方法数、向量数只是写作清单，不是通过数或安全覆盖。

## 固定资料

- fixtures/index-input.json、golden-projection.json、bundle_members：M手工设计的良性赋值源码及语法/索引投影，验证协议全链；不是实际parser产生的原件。
- fixtures/authority.json：**明确合成的M上下文oracle，不是真实批准、就绪或DB提交回执**；用于测试可信context缺失/篡改时是否拒绝。fixture里的implemented=true不登记任何真实能力。
- canonical-vectors.json：7个正向字节oracle和14个负向原流；正向expected_hex手工给定，SHA只对该固定字节计算，没有调用被测codec得到期望。
- source-vectors.json：3个UTF-8/BOM/CRLF坐标正例、EOF anchor和两项非恒定位移映射；依据原字节人工列举，没有运行AST/Tree-sitter。
- fixture-index.json：固定资料的大小/SHA，排除自身自摘要。修改样例必须新版本，不为求通过覆盖原件。

## 用例组织

test_b1_contract.py按canonical/schema、引用/grant、原字节定位、工件/事实闭包、覆盖分母、事件/取消和能力准入分组。support.py只在将来被明确执行时加载本目录具名资料，拒绝任意路径；变异在内存中重封身份以隔离语义拒绝，不修改固定原件，不用旧hash先失败冒充目标断言成立。

用例包含：非空全链/真实逐记录消费断言、空reader负例、空目录、断写/错摘要、跨scope/未提交、未知schema/任务、错坐标/编码、前向引用/作用域循环、分母闭合/不继承标签、终态/取消锁存及失败后禁止忽略坏流再继续。它们不模拟真实进程退出、容器清理或数据库事务成功。

## 将来的具名执行方式——当前不要执行

只有用户另行批准后，才可在项目根目录使用既有解释器，例如：

```powershell
Set-Location -LiteralPath 'C:\Users\hegua\Documents\ChatGPT\测试'
& .\env\d2\Scripts\python.exe -X utf8 -B -m unittest verification.engine_protocol_v2.test_b1_contract -v
```

这条命令会导入并执行公共包/用例；D56没有运行它。执行授权须绑定实际D56制品，原始stdout/stderr/退出码及失败材料另存，不自动安装、构建、重试或启动任何服务/目标。标准unittest不自动生成JUnit；若下轮需要JUnit，先明确结果采集方式，不能把现在的写作清单当JUnit。
