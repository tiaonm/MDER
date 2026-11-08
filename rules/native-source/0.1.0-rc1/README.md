# 原生源码规则与函数模型 0.1.0-rc1

这是自研静态规则阶段的数据包，不是 Semgrep 配置，也不是运行时确认器。
实际能力和成绩以 D108 逐项原件为准；本文件不宣布未运行项通过。

## 方法

- 固定 CPython 3.12.16、tree-sitter 0.25.2、JavaScript grammar 0.25.0 / ABI15。
- 复用 D107 已验的原字节定位、语言降低、作用域、控制流、抽象域、跨函数摘要与完成凭据。
- 在新规则阶段显式绑定已导入/构造接口、参数、返回传播和有限转换，不凭同名函数就认定接口。
- 源码只作为字节经 AST/语法树读取，不导入模块、不安装依赖、不加载项目规则、不执行源码。
- 平台保存原生 JSON、规则、模型、组合清单、选择、逐文件状态和容器/管理进程清理回执。
- 原观察是风险候选；模型支持的静态路径不等于运行轨迹、实际到达性或漏洞确认。

## 首批规则与典型模型

|规则|典型目标|关键负例/条件|
|---|---|---|
|native.sql / CWE-89|sqlite、Django cursor、psycopg；pg/mysql/sequelize 查询文本|固定查询文本＋绑定参数不作为拼接候选；SQLite位置参数与Django关键字分开|
|native.command / CWE-78|os.system、subprocess shell；child_process exec/shell argv|shell=False、正常argv、固定命令不按本规则报告|
|native.code / CWE-95|Python eval/exec；JS eval/Function|本地遮蔽同名函数不套用内建模型|
|native.path / CWE-22|open、fs文件接口|normpath/basename/join不能默认清除不可信路径|
|native.ssrf / CWE-918|requests/httpx/urllib；fetch/axios/http|requests.request的URL是第二参数，方法参数不是URL|
|native.html / CWE-79|Markup、mark_safe；响应send/write/end|有限文本转义控制不外推属性、脚本或拼接后的所有上下文|
|native.deserialize / CWE-502|pickle/dill/marshal/unsafe YAML；node-serialize|不把任意同名load或所有YAML读取判成同一接口|
|native.crypto / CWE-327|md5/sha1安全用途线索|usedforsecurity=False排除；缓存/非安全摘要用途仍需复核|

`models.json`中的条目是接口语义记录，不是独立漏洞种类数或每个API的完整正确性证明。
控制例覆盖首批路径、别名/解构、遮蔽、重赋值、参数化、shell开关、转义、包装函数和原字节定位。
真实项目验收复用既有固定 PyGoat v2.0.1 与 NodeGoat v1.4 来源；没有完整逐漏洞真值分母，不能计算总体准确率或声称检出全部问题。

## 明确保留的缺口

- Python实现源码 .py；JavaScript .js/.mjs/.cjs/.jsx。类型声明、TypeScript等不在本包实现分母。
- HTTP输入采用字符串分支模型，框架身份、路由/中间件、实际类型、接收者与运行条件须复核。
- 动态导入、反射、复杂装饰器/类、原生扩展、异步运行和复杂对象转换未完整建模。
- 未建模ORM、Mongo查询/业务权限、模板上下文与其他语言不能借本包结果宣称已覆盖。
- 摘要解释深度5、单元64次发布/8轮SCC及其他原有预算不放宽；未知/部分/未解析独立记录。
- 解析失败、资源不足、取消或证据未闭合不等于零风险；旧包、旧结果、失败原件都保留。

本包数据与适配代码为本项目编写，不复制外部引擎规则实现；外部接口语义依据见每条记录的官方参考。
既有解释器、语法库及其许可原件沿 D58/D107 固定制品保存，不重新分发或推断外部许可授权。
