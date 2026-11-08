# E0004原创良性语义资料（作者版，未执行）

实际根：C:/Users/hegua/Documents/ChatGPT/测试/。目标G-PROFILE/G-ADAPT/G-EVIDENCE。仅供D62 E2A私有作者制品的未来工程复核，不是正式模型库、安全规则、主动探测或漏洞利用资料。

## 来源、许可与可独立判断的预期

这些小程序和中性identity模型由本轮作者新写，内容只有常量、普通字段、绑定、模块、分支、循环、异常和挂起语义。没有复制第三方源码、企业秘密、攻击载荷、SDK模型或真实客户数据；原创新增部分按CC0-1.0提供（不改变既有项目/依赖许可）。无外部材料下载；引用仅为已批准设计中列出的CPython3.12.16语言参考4/6/7/8章和ECMAScript2024第15版受支持子集，未在本轮联网或运行以重新验证。

- semantic_cases.json：案例ID、SD情景、语言、原始文本（含显式Unicode/BOM/CRLF）及文件路径。
- semantic_expectations.json：36项**字面/手算**预期及理由；没有从solver/解析器/被验常量导出golden。
- semantic_fixture_index.json：上述两份资料和本说明的原字节身份、各case源码字节身份及总量。不是公共schema/Job/许可，不收录自身SHA以免自引用。
- support_semantics.py：未来单测显式读取资料、构造合成M内存输入并调用真实B1源字节/原位函数；不创建有效index Job、grant、commit或语义公共协议。

身份SHA计算只为文件记账，不代表语义运行/兼容性验证。原字节编码为UTF-8；源码text按JSON解码后UTF-8编码。对象中的多文件视作一个case，文件数与case数分开；变体不得当新增具名方法。上限128条case、每个源码4096字节、源码总65536字节。实际数值在index及E0004摘要中记载。

## 36具名方法清单

统一前缀verification.security_engine_v2.；以下只列**已编写的方法源码身份**，不是发现/运行/通过清单。

| 模块/类 | 精确方法后缀 |
|---|---|
| test_semantic_lowering.SemanticLoweringTests | test_sd12, test_sd23, test_sd24, test_sd25, test_sd26, test_sd36 |
| test_semantic_cfg.SemanticCFGTests | test_sd04, test_sd05, test_sd06, test_sd19, test_sd20, test_sd21, test_sd22 |
| test_semantic_domain.SemanticDomainTests | test_sd01, test_sd02, test_sd03, test_sd07, test_sd08, test_sd09, test_sd10, test_sd11 |
| test_semantic_solver.SemanticSolverTests | test_sd29, test_sd30 |
| test_semantic_calls.SemanticCallsTests | test_sd13, test_sd14, test_sd15, test_sd16, test_sd17, test_sd18, test_sd27, test_sd28 |
| test_semantic_incremental.SemanticIncrementalTests | test_sd31, test_sd32, test_sd33, test_sd34, test_sd35 |

SD01—03确定覆盖/合流；04—06剪枝/循环/出口；07—10别名/singleton/字段/未知效果；11—12捕获/初始化；13—18真实调用身份/绑定/多目标/SCC/导入图；19—22异常/finally/短路/switch；23—25挂起/不支持构造；26—28原位/证据/中性模型；29—30预算/取消；31—36失效/重绑/冷启动/真实B1拒绝/无原始树。

负例是明确拒绝、exceptional、partial、unknown或断链断言，不用skip/not-run冒充通过。有限域常量为Top时不能反向枚举“仍可能的旧常量”，因此相应断言同时检查来源保留与非精确常量，不制造golden有限集。

SD26手算：UTF-8 BOM 3字节，x后空格/等号/空格4字节，双引号包裹“界”5字节，CRLF2字节，总14；literal半开区间[7,12)。JS未闭合function例EOF14用anchor。该预期在解析前字面写定。

## 明确未执行与局限

没有import、AST/compile、测试发现/运行、工具自检、安装、构建、服务、模型、DB/Docker或网络调用。依赖是否具备、方法能否收集、原生API能否调用、所有断言能否通过均**未知**。同一AI作者编写实现和预期，不能称独立人工审核；M后续需要独立复核、真实环境与新授权。

Budget假时钟/取消callback断言不是20分钟/5秒真实计时，更不是OS退出/ACK/提交；中性模型的合成许可不是正式模型批准。B1拒绝只验证旧真实validator，不声称未交付B2成功。其余unknown应保留分母和缺口，不因资料良性或未运行而记安全。
