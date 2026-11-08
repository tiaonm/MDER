# D147 Codex真实缺口审查与待复核意见

2026-11-08；**G-PLAN / G-SECURITY / G-EVIDENCE**。用户本轮批准“那就开始调用ai吧”。

## 实际结果

复用现有产品 `CodexProvider`，完成 **1次真实AI审查**，不是模拟回复或开发聊天转述。官方CLI `0.167.0-alpha.3.2`，账户类型 `chatgpt`，实际目录默认模型 `gpt-6.1-sol`；使用既有ChatGPT/Codex订阅通道，未调用DeepSeek/API key，未读取或复制凭据。

| 意见 | 原源码位置 | 判定与缺失依据 |
| --- | --- | --- |
| 动态实例化不能据此认定为SQL查询 | dsvpwa/handlers.py:36—37 | `needs_context`；缺模块绑定、构造函数和XML维护权限 |
| 模板文件路径可能越出目录 | dsvpwa/handlers.py:98 | `risk_candidate`；依赖模板名不可信可控、调用方没有有效约束 |
| 导航HTML插值可能缺少上下文处理 | dsvpwa/handlers.py:63、65 | `risk_candidate`；需确认route/title控制权、输出流程与防护 |

共 **2条条件性风险候选、1条待补上下文**；5处引文均在获准源码片段中唯一精确回放。响应结构、引用、既有事实不升级校验通过，`fact_assertions=[]`。

**确认漏洞0、批准经验0、发布规则0。** 引用存在不证明风险成立；只审有限函数邻域，不能据此声明全项目覆盖或准确率。模型未见调用方/XML/类实现，这些仍为缺口。意见保持待复核，不直接晋级规则。

## 输入与边界

- DSVPWA现有**开发回归**资料，不是新独立评估集；原分析为 `e0020-i3`。D146/E21真实验收仍停在Docker前置门，本次AI完成不使E21通过。
- 分析原件：`runtime/d146/r3/run-native-targeted-cc74ba31a1/projects/dsvpwa/project-analysis.json`；SHA256 `c38aa9e53a48df77c8e71af6241d479325c1dd982dfa6e722bf24c26ff454b79`。
- `gap_followup`选区：`context.0726b15febde5ab9513a8457c3cf9c80ed305882a32613040f9ef3203997f572`；handlers.py原字节 `[670,3197)`，2,527字节；片段SHA256 `7653eff5af4a1f7d44104e96678ec1c1ef3784caf5044aa462ee6217cf87662b`。
- 五份原源码按原请求核大小/SHA；选区重新核原字节、跨度、脱敏。发送选区及相关函数/调用/计划/缺口，上下文JSON 50,457字节；未送独立保留集或预期标签。
- `platform_registered=false`：本次是**真实产品适配器调用，不是Broker/数据库/界面全链路验收**，未伪造来源登记、未扩容。
- D113旧被阻断任务与本次项目、快照、任务、片段及动作均不同；旧被阻断任务没有改词、换服务或重试。
- 本轮不改生产引擎、规则、函数模型或平台代码；只新增调用脚本和证据，脚本含中文维护注释。无平台/数据库/目标/Docker启停，不动WSL/代理，不覆盖旧材料。

## 调用与收尾

- 上限：单任务240秒、只读取材最多8次、自动重试0；实际约25.656秒、取材工具0次、推理请求1次。6,000输出token为适配器估算，不是CLI保证的账单硬上限。
- 供应商报告输入59,107 / 输出1,199 / 合计60,306 token，含CLI/供应商指令开销；金额未报，**不补0元**，也不混入当前开发聊天用量。
- ephemeral独立线程，空environments/runtime roots；无执行、文件修改、浏览器或MCP事件。CLI回执仍列本机用户AGENTS来源，不能称完全无全局指令；未继承开发聊天历史。
- 自有App Server退出码0、Job活动进程0、采集线程退出、本地收尾确认；不声称确认了供应商远端取消。
- 首次仅模型目录探测因沙箱不能写CLI自身SQLite而失败、推理0，失败stderr和回执保留；具名宿主权限探测完成后才发送上述一次推理，没有自动重试模型。
- 结束索引35份工件逐份回读大小/SHA一致。AI沿原1.5GiB专属资源门；原生4GiB/5秒门及旧预算未改、未使用。

## 原件入口

[结果](../runtime/d147/ai-20261108-162907-bffc78/result.json) · [AI意见与定位](../runtime/d147/ai-20261108-162907-bffc78/validated-review.json) · [原始回复与用量](../runtime/d147/ai-20261108-162907-bffc78/provider-output.json) · [获准上下文](../runtime/d147/ai-20261108-162907-bffc78/approved-context.json) · [来源核验](../runtime/d147/ai-20261108-162907-bffc78/source-verification.json) · [退出回执](../runtime/d147/ai-20261108-162907-bffc78/review/process-receipt.json) · [隔离回执](../runtime/d147/ai-20261108-162907-bffc78/review/isolation.json) · [工件索引](../runtime/d147/ai-20261108-162907-bffc78/artifact-manifest.json)。

## 下一步

按同一固定源码的调用方、配置和类实现复核3条意见：区分真实输入链、可信配置近似例与未知关系，再形成带正负例、适用范围和来源的**待审核经验**。用户审核后才可进入规则候选、独立评价及不可变发布；模型不自行批准。DeepSeek若要真实运行，在本机配置密钥，不发聊天。

本次不顺带修E21、不启动目标、不自动追加调用；人工人日未知，机器耗时单列。
