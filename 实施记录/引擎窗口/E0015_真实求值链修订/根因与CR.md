# E0015：真实形状断点、裁定及验证边界

日期2026-11-07（Asia/Shanghai）。本轮服务G-SECURITY/G-EVIDENCE/G-RETEST。准确父D141 SHA `6b5b73969264f3e9baa2a65d590385100af8a2144b457d7f9212e3214e5b50e2`。旧E0014与D141失败/预期均只读。

## 来源及使用边界

用户经M批准仅本机只读D141 scope精确列出的13份源码，逐source_ref大小/SHA核后作为development_regression。核对JSON只列身份，不含正文。未读取dataset参考标签/比较预期、未搜索其他目标；私有正文不进入测试、规则、模型、ZIP或聊天。历史private目录不改，这批资料不再声称独立未见评价。

M实际D141结果仍是原生原创28过而真实三处缺候选。本轮没有既有arg.sources、normal或sink到达轨迹，不能把缺观测补成空或TOP，也不能把以下静态推导冒充已经发生的运行轨迹。

## A：祖先环境与前置求值

真实形状在敏感文本组装之前存在模块可变聚合读取、嵌套推导/索引、展示join和字面format；包装lambda还捕获模块main配置。旧开放函数从空祖先store起，fallback只恢复函数/导入，已声明普通祖先单元被当成确定unbound，可能在敏感调用之前中止。前置展示的推导式结果不直接进入SQL，故没有强行实现完整推导式或把可变表灌成精确常量。

通用修订只在state没有该单元、fallback仅missing、layout确有祖先声明且owner不是当前函数时采用未知环境：value|unbound，JS var为value|undefined，let/const保留可能TDZ。保留初始化/异常gap；显式state中的missing、当前local遮蔽、未声明external、模块自身先读后赋值均不变。两层format和原lambda摘要继续承担实际参数传播，不加按名称透明包装器。

同时修正conditional/logical在条件或必须求值的左侧已确定异常时仍求后续枝、甚至复活normal的错误；支撑父边只记实际求值枝。规则专用source/format/callee也不在已abrupt路径造值。没有增加预算、没有从TOP任意补造具名来源。

## B：inline模块成员构造

真实Router构形是字面require结果直接取成员再构造，而非先给模块起别名。旧member_key只接受name根，constructor_modified把call根None直接当变更，后续路由/中间件/末处理器无法获角色。

新归一只接受真实未遮蔽的字面外部namespace及静态成员、唯一别名/ESM；inline、别名和跨文件同一外部包成员共用改写键。任意工厂call根、动态模块/成员、假包自报和原型/成员替换仍拒绝。constructor调用登记和实例派生复用同一门，不允许一个拒绝另一个仍model_bound。

原创资料保留boot→Router登记工厂→中间件→末相对导出handler四模块，var声明、模块顶层inline构造、导出包装函数内post、多实参登记、嵌套输入及命令文本变量和第二回调槽；不是E0014短别名例。

## C与CR-E0015-01：用户/M已批准可能身份风险

真实聚合链在字段装配之前就有未知实例生命周期I/O及Promise链，随后有目录枚举/过滤/forEach、动态键、关联回调及对象逃逸。固定factory不能证明目录闭全集或没有继承关联/访问器副作用；晚静态写仍不足以证明唯一API身份。旧blocked/原型/逃逸门不放宽。

用户明确接受“明确标识的可能风险候选”，M批准另版如下：

- 仅新0.2.3显式descriptor `e-i3.possible-sequelize-query` / `hypothesis.sequelize.instance.query` 启用私有possible_calls。旧0.2.2/0.2.1没有该descriptor时，关系、条件规划和候选全部关闭。
- 必须有批准构造、词法接收者、最新明确静态字段写、导出时序、唯一relative require消费及query调用的真实精确Origin链。普通unknown.query、未知RHS、缺初始化、明确query/原型/descriptor/字段反向覆盖、前置导出和缺位置均拒绝。
- 未知I/O/loader/computed/escape仍真实gap，只允许“若字段和query仍保留该实例”这一明确假设；绝不写入proved calls。公开同span调用保持resolution=unknown、model_id/model_role=null，原unresolved/opaque及失效理由不删。
- 实际正常参数求值之后，只有已登记source_token与非空原实参证据父边路径才发布。callee/返回值、I/O/回调和异常保持未知；诊断不能补候选或支撑路径。
- 固定summary为`可能接收者身份未证明；`+原rule.title，reason为同一固定前缀+原rule.reason；repair/severity/cwe不改。candidate_only、review_required=true、evidence.partial_static，gaps必须含possible_receiver_identity与具体失效理由。M负责严格准入及醒目标识，不把假设标签叫已绑定API。
- 规划只能据本次具体原件假设安排所选条件SQL分析，公开调用仍未知，不强制all selected；地图截断后不引用不存在的公开call，缺失call时不发布要求map互认的假设候选。

这是另版语义裁定，不是把旧guard或原预期改成新成绩。M将分别以新代码+旧包显式兼容组成复验原28/20；E本轮没有重跑旧全组，不宣称兼容已经通过。

## 诊断接线（内部，不是公共wire或证据）

security_engine.diagnostics.capture由M显式安装observer；E默认关闭、不写stderr。白名单原事件schema e-eval-diag/1、prefix NATIVE_I3_EVAL_DIAG。M包装job身份，E原事件不改。每个原span先核完整B1身份再投影六坐标，file级/错误span不补造。只记真实ID、API/model、source tokens、unknown/init/types及normal/sink/选槽/拒因，不记常量、实参值、堆、源码或秘密。

512事件/512KiB/8KiB行含prefix+空格+UTF-8 compact JSON+LF；observer调用尝试即扣账，抛错不返还，不假称日志已落盘。阶段配额、去重与首normal-stop/结束summary留额，未知观测为null。已登记但未观察eval的site仅记registered_eval_not_observed，不推因果。M实际wrapper使用max_events=511并保留其closure第512行。诊断开销仍计原预算，不改变4GiB/文件5000ms。

## 实际验证与失败保全

本轮E仅串行低开销纯IR/算法/元数据，CPython3.12.3、30秒子进程及原字节日志：diagnostic-01为22/22；js-author-01为36项中33通过、1失败、2错误；js-author-02为37/37；author-01为73/73；integration-01为4/4；最终author-02为81/81。批次不累加。

首轮1失败是新fixture误把同目录同名文件当成bare Node包替代；只改新fixture为真正相对require，保持无候选原预期，并补bare导入不受同名文件影响正对照。2错误是新may helper调用私有emit多传unknowns关键字；按已冻结签名修调用，诊断未改变算法条件。失败原件全部保留。另有作者只读查询误用协议文件路径及一次apply_patch定位不匹配、备份整理参数错误，未改旧原件；后按实际目录/匹配行/原SHA完成，不能算测试通过。

真实复杂形状纯例检查实际sink请求和具名参数来源，再沿原候选投影；包含ambient初始化/局部异常守门、4模块Router、复杂may链、旧descriptor关闭、正常绑定参数和反向覆盖保护。实际引擎capture开/关及observer失败时的候选指纹一致，异常路径无sink，未观察site摘要存在。M回报其collector桥接与UI/reader接线属于M工程结果，不计E原生或真实效果。

E实际source lower/TS/native/Docker/安装构建/平台/目标/产品AI均0。新native素材12例（4Python文件+28JS文件）未运行，原创开发/回归而非独立泛化；guard不计正常负例。原三处真实效果仍须M新组成定向验证，未齐不进入统一全组。81纯例通过不能宣布真实修复完成。
