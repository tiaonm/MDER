# E0016：断点、裁定和失败原件

2026-11-07，G-SECURITY / G-PLAN / G-EVIDENCE / G-RETEST。
准确父D142 primary组成SHA256 `467279f5711c0b42f4348416b64164580f13eafe6aa39d840bc46bf4dc2fab61`，不是D141。既有e0015-i3、0.2.3及D144首次评价原件不回写。

## 已证边界与本次机制

D144既有原件12正例仅2报/10未报，Python0/6、JS2/6；6normal无额外候选，2gap只是区域有缺口，正式20项仍unknown。不是前端丢告警：PG、fs、fetch目标及JS请求处理器原已绑定，Pythonopen也已有模型。这个事实不能因本轮纯例通过变成已修。

本次静态代码定位及原创私有IR验证相互区分；尚未实际对21份真实源码运行引擎。

1. 私有来源集合原来复用points/functions的TOP并集，未知值/副作用一出现便把此前真正求得的来源token全擦成`*`。新source_union把已观察may token与额外依赖未知并列，原64总数上界不变，超界整集扩宽；points/functions仍用原TOP语义，不凭保留token授权API、正常返回或安全保证。
   只读复核另指出真正人口溢出TOP须吸收、不能随后再长回token；用已有sources_widened损失标记区分普通opaque未知，并同步证据record。结合性、溢出后join/循环不复得token已有原创检查，不增加来源预算。
2. 本函数块/catch单元的owner是函数，但单元名不以`fn.id#`开头。旧未知效果把它误当非局部扰动。新核用Resolver布局owner区分，未知调用的堆havoc、模块/闭包效果和异常仍保留，dynamic_scope不因此放行。
3. JS登录前的console.log、URL第二实参中的AbortSignal.timeout没有精确模型时，未声明全局根被当作确定TDZ。只为未遮蔽/未改写的准确Node内建添加opaque描述，不把所有未知global初始化，不声明其效果纯；Node/版本存在与正常分支仍是条件。
4. 先前包虽有intrinsic执行支路，却没有__dirname/__filename的数据descriptor。新包显式增加CommonJS模块上下文模型，仅提供条件字符串未知，不写宿主真实路径。const捕获仅限真实模块祖先、唯一先行const、无重写/截断，并再次核受支持纯标量路径模型；实际caller state（含TDZ/写值）优先，不重建可变堆或执行模块。保留模块初始化前提。
5. Python只从准确导入/普通继承/HTTPServer第二槽登记handler与self，普通实例字段需真实构造写和改写保护。已完成写与同次RHS先求值分开。请求参数名称、相似do_函数或field拼写不够授权来源，helper拒绝后不能由字符串拼接绕回内部身份。
   转发HTTP第二形参.server需全体已证请求类对应同一server，不选first。参数、对象别名、派生容器别名及子项/未知键写在本次读取前发生即撤能力并记缺口；单纯alias不是写，先取值/先sink再写不追溯删真实数据流。此保护不等于一般动态heap/任意外部反射已解决。
6. 受限URL解析、查询参数容器和字符串join沿既有模型机制提供实际参数依赖/有限堆与证据父边。成功解析/索引/初始化仍有异常前提；固定输入、shell=False和参数化SQL不升级。新分配容器从新对象根计字段深度，不扩大原field_depth=3预算；不执行URL、进程或任意转换协议。
7. 路径来源恢复只补真实logical返回值的已登记token/实际父边，不穿任意未知映射或用诊断补路径。诊断提前过滤，最多8个函数/context首normal停止保额；原capture签名、白名单、512事件/512KiB/8KiB上界不变。

## CR-E0016-01：M已批准配置补证，不批准猜测身份

用户/M将D144两项目、21源/20标签转作development_regression；新独立资料仍只由M持有。本轮只读准确source_ref、原标签与获准配置，没有读M新保留集。

源码中的XML选择→getattr相对模块→构造列表→遍历方法→继承覆盖，单凭源码不能证明类集合。M从同一固定已存归档仅核唯一配置成员，给出`runtime/d145/config-evidence/approval.json`与new_ref SHA256 `d315bb36fdfe86ee83458219c0d569264f8a345660fd97d4779b0c7c9c6e25f4`，14160字节；E不搜索其他归档成员。该正文不进E资料/模型/交接ZIP。

E只从显式typed AuxiliaryConfig原字节重新计算XML事实，不信任approval.classes列表。禁DTD/实体/外部引用/PI/XInclude，64KiB、深16、节点1024、类64；缺/重复/非法class拒绝。XML本身不提供HTTP/source/API身份。类集合、相对模块、普通类构造、registry写/逃逸、继承override与实际参数角色均须闭合；未知类不得过滤掉后假称完整。

有限实例族不是唯一接收者。内部有限本地方法集合仍通过原摘要引擎及真实self/位置/关键字槽求值；公共调用图多目标保留static_multiple和无model身份。只有所有候选目标真是同一声明时才可单目标。派生请求参数模型还要求准确已登记HTTP类、path→批准urlparse.query→parse_qs→明确字段写、有限调用链及改写保护；不是所有handler.params都变source。来源证据从实际字段读取的rule_source模型产生，静态赋值/配置前提另列条件，不宣称目标实际执行了赋值。

私有入口：`rules.runner.analyze(..., *, auxiliary_configs=())`；M仍核job/inventory/source摘要/执行签名。E不读路径或自行寻找配置，不修改B1/wire。完整输入签名及作者材料新schema见交付说明。

## 原字节检查与失败

最终计数、准确源码SHA和日志以manifest.validation指向的新原件为准；批次不相加、不转移成绩。

| 批次 | 当时实际结果及处理 |
| --- | --- |
| author-01 | 42项41过/1失败：新opaque fixture使用未声明外部名，在正常sink之前被原初始化门阻断；只改新fixture为真实未知形参，不改无恢复预期 |
| author-02 | 62/62 |
| stdlib-01 | 13/13 |
| prior-guard-01 | 原E0015六模块77项原断言轻量复验通过，未跑其版本计数四项，不冒充旧包原生兼容 |
| js-flow-01 | 20项17过/2失败/1错误：两失败揭示缺模块intrinsic描述；错误是新用例误调不存在的Resolver.owner，改为真实layout.owner，capture断言不动 |
| pipeline-01 | 24项23过/1失败：新ClassBody Origin被表达式定位污染；同时审出新分配解析容器继承旧字段深度不当，修真实类型模型，不扩大上界 |
| pipeline-02 | 4/4 |
| dispatch-01 | 14项13过/1失败：registry门漏setattr，修生产门并补delattr/未知key/写删/别名/返回逃逸；原断言不改 |
| dispatch-02 | 15/15 |
| author-03 | 121项120过/1失败：新负例误定位为前一写LHS，而非parse调用里的RHS；改成准确原字节RHS跨度，保同一保护断言 |
| author-04 | 121/121；后续若仍修生产字节，不能继承本批成绩 |
| forward-01 | 转发HTTP/server与sources溢出/stdlib合组23/23 |
| author-05 / prior-guard-02 | 当时131/131与原77项通过；其后新增别名覆盖门，不作为最终字节成绩 |
| container-01 | 13/13，包含普通alias、固定子项/嵌套/未知写、读后写与先取值再写正对照 |

root曾向子任务错误表述真实HTTP解析为先写self.path后取query；完整回核获准SHA及行218–221后纠正：实际为局部parsed、派生params、随后改path。该误述没有当成真实运行证据；据此提出但无专属验证的同self字段initializer恢复分支已删除，真实局部parsed路径保留并受时序门约束。

所有旧失败/日志和本轮失败保留；没有改冻结预期。轻量子进程30秒串行、CPython3.12.3，原字节stdout/stderr保存。无实际source lower/原生/容器/目标/产品AI；原4GiB/5000ms与抽象上界不变。

## 接续限制

原10漏项是否真正修齐、12positive同span已绑定sink/非空真实source证据、旧0.2.3/0.2.2/0.2.1兼容以及重型/资源生命周期均归M新组成定向/回归原件。作者资料与曝光资料不能再称未见泛化；正式通道、平台/存储/模型服务不在E维护范围。任何后续修订另版，不漂移已交快照。
