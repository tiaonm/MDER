# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
from pathlib import Path
import json, re, hashlib

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / '交付文档'
APP = BASE / '附录'

def read(p): return p.read_text(encoding='utf-8-sig')
def dump(p, d): p.write_text(json.dumps(d, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
def load(n): return json.loads(read(APP/n))
def cell(v):
    if v is None: return 'NULL'
    if isinstance(v, bool): return str(v).lower()
    if isinstance(v, (dict,list)): v=json.dumps(v,ensure_ascii=False,separators=(',',':'))
    return str(v).replace('|','／').replace('\n','；')
def badge(ids):
    if isinstance(ids,str): ids=re.findall(r'INV\d{2}',ids)
    return ' '.join(f'[{i}](附录/强约束与违反后果.md#{i.lower()})' for i in dict.fromkeys(ids))
def replace_section(t, start, end, new):
    a=t.index(start); b=t.index(end,a)
    return t[:a]+new.rstrip()+'\n\n'+t[b:]
def append_before(t, heading, body):
    a=t.index(heading);return t[:a]+body.rstrip()+'\n\n'+t[a:]

def dictionary_section(d):
    assert len(d['objects'])==15, 'wait for complete dictionary'
    out=['### 5.3 核心15对象字段级数据字典 v0', '',
      '本节是建表与接口的字段基准；完整机器定义见[核心数据字典](附录/核心数据字典v0.json)。本轮固定15个高风险对象，不宣称其余对象已有完整DDL。Scope、TargetSnapshot为支撑对象，不计入§5.2的47对象清单；物理上允许少表与不可变JSON，字段约束和写权限不随合表消失。 '+badge('INV01 INV26 INV30'),'',
      '表中“必”为NOT NULL，“可”为允许NULL；默认“—”表示调用方或受信服务必须提供，不能猜值。时间均为timestamptz/UTC；ID为uuid。所有同Scope外键按(workspace_id,scope_id,目标ID)核对，不能只验证裸UUID存在。 '+badge('INV01 INV02'),'',
      '共有字段：workspace_id uuid必、scope_id uuid必（Scope中为主键，其余为归属键）、created_at timestamptz必（服务UTC）、created_by text必（对象白名单中的服务码，非客户端自报）。可变对象row_version bigint必默认1，更新携expected_version CAS并递增；不可变内容的revision bigint必且≥1、content_digest text必。下表列对象具体字段，以JSON中该对象的字段清单为准，不将未列入某对象的revision等公共概念强加给它。 '+badge('INV01 INV03 INV26'),'',
      '命令actor_ref使用带kind的service/principal引用，与认证主体核对；人工、插件和采集器身份写入独立submitted_by/observed_by_ref，不能冒充created_by。兼容既有严格wire schema时由DB envelope映射，不能向additionalProperties=false的发布载荷私加Scope字段。 '+badge('INV11 INV13 INV26'),'',
      'SubjectKey的wire kind统一小写snake_case，PascalCase只表示文档对象名：run/task/attempt/execution_grant用于执行命令；check_execution用于首次专业判定，解析已存在Task与固定Attempt/观察选择版本。人工控制证据任务同样先形成CheckExecution主体。finding_occurrence只复核已由先前判定形成的既存Occurrence；control_assessment保留但v0返回SUBJECT_KIND_NOT_ENABLED，待独立主体契约冻结再启用，不能以Evaluation派生视图自举首个判定。 '+badge('INV13 INV26 INV30'),'',
      'v0采用SubjectKeyRevisionBinding支撑登记：复合主键为(workspace_id,scope_id,subject_kind,subject_id,subject_version)，evidence_service追加不可变行，admission_service读验；subject_version在同主体事务水位从1分配，独立于Task.row_version。check_execution固定同Task的Attempt和/或已committed事实的EvidenceSet，至少其一；重选输入产生新subject_version。14个支撑字段、复合FK、条件及digest/幂等规则见字典SubjectKey.binding_profile_v0，不将此登记误算为第48个正式清单对象。 '+badge('INV12 INV13 INV26'),'']
    common={'workspace_id','scope_id','created_at','created_by'}
    for o in d['objects']:
        inv=badge(o.get('invariant_refs',[]))
        out += [f"#### 5.3.{len([x for x in out if x.startswith('#### ')])+1} {o['object_name']}",'',o['semantics']+' '+inv,'',
           '| 字段 | PostgreSQL类型 | 必/可、默认 | 含义与可变性 | 外键/检查 |','| --- | --- | --- | --- | --- |']
        for f in o['fields']:
            if f['name'] in common:continue
            default=f['default']; dv=default.get('value','—') if default['kind']=='literal' else default.get('rule','—')
            ref=f.get('reference'); refs=(ref.get('target','')+'；'+ref.get('ownership_rule','')) if ref else ''
            checks='；'.join(f.get('checks',[]))
            out.append('| '+ ' | '.join(map(cell,[f['name'],f['postgresql_type'],('必' if f['required'] else '可')+'；'+cell(dv),f['meaning']+'；'+f['mutability'],refs+'；'+checks]))+' |')
        out += ['', '主键：'+cell(o['primary_key'])+'；唯一键：'+cell(o['unique_constraints'])+'。 '+inv,
                '跨对象约束：'+'；'.join(o['conditional_and_cross_object_constraints'])+' '+inv,
                '更新与纠正：'+o['cas_rule']+'；'+o['terminal_and_correction_rule']+' '+inv,'']
    return '\n'.join(out)

def writer_section(m):
    out=['### 6.5 对象×C/U/D×实际写入者矩阵','',
       '本表逐行覆盖§5.2的47个逻辑对象。C是持久创建权，U是被列出的字段级更新权，D是保留策略下的物理删除或墓碑权；未授予操作默认拒绝。发起人、插件、Worker和对账器可提交命令或事实，不因此取得表写权限。服务码代表模块内职责，不要求拆成47个服务。 '+badge('INV11 INV13 INV26'),'',
       '全表D均附加：保留期到期、无有效legal hold、无活跃运行/报告/证据引用、完成引用对账后，retention_controller经owner API执行；不能级联删除绕过证据或预算责任。legal hold的完整审批治理尚待后续冻结，未完成前关闭相应物理删除能力。 '+badge('INV12 INV21 INV30'),'',
       '| 对象 | C：唯一写入者 | U：允许更新 | D：额外限制/处理方 | 只读引用者 |','| --- | --- | --- | --- | --- |']
    for o in m['objects']:
        out.append('| '+' | '.join(cell(o[k]) for k in ['object','create_writer','update_rule','delete_rule','reference_only'])+' '+badge(o['invariants'])+' |')
    out += ['',
      'EvaluationProposal由evidence_service固化插件/人工候选；admission_service解析真实证据、充分性与门禁后创建不可变Evaluation；EvaluationPublication是同Evaluation、同revision、重复值相等的签发回执，UNIQUE(evaluation_id)，重试返回原回执。三者没有共享的“改成verified”接口。 '+badge('INV13 INV14 INV17'),'',
      'ExecutionOperation只能由Supervisor接到start后、实际创建资源前，经监督网关登记。编排事务只创建Attempt并预分配operation_id，不能提前替Supervisor造已启动事实；Operation.execution_state是Attempt的派生投影。cleanup_coordinator和evaluation_selection_service是内部发起职责，分别经orchestrator与admission_service的owner API/CAS写入限定投影。 '+badge('INV04 INV05 INV26'),'',
      'Scope、TargetSnapshot、StateCorrectionEvent、ArchitectureVerificationRecord、审计与APG消费记录等支撑对象的写入口见[权限矩阵JSON](附录/对象写权限矩阵.json)。签发、独立复核、有效性事件及撤销后阻止新准入的CapabilityAttestation最小规则见[权限治理补充](附录/对象写权限矩阵.md)。 '+badge('INV17 INV20 INV26'),'']
    return '\n'.join(out)

def state_section(s):
    md=read(APP/'状态机与组合约束.md')
    # Seven state spaces plus legal transition rules, not a single execution diagram.
    out=['### 8.2 七维状态机、组合判据与终态修改','',
      '完整边表、40组守卫和类型化谓词见[状态机与组合约束](附录/状态机与组合约束.md)及[状态转换契约](附录/状态转换契约.json)。下表概括七维的权威和合法转换，附录完整边表未列出的边拒绝；事实解析不明按indeterminate处理，不能由客户端填写true绕过守卫。 '+badge('INV04 INV05 INV13'),'',
      '| 维度/权威 | 状态空间 | 允许转换及关键守卫 |','| --- | --- | --- |']
    rules=[
      ('execution','执行／orchestrator','queued→各waiting或preparing；waiting→queued须所等事实已解决；preparing→running须原operation启动回执；running→collecting须可靠结束；collecting→completed须必需收尾committed；已核实失败→error；取消按cancel_requested→cancel_pending→cancelled，停止证明不足→execution_unknown；unknown仅inspect恢复原操作，不能重复start。Task重调度另走EXT_retry。','INV04 INV05 INV12'),
      ('deadline','期限标记／orchestrator','deadline_at为固定执行期限；仅期限时仍未解决才将deadline_exceeded_at从NULL写入服务时间；不推出停止。误标只能追加可信纠正事件；已按时结束的历史作业不补标超时。','INV04 INV06'),
      ('grant','动作授权／grant_service','∅→active经规格/范围/全部预算准入；active可受限续租或→quiescing/expired/revoked；quiescing→expired/revoked，不普通续活；expired/revoked不回active，重新准入新Grant。','INV06 INV07 INV08'),
      ('quality_verdict','质量／Evaluation现行投影','初始not_evaluated；到pass/fail/inconclusive/not_applicable须新Evaluation与现行选择CAS；pass↔fail等不更新旧Evaluation，形成新判定与选择事件，不能用新评价回写not_evaluated。','INV13 INV18'),
      ('security_confirmation','安全／Evaluation现行投影','初始NULL；到version_match/potential/verified等须security域Evaluation；升级、反驳、重判均新Evaluation，不能凭工具severity或已完成执行升级。','INV13 INV14'),
      ('control_effectiveness','控制／Evaluation现行投影','初始NULL；到documented/configuration_verified/effective等须control域Evaluation；配置文件存在不足以effective；变更仍通过新判定及选择。','INV13 INV14'),
      ('cleanup','回收／orchestrator owner API','pending→cleaned须完整资源清单与实际回收证明；pending→cleanup_failed保留责任；失败可授权重试→pending；not_required须无待回收资源的证明。新清单/可信纠正可产生新pending，不改变执行终态。','INV04 INV12 INV21')]
    for key,title,rule,inv in rules:
        dim=s['dimensions'][key]; values=dim.get('values',dim.get('fields',[]))
        out.append('| '+' | '.join(map(cell,[title,'、'.join(values),rule]))+' '+badge(inv)+' |')
    out += ['',
      '状态转换命令携workspace_id、scope_id、类型化subject_ref、expected_version、idempotency_key、已认证actor_ref、reason_code与fact_refs；recorded_at由服务UTC生成，occurred_at仅为来源声称时间。先查同键同载荷、解析真实事实，再以CAS原子写投影、事件及发件箱；同键异载荷拒绝。初始化使用不存在守卫+唯一键且row_version=1，不伪造expected_version=0更新。 '+badge('INV05 INV20 INV26'),'',
      '服务UTC负责准入，执行器使用经验证的时钟和单调计时；目标时钟不决定授权到期或竞态。偏差失控时拒绝新动作/续租，不能确认实际执行时保持unknown。实验profile的TTL60秒、偏差2秒等只服务AV固定环境，生产数值仍由D06冻结。 '+badge('INV06 INV08 INV30'),'',
      'Run根据固定子图聚合：未知子操作优先保持unknown；取消请求不隐去已完成子任务；有安全可执行的兄弟任务时，人员等待不阻塞全部任务。Run.completed须图收束、无未知活动、必要子任务终态或明确不执行处置，且必需收尾完整；覆盖缺口仍保留。 '+badge('INV04 INV16 INV19'),'',
      '#### 8.2.1 非法与有条件合法组合','']
    a=md.index('| 组合 | 合法性与条件 |');b=md.index('对已发生异常',a)
    for line in md[a:b].strip().splitlines():
        if line.startswith('|') and not line.startswith('| 组合') and not line.startswith('| ---'):
            line=line[:-1]+badge('INV04 INV12 INV13')+' |'
        out.append(line)
    out += ['',
      'SC01–SC15的全量谓词还约束授权与新动作、未知责任、已知费用结算、清理、三专业投影、历史报告与Run聚合。对已发生异常仍接收并隔离真实事实；拒绝的是无依据的命令或准入，不能靠丢弃事故材料让谓词通过。 '+badge('INV04 INV08 INV11 INV13'),'',
      '#### 8.2.2 终态、重试与纠正','',
      '| 对象/场景 | 唯一允许的后续路径 |','| --- | --- |',
      '| Attempt正常终态 | 不复活。新实际尝试使用新Attempt与operation_id；旧事实、费用及终态保留。 '+badge('INV04 INV05')+' |',
      '| Task.error/cancelled重调度 | EXT_retry仅限Run未终态、策略允许且旧副作用已核实；全新Grant和全部适用预算预留通过，同事务新Attempt+新operation_id标识+active_attempt_id CAS+发件箱。主动取消须显式restart。实际Operation仍由Supervisor随后登记。 '+badge('INV04 INV05 INV07')+' |',
      '| Task.completed复测／Run终态后重跑 | 新Run；动作或约束变化时新PlanSpec版本；保留派生来源和固定报告。 '+badge('INV03 INV16 INV18')+' |',
      '| 原终态错误 | 追加StateCorrectionEvent，引用被纠正事件、可信新事实、原因和最新CAS；Attempt/Run只能纠正到completed/error/cancelled/execution_unknown，不能回调度态。纠正到completed还须G08实际正常结束证明、unresolved_external_execution=false及G09收尾完整；旧事件和ReportSnapshot不改。 '+badge('INV04 INV18 INV20')+' |',
      '| Evaluation纠错／授权到期／清理失败 | 依次为新Evaluation与选择、新Grant、原责任下授权清理重试；都不能借纠正重执行或覆盖历史。 '+badge('INV06 INV12 INV13 INV18')+' |','']
    return '\n'.join(out)

def verification_section(v):
    out=['### 18.2 架构验证判据 AV01–AV25','',
      '本表替换原25项文字清单，编号顺序保持不变。环境、输入、步骤、原始产物、责任人及依赖gate的完整定义见[验证判据](附录/架构验证判据.md)和[验证目录JSON](附录/架构验证目录.json)。以下是拟执行判据，全部actual=null、status=not_executed；文件检查不冒充运行验证。 '+badge('INV17 INV25 INV30'),'',
      'profile-v0：1×4核8GiB控制节点、1×4核8GiB数据库、1×4核4GiB对象节点、2×8核16GiB执行器、1×2核4GiB APG，隔离合成目标并冻结实际镜像/版本/配置。grant-local扩展仅固定本地实验TTL60秒、偏差2秒、停止宽限10秒、在线撤销拒绝2秒；不外推生产与不可撤销远程供应方。capacity-recovery扩展另配负载与目标节点、独立审计端。 '+badge('INV06 INV23 INV25 INV30'),'',
      '人日为已有可运行候选实现及基础环境后，新增夹具、故障注入、执行和分析的粗估；不含平台开发、修复、采购或审批等待，不能直接相加当作9–10人的开发排期。任一依赖gate未满足，相关作业保持关闭或实验态。 '+badge('INV25 INV30'),'',
      '| ID与验证项 | 环境/负载 | 通过阈值（全部满足） | 粗估人日 | 预期凭证 |','| --- | --- | --- | --- | --- |']
    for a in v['verifications']:
        env=','.join(a['setup']['environment_profile_refs'])+'；'+cell(a['setup']['load'])
        criteria='；'.join(f"{c['metric']} {c['operator']} {cell(c['expected'])} {c.get('unit','')}" for c in a['pass_fail_criteria'])
        cred='；'.join(x['expected_slot'] for x in a['required_attestation_refs'])
        est=a['estimate_person_days']
        out.append('| '+' | '.join(map(cell,[a['verification_ref']+' '+a['title'],env,criteria,f"{est['min']}–{est['max']}",cred]))+' '+badge(a['invariant_ids'])+' |')
    out += ['',
      '验收分两层：平台保证以ArchitectureVerificationRecord（AVR）保存候选构建、profile、用例、实测、产物、执行/独立复核与结果；具体检查/驱动/判定方法以CapabilityAttestation（CAT）限定方法版本和适用环境。预期槽位不是签发凭证，issued_ref仍为NULL；真实通过后才由受权验收服务签发。 '+badge('INV17 INV25 INV26'),'',
      '追溯路径为正文条款→INV→AV→预期AVR/CAT槽位；运行通过后再绑定实际凭证。强约束台账和条款索引都保存verification_refs、attestation_refs；这些字段目前证明设计覆盖关系，不能证明31个不变量已在系统中成立。 '+badge('INV17 INV25 INV26'),'']
    return '\n'.join(out)

def threat_section():
    threats=[
      ('T01','恶意上传项目/归档取得解析器代码执行','解析沙箱、无管理凭据、出站控制、派生来源不升级','AV11,AV17','INV09 INV11 INV24'),
      ('T02','低信任插件伪造结论或门禁引用','Proposal单入口、独立admission_service、真实引用解析与受限写权限','AV14,AV18','INV13 INV14'),
      ('T03','跨Scope/租户读证据或操作目标','复合归属外键、逐Scope鉴权、联合显式绑定、报告同权限','AV09,AV10,AV23','INV01 INV02 INV11 INV28'),
      ('T04','Token重放、错受众、旧Worker/旧控制世代继续动作','短授权、fencing、可信时钟、APG逐动作准入','AV03,AV04,AV12,AV13','INV05 INV06 INV10 INV23'),
      ('T05','DNS重绑定/重定向/SSRF绕出目标边界','固定目标解析、受控请求网关、路径方法资源校验、Collector隔离','AV12,AV13,AV23','INV10 INV23 INV28'),
      ('T06','并行运行耗尽预算或未知费用被释放','适用祖先账户原子预留、用量幂等、未知责任对账','AV06,AV07,AV21','INV07 INV08 INV21'),
      ('T07','证据暂存被当正式事实、报告执行活动内容','commit完整性、渲染隔离、类型化Claim、零分母与排除项','AV08,AV11,AV15','INV12 INV15 INV16'),
      ('T08','不可信材料提示注入导致外发或工具越权','材料信任标签、模型调用台账、候选不授予动作权、APG','AV13,AV17','INV10 INV24'),
      ('T09','运维/数据库写者改写或截断历史审计','独立权限审计链与外部锚点、未锚窗口显式呈现','AV22,AV25','INV20 INV22'),
      ('T10','灾备回退复活旧授权/重放有副作用作业','控制世代提升、恢复对账屏障、外部操作inspect、独立锚点','AV03,AV21,AV25','INV05 INV06 INV21 INV22'),
      ('T11','污染能力验收或用目录数字夸大覆盖','独立验收、CAT适用版本、有效性事件、留出样本、固定CoverageBasis','AV14,AV15,AV16,AV24','INV17 INV18 INV25 INV27'),
      ('T12','停止/回收失败被页面终态掩盖','七维分离、可靠停止/回收证据、资源责任不随取消释放','AV05,AV19,AV21','INV04 INV12 INV19')]
    out=['### 10.7 平台自身威胁→控制→验证矩阵','',
      'DP1–DP3描述部署的信任配置，不能代替威胁模型。本表固定平台自身的首批威胁与验证关系，攻击者包括恶意项目/插件、越权租户、迟到执行器及具有限业务写权限的内部主体；被完全控制的独立签名与锚点体系不在本配置保证内，应切换信任假设后重新评审。 '+badge('INV09 INV20 INV28 INV30'),'',
      '| 威胁ID | 事件/影响 | 控制 | 验证 |','| --- | --- | --- | --- |']
    for i,t,c,v,inv in threats:out.append(f'| {i} | {t} | {c} | {v} '+badge(inv)+' |')
    out += ['', '验证只证明冻结profile与样例边界。新增宿主权限、硬件直通、共享浏览器、云凭据或真实第三方环境时，登记新威胁与控制差异并重验受影响AV；不能沿用DP标签免验。 '+badge('INV25 INV28 INV30'),'']
    return '\n'.join(out)

def glossary_section(x):
    out=['## 21 术语表与编号体系','',
      '47个逻辑对象是§5.2的可核对清单；核心15字段字典另含Scope与TargetSnapshot两个支撑对象。对象不等于表、服务、API或一项已实现能力。 '+badge('INV26 INV30'),'',
      '| 对象 | 含义 | 形态 |','| --- | --- | --- |']
    for o in x['object_glossary']:
        suffix=badge('INV12 INV14') if o['name']=='Measurement' else ''
        out.append('| '+ ' | '.join(cell(o[k]) for k in ['name','meaning','kind'])+' '+suffix+' |')
    out += ['', '| 记号 | 含义 | 与其他轴的关系 |','| --- | --- | --- |']
    for o in x['code_systems']:
        suffix=badge('INV04 INV06') if o['prefix']=='TTL' else ''
        out.append('| '+' | '.join(cell(o[k]) for k in ['prefix','meaning','not_equal'])+' '+suffix+' |')
    out += ['',
      'D编号必须带命名空间：security-domain:D01–D40对应总体规划§7.10，decision:D01–D13对应延期决策日志；两者不能以裸D编号建立跨文件引用。P0/P1是能力交付批次，M0–M5是阶段，IMP是实现配置，DP是信任配置，互不自动推出。 '+badge('INV27 INV30'),'',
      'TTL为有效时长；row_version为可变投影CAS版本，revision为不可变内容版本；committed表示证据协议已完成，不表示证据充分或目标事实必然真实。AVR为平台保证验证记录，CAT为具体能力方法凭证，expected_slot只是未来凭证的位置。 '+badge('INV12 INV13 INV17 INV26'),'']
    return '\n'.join(out)

def domain_mapping_section(x, plan):
    domain_names={m.group(1):m.group(2).strip() for m in re.finditer(r'^\| (D\d{2}) ([^|]+)\|',plan,re.M)}
    cls={c['id']:c['name'] for c in x['classifications']}
    out=['### 7.11 四十域↔二十四技术类别映射','',
      '关联表示某技术类别可为该域提供局部验证，不等于整个安全域已实现。无技术类直接对应的域使用治理、人员、设备、现场或实验流程；不得给空映射补一个扫描器冒充覆盖。D01–D40在本节均指security-domain命名空间。 '+badge('INV14 INV17 INV27'),'',
      '| 安全域 | 可关联技术类别 | 补充方式与限制 |','| --- | --- | --- |']
    for d in x['domain_to_classes']:
        ids=d['technical_class_ids']
        out.append('| '+' | '.join(map(cell,[d['domain_id']+' '+domain_names.get(d['domain_id'],''),'、'.join(i+' '+cls[i] for i in ids) or '无直接对应',d['other_modes_and_limit']]))+' |')
    out += ['', '| 技术类别 | 反向关联安全域 |','| --- | --- |']
    for d in x['class_to_domains']:
        out.append('| '+d['class_id']+' '+cls[d['class_id']]+' | '+'、'.join(d['domain_ids'])+' |')
    out += ['', '正反两表来自同一[术语与范围映射JSON](附录/术语与范围映射.json)，修改一条映射时重生反向索引；不得分开维护两份关系。具体支持仍以方法版本、适用环境和有效CAT为准。 '+badge('INV17 INV27'),'']
    return '\n'.join(out)

def milestone_section(x):
    cls={c['id']:c['name'] for c in x['classifications']}
    out=['### 16.5 P0能力↔M阶段交付映射','',
      '现有24技术类中20类含P0子范围；P0不承诺整类一次交付。每行先冻结最小检查单元及环境，M2逐单元验收，M3只纳入已验收单元规划，M4发布具体支持矩阵。C02 NoSQL、C21桌面与移动、C22内存与原生及C23设备专项未列入P0，按原批次推进。 '+badge('INV17 INV27 INV30'),'',
      '| P0类别 | 首批冻结范围 | M0→M4工作包 | 平台依赖AV | 方法凭证 |','| --- | --- | --- | --- | --- |']
    for a in x['p0_to_milestones']:
        stage='；'.join(k+' '+v for k,v in a['milestones'].items())
        out.append('| '+' | '.join(map(cell,[a['class_id']+' '+cls[a['class_id']],a['frozen_scope'],stage,','.join(a['platform_verification_refs']),a['capability_attestation']['expected_slot']]))+' '+badge('INV17 INV27')+' |')
    out += ['',
      '上表是技术安全P0工作包的阶段分配，不能替代八组执行入口、四十域证据流程与自动规划的独立M2/M3出口。各单元CAT未签发前不进入正式支持；AV通过仅证明相应平台保证，不自动验收全部规则。 '+badge('INV17 INV25 INV27 INV30'),'',
      '第一周可以并行开工：数据负责人按架构§5.3实现核心键/约束及envelope映射；编排负责人按§8.2及状态契约实现CAS与拒绝分支；权限负责人按§6.5落实服务角色；独立验收负责人按§18.2建立夹具和产物目录。出口是可评审迁移、接口契约、权限拒绝样例与AV执行计划，不能标记为运行能力已完成。 '+badge('INV25 INV26 INV30'),'']
    return '\n'.join(out)

def run():
    d=load('核心数据字典v0.json'); m=load('对象写权限矩阵.json');s=load('状态转换契约.json');v=load('架构验证目录.json');x=load('术语与范围映射.json')
    a=read(BASE/'项目架构设计.md');p=read(BASE/'项目总体规划.md')
    # These markers also make a repeat build deterministic.
    for start,end in [('### 5.3','## 6 '),('### 6.5','## 7 '),('### 10.7','## 11 ')]:
        if start in a:a=replace_section(a,start,end,'')
    for start in ['## 21 ','## 22 ']:
        if start in a:a=a[:a.index(start)]
    a=append_before(a,'## 6 ',dictionary_section(d))
    a=append_before(a,'## 7 ',writer_section(m))
    a=replace_section(a,'### 8.2','### 8.3',state_section(s))
    a=append_before(a,'## 11 ',threat_section())
    a=replace_section(a,'### 18.2','### 18.3',verification_section(v))
    a=a.replace('subject 可以是某次 CheckExecution、FindingOccurrence 或控制评估主体；选择记录保留并发版本和原因。','v0 subject使用check_execution，或对先前判定已形成的finding_occurrence复核；control_assessment保留但禁用，不能以派生视图作为首次主体。选择记录保留并发版本和原因，wire kind及固定绑定见§5.3。')
    extra_resources='''| [核心15对象字段字典](附录/核心数据字典v0.md) / [机读源](附录/核心数据字典v0.json) | 251字段、键、默认、归属、更新/纠正与严格wire投影 |
| [47对象写权限](附录/对象写权限矩阵.md) / [机读源](附录/对象写权限矩阵.json) | C/U/D、唯一实际写者、引用方、支撑键与最小凭证治理 |
| [状态机与组合约束](附录/状态机与组合约束.md) / [机读源](附录/状态转换契约.json) | 七维、106条边、40组守卫、15组合谓词及20个合成样例 |
| [验证判据](附录/架构验证判据.md) / [机读源](附录/架构验证目录.json) | AV01–25环境、负载、阈值、证据、人日、依赖与未签发凭证槽位 |
| [术语与范围映射](附录/术语与范围映射.json) | 47对象释义、编号关系、40域↔24类与20个P0子范围↔M阶段 |
| [状态谓词静态校验](附录/状态谓词静态校验.json) | 仅AST与合成输入匹配，不是运行门禁或AV通过证明 |
'''
    if '[核心15对象字段字典]' not in a:a=append_before(a,'### 20.2',extra_resources)
    a=a.replace('主文档规范条文与 INV/违反后果的对应，扫描不等于运行验收','主文档条款→INV→AV→预期凭证槽位，设计覆盖不等于运行验收')
    static_note='20个状态合成样例已由独立小型解释器按三值逻辑求值，AST结果均与设计预期相符；仅证明这些合成输入的谓词表达一致，未验证可信事实解析、数据库事务、真实执行或AV。原状态用例actual仍为NULL，未签发实际凭证。 '+badge('INV17 INV25 INV26')+'\n\n'
    if '20个状态合成样例已由独立小型解释器' not in a:a=a.replace('### 20.3 技术参考',static_note+'### 20.3 技术参考')
    a += '\n'+glossary_section(x)
    a += '\n## 22 版本变更与未完成范围\n\n| 版本 | 实质变更 | 状态 |\n| --- | --- | --- |\n| 1.0 | 双中心架构、范围与初始契约 | 设计交付 |\n| 1.1 | INV/CE、实现分级、延期决策与条款索引 | 设计追溯完善，未完成实施契约 |\n| 1.2 | 正文增加15对象字段表、47对象C/U/D矩阵、七维转换与组合/终态路径、25项编号判据；建立条款→INV→AV→凭证槽位；补术语、映射、威胁表、缩短徽标与阅读路径 | 设计契约交付，AV未执行 |\n\n'
    a += '本版未声称完成剩余对象的字段字典、全部领域事件目录、完整ROE/委托授权书、legal hold审批治理、例外对象、完整报告模板及reason_code全词表；这些在相关功能写接口冻结前补齐。现有状态reason_code仅定义本合同最小集；未决时保持相应动作、签发或删除能力关闭，不能将本版当作全产品可发布证明。 '+badge('INV25 INV26 INV30')+'\n'
    readpath='最小阅读路径：架构§1–§11（重点§5.3字段、§6.5写权限、§8.2状态），再读§18.2验证判据、[强约束台账](附录/强约束与违反后果.md)与[分级实现矩阵](附录/分级实现矩阵.md)。完整事故只在CE库维护；具体失败过程、全边表和逐项验证步骤按编号查附录，不需首次通读所有JSON。\n\n'
    if '最小阅读路径：' not in a:a=a.replace('目录：\n\n',readpath+'目录：\n\n',1)
    a=re.sub(r'^- \[(?:21|22) [^\n]+\n','',a,flags=re.M)
    a=a.replace('- [20 附录与交付验证状态](#20-附录与交付验证状态)','- [20 附录与交付验证状态](#20-附录与交付验证状态)\n- [21 术语表与编号体系](#21-术语表与编号体系)\n- [22 版本变更与未完成范围](#22-版本变更与未完成范围)')
    for start,end in [('### 7.11','## 8 '),('### 16.5','## 17 ')]:
        if start in p:p=replace_section(p,start,end,'')
    if '## 21 ' in p:p=p[:p.index('## 21 ')]
    p=append_before(p,'## 8 ',domain_mapping_section(x,p))
    p=append_before(p,'## 17 ',milestone_section(x))
    p=p.replace('架构基线','架构设计')
    p += '\n## 21 术语、变更与阅读路径\n\n最小阅读路径：本规划§1–§8明确产品范围；§16–§18确定阶段与验收；实施时接续架构§5.3、§6.5、§8.2和§18.2。47对象及IMP/DP/L/M/TTL/INV/CE/AV等统一术语见[架构§21](项目架构设计.md#21-术语表与编号体系)。\n\n'
    p += 'v1.2新增四十域↔二十四类双向映射与20个P0子范围↔M0–M4工作包；六处旧称已统一。产品首版范围沿用既有双中心/八入口/自主规划/联合验收，未验收能力仍不进入正式支持。新增25项AV人日只是验证工作粗估，后续开发方案据可用人员与M0结果排期。 '+badge('INV17 INV27 INV30')+'\n'
    (BASE/'项目架构设计.md').write_text(a,encoding='utf-8')
    (BASE/'项目总体规划.md').write_text(p,encoding='utf-8')
    print('integrated',len(d['objects']),len(m['objects']),len(s['transitions']),len(v['verifications']))

if __name__=='__main__': run()
