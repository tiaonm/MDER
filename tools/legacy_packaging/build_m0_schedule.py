# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
from pathlib import Path
import json,hashlib,shutil,re,csv,html

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'M0验证排程'; OUT.mkdir(exist_ok=True)
SNAP=OUT/'输入快照';SNAP.mkdir(exist_ok=True)
SOURCE=ROOT/'交付文档/附录'
def load(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def dump(p,x):p.write_text(json.dumps(x,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def fmt(x):return str(int(x))if x==int(x)else str(x)

BATCHES=[
 ('S0','最先消除底座路线风险',['AV01','AV06','AV11','AV22']),
 ('S1','授权、提交、账务和失联',['AV04','AV08','AV07','AV03']),
 ('S2','正式准入、APG、取消与对账',['AV14','AV12','AV13','AV05','AV21']),
 ('S3','单条安全业务闭环及SQLi方法',['AV09','AV15','AV18']),
 ('S4','版本、输入、派生与人员流程',['AV16','AV17','AV02','AV19','AV20']),
 ('S5','受控联合复用和组合部署',['AV10','AV23']),
 ('S6','八入口与自主规划完整验收',['AV24']),
 ('S7','冻结部署的灾备与容量',['AV25'])]

CANDIDATES={
 'AV01':(['I01'],'持久发件箱、Attempt/operation_id、先登记后创建、可查询供应方替身与真实重启','M0窄执行候选'),
 'AV02':(['I01','I03','I07'],'固定图/派生血缘、根预算与人工触发门禁；自主规划可尚未开放','M1性质的编译及血缘候选，可前置窄实验'),
 'AV03':(['I01','I02'],'两个协调世代、旧写者、持久CAS/fencing和可独立注入的网络分区','M1性质的协调候选，可M0前置'),
 'AV04':(['I01','I02','I05'],'本地有限授权、权威时钟、真实停止观察、不可核实远程替身','M1性质的授权候选，可M0前置'),
 'AV05':(['I01','I02','I04','I06'],'取消、真实结束、收尾提交和清理责任已连通，能保留双方竞态事实','M1集成候选'),
 'AV06':(['I03'],'真实PostgreSQL多祖先账户原子事务和40并发客户端；不能仅用内存替身','M0预算事务候选'),
 'AV07':(['I03'],'五层预留/用量/结算、迟到重复事件、修正和未决责任','M1性质的账务候选，可M0续做'),
 'AV08':(['I01','I04','I06'],'真实blob+DB提交/manifest与I06最小健康准入钩子；正常提交正例健康，不要求完整正式方法支持','M1性质的证据候选，可M0前置'),
 'AV09':(['I12'],'无Project安全资产组的真实接入/权限/预算/证据/准入/报告闭环','M1独立安全闭环候选'),
 'AV10':(['I07','I12'],'固定双Run/JointRunBinding与显式事实复用，版本/权限/时效可解析','M1后可受控实验，M3联合出口候选'),
 'AV11':(['I05','I07'],'I05隔离及最小安全渲染切片；不要求先完成整个APG或报告模块','M0隔离及渲染候选'),
 'AV12':(['I02','I05'],'有限HTTP APG按最终方法/路径/身份/对象执行；正常动作可达','M1性质的受控代理候选，可M0前置'),
 'AV13':(['I03','I05','I10'],'双APG共享配额、令牌准入和必需审计持久性；独立锚点由AV22另证','M1性质的APG集成候选，可M0前置'),
 'AV14':(['I04','I05','I06'],'真实受限写角色、证据/充分性/门禁、完整Evaluation及唯一Publication；可信测试CAT夹具','M1性质的正式准入候选，可M0前置'),
 'AV15':(['I06','I07'],'能力状态、Claim/覆盖分母与固定报告链路，模型候选权限可用受控替身','M1报告与支持矩阵候选'),
 'AV16':(['I06','I07'],'现行选择CAS、不可变历史、并发选择和可隔离时效时钟','M1选择与时效候选'),
 'AV17':(['I05','I08'],'解析限额/来源标签/出站数据政策与模型调用台账；本地供应方替身','M1性质的Intake候选，可M0前置'),
 'AV18':(['I13','I05','I04','I06'],'单个冻结SQLi方法、服务端查询语义观察和四族24样本×3次；方法CAT另行复核','M2具体方法候选，可前置至M0/M1窄实验'),
 'AV19':(['I01','I02','I04','I09'],'持久人工等待、8计算槽和1设备容量替身、资源恢复观察','M1人工/资源候选'),
 'AV20':(['I09'],'组织日历/时区/暂停/转派/补交与幂等通知；冻结实验SLA','M1流程候选，接AV19'),
 'AV21':(['I11','I03','I04'],'六域真实台账对账、查询失败与修复分权、未知责任','M1集成对账候选'),
 'AV22':(['I10'],'独立权限锚点、序号/检查点/确认回执、未锚窗口和真实篡改注入','M0审计锚点候选'),
 'AV23':(['I00','I02','I05','I10','I12','I16'],'组合后的DP1部署与身份/执行/网络/证据边界；I16仅最小恢复后身份探针，不要求先完整AV25','M1组合部署候选；不以VM启动代替'),
 'AV24':(['I14','I15'],'八入口真实驱动+多轮/跨形态+7留出项目自主规划候选全部就绪','M2八入口、M3自主规划；完整父AV跨两阶段'),
 'AV25':(['I16'],'冻结构建/部署/备份/外部作业核验/独立负载与目标；正式前置AV24已满足','M3后完整候选，M4发布配置重跑')}

ENVS={
 'E0':('核心事务/状态/证据','profile-v0；真实PG、对象存储、正常目标、健康哨兵；独立Scope和数据快照'),
 'E1':('可破坏的故障域','基于各AV原profile叠加专属分区/时钟/对象故障注入；仅原目录指定时使用grant-local；预约类型与profile分开，需时至少双协调世代'),
 'E2':('不可信输入/解析/APG','隔离执行域与渲染、受控回调/目标；AV13需两APG实例和共享配额'),
 'E3':('方法与多入口目标','SQLi服务端观察器；或八组驱动/受控目标/模型替身/封存留出集；按用途重建'),
 'E4':('独立审计与锚点','独立权限/密钥/核验端及专属测试链；不能与业务写权限合并'),
 'E5':('灾备与容量独占域','profile-capacity-recovery-v0完整受试部署+负载节点+目标节点+独立锚点；独占')}
AV_ENVS={
 'AV01':['E0','E1'],'AV02':['E0','E3'],'AV03':['E0','E1'],'AV04':['E1','E2'],'AV05':['E0','E1'],
 'AV06':['E0'],'AV07':['E0','E1'],'AV08':['E0','E1'],'AV09':['E0','E2'],'AV10':['E0','E3'],
 'AV11':['E2'],'AV12':['E0','E2'],'AV13':['E0','E2'],'AV14':['E0','E2'],'AV15':['E0','E3'],
 'AV16':['E0','E1'],'AV17':['E2','E3'],'AV18':['E2','E3'],'AV19':['E0','E1','E3'],'AV20':['E0','E1'],
 'AV21':['E0','E1'],'AV22':['E1','E4'],'AV23':['E0','E2','E4'],'AV24':['E0','E2','E3'],'AV25':['E4','E5']}

def cpm(nodes,mode):
    duration={k:(a['estimate_person_days']['min'] if mode=='min' else a['estimate_person_days']['max']if mode=='max'else (a['estimate_person_days']['min']+a['estimate_person_days']['max'])/2)for k,a in nodes.items()}
    es={};ef={};layers={};order=[]
    while len(order)<len(nodes):
        ready=sorted(k for k,a in nodes.items() if k not in ef and all(p in ef for p in a['prerequisite_verification_refs']))
        assert ready,'cycle or missing node'
        for k in ready:
            deps=nodes[k]['prerequisite_verification_refs'];es[k]=max([ef[p]for p in deps]or[0]);ef[k]=es[k]+duration[k]
            layers[k]=max([layers[p]+1 for p in deps]or[0]);order.append(k)
    succ={k:[j for j,a in nodes.items()if k in a['prerequisite_verification_refs']]for k in nodes}
    finish=max(ef.values());lf={};ls={}
    for k in reversed(order):lf[k]=min([ls[x]for x in succ[k]]or[finish]);ls[k]=lf[k]-duration[k]
    return {'duration_assumption':'one full-time person per AV; unlimited people; all candidates/environments available at D0; no role/environment conflicts',
      'mode':mode,'project_duration':finish,'topological_order':order,
      'nodes':{k:{'duration':duration[k],'ES':es[k],'EF':ef[k],'LS':ls[k],'LF':lf[k],'float':ls[k]-es[k],'layer':layers[k]}for k in nodes},
      'critical_nodes':[k for k in order if ls[k]==es[k]],
      'critical_edges':[[p,k]for k,a in nodes.items()for p in a['prerequisite_verification_refs']if ls[k]==es[k]and ls[p]==es[p]and ef[p]==es[k]]}

def main():
    source=SOURCE/'架构验证目录.json';decision=SOURCE/'延期决策.json'
    shutil.copyfile(source,SNAP/'架构验证目录_v12.json');shutil.copyfile(decision,SNAP/'延期决策_v12.json')
    catalog=load(source);nodes={x['verification_ref']:x for x in catalog['verifications']}
    calculations={mode:cpm(nodes,mode)for mode in ['min','midpoint','max']}
    order=[k for _,_,seq in BATCHES for k in seq];assert len(order)==len(set(order))==25
    seen=set();cursor={'min':0,'midpoint':0,'max':0};av_rows=[];batch_rows=[]
    for bid,title,seq in BATCHES:
        begin=cursor.copy()
        for k in seq:
            a=nodes[k];assert set(a['prerequisite_verification_refs'])<=seen,(k,seen)
            windows={}
            for mode in cursor:
                duration=calculations[mode]['nodes'][k]['duration'];start=cursor[mode];cursor[mode]+=duration
                windows[mode]={'start':start,'finish':cursor[mode],'duration':duration,'axis':'cumulative_validation_person_days_not_project_calendar'}
            packages,scope,stage=CANDIDATES[k]
            av_rows.append({'verification_ref':k,'title':a['title'],'batch':bid,'resource_owner':'solo_developer_and_tester',
              'prerequisite_verification_refs':a['prerequisite_verification_refs'],'dependency_gates_original':a['dependency_gates'],
              'candidate_package_refs':packages,'required_candidate_slice':scope,'earliest_candidate_context':stage,
              'candidate_ready_at':None,'candidate_ready_receipt':None,'implementation_person_days':None,
              'environment_refs':AV_ENVS[k],'environment_profile_refs':a['setup']['environment_profile_refs'],
              'decision_refs':sorted({'decision:'+x for line in a['dependency_gates']for x in re.findall(r'D\d{2}',line)}),
              'estimate_person_days':{'min':a['estimate_person_days']['min'],'max':a['estimate_person_days']['max'],'confidence':'rough'},
              'validation_effort_windows':windows,'status':'planned_not_executed','actual':None,'actual_attestation_refs':[]})
            seen.add(k)
        batch_rows.append({'batch':bid,'title':title,'verification_refs':seq,'environment_refs':sorted({e for k in seq for e in AV_ENVS[k]}),
          'effort':{mode:cursor[mode]-begin[mode]for mode in cursor},'cumulative_effort':cursor.copy(),
          'actual_calendar_start':None,'actual_calendar_finish':None})
    first_ten=[
      (1,'冻结首个技术纵切、硬件/权限/独立复核缺口；建立R/V/F/环境时间账','范围与依赖清单；最小目标为受控执行+证据+单SQLi方法，不改变M4八入口范围','setup_planning'),
      (2,'搭建可销毁最小实验域与健康哨兵，固定版本/身份/时钟与费用上限','环境manifest；若资源不足选新实验profile并保留差异，不冒充profile-v0','environment'),
      (3,'I01持久operation/outbox最小spike','稳定operation_id、真实持久层与可查询受控目标','implementation'),
      (4,'I01重启/确认丢失/重复投递仪表','可观察资源计数和原句柄；未通过不扩入口','implementation'),
      (5,'时间盒内做AV01诊断并记录未覆盖判据','原始日志、诊断结果、缺陷及下一步；不承诺1天完成整个AV01','mixed_probe'),
      (6,'I03真实PG预算事务最小spike','适用祖先账户与统一计量单位；不是内存锁演示','implementation'),
      (7,'I03并发预留及未知责任仪表','40客户端与可核对账本；正例健康','implementation'),
      (8,'时间盒内做AV06诊断及失配分析','原始计量、失败注入、缺口和候选选择；未满足全判据不标父AV通过','mixed_probe'),
      (9,'I05隔离/最小渲染与I10独立锚点做可行性预检','资源/权限/实现差异清单；不承诺一天实现或验收AV11/22','feasibility'),
      (10,'以实测速度拆R_i、环境与返工WBS，排后两周','每个近期实现切片给区间、依赖与ready定义；更新M0出口预测','reestimate')]
    plan={'document_kind':'single_person_AV_rolling_schedule','version':'0.1','date':'2026-10-22',
      'resource_assumption':{'total_developers_and_testers':1,'full_time_availability_assumption':'1 person-day per working day; no fixed start date or holiday calendar confirmed',
        'independent_reviewer':None,'independent_review_gate':'self execution may continue; formal AVR/CAT requiring independent review remains unissued'},
      'source_baseline':{'version':'v1.2','catalog_sha256':sha(source),'decision_log_sha256':sha(decision),
        'catalog_snapshot':'输入快照/架构验证目录_v12.json','decision_snapshot':'输入快照/延期决策_v12.json'},
      'scope':'schedule the 25 architecture verifications; not a complete development estimate for all product capabilities',
      'effort_totals':{'min_person_days':cursor['min'],'max_person_days':cursor['max'],'midpoint_for_display_only':cursor['midpoint'],
        'weeks_at_5_validation_days_per_week':[cursor['min']/5,cursor['max']/5],
        'excludes':['candidate implementation','baseline environment construction/procurement','defect fixes','subsequent-build revalidation','external review and non-overlapped waiting','other P0/product capability implementation and method acceptance']},
      'project_forecast_workdays':None,'forecast_limitation':'R_i and other product WBS are unestimated; no calendar completion claim',
      'time_model':'T = unique development work + baseline verification V + fixes/revalidation + environment work + non-overlapped external waiting; no same-person double booking',
      'source_prerequisite_edges':[[p,k]for k,a in nodes.items()for p in a['prerequisite_verification_refs']],
      'common_candidate_package_refs':['I00'],
      'environment_refs_semantics':'complete reservation/lock set, including supporting environments; matches environment appendix; reservation categories are separate from source profiles',
      'resource_priority_sequence':order,'resource_sequence_edges':[[a,b]for a,b in zip(order,order[1:])],
      'priority_rationale':'risk-first foundations; AV09/15/18 pulled forward for a concrete security vertical slice; resource order is not an added source AV dependency',
      'logical_cpm_diagnostics_only':calculations,'batches':batch_rows,'verifications':av_rows,
      'environments':[{'id':e,'title':t,'requirements':r,'ready_receipt':None}for e,(t,r)in ENVS.items()],
      'gate_state_model':['candidate_config_frozen_for_synthetic_experiment','technical_experiment_executed','independent_review_pending_or_complete','decision_closed_for_real_use'],
      'gate_rule':'a production decision closure that requires AV evidence is a postcondition, not an AV precondition; freeze a restricted candidate first',
      'first_ten_days':[{'relative_workday':n,'activity':act,'reviewable_output':out,'work_category':typ,'status':'planned','actual':None}for n,act,out,typ in first_ten],
      'parent_AV24_slices':{'AV24A':'8 entries / 32 real fixed executions','AV24B':'12 agent turns / Web-CLI independence / reviewed new driver','AV24C':'7 held-out projects / 9 risks / 4 runtime forms / 3 business domains',
        'effort_total_in_parent_only':[6,10],'slice_estimates':None,'parent_completion':'all original criteria, prerequisites and compatible frozen candidate bindings satisfied; no partial parent pass'},
      'execution_status':'not_executed','actual':None}
    dump(OUT/'AV排程数据.json',plan)
    dump(SNAP/'来源说明.json',{'date':'2026-10-22','source_files':[{'workspace_path':str(p.relative_to(ROOT)), 'sha256':sha(p)}for p in [source,decision,ROOT/'交付文档/项目架构设计.md',ROOT/'交付文档/项目总体规划.md']],
      'original_v12_archive_sha256':sha(ROOT/'项目架构设计与总体规划_v1.2_20261022.zip'),'source_documents_modified':False})
    with (OUT/'单人AV验证投入队列.csv').open('w',encoding='utf-8-sig',newline='')as f:
        w=csv.writer(f);w.writerow(['优先序','批次','AV','名称','硬前置AV','候选包','候选就绪性质','本项人日下界估算','本项人日上界估算','最小验证投入起点','最小验证投入终点','最大验证投入起点','最大验证投入终点','坐标含义','候选研发人日','项目开始日','项目完成日'])
        for n,a in enumerate(av_rows,1):
            win=a['validation_effort_windows'];w.writerow([n,a['batch'],a['verification_ref'],a['title'],','.join(a['prerequisite_verification_refs']),','.join(a['candidate_package_refs']),a['earliest_candidate_context'],a['estimate_person_days']['min'],a['estimate_person_days']['max'],win['min']['start'],win['min']['finish'],win['max']['start'],win['max']['finish'],'累计验证投入，不是项目日历','待估','',''])
    # Mermaid is the editable source; SVG is a readable, offline view.
    critical=set(calculations['midpoint']['critical_nodes'])
    mermaid=['flowchart LR']
    for k,a in nodes.items():mermaid.append(f'    {k}["{k} {a["title"]}"]')
    for p,k in plan['source_prerequisite_edges']:mermaid.append(f'    {p} --> {k}')
    mermaid += ['    classDef critical fill:#ffe2e2,stroke:#bb3030,stroke-width:3px;', '    classDef method fill:#def7e9,stroke:#21845b,stroke-width:2px;', '    class '+','.join(sorted(critical))+' critical;', '    class AV18 method;']
    (OUT/'25项AV依赖图.mmd').write_text('\n'.join(mermaid)+'\n',encoding='utf-8')
    make_svg(nodes,plan,critical)
    make_markdown(plan,nodes,mermaid)
    print('BUILT',len(av_rows),'AVs',len(plan['source_prerequisite_edges']),'hard edges','effort',cursor)

def make_svg(nodes,plan,critical):
    c=plan['logical_cpm_diagnostics_only']['midpoint']['nodes'];layers={n:[k for k in nodes if c[k]['layer']==n]for n in range(5)}
    pos={};width=1610;height=1070;boxw=258;boxh=86
    parts=[f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
      '<defs><marker id="arrow" markerWidth="7" markerHeight="7" refX="6" refY="3" orient="auto"><path d="M0,0 L6,3 L0,6" fill="#8b9aac"/></marker></defs>',
      '<rect width="100%" height="100%" fill="#f4f7fc"/>',
      '<g font-family="Microsoft YaHei, Noto Sans CJK SC, sans-serif">',
      '<text x="35" y="42" font-size="26" fill="#12243e" font-weight="700">25项AV：验证先后依赖图</text>',
      '<text x="35" y="72" font-size="15" fill="#52637b">红色为无限资源、候选D0齐备时的结构关键路径；这是依赖图，不是单人日历排程。</text>']
    for layer,ks in layers.items():
        x=35+layer*312;parts.append(f'<text x="{x}" y="112" font-size="16" fill="#3d5574">逻辑层 L{layer}（无层间整批等待）</text>')
        gap=116;start=150+(7-len(ks))*42
        for n,k in enumerate(ks):pos[k]=(x,start+n*gap)
    crit_edges={tuple(e)for e in plan['logical_cpm_diagnostics_only']['midpoint']['critical_edges']}
    for p,k in plan['source_prerequisite_edges']:
        x,y=pos[p];xx,yy=pos[k];x+=boxw;y+=boxh/2;yy+=boxh/2
        col='#c43535'if(p,k)in crit_edges else '#a1adbd';sw=3 if(p,k)in crit_edges else 1.25
        parts.append(f'<path d="M{x},{y} C{x+35},{y} {xx-35},{yy} {xx},{yy}" fill="none" stroke="{col}" stroke-width="{sw}" opacity="0.85" marker-end="url(#arrow)"/>')
    for k,(x,y)in pos.items():
        color,border=('#ffe7e7','#bd3434')if k in critical else('#e2f6ec','#25825c')if k=='AV18'else('#ffffff','#c4cfdf')
        title=nodes[k]['title'];a=nodes[k]['estimate_person_days']
        parts += [f'<g><title>{html.escape(k+" "+title)}；前置：{html.escape(",".join(nodes[k]["prerequisite_verification_refs"])or"无AV前置，仍须候选/环境就绪")}</title>',
          f'<rect x="{x}" y="{y}" width="{boxw}" height="{boxh}" rx="10" fill="{color}" stroke="{border}" stroke-width="2"/>',
          f'<text x="{x+13}" y="{y+25}" font-size="16" font-weight="700" fill="#12243e">{k}</text>',
          f'<text x="{x+13}" y="{y+49}" font-size="14" fill="#29415e">{html.escape(title)}</text>',
          f'<text x="{x+13}" y="{y+71}" font-size="12" fill="#52637b">{a["min"]}–{a["max"]}验证人日；候选研发另计</text></g>']
    parts += ['<text x="35" y="1010" font-size="16" fill="#12243e">1人研发+验证：净验证估算75–132工作日（15–26.4周），另加研发、环境、返工及未重叠外部等待。</text>',
      '<text x="35" y="1040" font-size="14" fill="#52637b">AV18无到AV24/25的既有硬边。AV24含M3自主规划，AV25正式依赖AV24；25项全部完成不能作为M0起步门槛。</text>', '</g></svg>']
    (OUT/'25项AV依赖图.svg').write_text('\n'.join(parts),encoding='utf-8')

def make_markdown(plan,nodes,mermaid):
    rows=plan['verifications'];batches=plan['batches']
    out=['# M0验证排程与后续AV滚动计划（单人版）','', '版本：v0.1　日期：2026-10-22。资源已按用户确认：**整个项目研发与验证共1人**。本件不修改v1.2架构/总体规划，不实现DDL、状态机产品代码或CI套件。','',
      '## 1 可直接执行的结论','',
      '25项AV原估算合计75–132人日，按每周5个全职验证工作日为15–26.4周；研发、环境建设、缺陷修复、后续构建重验及未重叠外部等待另计。103.5只是区间中点，不是概率期望值。该区间是粗估，不是保底/封顶承诺。','',
      '单人按“最小候选切片→对应AV→修复/受影响重验→下一切片”推进。逻辑上无依赖的AV可以并行准备或机器后台运行；同一个人的研发、编写夹具、分析和签发工作不能同时计满1人日。机器无人值守收益先实测，现基线不预扣。','',
      '源DAG的结构关键路径是AV01→AV08→AV14→AV24→AV25；单人资源链覆盖全部实际工作。当前无法给出整个项目完工日，因为候选研发R_i及完整产品WBS未估算，所有candidate_ready_at、实际日期和执行结果仍为空。','',
      'AV24同时包含八入口和M3自主规划，AV25又依赖AV24。M0出口是架构关键选择的证据与可执行后续计划；不能要求25项全部通过后才允许开发M1候选。','',
      '## 2 输入、依赖与门槛的不同含义','',
      '计算源为v1.2 [验证目录快照](输入快照/架构验证目录_v12.json)的prerequisite_verification_refs和[延期决策快照](输入快照/延期决策_v12.json)。25AV、全部硬边、75–132工量与源逐项核对；文件摘要在[来源说明](输入快照/来源说明.json)。','',
      '| 关系 | 调度含义 | 当前情况 |','| --- | --- | --- |',
      '| AV硬前置 | 同候选/兼容profile的相应技术结果满足，后项才能按其完整协议执行；前置重验影响需传递 | 原数据有向无环，5逻辑层 |',
      '| 候选就绪 | 需要的接口、持久事实、目标观察器及正常正例已可运行；冻结构建/配置/输入 | 所有ready receipt待填写；无前置AV也不能空跑 |',
      '| 决策配置冻结 | 在受控合成范围内选定受试产品/版本/参数，允许实验 | 不等于D决策已为真实使用关闭 |',
      '| 决策关闭/真实开放 | 用实验及独立复核证据关闭相应门槛，才开放依赖保证的真实能力 | 原D01–D13仍未关闭 |',
      '| 资源优先顺序 | 1人优先做风险底座和一条业务纵切；可按候选就绪重排 | 不修改原AV硬依赖 |','',
      '例如D03关闭本来需要重复投递测试，不能要求“D03先关闭→AV01才能跑”。顺序是冻结实验候选→AV01受控执行→分析/复核→附证据关闭真实使用决策。详细归类及环境排他见[决策门槛与环境预约](决策门槛与环境预约.md)。','',
      '## 3 完整依赖图及可并行集合','',
      '离线图：[SVG依赖图](25项AV依赖图.svg)；可编辑源：[Mermaid](25项AV依赖图.mmd)。红色只表示无限资源、所有候选D0齐备时的结构关键路径；绿色为SQLi。逻辑层不是必须整批等待的屏障。','', '~~~mermaid']
    out += mermaid+['~~~','', '| 逻辑层 | AV集合 | 并行成立条件 |','| --- | --- | --- |']
    c=plan['logical_cpm_diagnostics_only']['midpoint']['nodes']
    for n in range(5):
        ks=[k for k in nodes if c[k]['layer']==n]
        out.append(f'| L{n} | '+ '、'.join(ks)+' | 仅描述先后依赖；额外人力/隔离环境到位才可人工并行，1人逐项调度 |')
    out += ['', 'AV06的40客户端、AV13的双APG与AV19的8执行槽是同项机器负载，不是40人、2人或8人的可用研发产能。E1分区/时钟/对象故障、E4篡改与E5恢复不能污染其他任务的共享实例。','',
      '## 4 单人优先队列与批次资源','',
      '下表的累计值只累加验证投入V。它不是从项目启动日起算的日历区间；每项前插入其尚缺的实现、环境、修复工作。候选已就绪且前置满足时可提前后续项，但不能违反原AV边。S0–S7是资源批次，不是M0–M4。','',
      '| 批次 | 顺序 | 本批验证人日 | 累计验证人日 | 环境用途 |','| --- | --- | --- | --- | --- |']
    for b in batches:
        out.append(f'| {b["batch"]} {b["title"]} | '+ '→'.join(b['verification_refs'])+f' | {fmt(b["effort"]["min"])}–{fmt(b["effort"]["max"])} | {fmt(b["cumulative_effort"]["min"])}–{fmt(b["cumulative_effort"]["max"])} | '+','.join(b['environment_refs'])+' |')
    out += ['', '将AV09、AV15、AV18放在S3，是为了先验证一条安全业务与真实漏洞复核纵切，避免把方法可行性留到八入口扩展之后。这里没有添加AV18→AV24的硬边，也没有删减M4支持范围。','',
      '| AV | 硬前置 | 本项人日 | 最小工量情形的验证投入区间 | 最大工量情形的验证投入区间 | 等待的候选性质 |','| --- | --- | --- | --- | --- | --- |']
    for a in rows:
        w=a['validation_effort_windows'];out.append('| '+a['verification_ref']+' | '+(','.join(a['prerequisite_verification_refs'])or'无AV前置')+f' | {a["estimate_person_days"]["min"]}–{a["estimate_person_days"]["max"]} | [{fmt(w["min"]["start"])},{fmt(w["min"]["finish"])}) | [{fmt(w["max"]["start"])},{fmt(w["max"]["finish"])}) | '+a['earliest_candidate_context']+' |')
    out += ['', '所有AV共有I00环境前置，逐项再取所需切片；环境集合包含全部主用与支持预约域，预约类型不改变原profile。候选工作包及25项逐项ready清单见[候选实现就绪矩阵](候选实现就绪矩阵.md)。M1/M2“性质的候选”不是要求整个M1/M2先结项：有足够窄且可测的候选即可提前实验；父AV只在完整判据满足后完成。','',
      '## 5 AV18、AV24与真正的关键链','',
      '| 模型 | 结论 | 限制 |','| --- | --- | --- |',
      '| 无限并行、候选D0齐备 | AV01→AV08→AV14→AV24→AV25；三档18/25/32工作日 | 只作结构诊断，不是单人排程 |',
      '| 1人且候选全就绪 | 全部75–132验证人日在一条资源队列，103.5仅中点 | 仍未计研发/返工/环境 |',
      '| 1人研发+验证的实际项目 | 哪个候选实现/缺陷/环境/外审最晚解锁后续，哪个就可能决定交付；需实测WBS | 目前真实项目关键路径未能定量冻结 |','',
      'AV18在原图中没有到AV24/25的出边，不能凭SQLi重要就把它说成原图关键前置。它是本计划S3技术纵切的产品优先项；若将SQLi设为某正式产品出口，需另记产品门槛和有效方法CAT。AV24的完整候选包括I14驱动与I15自主规划，通常更晚，但没有研发估算前不宣称其永远控制完工。','',
      '仅在无限资源的中点诊断模型中，设R18/R24/R25为候选从共同D0起的就绪日，其余输入不变：','',
      '~~~text','F18 = max(R18, 11) + 5.5','F24 = max(R24, 10) + 8','F25 = max(R25, F24) + 7','~~~','',
      '原终点25日时，R18超过19.5才会使SQLi分支晚于原终点；R24晚于10即延长当前关键链。此阈值用于解释候选迟到会换链，不能搬到单人的第19.5日承诺。','',
      '## 6 M0出口与跨阶段候选','',
      '| 出口 | 本阶段要求 | 不能提前计入的内容 |','| --- | --- | --- |',
      '| M0技术决策检查点 | 冻结受控范围/profile，优先做01/06/11/22关键spike；保存真实观察、失败、选型依据、未覆盖项及后续R_i估算 | 窄探针不等于父AV完整通过，四项合计10–20验证人日也不含研发；不承诺10天M0结项 |',
      '| M1滚动集成 | 需要底座、准入、报告、对账/人工流程的AV随所需候选就绪执行；首个双中心闭环另按总体规划验收 | 不能等25项全部完成才开始M1候选 |',
      '| M2具体方法 | AV18的一种SQLi方法可前置实验；正式支持需方法范围、完整判据和实际CAT | SQLi不替其他漏洞方法验收 |',
      '| M2/M3 AV24 | 24A八入口、24B多轮/跨形态、24C自主规划逐片执行；父项需全部原判据及兼容冻结基线 | 分片人日不在6–10父估算外再相加；不得只用八入口判父项完成 |',
      '| M4配置 | AV25完整前置满足后，对冻结部署做独占灾备/容量验收，配置变化按影响重跑 | 早期恢复屏障探针不替代父AV25；25AV完成也不替代所有P0方法/四十域产品能力验收 |','',
      '所有原AV.actual、实际凭证与运行结果当前仍为空；本件只生成排程。1人可编写实现并技术自测，不能把本人第二次签名称为独立复核。需要独立复核的正式AVR/CAT保留外部复核gate，未安排时维持未签发；不停止可独立继续的研发和实验。','',
      '## 7 前10工作日的启动时间盒','',
      '这是每天最多1人日的活动容量，不是功能完成或AV通过承诺。到时产出测量、代码切片、原始观察或明确的阻塞原因，未完成工作进入下一时间盒；不能为了守日期降低判据。实际开始日期未指定，使用相对工作日。','',
      '| 工作日 | 唯一主要活动 | 可评审产物 |','| --- | --- | --- |']
    for a in plan['first_ten_days']:out.append(f'| D{a["relative_workday"]} | {a["activity"]} | {a["reviewable_output"]} |')
    out += ['', '这10天的实际劳动分别记入研发R、原验证V、环境E或修复F；同一夹具/诊断劳动若进入原AV基准，只记一次，后续按可复用程度更新剩余估算。不能在75–132外再机械叠加“10天验证”，也不能假设10天已完成S0全部验证。','',
      '## 8 估算、重排与重验规则','',
      '项目劳动工期模型：T = 唯一候选/产品研发R + 基准验证V + 缺陷修复/构建变更重验F + 环境建设/额外重置E + 未与可推进工作重叠的外部等待W。验证夹具已包含的日常重置归V，不再计入E；E只计原估算排除的建设及新增环境工作。R_i按实际所需切片只计一次；后续AV复用同一候选不重复收整包研发工时。75–132只覆盖V，其他P0方法、四十域证据流程、界面和运营等产品WBS尚不在此估算内。','',
      'D10用前期记录给近期R_i/E/F区间及依据，远期保留待估；每完成一项AV或变更候选/profile时重排。若失败，先标记影响范围、保留原证据，修复后重跑直接失效项及依赖它的受影响项；不是每次一律重跑25项，也不能默认旧结果适用新构建。','',
      '占用规则：同一人同一时段只有一项主动工作；E5恢复/容量独占；E1故障/时钟/对象域须隔离或排他；并行机器作业必须有无人值守窗口和环境无冲突证据。缺候选时可挑后续就绪任务，人工改优先序后重跑计算器核拓扑，不得编辑原依赖以迎合日期。','',
      '## 9 文件与重算','',
      '- [AV排程数据.json](AV排程数据.json)：原硬边、独立资源顺序、候选待就绪、环境、工量坐标和公式。',
      '- [单人CSV](单人AV验证投入队列.csv)：可导入表格；项目日期故意留空。',
      '- [排程计算器](校验工具/计算排程.py)：从冻结输入重算总量、拓扑、结构CPM和单人工量队列，不执行AV。',
      '- [排程校验记录](排程校验记录.json)：源摘要、工量、边、日期空值和单人无重叠检查。','',
      'v0.1变更记录：在v1.2设计之上新增单人AV排程伴随件；明确25项跨阶段、候选研发待估、独立复核未安排；源架构/规划/AV/延期日志均保持原字节。']
    (OUT/'M0验证排程.md').write_text('\n'.join(out)+'\n',encoding='utf-8')
    (OUT/'README.md').write_text('# M0验证排程（1人研发与验证）\n\n先读[M0验证排程](M0验证排程.md)，再查[候选实现就绪矩阵](候选实现就绪矩阵.md)与[决策门槛和环境预约](决策门槛与环境预约.md)。\n\n源v1.2不变；本包为排程，未执行真实AV。\n\n[离线依赖图](25项AV依赖图.svg) · [可导入CSV](单人AV验证投入队列.csv) · [机读数据](AV排程数据.json) · [静态校验记录](排程校验记录.json)\n',encoding='utf-8')

if __name__=='__main__':main()
