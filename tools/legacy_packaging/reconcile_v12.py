# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
from pathlib import Path
import json,re,hashlib

ROOT=Path(__file__).resolve().parents[2]; BASE=ROOT/'交付文档';APP=BASE/'附录'
def load(n):return json.loads((APP/n).read_text(encoding='utf-8-sig'))
def dump(n,d):(APP/n).write_text(json.dumps(d,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
def ids(t,p='INV'):return sorted(set(re.findall(rf'{p}\d{{2}}',t)))
def badge(inv):return ' '.join(f'[{i}](附录/强约束与违反后果.md#{i.lower()})' for i in inv)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
PAT=r'必须|不得|不能|禁止|一律|只有|只允许|不允许|只能|无权|不获得|不进入|不共享|不直接|不持有|不应|不自动|不把|不修改|不覆盖|不因|不将|不计|仅允许|不凭|不等于|不代表|不承诺|至少'

def run():
    v=load('架构验证目录.json');iv=load('强约束台账.json');idx=v['invariant_verification_index']
    matrix=load('对象写权限矩阵.json')
    updated={
      'Run':'execution_state/cleanup_state/deadline_exceeded_at/ended_at按状态契约CAS；固定绑定及deadline_at不改；终态纠正追加事件，重跑新Run',
      'Task':'execution_state/cleanup_state/deadline_exceeded_at/ended_at/active_attempt_id按状态契约CAS；重试新Attempt并保留旧终态事实',
      'Attempt':'execution_state/cleanup_state/active_grant_id/job_lease_ref/deadline_exceeded_at/started_at/ended_at/completion_manifest_ref仅经对应守卫CAS；消费受信回执，终态不回running',
      'ExecutionOperation':'run_handle/start_requested_at/start_acknowledged_at/last_queried_at/provider_state_raw/confirmed_ended_at经监督接口CAS；execution_state为Attempt只读投影，固定绑定不改'}
    for o in matrix['objects']:
        if o['object'] in updated:o['update_rule']=updated[o['object']]
    matrix['support_objects']=[
      {'object':'Workspace/Scope/Project/AssetGroup','writer':'scope_service/target_service；对象级白名单及CAS','purpose':'归属与专业容器'},
      {'object':'Target/TargetSnapshot','writer':'target_service；快照不可变','purpose':'目标归属与基线'},
      {'object':'BindingSet','writer':'plan_service；固定绑定不可变','purpose':'运行输入绑定'},
      {'object':'SubjectKeyRevisionBinding','writer':'evidence_service；经主体owner解析后追加不可变行，admission_service只读验证','purpose':'类型化专业主体与固定输入版本；不算47对象中新增项'},
      {'object':'RunDerivationEdge/StateCorrectionEvent','writer':'orchestrator；追加并校验新事实及状态契约','purpose':'血缘与终态纠正，不授权重新执行'},
      {'object':'ArchitectureVerificationRecord','writer':'verification_service；独立复核后签发，撤销事件追加','purpose':'平台架构保证，不代替CAT方法凭证'},
      {'object':'AuditEvent/Checkpoint/Anchor','writer':'audit_service；持久化与独立锚点回执追加','purpose':'业务写入者无审计核验水位修改权'},
      {'object':'ProxyPolicyBinding/ProxyAuditRecord','writer':'compiler编译；APG追加审计','purpose':'不扩权，执行器仅引用令牌'}]
    dump('对象写权限矩阵.json',matrix)
    mp=APP/'对象写权限矩阵.md';mt=mp.read_text(encoding='utf-8')
    for o in matrix['objects']:
        line='| '+' | '.join(str(o[k]) for k in ['object','create_writer','update_rule','delete_rule'])+' |'
        mt=re.sub(r'^\| '+re.escape(o['object'])+r' \|[^\n]+$',lambda _:line,mt,flags=re.M)
    start=mt.index('| 支撑对象 |');end=mt.index('## 提案',start)
    support=['| 支撑对象 | 创建/更新权威 | 与47对象的关系 |','| --- | --- | --- |']
    support += ['| '+o['object']+' | '+o['writer']+' | '+o['purpose']+' |' for o in matrix['support_objects']]
    mt=mt[:start]+'\n'.join(support)+'\n\n'+mt[end:]
    mp.write_text(mt,encoding='utf-8')
    avpath=APP/'架构验证判据.md';avmd=avpath.read_text(encoding='utf-8-sig')
    for a in v['verifications']:
        key=a['verification_ref'];anchor=f'<a id="{key.lower()}"></a>'
        if anchor not in avmd:avmd=avmd.replace(f'### {key} ',anchor+f'\n### {key} ',1)
    avpath.write_text(avmd,encoding='utf-8')
    for i in iv['invariants']:
        i.update(idx[i['id']]);i['case_refs']=ids(i['cases'],'CE')
        i['verification_status']='design_mapped_runtime_not_executed'
    iv['schema_version']='1.2';iv['updated_on']='2026-10-22'
    iv['traceability_semantics']='verification_refs map design obligations, attestation_refs are unissued expected slots. Neither is runtime proof.'
    dump('强约束台账.json',iv)
    # Keep all readable invariant content as a projection of the same ledger.
    md=['# 强约束与违反后果 v1.2','',
        '本文件由[强约束台账JSON](强约束台账.json)生成。完整事故只在[流程反例库](流程反例库.md)维护；本表引用事故依据、最小防线及违规处理，避免独立编辑三份故事。', '',
        '追溯路径：正文条款→INV→AV→预期AVR/CAT槽位。当前全部AV未执行，所有issued_ref=NULL；预期槽位不是已签发凭证。逐项判据见[验证目录](架构验证判据.md)。','']
    for i in iv['invariants']:
        cases='、'.join(f'[{c}](流程反例库.md#{c.lower()})' for c in i['case_refs'])
        avs='、'.join(f'[{a}](架构验证判据.md#{a.lower()})' for a in i['verification_refs'])
        slots='；'.join(x['expected_slot'] for x in i['attestation_refs'])
        md += [f'<a id="{i["id"].lower()}"></a>',f'## {i["id"]} {i["title"]}','',
          '| 要素 | 内容 |','| --- | --- |',f'| 强约束 | {i["rule"]} |',f'| 违反后果依据 | {cases}，完整事故链只在CE库 |',
          f'| 最小防线 | {i["minimal_guard"]} |',f'| 违规处理 | {i["on_violation"]} |',f'| 验证项 | {avs} |',
          f'| 预期凭证 | {slots}；均未签发 |','']
    (APP/'强约束与违反后果.md').write_text('\n'.join(md),encoding='utf-8')
    for name,array,key in [('核心数据字典v0.json','objects','invariant_refs'),('对象写权限矩阵.json','objects','invariants')]:
        doc=load(name)
        for row in doc[array]:
            inv=row[key] if isinstance(row[key],list) else ids(row[key])
            row['verification_refs']=sorted({a for i in inv for a in idx[i]['verification_refs']})
            row['attestation_refs']=list({s['expected_slot']:s for i in inv for s in idx[i]['attestation_refs']}.values())
        dump(name,doc)
    # These three existing substantive clauses previously lacked an inline mapping.
    fixes={
      '项目架构设计.md': [('数据库写任务和事务发件箱在同一事务完成。队列按至少一次投递设计，数据库保存任务事实，队列消息不是唯一状态来源。',['INV05','INV26'])],
      '项目总体规划.md':[('至少区分控制环境、执行监督与沙箱、解析/判定环境、APG、被测样例环境、证据对象和独立审计锚点。性能测试的目标与负载节点分开。原生、移动、GPU 或硬件采用专用执行资源。',['INV28','INV29']),
        ('冻结模板和规则后，准备首版支持矩阵内的留出项目，至少覆盖四种运行形态、三个业务领域和一个混合能力项目，不参与模板调试。只提供代码或接口、说明、运行配置、账号和必要规则，不为它们人工预写项目专用 CheckSpec 或能力映射。验收系统能否自动完成画像、适用选测、可执行规格和真实结果，并记录人工补充项。通用模板及标准适配器可复用，生成过程可以自动编写测试脚本。',['INV16','INV25'])]}
    for fn,rows in fixes.items():
        p=BASE/fn;t=p.read_text(encoding='utf-8')
        for old,inv in rows:
            if old+' [' not in t:t=t.replace(old,old+' '+badge(inv))
        p.write_text(t,encoding='utf-8')
    dictionary=load('核心数据字典v0.json')
    object_invs={o['object_name']:o['invariant_refs'] for o in dictionary['objects']}
    records=[];unmapped=[];excluded_headers=0
    for fn in ['项目架构设计.md','项目总体规划.md']:
        section='';inherit=[];fence=False
        for no,line in enumerate((BASE/fn).read_text(encoding='utf-8').splitlines(),1):
            if line.startswith(('~~~','```')):fence=not fence;continue
            if fence:continue
            if line.startswith('#'):
                section=line.lstrip('# ').strip();inherit=[]
                match=re.match(r'#### 5\.3\.\d+ (\w+)',line)
                if match:inherit=object_invs[match.group(1)]
                if line.startswith('### 7.11'):inherit=['INV27']
                continue
            if not line.strip():continue
            is_header=line.startswith('|') and ('---' in line or re.match(r'^\| (场景|配置档|强制层|故障|编号与安全域|软件类别|字段|安全域|技术类别|对象|要素|维度|ID与验证项) \|',line))
            normative=bool(re.search(PAT,line))
            explicit=ids(line)
            field_row=bool(inherit and section.startswith('5.3.') and line.startswith('|') and not is_header)
            if is_header:
                if normative:excluded_headers+=1
                continue
            if not (normative or explicit or field_row):continue
            inv=explicit or inherit
            if not inv:
                unmapped.append({'document':fn,'line':no,'section':section,'statement':line});continue
            normalized=re.sub(r'\s*\[INV\d+\]\([^)]*\)','',line).strip()
            avs=sorted({a for i in inv for a in idx[i]['verification_refs']})
            slots=list({s['expected_slot']:s for i in inv for s in idx[i]['attestation_refs']}.values())
            records.append({'statement_id':'STMT-'+hashlib.sha256((fn+'\n'+section+'\n'+normalized).encode()).hexdigest()[:16],
              'document':fn,'line':no,'section':section,'classification':'field_contract' if field_row else 'normative_clause_or_claim_boundary',
              'statement':line,'invariant_ids':inv,'mapping_basis':'explicit_badges' if explicit else 'explicit_object_or_section_contract',
              'consequence_refs':sorted({c for i in inv for c in next(x for x in iv['invariants'] if x['id']==i)['case_refs']}),
              'verification_refs':avs,'attestation_refs':slots,'runtime_validation':'not_executed'})
    graph={'schema_version':'1.2','updated_on':'2026-10-22','scan_pattern':PAT,
      'scope':'principal_documents_outside_code_fences_plus_explicit_field_contract_rows',
      'method':'explicit_inline_badges_or_object_dictionary_mapping; table_headers_excluded',
      'limitation':'Design mapping, not proof of runtime enforcement. Predicted credential slots remain unissued.',
      'runtime_validation':'not_executed','records':records,'unmapped_normative_clauses':unmapped,
      'excluded_non_normative_table_headers':excluded_headers,
      'document_hashes':[{'document':fn,'sha256':sha(BASE/fn)} for fn in ['项目架构设计.md','项目总体规划.md']]}
    dump('约束覆盖索引.json',graph)
    print('TRACE',len(records),'unmapped',len(unmapped),'headers excluded',excluded_headers)
    for r in unmapped:print(r['document'],r['line'],r['statement'][:200])
    assert not unmapped

if __name__=='__main__':run()
