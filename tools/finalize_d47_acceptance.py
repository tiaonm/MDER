"""File-only D47 adjudication/report: does not rerun or alter frozen A1."""
from pathlib import Path
from datetime import datetime,timezone,timedelta
import json,hashlib,base64,re,time
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'runtime/d47/acceptance/offline-A1-20261031-v1'
REPORT='实施记录/D47_追加离线A1验收记录_20261031.md'
HANDOFF='交付文档/D47_离线A1结果与下一步.md'
BIND='规划/冻结计划/D47_offline_A1_execution_binding_v1.json'
BASE='实施记录/D47_rc2_离线A1结果与引用基线_20261031.json'
APPROVED='d3c14f5939f59ce5b3cf3d052dd3b4fec0cdba32b3a0498dfc8bdaddf792aa6b'
def read(p):return json.loads(Path(p).read_bytes())
def require(v,label):
    if not v:raise AssertionError(label)
def sha(p):
    h=hashlib.sha256()
    with Path(p).open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()
def ref(p):
    p=Path(p);return {'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)}
def save(p,v):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:f.write(v if isinstance(v,bytes) else (json.dumps(v,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode())
def text(p,s):save(p,s.encode('utf-8'))
def beijing(s):return datetime.fromisoformat(s.replace('Z','+00:00')).astimezone(timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S UTC+8')

def main():
    started=time.monotonic();prior=ROOT/'实施记录/D46_rc2_离线A1与归档方案引用基线_20261031.json'
    require(sha(prior)=='9fc52b1d161c8aeec4d85dea649ca94a0b14d0ef3973e108a8124ebe10cbd1f8','D46_BASE')
    require(sha(ROOT/'规划/冻结计划/D46_offline_a1_and_archive_binding_v1.json')==APPROVED,'D46_BINDING')
    before=read(OUT/'before/source-references.json');protected=read(OUT/'before/protected-history-files.json')
    for row in protected+before:
        p=ROOT/row['path'];require(p.is_file() and p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'OLD_FILE_CHANGED:'+row['path'])
    ledger=read(ROOT/'runtime/d46/acceptance-intent.json');run=ROOT/'runtime/d46/acceptance'/ledger['run_id']
    raw_result=read(run/'result.json');inner=read(run/'inner-observation.json');native=inner['native_original'];cleanup=read(run/'cleanup.json')
    management=read(run/'management-index.json');adjudication=read(OUT/'adjudication.json');invocation=read(OUT/'owner-invocation.json')
    require(raw_result['binding_sha256']==APPROVED and raw_result['container_attempts']==1 and inner['core_invocations']==1,'ONE_ATTEMPT')
    require(raw_result['passed'] is True and adjudication['final_acceptance_passed'] is False,'PRESERVE_RAW_VS_FINAL_DISTINCTION')
    require(inner['config_count']==3 and inner['rule_count']==13 and inner['metacheck_count']==6,'SCHEMA_COUNTS')
    stdout=(run/'native-stdout.json').read_bytes();stderr=(run/'native-stderr.log').read_bytes();native_json=json.loads(stdout)
    require(base64.b64decode(native['stdout_base64'])==stdout and base64.b64decode(native['stderr_base64'])==stderr,'LOSSLESS_NATIVE_ORIGINALS')
    require(sha(run/'native-stdout.json')==native['stdout_sha256'] and sha(run/'native-stderr.log')==native['stderr_sha256'],'NATIVE_ORIGINAL_DIGESTS')
    require(native['exit_code']==0 and not native['timed_out'] and b'no valid yaml rules to run on' in stderr,'NATIVE_CONTRADICTION')
    require(cleanup['original_exit_observed'] and cleanup['removed_and_absent'] and not cleanup['unknown_helper'],'ORIGINAL_RESOURCE_CLEANUP')
    require(not management['unknown_helper'] and all(x['helper_exit_confirmed'] and x['job_active_processes']==0 and x['capture_complete'] and not x['output_truncated'] for x in management['commands']),'MANAGEMENT_RESPONSIBILITY')
    actions=[x['arguments'] for x in management['commands']]
    require(len([x for x in actions if x[0]=='create'])==1 and len([x for x in actions if x[:2]==['container','start']])==1,'ONE_CONTAINER_START')
    require(not any(x[0] in {'pull','build','run','compose'} or x[:2] in (['container','stop'],['container','restart']) for x in actions),'NO_UNAPPROVED_ACTIONS')
    created=read(run/'container-created.json');exited=read(run/'container-exited.json')
    require(created['Id']==cleanup['container_id']==exited['Id'] and exited['State']['Status']=='exited' and exited['State']['ExitCode']==0 and not exited['State']['Running'],'RAW_CONTAINER_STATE')
    # Five recorded acceptance criteria from this same run; no extra engine,
    # engineering suite or model execution is represented by this JUnit.
    suite=ET.Element('testsuite',name='D47 one offline A1 evidence acceptance',tests='5',failures='1',errors='0',skipped='0')
    names=['frozen binding and unchanged inputs','full-schema identities 13 rules and 6 metachecks','native rule validation coverage','original resource exit removal and helper release','protected history preservation']
    for n in names:
        case=ET.SubElement(suite,'testcase',classname='D47.A1.evidence',name=n)
        if n=='native rule validation coverage':
            ET.SubElement(case,'failure',message='No native input coverage: exit0 and empty JSON conflict with no-valid-YAML stderr').text='Original owner passed=true is preserved; final A1 acceptance is not passed. No extra engine run.'
    save(OUT/'junit.xml',ET.tostring(suite,encoding='utf-8',xml_declaration=True))
    save(OUT/'preservation.json',{'schema':'d47-history-preservation/v1','protected_files_verified':len(protected),'protected_files_changed':0,
        'source_references_verified_before_closeout':len(before),'D46_binding_unchanged':True,'rules_models_adapters_changed':False,
        'D45_failures_retained':True,'native_owner_originals_retained':True,'final_adjudication_separate':True,'DB_API_readback_this_round':False})
    raw_index=[ref(p) for p in sorted(run.rglob('*')) if p.is_file()]
    save(OUT/'raw-run-index.json',{'schema':'d47-frozen-owner-raw-artifact-index/v1','run_directory':run.relative_to(ROOT).as_posix(),'files':raw_index,'old_files_moved':False})
    summary={'schema':'d47-offline-A1-actual-results/v1','approved_input_sha256':APPROVED,'status':adjudication['status'],'acceptance_passed':False,
        'owner_original_passed':True,'native_core_exit_code':0,'native_stderr_reports_empty_rule_input':True,'schema_config_count':3,'schema_rule_count':13,'schema_metacheck_count':6,
        'A1_admissions':1,'containers_created_started':1,'native_core_invocations':1,'native_rule_validation_coverage':'not established; original stderr contradicts full validation',
        'native_rule_validation_failures_in_rules':'unknown; not a claim frozen rules are invalid','container_removed':True,'container_id':cleanup['container_id'],'unknown_helpers':0,
        'management_commands':len(actions),'source_units_executed':0,'A2_runs':0,'A0_B_C_D_runs':0,'engineering_suites':0,'builds':0,
        'platform_start_stop':0,'target_starts':0,'capacity_actions':0,'migrations':0,'historical_deletions':0,'rule_or_model_changes':0,
        'host_owner_exit_code':invocation['exit_code'],'native_seconds':native['seconds'],'owner_started_at':invocation['started_at'],'owner_finished_at':invocation['finished_at'],
        'old_history_files_verified':len(protected),'human_person_days':None,'independent_human_review':False,
        'native_originals':[ref(run/'native-stdout.json'),ref(run/'native-stderr.log')],'raw_run_index':ref(OUT/'raw-run-index.json'),
        'adjudication':ref(OUT/'adjudication.json'),'JUnit':{'path':(OUT/'junit.xml').relative_to(ROOT).as_posix(),'criteria':5,'failures':1,'not_models':True},
        'no_automatic_retry':True,'A2_gate_open':False,'readback_scope':'file hashes and same-run native resource receipts only; no online platform/DB/API recheck'}
    save(OUT/'summary.json',summary)
    result_binding={'schema':'d47-offline-A1-execution-binding/v1','source_version':'0.25.0rc2','approved_D46_input_sha256':APPROVED,
        'execution_scope':ref(OUT/'scope.json'),'owner_invocation':ref(OUT/'owner-invocation.json'),'admission_intent':ref(ROOT/'runtime/d46/acceptance-intent.json'),
        'raw_owner_result':ref(run/'result.json'),'raw_inner_observation':ref(run/'inner-observation.json'),'native_originals':summary['native_originals'],
        'cleanup':ref(run/'cleanup.json'),'summary':ref(OUT/'summary.json'),'adjudication':ref(OUT/'adjudication.json'),
        'acceptance_passed':False,'A2_gate_open':False,'authorizes_additional_execution':False,'raw_owner_passed_true_not_rewritten':True,
        'new_method_revision_and_budget_confirmation_required':True,'private_internal_not_customer_export':True}
    save(ROOT/BIND,result_binding);execution_sha=sha(ROOT/BIND)
    record=f'''# D47：D46固定绑定追加离线A1验收

日期：2026-10-31。**一次已执行并收尾，最终验收未通过；不是冻结规则被证实无效，也没有进入A2。**

## 1. 目标、授权和版本

G-EXEC/G-EVIDENCE/G-PLAN/G-SECURITY；仅A1方法验收。用户确认D46绑定 `{APPROVED}`，只追加一次离线A1，保留旧规则、模型、结果和失败；不执行A2/容量，不启停平台或启动目标。任务卡见[D47任务卡](D47_追加离线A1具名验收任务卡.md)。

平台源码0.25.0rc2未改、未构建或启停；引擎固定Semgrep CE1.179.0及D46镜像摘要，方法 `d46-offline-a1/0.1.0-rc1`、配置/模型/依赖/入口/profile/判据字节均不变。D46冻结文件里的pending/approved=false保留历史状态，本轮明确授权单独记录在scope及执行绑定，不改写旧绑定。

执行原件：[原始批次](../{run.relative_to(ROOT).as_posix()}/)；验收投影：[D47批次](../{OUT.relative_to(ROOT).as_posix()}/)。原始result保持`passed=true`，最终判定另存`adjudication.json`、`summary.json`，**不把有问题的原结果覆盖掉**。

## 2. 实际结果与判据

| 判据 | 原始事实 | 最终结论及证据 |
| --- | --- | --- |
| 冻结输入 | 实际绑定匹配，160执行引用及本轮366旧引用可核；3原配置的大小/SHA不变 | 文件身份核对通过；不是模型验收 |
| 完整schema身份 | 新规则3、SQL2、旧规则8；合计13；本地元校验6；逐配置errors/missed均0，固定库流程走到原生调用 | schema部分通过，见`inner-observation.json` |
| 原生调用 | 实际1次、退出0、约{native['seconds']:.3f}秒；JSON errors/results/skipped为空，paths.scanned为空 | 不能单据空结果认定覆盖 |
| 原生完整校验 | 原stderr明确提示：`no valid yaml rules to run on (.test.yaml files are excluded)` | **完整原生规则/元校验覆盖未建立，本项不通过**；见`native-stderr.log`及`adjudication.json` |
| 原资源收尾 | 原容器退出0、非运行、非OOM；移除后按完整ID查不存在；12个管理helper都退出且Job活跃进程0，未知helper0 | 清理通过，见`container-exited.json`、`cleanup.json`、`management-index.json` |
| 历史保护 | {len(protected)}个唯一历史文件逐个大小/SHA保持，366旧引用在收尾前保持；两份动态文档先备份后更新 | 文件级保护通过；未进行DB/API在线回读 |

JUnit记录的是**同次运行的5项验收判据，1项失败**，不是额外运行5次，也不是13规则/24模型的测试数量。没有新24模型TP/TN/FP/FN评分；旧模型、上游及三漏项结果不变。

## 3. 问题原因与“脚本通过”的差别

已确认的问题在**本轮校验工具的判定**：D46内部驱动以原生退出0和JSON空errors/results作为通过条件，未拒绝“没有有效YAML规则输入”的相反stderr；外部owner沿用了内部passed。这造成了空跑被误认为完整校验，原脚本结果必须保留，但不接受为A1完成凭据。

从实际命令可见，原生 `-check_rules` 直接接收 `/rules/rules.json`、`sql.json`、`baseline.json`；而诊断要求有效YAML规则文件。**JSON文件名/输入选择造成未处理是首要推断**，本轮没有通过额外调用或新的原生选择器源码对照将细节证实，因此不把推断写成已完成根因修复。`paths.scanned=[]`单独也不足以证明所有问题，结论以它和明确stderr、原始参数共同支持。

这不表明13条规则本身有错误；完整schema已处理它们，但原生解析/元校验没有提供足够的处理覆盖证据。D46方法的目标始终是完整校验，不能以“脚本满足局部布尔条件”为由忽略原件矛盾；本轮也没有修改判据、修工具后重跑或补空成功材料。

首次进度消息误据owner的passed写了“通过”，随后读取原生stderr时已在本轮明确纠正。最终对用户的结论为**未通过**，不是独立人工审查，未把旧成功转移给本轮。

## 4. 预算、资源与边界

- 准入1次、容器create/start各1、原生check_rules1次，追加预算已消耗；无自动重试，没有删intent账本重开。
- 原容器完整ID：`{cleanup['container_id']}`，已退出/移除并留查询回执；同次12条Docker管理命令均已保留。没有额外校验容器。
- profile保持无网络、只读根/输入、非root、2CPU/1536MiB/128进程、tmpfs256MiB/noexec、无端口与Docker socket，未pull/换镜像。
- A2、A0/B/C/D、28工程/8容量重跑、构建、平台启停、目标应用、容量S0–S4、归档副本、历史压缩、迁移和删除均0。冻结方法的512MiB制品磁盘门只是本次A1前置，不是容量计划执行。
- 未访问平台HTTP API、数据库或GUI；不声称本轮又回读了22任务188制品的在线状态。核的是旧文件摘要和本次原生资源回执。

## 5. 原件、绑定和耗时

- 原生stdout摘要：`{native['stdout_sha256']}`；原生stderr摘要：`{native['stderr_sha256']}`。base64封装与解包后的字节逐一相等；非空stderr没有丢弃。
- [D47执行结果绑定](../{BIND})：`{execution_sha}`，明确`acceptance_passed=false`、`A2_gate_open=false`，不授权新增运行。
- [D47新引用基线](D47_rc2_离线A1结果与引用基线_20261031.json)另存；原D46方法/摘要/基线、原D45两次失败和原始passed=true全部保持。
- 本次执行时间：{beijing(invocation['started_at'])} 至 {beijing(invocation['finished_at'])}；原生校验约{native['seconds']:.3f}秒。文件摘要/收尾耗时另列；人工人日未知，不折算机器等待。
- 原生工具、同一助手原件复核与文件检查分列，无独立人工/GUI/客户导出验收。宿主路径、Docker原生inspect和历史清单仅作本地内部证据，不直接当客户包。

## 6. 下一步（当前不实施/不执行）

先做**独立A1方法修订计划**，不是进入A2：

1. 核清原生规则文件选择及YAML输入要求；设计原13规则的独立临时YAML投影，保留原JSON字节，绑定每个输入到投影的身份、语义等价和原件摘要；具体方案须另冻，不在本轮临时改名或重编码重跑。
2. 把“实际处理的配置/规则/元校验覆盖”纳入可核证据；补齐退出0/空JSON但stderr错误或无有效输入、过滤/空选择、缺原件等工程负例，不能把所有零报告当通过。
3. 固定新方法/输入投影/工具版本及实际摘要、单独预算和证据要求后交确认；保留D46旧方法和本次误判原件。新准入账本不得用于绕过已消耗预算。
4. 修订后A1具名验收通过，才另冻/确认A2接线及原24模型一次；不得改D45失败或直接复用旧A2门来放行。

你无需下载新项目、重新上传、准备账号或启动应用；下一项需要确认的是新的A1修订计划与后续预算，容量方案继续待确认，不联动执行。
'''
    text(ROOT/REPORT,record)
    text(ROOT/HANDOFF,f'''# D47：追加离线A1结果

**执行一次已收尾，最终验收未通过。**

- 原3配置13规则和6条元校验的schema身份核对成功。
- 原生只调用一次，退出0；但原stderr明确表示没有有效YAML规则输入，因此没有证据支持完整原生校验。
- 校验器把退出0和空结果误判为通过，这是工具问题，不是你的材料问题；原passed=true结果保留，新增独立判定未通过。
- 原容器已退出并移除、完整ID查不存在，12个管理helper均释放；旧规则、模型、结果及失败原件保持。
- 没有运行A2、容量操作或平台/目标启停，没有修改冻结工具后追加尝试。

## 下一步

先冻结独立A1修订计划：核清YAML输入选择，设计不改原JSON的投影及逐项覆盖证据，补空跑误判负例，再给新版本、实际摘要和预算确认。当前不自动修订或运行；A2仍待A1真正通过后另确认。

无需准备新项目、账号或重传。容量方案也未执行，不与A1联动。

详见[完整验收记录](../{REPORT})及[D47执行结果绑定](../{BIND})。
''')
    dev=ROOT/'DEVELOPMENT.md';lines=dev.read_text(encoding='utf-8').splitlines();ids=[i for i,x in enumerate(lines) if x.startswith('1.1 规则：')];require(len(ids)==1 and len(lines)<=60,'DEV_CONSTRAINT')
    lines[ids[0]]='1.1 规则：先读[产品目标](开发指南/01_产品目标与能力主线.md)、[路线](规划/路线.md)和本轮选择；按用户已批[D23安全重构](框架设计/安全检测重构_阶段1.md)，[D47追加离线A1](实施记录/D47_追加离线A1验收记录_20261031.md)按D46确认摘要执行准入/容器/原生各1，已耗预算，不重试。schema核13原规则/6元校验，但原生exit0/空JSON同时stderr报无有效YAML输入，原工具误判passed=true保持，独立验收未通过/A2门关闭；不把空跑当成功、不声称规则本身无效。原容器退出移除、12管理helper释放，12206旧历史文件保持；0.25.0rc2及规则/模型/适配不改。先另冻原生输入选择/YAML投影与覆盖证明、空跑工程负例和新摘要预算，再确认修订；不自动A2/B/C/D/工程重跑/构建/平台启停/目标或容量操作。D45成绩/失败及D46旧方法不改，依赖仅内用，归档仍待确认；质量暂缓、长期范围不删。'
    dev.write_text('\n'.join(lines)+'\n',encoding='utf-8',newline='\n')
    route=f'''\n## D47 · D46固定绑定追加离线A1一次（2026-10-31，最终未通过）

G-EXEC/G-EVIDENCE/G-PLAN/G-SECURITY：[任务卡](../实施记录/D47_追加离线A1具名验收任务卡.md)、[验收记录](../{REPORT})、[结果交接](../{HANDOFF})。用户确认D46绑定{APPROVED}，仅A1追加一次；本轮按原冻结入口运行准入/容器/原生各1，预算已耗，无自动重试，未改工具或冻结输入。完整schema处理3+2+8原规则和6元校验，身份/missed/errors闭合；原生exit0、空errors/results却stderr报无有效YAML规则输入。原工具passed=true保持为原件，最终单独判定**完整原生覆盖未建立，A1验收未通过、A2门关闭**；不能由返回0/空数组补成功，也不是规则无效结论。

已确认校验器缺少空跑/反向stderr约束，JSON文件名被原生选择器忽略是首要推断，具体选择机制未在本轮通过源码或额外运行证实。初条进度误据脚本passed报通过，原件复核后本轮已纠正；没有改旧结果消除矛盾。新[D47执行绑定](冻结计划/D47_offline_A1_execution_binding_v1.json) {execution_sha}另存，[引用基线](../{BASE})另冻，D46旧方法/绑定和D45失败均不改。

原容器{cleanup['container_id']}退出0、非运行并移除，完整ID不存在回执保持，12个管理helper均退出/Job0/捕获完整/无未知；12206唯一历史文件逐个大小/SHA保持，366旧引用收尾前核对，动态两文档先备份后更新。JUnit仅记录同次5个验收判据、1失败，不代表13模型或追加运行。原生约{native['seconds']:.3f}秒，人工人日未知，无独立人工。没有DB/API/GUI、平台启停/构建/目标、A2、A0/B/C/D、工程重跑或容量S0–S4/压缩/迁移/删除；旧在线22任务188制品仅引用D45历史，不冒充当前回读。

下一步只做独立A1修订计划：核原生YAML选择，设计不改原JSON的投影及逐配置/规则/元校验覆盖证据，补exit0空JSON但无有效输入/错误stderr等负例，另冻方法版本/实际摘要/新预算交确认；当前不自动实施或运行。A1真正通过后才另冻/确认原24模型A2一次，不能改D45失败或绕旧门。无需用户新项目/账号/重传；容量方案继续独立待确认。
'''
    with (ROOT/'规划/路线.md').open('a',encoding='utf-8',newline='\n') as f:f.write(route)
    changed=[]
    for row in before:
        if sha(ROOT/row['path'])!=row['sha256']:
            require(row['path'] in {'DEVELOPMENT.md','规划/路线.md'},'UNAPPROVED_SOURCE_CHANGE');changed.append(row['path'])
    paths={x['path'] for x in before}|{REPORT,HANDOFF,BIND,'实施记录/D47_追加离线A1具名验收任务卡.md','tools/finalize_d47_acceptance.py'}
    files=[ref(ROOT/p) for p in sorted(paths)]
    save(ROOT/BASE,{'schema':'d47-offline-A1-result-reference-baseline/v1','source_version':'0.25.0rc2','prior_baseline':ref(prior),'approved_input_sha256':APPROVED,
        'execution_binding':ref(ROOT/BIND),'final_A1_accepted':False,'A2_gate_open':False,'old_history_files_verified':len(protected),'allowed_old_reference_changes':changed,
        'files':files,'summary_sha256':hashlib.sha256(json.dumps(files,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()})
    save(OUT/'closeout.json',{'schema':'d47-closeout/v1','new_baseline':ref(ROOT/BASE),'execution_binding':ref(ROOT/BIND),'accepted':False,'no_additional_engine_run':True,
        'source_reference_changes':changed,'historical_files_changed':0,'old_history_files_verified':len(protected),'file_only_closeout_seconds':time.monotonic()-started})
    items=[ref(p) for p in sorted(OUT.rglob('*')) if p.is_file()]
    save(OUT/'evidence-index.json',{'schema':'d47-acceptance-evidence-index/v1','files':items,'raw_run_index':ref(OUT/'raw-run-index.json'),
        'baseline':ref(ROOT/BASE),'reports':[ref(ROOT/REPORT),ref(ROOT/HANDOFF)],'private_local_not_customer_export':True,'index_excludes_itself':True})
    for p in (ROOT/REPORT,ROOT/HANDOFF):
        for link in re.findall(r'\]\(([^)]+)\)',p.read_text(encoding='utf-8')):
            if '://' not in link:require((p.parent/link).resolve().exists(),'REPORT_LINK:'+link)
    print(json.dumps({'final_acceptance':False,'raw_owner_passed':True,'core_calls':1,'original_resource_removed':True,
        'historical_files_verified':len(protected),'new_reference_files':len(files),'execution_binding':ref(ROOT/BIND),'baseline':ref(ROOT/BASE),'A2_gate_open':False},ensure_ascii=False))

if __name__=='__main__':main()
