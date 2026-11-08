"""D50 file-only closeout. Never starts a test, engine, Docker or service."""
from pathlib import Path
from datetime import datetime,timezone,timedelta
import json,hashlib,base64,re,time
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'runtime/d50/acceptance/offline-a1-v2-20261031-v1'
APPROVED='0b25b6a6e47f62ba3db8e9de9f7072fb95755cb7243bde839e78499dd36c0ffe'
REPORT='实施记录/D50_新版离线A1具名验收记录_20261031.md'
HANDOFF='交付文档/D50_工程32与新版A1结果及下一步.md'
BIND='规划/冻结计划/D50_offline_A1_v2_execution_binding_v1.json'
BASE='实施记录/D50_rc2_新版离线A1验收与引用基线_20261031.json'
def read(p):return json.loads(Path(p).read_bytes())
def require(v,s):
    if not v:raise AssertionError(s)
def sha(p):
    h=hashlib.sha256()
    with Path(p).open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()
def ref(p):
    p=Path(p);return {'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)}
def enc(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def save(p,v):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:f.write(v if type(v) is bytes else json.dumps(v,ensure_ascii=False,sort_keys=True,indent=2).encode()+b'\n')
def text(p,s):save(p,s.encode())
def beijing(s):return datetime.fromisoformat(s.replace('Z','+00:00')).astimezone(timezone(timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S UTC+8')

def main():
    started=time.monotonic();prior=ROOT/'实施记录/D49_rc2_离线A1新版实际制品基线_20261031.json'
    require(sha(prior)=='663b444d57aedbdbe720ddfb3f890778ff1db2816873ec4779e10940291fbe31','D49_BASE')
    require(sha(ROOT/'规划/冻结计划/D49_offline_A1_actual_artifacts_binding_v1.json')==APPROVED,'D49_BINDING')
    protected=read(OUT/'before/protected-history-files.json');sources=read(OUT/'before/source-references.json');execution=read(OUT/'before/execution-references.json')
    for row in protected+sources+execution:
        p=ROOT/row['path'];require(p.is_file() and p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'OLD_FILE_CHANGED:'+row['path'])
    home=ROOT/'runtime/offline-a1/0.2.0-rc1';el=read(home/'engineering-intent.json');al=read(home/'admission-intent.json')
    e=home/'engineering'/el['run_id'];a=home/'acceptance'/al['run_id'];er=read(e/'result.json');ar=read(a/'result.json')
    require(el['binding_sha256']==al['binding_sha256']==er['binding_sha256']==ar['binding_sha256']==APPROVED,'RUN_BINDINGS')
    ids=['P'+str(i).zfill(2) for i in range(1,9)]+['N'+str(i).zfill(2) for i in range(1,25)]
    require(er['passed'] and er['tests']==32 and er['case_ids']==ids and er['failures']==er['errors']==er['skipped']==er['engine_calls']==0,'ENGINEERING32')
    for row in er['artifacts']:
        require(sha(ROOT/row['path'])==row['sha256'] and (ROOT/row['path']).stat().st_size==row['bytes'],'ENGINEERING_ARTIFACT')
    jt=ET.parse(e/'junit.xml').getroot();rows=read(e/'cases.json')
    require(jt.get('tests')=='32' and jt.get('failures')=='0' and len(jt.findall('testcase'))==32 and len(rows)==32 and all(x['status']=='passed' for x in rows),'ENGINEERING_ORIGINALS')
    packet=[json.loads(x) for x in (a/'stdout.jsonl').read_bytes().splitlines() if x.strip()]
    require([x['event'] for x in packet]==['preflight','command','failure'],'ACTUAL_EVENT_SEQUENCE')
    pre,command,failure=packet;lock=read(a/'input-lock.json')
    require(pre['mapping']['material_count']==29 and pre['mapping']['rule_count']==13,'INNER_MAPPING')
    require([len(x['rule_ids']) for x in pre['schema']]==[3,2,8,6] and all(x['errors']==x['missed']==0 for x in pre['schema']),'SCHEMA_IDENTITIES')
    require(command['role']=='normal' and command['case_id']=='normal-rules' and command['exit_code']==0 and command['capture_complete'] and not command['timed_out'] and not command['output_truncated'],'FIRST_COMMAND')
    stdout=(a/'commands/01/stdout.json').read_bytes();stderr=(a/'commands/01/stderr.log').read_bytes()
    require(base64.b64decode(command['stdout_base64'])==stdout and base64.b64decode(command['stderr_base64'])==stderr,'NATIVE_BYTE_ORIGINALS')
    require(sha(a/'commands/01/stdout.json')==command['stdout_sha256'] and sha(a/'commands/01/stderr.log')==command['stderr_sha256'],'NATIVE_BYTE_HASH')
    require(stdout.startswith(b'.\n') and stderr==b'' and failure['error']=='EvidenceError:MALFORMED_JSON','STREAM_FRAMING_FAILURE')
    tail=json.loads(stdout[2:]);require(tail['version']=='1.179.0' and tail['errors']==tail['results']==[],'DIAGNOSTIC_JSON_SUFFIX')
    require(ar['accepted'] is False and ar['records_observed']==1 and ar['error']=='EvidenceError:INNER_FAILURE_EVENT','HOST_FAILURE')
    clean=read(a/'cleanup.json');management=read(a/'management-index.json');exited=read(a/'container-exited.json')
    require(clean['original_exit_observed'] and clean['removed_and_absent'] and not clean['unknown_helper'],'RESOURCE_RELEASED')
    require(exited['Id']==clean['container_id'] and exited['State']['Status']=='exited' and not exited['State']['Running'] and not exited['State']['OOMKilled'] and exited['State']['ExitCode']==2,'ORIGINAL_EXIT_STATE')
    require(not management['unknown_helper'] and all(x['helper_exit_confirmed'] and x['job_active_processes']==0 and x['capture_complete'] and not x['output_truncated'] for x in management['commands']),'HELPER_RESPONSIBILITY')
    commands=[x['arguments'] for x in management['commands']]
    require(sum(x[0]=='create' for x in commands)==1 and sum(x[:2]==['container','start'] for x in commands)==1,'ONE_ADMISSION_ONE_CONTAINER')
    require(not any(x[0] in {'pull','build','run','compose'} or x[:2] in (['container','stop'],['container','restart']) for x in commands),'NO_EXTRA_OPERATIONS')
    expected=[x for x in lock['materials'] if x['role'] in {'normal','probe'}]+[{'role':'meta','case_id':'meta-scan'}]
    require(len(expected)==17 and expected[0]['case_id']==command['case_id'],'FROZEN_COMMAND_PLAN')
    command_cases=[]
    for i,row in enumerate(expected):command_cases.append({'index':i+1,'role':row['role'],'case_id':row['case_id'],
        'status':'failed_output_framing' if i==0 else 'not_executed','reason':'first native stdout includes progress token, not standalone JSON' if i==0 else 'stopped after first non-expected failure; no automatic retry'})
    save(OUT/'A1-command-status.json',{'schema':'d50-command-status/v1','maximum':17,'actual_invocations':1,'not_executed':16,'commands':command_cases,'unused_budget_does_not_authorize_new_run':True})
    suite=ET.Element('testsuite',name='D50 A1 native receipt criteria, not user model cases',tests='19',failures='1',errors='0',skipped='16')
    ET.SubElement(suite,'testcase',classname='A1.receipts',name='bound material and schema preflight')
    for item in command_cases:
        case=ET.SubElement(suite,'testcase',classname='A1.command',name=item['case_id'])
        if item['status']=='not_executed':ET.SubElement(case,'skipped',message=item['reason'])
        else:ET.SubElement(case,'failure',message='MALFORMED_JSON: valid native progress framing not yet supported').text=item['reason']
    ET.SubElement(suite,'testcase',classname='A1.receipts',name='original container exit removal and helpers released')
    save(OUT/'A1-receipts-junit.xml',ET.tostring(suite,encoding='utf-8',xml_declaration=True))
    save(OUT/'preservation.json',{'schema':'d50-preservation/v1','old_history_files_verified':len(protected),'old_history_files_changed':0,'source_references_verified_before_closeout':len(sources),
        'execution_references_verified':len(execution),'old_tools_rules_models_outputs_failures_ledgers_preserved':True,'D49_binding_unchanged':True,'online_DB_API_readback_this_round':False})
    raw_files=[ref(p) for directory in (e,a) for p in sorted(directory.rglob('*')) if p.is_file()]
    raw_files += [ref(home/'engineering-intent.json'),ref(home/'admission-intent.json')]
    save(OUT/'raw-run-index.json',{'schema':'d50-raw-run-index/v1','files':raw_files,'engineering_directory':e.relative_to(ROOT).as_posix(),'A1_directory':a.relative_to(ROOT).as_posix(),'private_local_not_customer_export':True})
    ein=read(OUT/'engineering-invocation.json');ain=read(OUT/'A1-invocation.json')
    summary={'schema':'d50-engineering32-and-one-A1-result/v1','approved_D49_sha256':APPROVED,'status':'engineering32_passed_A1_not_accepted',
        'engineering':{'suite_runs':1,'tests':32,'failures':0,'errors':0,'skipped':0,'passed':True,'native_calls':0,'result':ref(e/'result.json'),'JUnit':ref(e/'junit.xml')},
        'A1':{'admissions':1,'containers':1,'accepted':False,'top_level_command_max':17,'top_level_commands_actual':1,'not_executed':16,
            'direct_normal_calls':1,'direct_probe_calls':0,'metacheck_CLI_calls':0,'native_first_exit_code':0,'container_exit_code':2,
            'root_failure':'progress-token plus JSON stream passed to strict standalone JSON decoder','inner_failure':failure['error'],'outer_failure':ar['error'],
            'native_seconds':command['seconds'],'no_automatic_retry':True,'first_native_original':ref(a/'commands/01/stdout.json'),
            'raw_stderr':ref(a/'commands/01/stderr.log'),'resource_released':True,'container_id':clean['container_id'],'unknown_helpers':0},
        'preflight':{'YAML_materials_rechecked_in_image':29,'original_rule_identities':13,'schema_groups':[3,2,8,6]},
        'management_commands':len(commands),'platform_start_stop':0,'target_starts':0,'builds':0,'A2_runs':0,'capacity_actions':0,'A0_B_C_D_and_old_regressions':0,
        'old_history_files_verified':len(protected),'source_rule_or_model_bytes_changed':False,'frozen_tool_bytes_changed':False,'DB_API_readback':False,
        'A2_gate_open':False,'actual_rule_or_model_accuracy':'not measured','framing_diagnostic_not_new_acceptance':ref(OUT/'stream-framing-diagnosis.json'),
        'human_person_days':None,'independent_human_review':False,'private_local_not_customer_export':True}
    save(OUT/'summary.json',summary)
    binding={'schema':'d50-offline-A1-v2-execution-result-binding/v1','platform_source_version':'0.25.0rc2','method_version':'offline-a1/0.2.0-rc1',
        'approved_actual_input_sha256':APPROVED,'scope':ref(OUT/'scope.json'),'engineering_result':ref(e/'result.json'),'engineering_JUnit':ref(e/'junit.xml'),
        'A1_original_result':ref(a/'result.json'),'A1_cleanup':ref(a/'cleanup.json'),'summary':ref(OUT/'summary.json'),
        'stream_diagnosis':ref(OUT/'stream-framing-diagnosis.json'),'command_status':ref(OUT/'A1-command-status.json'),'A1_receipts_JUnit':ref(OUT/'A1-receipts-junit.xml'),
        'raw_run_index':ref(OUT/'raw-run-index.json'),'engineering_passed':True,'A1_accepted':False,'A2_gate_open':False,'authorizes_more_execution':False,
        'old_or_current_failed_originals_overwritten':False,'extra_budget_requires_confirmation':True,'private_local_not_customer_export':True}
    save(ROOT/BIND,binding);actual=sha(ROOT/BIND)
    record=f'''# D50：工程32与一次新版离线A1验收

日期：2026-10-31。**工程32项全通过；新版A1在第一条原生命令后因输出封装适配错误停止，完整A1未通过。没有重试。**

## 1. 范围及固定版本

G-EXEC/G-EVIDENCE/G-PLAN/G-SECURITY。用户确认D49实际绑定 `{APPROVED}`，允许一次工程32，全过后一次A1、一个容器、最多17条顶层工具命令；保留原件，不进入A2/容量，不启停平台或启动目标。见[D50任务卡](D50_新版离线A1具名验收任务卡.md)。

平台源码0.25.0rc2、工具offline-a1/0.2.0-rc1、固定CE1.179.0及D49全部代码/输入/依赖字节不变；没有构建、修工具或改判据再跑。新工程及A1账本各写一次，未删账本或用剩余额度开启第二次流程。

## 2. 工程32结果

原件：[工程批次](../{e.relative_to(ROOT).as_posix()}/)，`stdout.log`、`cases.json`、`junit.xml`、`result.json`均保留。

- 32/32通过：P01–P08八项正例、N01–N24二十四项负例；失败0、错误0、跳过0。
- 包括D47真实空跑原件重放、错误/空覆盖、身份/类型/摘要错配、未知清理和旧run冒认；是工程判定器验收，数据中的合成原件明确标记为工程fixture，**不能作为原生验证或用户项目结果**。
- 工程运行期间引擎进程和网络入口由测试护栏禁止；本工程套件真实引擎调用0，没有用旧工程28/容量8或原28单元成绩替代。
- 执行：{beijing(ein['started_at'])} 至 {beijing(ein['finished_at'])}；原日志记录32项约0.170秒，外层启动/摘要核对时间独立。

## 3. 一次A1实际执行到哪里

原件：[A1批次](../{a.relative_to(ROOT).as_posix()}/)。前置通过后，容器内逐份核29个YAML的实际大小/摘要和类型树；原配置13个ID及六元校验身份闭合，schema组为3/2/8/6，errors/missed均0。

| 阶段 | 计划 | 真实执行 | 结果 |
| --- | --- | --- | --- |
| 预审材料/schema | 同次前置一次 | 已执行 | 29材料与身份回读完成，不是29个目标测试 |
| 正常原生命令 | 最多3 | **1条**：normal-rules | 原生退出0、约{command['seconds']:.3f}秒；stdout不是单一JSON，工具解析失败 |
| 其他正常命令 | 余2 | 0 | 因首个非预期失败停止 |
| 原生解析拒绝对照 | 13 | 0 | 未执行，不补成通过 |
| 六元校验材料CLI | 1 | 0 | 未执行，无15路径/六组合的实际覆盖成绩 |
| A1完整流程 | 一次准入/一个容器 | 已启动一次，未完成全部判据 | **accepted=false**；A2门保持关闭 |

真实顶层工具命令 **1/17**；另有13条Docker管理查询/责任操作，不混算为原生验证。未用的16条命令并不授权新开容器或重试本条。

工程JUnit为32项全过；另写的`A1-receipts-junit.xml`只投影同次预审、17个命令位置及清理共19项回执判据：1项失败、16项未执行。它不是新增19次检查、不是13/24/28模型成绩，也不与工程32相加宣传通过总量。

## 4. 已定位的原因：漏掉原生进度流封装

首条原生stdout共190字节，前两字节是十六进制 **2e0a**，即点号+LF；后188字节才是JSON对象。原生stderr为空、返回码0，捕获完整/未截断/未超时。内部适配器把整个原生stdout送入严格单JSON解析器，触发`MALFORMED_JSON`；容器以2退出，外部owner保存`INNER_FAILURE_EVENT`并保持未接受。

固定版本的[官方StreamingSemgrepCore源码](https://raw.githubusercontent.com/semgrep/semgrep/v1.179.0/cli/src/semgrep/core_runner.py)已有明确协议：文件处理进度点、额外目标数量及最终JSON分开处理。本地冻结原件SHA `e02ebf6d3c0827669370e54214d111ead727df006e42179b124fdd590d2ce2de`；这次实际字节与该协议吻合。**这是我写的原生输出适配遗漏，不是用户材料或规则被证实有缺陷。**

本轮仅对已存原件作只读诊断：确认两字节进度前缀，严格解析其后单个JSON，记录偏移/长度/SHA；派生结果见`stream-framing-diagnosis.json`。没有改写原stdout，也没有把这次事后解析当成冻结方法已经通过。

JSON帧中errors/results为空、路径数组为空，不足以证明13规则、13拒绝对照或六元校验已完成。文件进度点只能作为该协议的文件处理信号，不能替代原定ID/路径/命中覆盖要求。当前后续16条未执行，故不论帧内结果如何，**完整A1都不能记通过**。

相较D47，新方法没有把异常输出/零报告误判为成功，而是按冻结规则停止；但工程32未包含这种合法进度流正例，未能提前暴露接口封装适配缺口。工程通过不能被提升为原生兼容已通过。

## 5. 清理与保留

- 原容器完整ID：`{clean['container_id']}`；State已exited、Running=false、OOMKilled=false，退出码2。随后已移除并按完整ID查询不存在。
- 13个Docker管理helper均退出，Job活跃进程0、捕获完整且无未知helper；没有改环境/换镜像/联网/pull，也没有启动第二个容器。
- 外部A1执行：{beijing(ain['started_at'])} 至 {beijing(ain['finished_at'])}。原始JSONL、每条原生stdout/stderr、真实返回码/参数、失败堆栈、inspect与清理回执均保存。
- {len(protected)}个唯一历史文件大小/SHA保持；432旧引用及357执行引用在收尾前核对。原D46工具、D47原true/最终false、D49工具/29材料、旧模型/规则/结果/失败和已耗账本不改。
- 没有A0/A2/B/C/D、原28/SQL16/上游8、旧工程/容量重跑、专项取消重启；没有构建、平台启停、目标应用、平台DB/API/GUI或容量S0–S4、迁移压缩删除。工程与原生分母分开，模型准确率未测。
- 仅同一助手的原件复核及文件核对，无独立人工；人工人日未知，机器等待/运行另记。完整批次含宿主路径/原生inspect，只作内部证据，非客户包。

## 6. 交付与下一步

[D50结果绑定](../{BIND}) SHA `{actual}`，明确工程通过但A1未接受，A2门关闭，不授权新增运行。[新引用基线](D50_rc2_新版离线A1验收与引用基线_20261031.json)另存，旧D49绑定保持原字节。

下一步做**小范围输出分帧修订**并另冻版本/实际摘要/预算，不改规则或重做项目：

1. 按固定1.179.0生产者协议，严格识别允许的进度记录及单一最终JSON；记录原流SHA、各帧偏移/字节与派生JSON摘要。不能简单找第一个花括号后丢掉未知内容。
2. 补当前190字节真实原件回放，以及合法进度/纯JSON正例、未知前缀/截断/多JSON/尾随垃圾/非法计数/缺最终帧等负例；原D47错误stderr仍必须拒绝。
3. 保留0.2.0-rc1及本次失败，另给修订版本及原32+新增封装用例的独立预算；确认实际摘要后才复验，不继承当前32成绩为修订版成绩。
4. 仍须完成原来的3正常/13拒绝/六元校验15路径实际证据和清理；进度点不降低这些标准，A1真正通过前不进入A2。

本轮未实施该修订、没有追加命令。无需你提供新项目、账号或重传材料；下一项需要确认新的分帧修订范围与后续实际摘要/预算，容量方案继续独立待确认。
'''
    text(ROOT/REPORT,record)
    text(ROOT/HANDOFF,f'''# D50：工程32与新版A1结果

**工程32项全通过；A1完整验收未通过。**

- 工程：32执行、失败/错误/跳过均0，独立JUnit与逐项原日志已保存。
- A1：一次流程/一个容器，实际只执行第1条原生命令。其stdout在JSON前有合法进度点号，适配器未处理这种封装而停止；没有自动重试或执行余下16条。
- 原因已由实际字节与固定版本源码对照定位，是输出适配问题，不是规则或用户项目的缺陷结论。
- 容器已退出并移除，helper均释放；旧工具、规则、模型、结果、失败和账本保留。未执行A2/容量/构建或平台、目标启停。

## 下一步

只做严格原生输出分帧的小修订，补本次原流回放及合法/异常封装用例，保留旧版，再交新版本、实际摘要和追加预算确认。当前不修代码、不追加检查，不降低实际处理覆盖要求；A2仍不进入。

无需新项目、账号或重传。详见[完整验收记录](../{REPORT})及[结果绑定](../{BIND})。
''')
    dev=ROOT/'DEVELOPMENT.md';lines=dev.read_text(encoding='utf-8').splitlines();hits=[i for i,s in enumerate(lines) if s.startswith('1.1 规则：')];require(len(hits)==1 and len(lines)<=60,'DEV_LIMIT')
    lines[hits[0]]='1.1 规则：先读[产品目标](开发指南/01_产品目标与能力主线.md)、[路线](规划/路线.md)和本轮选择；按用户已批[D23安全重构](框架设计/安全检测重构_阶段1.md)，[D50具名验收](实施记录/D50_新版离线A1具名验收记录_20261031.md)按D49实际摘要完成工程32/32（失败错误跳过0），随后A1一次/一容器实际仅1/17顶层命令；原生exit0但stdout含点+LF进度前缀，严格纯JSON解析MALFORMED_JSON后停，完整A1未接受/A2门关闭，未重试。29材料和schema身份回读已过，后16命令未执行，不补覆盖。原容器退出移除、13helper释放；旧工具/规则/模型/结果/失败/账本不改，0.25.0rc2源码未改。下一步仅另冻严格进度流分帧小修订及真实回放/正负例、新摘要预算，不能任意截前缀或以进度替代覆盖；当前不自动修订或运行，不进入A2/容量，不构建/启停平台或目标。质量暂缓长期范围不删。'
    dev.write_text('\n'.join(lines)+'\n',encoding='utf-8',newline='\n')
    route=f'''\n## D50 · D49固定绑定工程32与一次新版A1（2026-10-31，工程通过/A1未接受）

G-EXEC/G-EVIDENCE/G-PLAN/G-SECURITY：[任务卡](../实施记录/D50_新版离线A1具名验收任务卡.md)、[验收记录](../{REPORT})、[交接](../{HANDOFF})。用户确认D49实际绑定{APPROVED}，工程32一次全过（8正24负，失败/错误/跳过0、引擎0），原件及JUnit保持；同绑定一次A1准入/一容器，29材料类型/摘要及schema组3/2/8/6身份通过，但实际只执行1/17顶层命令。首个normal-rules原生退出0、约{command['seconds']:.3f}秒，stdout190字节前2字节2e0a进度记录，后188字节JSON；适配器将整个流当纯JSON引发MALFORMED_JSON/INNER_FAILURE_EVENT，按冻结失败即停。余16命令未执行、无重试、不把 unused额度用作新容器许可。

固定1.179.0 StreamingSemgrepCore源码明确进度点/额外目标数量/最终JSON协议，本次原件只读分帧诊断另存偏移/SHA，原始流和failed结果不改。是新适配接口遗漏，不是规则无效；后续13拒绝/元校验15路径未执行，故A1整体未接受/A2门关闭，进度点和空JSON不能补覆盖。原工程32未含该封装正例，不能当原生兼容成绩。[新结果绑定](冻结计划/D50_offline_A1_v2_execution_binding_v1.json) {actual}分别记工程true/A1false，不覆盖D49旧绑定；A1回执JUnit19项含16未执行，不是额外19次或用户模型分母。

原容器{clean['container_id']}退出2、非OOM/非运行，已移除且完整ID查不存在，13管理helper退出/Job0/捕获完整无未知；{len(protected)}历史文件、432源码引用、357执行引用收尾前核摘要。原0.2.0-rc1、旧D46/D47原true及最终false、规则/模型/结果/失败/账本保留，仅两文档动态更新，新[D50引用基线](../{BASE})另存。未访问平台DB/API/GUI，未做A2/A0/B/C/D/旧回归/容量/构建/平台或目标启停；无独立人工、人日未知。

下一步只冻结严格输出封装分帧的小修订：保留原流，按固定协议解析进度及单一JSON并绑偏移/SHA；补本次真实原件回放、合法进度/纯JSON及未知前缀/截断/多JSON/尾随垃圾/非法计数/缺帧等正负例，旧D47错误stderr仍拒绝，另版另摘要/预算后才复验。当前未修代码或再执行；原32成绩不继承为修订版通过，不降低原3/13/6/15覆盖要求。无需新项目/账号/重传，A2和容量继续待确认。
'''
    with (ROOT/'规划/路线.md').open('a',encoding='utf-8',newline='\n') as f:f.write(route)
    changes=[]
    for row in sources:
        if sha(ROOT/row['path'])!=row['sha256']:
            require(row['path'] in {'DEVELOPMENT.md','规划/路线.md'},'UNAPPROVED_SOURCE_CHANGE');changes.append(row['path'])
    paths={x['path'] for x in sources}|{BIND,REPORT,HANDOFF,'实施记录/D50_新版离线A1具名验收任务卡.md','tools/finalize_d50_acceptance.py'}
    files=[ref(ROOT/p) for p in sorted(paths)]
    save(ROOT/BASE,{'schema':'d50-A1-v2-acceptance-reference-baseline/v1','platform_source_version':'0.25.0rc2','method_version':'offline-a1/0.2.0-rc1','prior_baseline':ref(prior),
        'approved_input_sha256':APPROVED,'execution_result_binding':ref(ROOT/BIND),'engineering_passed':True,'A1_accepted':False,'A2_gate_open':False,
        'old_history_files_verified':len(protected),'allowed_old_changes':changes,'files':files,'summary_sha256':hashlib.sha256(enc(files)).hexdigest()})
    save(OUT/'closeout.json',{'schema':'d50-closeout/v1','result_binding':ref(ROOT/BIND),'new_baseline':ref(ROOT/BASE),'engineering_passed':True,'A1_accepted':False,
        'old_history_files_changed':0,'dynamic_document_changes':changes,'file_only_closeout_seconds':time.monotonic()-started,'native_reexecuted':False})
    save(OUT/'evidence-index.json',{'schema':'d50-acceptance-evidence-index/v1','files':[ref(p) for p in sorted(OUT.rglob('*')) if p.is_file()],
        'raw_run_index':ref(OUT/'raw-run-index.json'),'baseline':ref(ROOT/BASE),'reports':[ref(ROOT/REPORT),ref(ROOT/HANDOFF)],'private_local_not_customer_export':True,'index_excludes_itself':True})
    for p in (ROOT/REPORT,ROOT/HANDOFF):
        for link in re.findall(r'\]\(([^)]+)\)',p.read_text(encoding='utf-8')):
            if '://' not in link:require((p.parent/link).resolve().exists(),'LOCAL_LINK:'+link)
    print(json.dumps({'engineering32_passed':True,'A1_accepted':False,'top_level_commands_actual':1,'remaining_not_executed':16,'container_removed':True,'unknown_helpers':0,
        'old_history_files_verified':len(protected),'result_binding':ref(ROOT/BIND),'new_baseline':ref(ROOT/BASE),'source_reference_count':len(files)},ensure_ascii=False))

if __name__=='__main__':main()
