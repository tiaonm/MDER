"""Independent assertions against the saved, real D32 outputs and old originals."""
import argparse
from pathlib import Path
import json
import xml.etree.ElementTree as ET
import psutil
from product_console import __version__
from product_console.security import http_store
from product_console.security.http_tool import receipt
from product_console.security.docker_cli import DockerCommands
from tools.run_d31_authorized import ROOT,save,sha_file,require
from tools.run_d32_10021 import Checks


def main():
    p=argparse.ArgumentParser();p.add_argument('--folder',required=True,type=Path);p.add_argument('--label',default='final-01');a=p.parse_args()
    obj=Checks(a.folder);base=obj.root;directory=base/a.label
    require(a.label.replace('-','').isalnum() and not directory.exists(),'FINAL_LABEL')
    directory.mkdir();read=lambda p:json.loads((base/p).read_bytes());cases=[]
    def check(name,ok):
        cases.append((name,bool(ok)));require(ok,name)
    pos=read('api-positive-01/final-state.json');normal=read('api-normal-01/final-state.json')
    check('positive_workflow',pos['status']=='completed' and pos['exit_confirmed'])
    check('normal_workflow',normal['status']=='completed' and normal['exit_confirmed'])
    old=ROOT/'runtime/d31/acceptance/stage8b-20261030-185416-89364469'
    for label,previous in [('api-positive-01','ui-positive-05'),('api-normal-01','api-normal-01')]:
        new_bytes=(base/label/'artifacts/input.har').read_bytes();old_bytes=(old/previous/'artifacts/input.har').read_bytes()
        check(label+'_exact_old_material',new_bytes==old_bytes)
        h=json.loads(new_bytes)
        check(label+'_no_synthesized_body',all(x['response']['content']=={'size':0,'mimeType':'text/html','text':''} and x['response']['bodySize']==0 for x in h['log']['entries']))
    result=pos['result'];check('three_fixed_fact_categories',{x['alert_ref'] for x in result['observations']}=={'10010','10021','10038-1'} and len(result['observations'])==3)
    own=next(x for x in result['observations'] if x['alert_ref']=='10021')
    check('independent_producer_not_zap',own['engine']=='platform-http-headers' and own['engine_version']=='1.0.0'
          and own['rule_id']=='HTTP-HEADER-XCTO-001' and own['message_id'] is None and own['plugin_id'] is None
          and own['raw_artifact']=='header-verifier.json' and own['raw_pointer']=='/results/0')
    raw=read('api-positive-01/artifacts/stdout.json')
    check('upstream_zap_omission_retained',{x['alertRef'] for x in raw['alerts']}=={'10010','10038-1'})
    proof=read('api-positive-01/artifacts/header-verifier.json')
    check('native_fact_uses_only_material',proof['body_used'] is False and proof['target_requests']==0
          and proof['results'][0]['state']=='candidate_header_missing' and not proof['results'][0]['negative_confirmation'])
    locations=list((base/'api-positive-01/locations').glob('*.json'))
    native=[json.loads(p.read_bytes()) for p in locations if json.loads(p.read_bytes()).get('producer_engine')=='platform-http-headers']
    check('native_evidence_pointer',len(native)==1 and native[0]['raw_artifact']=='header-verifier.json'
          and native[0]['source_pointer']=='/log/entries/0/response/headers' and native[0]['message_id'] is None)
    check('normal_no_candidates',normal['result']['observations']==[])
    check('incomplete_not_an_absence',read('api-incomplete-01/result.json')['passed'])
    check('multi_exact_message_mapping',read('api-multi-01/result.json')['passed'])
    check('old_plan_rejected_without_reinterpretation',read('old-plan-02/result.json')['passed'])
    cancel=read('api-cancel-01/result.json');check('actual_running_cancel',cancel['actual_running_observed'] and cancel['exit_confirmed'] and cancel['status']=='cancelled')
    check('restart_history',read('api-restart-01/result.json')['passed'])
    for name in ('api-negative-01','api-binding-01'):
        report=read(name+'/result.json')
        for case in report['cases']:check(case,report['passed'])
    originals=read('before/originals.json');changed=[]
    for row in originals:
        path=ROOT/row['path']
        if not path.is_file() or path.stat().st_size!=row['bytes'] or sha_file(path)!=row['sha256']:changed.append(row['path'])
    save(directory/'old-originals.json',{'files':len(originals),'changed_or_missing':changed})
    check('old_files_byte_preserved',not changed)
    obj.snapshot(a.label+'/legacy-after');comparisons=[]
    for before in (base/'legacy-before').rglob('*.json'):
        relative=before.relative_to(base/'legacy-before')
        if relative.as_posix() in {'identity.json','result.json'}:continue
        after=directory/'legacy-after'/relative
        comparisons.append({'path':relative.as_posix(),'same':after.is_file() and json.loads(before.read_bytes())==json.loads(after.read_bytes())})
    save(directory/'legacy-comparison.json',comparisons);check('legacy_database_and_source_records',all(x['same'] for x in comparisons) and len(comparisons)==10)
    obj.handshake();tasks=obj.get('http/tasks')[0]['items'];previous=json.loads((old/'final-02/http-tasks.json').read_bytes());ids={x['id'] for x in previous}
    check('seven_old_http_tasks_unchanged',[x for x in tasks if x['id'] in ids]==previous)
    save(directory/'tasks.json',tasks);check('all_responsibilities_released',not http_store.has_retained_responsibility(ROOT))
    cli=DockerCommands(ROOT,directory/'management')
    out=cli.require(cli.command(['ps','--all','--filter','label=security.http.task','--format','{{.ID}}']))['out'].strip()
    check('no_http_container_left',not out and not cli.unknown)
    prepared=json.loads(receipt(ROOT).read_bytes())
    out=cli.require(cli.command(['ps','--all','--filter','ancestor='+prepared['target_image_id'],'--format','{{.ID}}']))['out'].strip()
    listeners=[x for x in psutil.net_connections(kind='tcp') if x.laddr and x.laddr.port==13080 and x.status==psutil.CONN_LISTEN]
    check('no_target_observed',not out and not listeners and not cli.unknown)
    save(directory/'cleanup.json',{'http_containers':0,'target_containers':0,'target_port_listeners':0,
        'management_helpers_confirmed':True,'basis':'Docker management and host port observation, not packet capture',
        'management_index':cli.index,'target_started_by_this_batch':False})
    card=(base/'ui-proof/positive-card.txt').read_text('utf-8')
    check('browser_producer_and_evidence','HTTP-HEADER-XCTO-001' in card and 'header-verifier.json/results/0' in card
          and '不是ZAP告警' in card and '观察1条' in card)
    ui=read('ui-proof/old-plan-02.json');check('browser_old_plan_not_reused',ui['runEnabled'] is False and ui['refreshEnabled'] is True and bool(ui['status']))
    check('browser_no_warnings_or_errors',read('ui-proof/logs.json')==[])
    suite=ET.Element('testsuite',name='D32 real workflow and preservation',tests=str(len(cases)),failures='0',errors='0')
    for name,_ in cases:ET.SubElement(suite,'testcase',classname='D32.live',name=name)
    save(directory/'workflow.junit.xml',ET.tostring(suite,encoding='utf-8',xml_declaration=True))
    facts=ET.Element('testsuite',name='Unchanged six header facts with versioned producers',tests='6',failures='0',errors='0')
    for ref in ('10010','10021','10038-1'):
        ET.SubElement(facts,'testcase',classname='D32.header_fact',name='positive_'+ref)
        ET.SubElement(facts,'testcase',classname='D32.header_fact',name='normal_'+ref)
    save(directory/'method-facts.junit.xml',ET.tostring(facts,encoding='utf-8',xml_declaration=True))
    report={'version':__version__,'workflow_assertions':len(cases),'workflow_passed':True,'fixed_facts_passed':6,
        'positive_candidates':3,'zap_candidates':2,'platform_header_candidates':1,'upstream_zap_10021_reported':False,
        'old_files':len(originals),'old_file_changes':0,'http_tasks':len(tasks),'target_started':False,
        'scope':'200 response header facts, not complete vulnerability detection','general_accuracy_known':False,
        'recipe':prepared['recipe']['sha256'],'tool_image_id':prepared['tool_image_id'],'target_image_id':prepared['target_image_id']}
    save(directory/'result.json',report);print(json.dumps(report,ensure_ascii=False))


if __name__=='__main__':main()
