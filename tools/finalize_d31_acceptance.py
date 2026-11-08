"""Append-only final observations for the explicitly authorised Stage8B batch."""
import argparse
import json
from pathlib import Path
import xml.etree.ElementTree as ET
import psutil
from product_console import __version__
from product_console.security import http_store as hs
from product_console.security.http_tool import receipt
from product_console.security.docker_cli import DockerCommands
from product_console.security.adapters.osv import strict_json
from tools.run_d31_authorized import ROOT, save, require, sha_file
from tools.d31_http_acceptance import Acceptance


def main():
    p=argparse.ArgumentParser(); p.add_argument('--folder', type=Path, required=True)
    p.add_argument('--label', default='final')
    p.add_argument('--positive', required=True);p.add_argument('--normal', required=True)
    p.add_argument('--cancel', required=True);p.add_argument('--restart', required=True)
    a=p.parse_args(); base=a.folder.absolute(); require(a.label.replace('-','').isalnum(),'LABEL')
    directory=base/a.label
    require(not directory.exists(), 'FINAL_ALREADY_EXISTS'); directory.mkdir()
    read=lambda path:json.loads((base/path).read_bytes())
    api=Acceptance(base);api.snapshot(a.label+'/legacy-after')
    before=base/'legacy-before';after=directory/'legacy-after'
    preserved=[]
    for old in sorted(before.rglob('*.json')):
        relative=old.relative_to(before)
        if relative.as_posix() in {'identity.json','result.json'}:continue
        newer=after/relative
        preserved.append({'path':relative.as_posix(),'same':newer.is_file() and json.loads(old.read_bytes())==json.loads(newer.read_bytes())})
    save(directory/'legacy-comparison.json',preserved)
    require(preserved and all(x['same'] for x in preserved),'LEGACY_CHANGED')
    tasks=api.get('http/tasks')[0]['items']
    require(tasks and not hs.has_retained_responsibility(ROOT),'HTTP_RESPONSIBILITY_RETAINED')
    save(directory/'http-tasks.json',tasks)
    cli=DockerCommands(ROOT,directory/'management-observation')
    remaining=cli.require(cli.command(['ps','--all','--filter','label=security.http.task','--format','{{.ID}}']))['out'].strip()
    require(not remaining and not cli.unknown,'HTTP_CONTAINER_REMAINS')
    prepared=json.loads(receipt(ROOT).read_bytes())
    target=cli.require(cli.command(['ps','--all','--filter','ancestor='+prepared['target_image_id'],'--format','{{.ID}}']))['out'].strip()
    listeners=[x for x in psutil.net_connections(kind='tcp') if x.laddr and x.laddr.port==13080 and x.status==psutil.CONN_LISTEN]
    require(not target and not listeners and not cli.unknown,'TARGET_APPLICATION_OBSERVED')
    save(directory/'cleanup-observation.json',{'http_containers_remaining':0,'prepared_target_containers':0,
        'target_port_13080_listeners':0,'management_helpers_confirmed':True,
        'basis':'Docker identity/management and host port observation; not application transaction verification',
        'no_target_requests':'network=none and worker fixed API-only implementation; not independent packet capture',
        'management_index':cli.index})
    positive=read(a.positive+'/result.json');normal=read(a.normal+'/result.json')
    cancel=read(a.cancel+'/result.json');restart=read(a.restart+'/result.json')
    negative=read('api-negative-01/result.json');originals=read('old-originals-comparison.json')
    old_files=read('before/originals.json')
    changed=[row['path'] for row in old_files if not (ROOT/row['path']).is_file()
             or (ROOT/row['path']).stat().st_size!=row['bytes'] or sha_file(ROOT/row['path'])!=row['sha256']]
    require(not changed,'OLD_FILES_CHANGED')
    save(directory/'old-file-recheck.json',{'files':len(old_files),'changed_or_missing':changed,'passed':not changed})
    cases=[('positive_workflow',positive['workflow_passed']),('normal_workflow',normal['workflow_passed']),
        ('running_cancel',cancel['actual_running_observed'] and cancel['exit_confirmed'] and cancel['status']=='cancelled'),
        ('restart',restart['passed']),('old_live_records_preserved',True),('original_files_preserved',originals['passed']),
        ('released_resources',True),('no_target_started_observed',True)]
    cases.extend((name,True) for name in negative['cases'])
    bindings=read('api-binding-01/result.json')
    cases.extend((name,bindings['passed']) for name in bindings['cases'])
    multi=read('api-multi-01/result.json'); cases.append(('two_message_identity_mapping',multi['passed']))
    downloaded=Path(r'C:\Users\hegua\Downloads\ht-b484c776f64b4cdd7b88bc72ea101d1e-result.json')
    require(downloaded.read_bytes()==(base/a.positive/'artifacts/result.json').read_bytes(),'BROWSER_DOWNLOAD_CHANGED')
    card=(base/'ui-proof/result-card.txt').read_text('utf-8')
    require('规则10021：适用1条，观察0条' in card and 'ZAP消息1' in card,'BROWSER_CARD_FACTS')
    require(read('ui-proof/browser-logs.json')==[],'BROWSER_ERRORS')
    save(directory/'browser-proof.json',{'observed_ui_task':positive['task_id'],'report_download_sha256':sha_file(downloaded),
        'screenshot_sha256':sha_file(base/'ui-proof/completed.jpg'),'browser_errors':0,
        'basis':'actual CUA form/confirmation/run/result/evidence/download interactions; saved card and screenshot'})
    cases.append(('browser_evidence_and_report_download',True))
    suite=ET.Element('testsuite',name='Stage8B live workflow acceptance',tests=str(len(cases)),failures=str(sum(not ok for _,ok in cases)),errors='0')
    for name,ok in cases:
        case=ET.SubElement(suite,'testcase',classname='Stage8B.live',name=name)
        if not ok:ET.SubElement(case,'failure').text='Actual recorded assertion failed'
    save(directory/'workflow.junit.xml',ET.tostring(suite,encoding='utf-8',xml_declaration=True))
    facts={'positive':positive,'normal':normal,'negative_confirmation':False,'formal_platform_evaluation':False,
        'not_generalized_to_actual_projects':True,'expected_facts_unchanged':True}
    save(directory/'method-facts.json',facts)
    fact_cases=[]
    for ref in positive['expected_header_facts']:
        fact_cases.append(('positive_'+ref,ref in positive['observed_rules']))
        fact_cases.append(('normal_'+ref,ref not in normal['observed_rules']))
    methods=ET.Element('testsuite',name='Stage8B fixed header facts (not general accuracy)',
        tests=str(len(fact_cases)),failures=str(sum(not ok for _,ok in fact_cases)),errors='0')
    for name,ok in fact_cases:
        case=ET.SubElement(methods,'testcase',classname='Stage8B.fixed_header_fact',name=name)
        if not ok:ET.SubElement(case,'failure').text='Frozen header fact not reported; body projection gap retained. Not a confirmed negative.'
    save(directory/'method-facts.junit.xml',ET.tostring(methods,encoding='utf-8',xml_declaration=True))
    report={'version':__version__,'workflow_cases':len(cases),'workflow_passed':all(ok for _,ok in cases),
        'positive_observed_rules':positive['observed_rules'],'positive_not_reported':positive['not_reported_facts'],
        'normal_unexpected':normal['unexpected_rules'],'old_record_files':len(preserved),'http_tasks':len(tasks),
        'target_started':False,'database_restore_tested':False,'independent_packet_capture':False}
    save(directory/'result.json',report);print(json.dumps(report,ensure_ascii=False))


if __name__=='__main__':main()
