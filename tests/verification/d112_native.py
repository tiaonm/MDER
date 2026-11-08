# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Production static native execution, immutable old186 + new project fixtures."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import base64,json,sys,threading,uuid
from pathlib import Path
import xml.etree.ElementTree as ET
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT));sys.path.insert(0,str(working_path(ROOT, 'verification')))
from engine_protocol.rules import canonical,digest
from engine_protocol.project import unbundle,validate_bound
from product_console.security.native_container import execute
from product_console.security.docker_cli import executable_sha
from product_console.security.native_adapter import validate_raw
from product_console.security.native_tool import pack_version
from product_console.local_projects import save_new
from d112_prepare import HOME,put,ref
from d112_cases import cases,unsupported
PACK='native-source/0.2.0-rc1'
def oracle():
    old=json.loads((ROOT/'runtime/d111/nosql-template-20261103-v1/d111-candidate-r10-verification2-oracle.json').read_bytes())
    assert len(old)==186
    new=[{k:v for k,v in r.items()if k!='text'}|{'source_base64':base64.b64encode(r['text']if type(r['text'])is bytes else r['text'].encode('utf8')).decode('ascii')}for r in cases()]
    return old+new
def run(label,composition_label,sources,metadata=None):
    import psutil
    if psutil.virtual_memory().available<4294967296:raise RuntimeError('D112_NATIVE_RESOURCE_DEFERRED_BEFORE_ADMISSION')
    directory=HOME/label;directory.mkdir(parents=True,exist_ok=False)
    (directory/'job/source').mkdir(parents=True);(directory/'control').mkdir()
    composition=ROOT/'runtime/security/native-engine/v1/compositions'/composition_label
    rule_pack=json.loads((composition/'rules'/PACK/'rules.json').read_bytes());models=json.loads((composition/'rules'/PACK/'models.json').read_bytes())
    rows=[]
    for p,raw in sorted(sources.items()):
        if type(raw)is str:raw=raw.encode('utf8')
        save_new(directory/'job/source'/p,raw)
        rows.append({'path':p,'bytes':len(raw),'sha256':digest(raw),'language':'python'if p.endswith('.py')else'javascript'})
    inventory=sorted([{k:r[k]for k in ('path','bytes','sha256')}for r in rows]+
        [{'path':p,'bytes':len(b),'sha256':digest(b)}for p,b in (metadata or{}).items()],key=lambda r:r['path'])
    tid='st-'+uuid.uuid4().hex
    job={'schema':'se.rule_job/1','task_id':tid,'workspace':'5f32a1881c97b9a2c8bde43261c948ac6419941cceb60df9f9c29a6ebf85dff0',
         'snapshot_id':label,'project_id':str(uuid.uuid5(uuid.NAMESPACE_URL,'d112:'+label)),
         'source_execution':False,'files':rows,'composition_sha256':digest((composition/'composition-manifest.json').read_bytes()),
         'rule_pack_sha256':digest(rule_pack),'model_pack_sha256':digest(models),'selected_rules':[r['id']for r in rule_pack['rules']]}
    put(directory/'job/job.json',job);put(directory/'job/inventory.json',{'schema':'se.project_inventory/1',**{k:job[k]for k in ('workspace','snapshot_id','project_id')},'source_sha256':digest(inventory),'files':inventory})
    request={'id':tid,'workspace':job['workspace'],'specification':{'composition_sha256':job['composition_sha256'],'docker_sha256':executable_sha()}}
    put(directory/'request.json',request)
    receipt=execute(ROOT,directory,composition,request,cancel=threading.Event())
    if receipt['error']or receipt['stop_reason']or not receipt['exit_confirmed']or receipt['exit_code']!=0:
        print(json.dumps({'label':label,'receipt':receipt},ensure_ascii=False));return None
    payload=json.loads((directory/'stdout.json').read_bytes());raw,analysis=unbundle(payload)
    spec={k:job[k]for k in ('composition_sha256','rule_pack_sha256','model_pack_sha256','selected_rules','project_id')}
    spec.update(rule_pack=PACK,adapter_version=pack_version(PACK)[0],inputs=rows)
    reader=lambda e:(directory/'job/source'/e['path']).read_bytes()
    validate_raw(raw,spec,reader,task_id=tid,workspace=job['workspace'],snapshot_id=label)
    validate_bound(analysis,job,reader,inventory)
    put(directory/'raw-validation.json',{'validated':True,'raw_validator':'native_adapter.validate_raw','project_validator':'engine_protocol.project.validate_bound','source_execution':False,'model_calls':0})
    return raw,analysis,receipt
def grade(directory,value,expected,mini=False):
    raw,a,receipt=value;checks=[]
    def check(name,ok,details=None):checks.append({'name':name,'ok':bool(ok),'details':details})
    compared=[]
    for row in expected:
        actual=sorted({r['rule_id']for r in raw['observations']if r['source']['path']==row['path']})
        compared.append({'id':row['id'],'path':row['path'],'expected':row['expected_rules'],'actual':actual,'ok':actual==row['expected_rules']})
    put(directory/'case-comparison.json',compared);check('per_file_expectations',all(r['ok']for r in compared),[r for r in compared if not r['ok']])
    check('no_unparsed_sources',not any(r['state']in ('failed','not_run')for r in raw['coverage']))
    check('plans_without_AI_or_target',len(a['plans'])==9 and a['model_calls']==0 and a['source_execution']is False and a['dispatch_allowed']is False)
    check('map_input_denominator',a['coverage']['supported_files']==len(expected)and len(a['files'])==len(expected)+(0 if mini else 1))
    check('explicit_cleanup',receipt['exit_confirmed']and receipt['container_removed']and receipt['helpers_exit_confirmed']and receipt['error']is None)
    if mini:
        check('no_findings_does_not_disable_review',not raw['observations']and any(c['kind']=='independent_review'for c in a['contexts']))
        text=json.dumps(a['contexts']);check('literal_credentials_masked','LOCAL_ONLY_LITERAL_123'not in text and 'LOCAL_ONLY_BOM_123'not in text and '<redacted>'in text)
        check('no_bound_sink_not_all_rules',a['execution_rules']==[] and all(p['execution']!='scheduled_native'for p in a['plans']))
        check('BOM_CRLF_source_references',any(s['path']=='project/bom/main.py'for c in a['contexts']for s in c['snippets']))
    else:
        for p in ('project/named/main.js','project/default/main.js','project/python/main.py'):
            check('cross_file_relation_'+p,any(c['path']==p and c['cross_file']and c['targets']for c in a['calls']))
        for p in ('project/changed/main.js','project/alias/main.js','project/computed/main.js'):
            check('mutation_not_unique_'+p,any(c['path']==p and c['resolution']=='unknown'for c in a['calls']))
        check('template_metadata_gap',any(g['kind']=='template_body_not_analyzed'and g['path']=='project/views/card.html'for g in a['gaps']))
        check('call_unknown_stays_gap',any(g['kind']=='unresolved_call'and g['span']for g in a['gaps']))
        check('independent_context_not_only_candidates',any(c['kind']=='independent_review'for c in a['contexts']))
    result={'ok':all(r['ok']for r in checks),'tests':len(checks),'cases':checks,'scope_files':len(expected),'composition_sha256':a['composition_sha256'],
            'stdout_sha256':digest((directory/'stdout.json').read_bytes()),'inventory_sha256':digest((directory/'job/inventory.json').read_bytes())}
    put(directory/'grade.json',result)
    xml=ET.Element('testsuite',name='D112 native project',tests=str(len(checks)),failures=str(sum(not r['ok']for r in checks)))
    for r in checks:
        c=ET.SubElement(xml,'testcase',name=r['name'])
        if not r['ok']:ET.SubElement(c,'failure').text=str(r['details'])
    ET.ElementTree(xml).write(directory/'junit.xml',encoding='utf8',xml_declaration=True)
    print(json.dumps(result,ensure_ascii=False));return result['ok']
def suite(label,composition):
    rows=oracle();sources={r['path']:base64.b64decode(r['source_base64'],validate=True)for r in rows}
    value=run(label,composition,sources,unsupported())
    if value is None:return 1
    if not grade(HOME/label,value,rows):return 1
    mini=[r for r in rows if r['path']in ('project/no_findings/main.py','project/bom/main.py')]
    value=run(label+'-no-findings',composition,{r['path']:sources[r['path']]for r in mini})
    return 0 if value and grade(HOME/(label+'-no-findings'),value,mini,True)else 1
if __name__=='__main__':raise SystemExit(suite(sys.argv[1],sys.argv[2]))
