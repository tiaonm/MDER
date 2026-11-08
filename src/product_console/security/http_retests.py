# HTTP配置关系与比较独立追加；只比较指定原材料，不执行新采集／检测或自动确认修复。
"""Append-only HTTP configuration records; comparing evidence never executes."""
from copy import deepcopy
from pathlib import Path
from datetime import datetime
import re
from ..local_projects import ordinary,read_json,save_new
from ..store import timestamp
from . import contracts as c,http_store as hs,capture_store as cs,capture_revisions as revisions,http_contracts as hc
from .adapters.osv import strict_json
from .adapters.http_materials import HTTPMaterialsAdapter

IDS={'repairs':re.compile('^hr-[0-9a-f]{32}$'),'comparisons':re.compile('^hc-[0-9a-f]{32}$')}
LIMITATIONS=['仅比较指定GET /响应的CSP头存在性；候选不再报告不等于漏洞或全站已修复。',
    '未加载页面资源/浏览器，不验证CSP策略有效性或兼容性；策略原值不接入。',
    '旧结果及10021上游空正文限制、其他路径/角色/正文缺口继续保留；不推算准确率。']

class Records:
    def __init__(self,root,workspace):
        self.workspace=str(workspace);self.base=ordinary(Path(root)/'runtime/security/http-retests/v1'/c.digest(self.workspace.encode()))
    def path(self,kind,identifier):
        if type(identifier) is not str or not IDS[kind].fullmatch(identifier):c.fail('HTTP_RETEST_ID','HTTP复测记录身份不合法。')
        return ordinary(self.base/kind/identifier/'record.json')
    # 按工作区、种类、ID和封套摘要回读有界原记录，缺件不使用替代材料。
    def get(self,kind,identifier):
        path=self.path(kind,identifier)
        if not path.is_file():c.fail('HTTP_RETEST_NOT_FOUND','当前工作区无此HTTP复测记录。',404)
        if path.stat().st_size>2*1024*1024:c.fail('HTTP_RETEST_SIZE','复测记录超出读取预算。',409)
        try:
            value=read_json(path);record=value['record']
            if (value.get('schema')!='security-http-retest-envelope/v1'
                or record.get('schema')!={'repairs':'security-http-repair/v1','comparisons':'security-http-retest-comparison/v1'}[kind]
                or value['workspace']!=self.workspace or value['kind']!=kind or record['id']!=identifier
                or record['workspace']!=self.workspace or value['record_sha256']!=c.digest(c.encoded(record))):raise ValueError()
            return value
        except (ValueError,KeyError,TypeError):c.fail('HTTP_RETEST_CHANGED','复测记录或摘要不一致，不使用替代资料。',409)
    def items(self,kind):
        here=ordinary(self.base/kind)
        if not here.exists():return []
        children=sorted(here.iterdir())
        if len(children)>200:c.fail('HTTP_RETEST_LIMIT','HTTP复测记录超过200份预算。',409)
        return [self.get(kind,p.name) for p in children]
    # 封套分别保存提交payload与结果摘要，达到预算不删除旧关系。
    def put(self,kind,key,payload,record):
        if len(self.items(kind))>=200:c.fail('HTTP_RETEST_LIMIT','记录达到预算；不删除旧记录腾空。',409)
        value={'schema':'security-http-retest-envelope/v1','kind':kind,'workspace':self.workspace,
            'payload_sha256':c.digest(c.encoded(payload)),'record_sha256':c.digest(c.encoded(record)),'record':record}
        save_new(self.path(kind,record['id']),c.encoded(value));return value
    # 同操作ID仅接受同payload摘要，冲突不覆盖历史。
    def replay(self,kind,identifier,payload):
        if not self.path(kind,identifier).exists():return None
        value=self.get(kind,identifier)
        if value['payload_sha256']!=c.digest(c.encoded(payload)):c.fail('HTTP_RETEST_REPLAY','相同标识对应不同关系，旧记录未改。',409)
        return value

# 比较生产者、规则和独立头部实现身份，不能只看告警编号。
def method_identity(side):
    result=side['result']
    return {'engine':result['engine'],'components':result['components'],
        'header_verifier':side['plan']['header_verifier'],
        'rules':[{k:row[k] for k in ('alert_ref','rule_id','engine','engine_version','rule_package')} for row in side['plan']['methods']]}

# 新旧采集、镜像修订、正文不变预期及真实CSP投影需同时闭合；候选消失仍不等于全站修复。
def compare_facts(base,target,expected,revision):
    """Only original-bound sides supplied by side(); pure checks also have negative fixtures."""
    reasons=[]
    if method_identity(base)!=method_identity(target):reasons.append('方法、规则或第一方实现身份不同，不能把候选差异当修复。')
    if base['source']['id']==target['source']['id'] or base['state']['id']==target['state']['id']:reasons.append('需要独立的新来源和新分析。')
    if target['source'].get('target_revision')!=revision or target['collection'].get('target_revision')!=revision:reasons.append('新来源或现场配置身份与冻结修订不一致。')
    if base['collection']['target_image_id']!=revision['base_image_id'] or target['collection']['target_image_id']!=revision['image_id']:reasons.append('新旧目标镜像身份不一致。')
    for side in (base,target):
        col=side['collection'];entry=side['har']['log']['entries'][0]
        if (len(side['har']['log']['entries'])!=1 or entry['request']['method']!='GET'
            or entry['request']['url']!='http://127.0.0.1:13080/' or col['network_namespace']!='owned_target_container'
            or col['request']!={'method':'GET','url':'http://127.0.0.1:13080/','credentials':False,'query':False,'body':False}
            or col['http_get_attempts']!=1 or col['response_completed'] is not True
            or col['host_port_published'] is not False or col['followed_redirects'] is not False or col['assets_loaded'] is not False
            or side['source']['source_kind']!='platform_capture' or side['source']['headers_complete'] is not True):
            reasons.append('来源范围、完整性或采集空间不同。')
        if (entry['response']['status']!=expected['expected_status'] or entry['response']['content']['mimeType']!=expected['expected_mime']
            or col['body_bytes_observed']!=expected['body_bytes_unchanged'] or col['body_sha256']!=expected['body_sha256_unchanged']):
            reasons.append('响应状态/MIME或未修改正文预期未闭合。')
    def headers(side):return {h['name']:h['value'] for h in side['har']['log']['entries'][0]['response']['headers']}
    old,new=headers(base),headers(target)
    if 'content-security-policy' in old:reasons.append('旧材料不是所选CSP缺失候选的预期响应。')
    if new.get('content-security-policy')!='[redacted-present]':reasons.append('新响应未观察到非空CSP头；零告警不能补事实。')
    if any(h.get('x-content-type-options')!=expected['expected_xcto'] or 'set-cookie' in h for h in (old,new)):
        reasons.append('nosniff或Cookie适用条件改变。')
    oldrows=[r for r in base['result']['observations'] if r['alert_ref']==expected['base_category']]
    newrows=[r for r in target['result']['observations'] if r['alert_ref']==expected['base_category']]
    if len(oldrows)!=1 or oldrows[0]['id']!=expected['base_observation_id']:reasons.append('旧候选绑定不一致。')
    if sorted(r['alert_ref'] for r in target['result']['observations'])!=expected['expected_target_candidate_categories']:reasons.append('新候选与冻结预期不符。')
    if len(newrows):reasons.append('所选候选仍有报告。')
    gaps=list(dict.fromkeys(base['result']['limitations']+target['result']['limitations']+LIMITATIONS))
    return {'schema':'security-http-retest-delta/v1','verdict':'evidence_inconclusive' if reasons else expected['expected_verdict'],
        'configuration_presence_observed':not reasons,'base_candidate_count':len(oldrows),'target_candidate_count':len(newrows),
        'old_candidate_retained':True,'fixed_confirmed':False,'whole_site_negative':False,'general_accuracy_known':False,
        'reasons':reasons,'conclusion':'证据不足或预期不符，未宣布修复。' if reasons else '所选GET /已观察到配置修订；旧CSP候选本次未再报告，不等于完整修复或策略有效。',
        'limitations':gaps,'base_coverage':deepcopy(base['result']['coverage']),'target_coverage':deepcopy(target['result']['coverage']),
        'upstream_gaps':{'base':deepcopy(base['result']['upstream_gaps']),'target':deepcopy(target['result']['upstream_gaps'])}}

class HTTPRetests:
    def __init__(self,server):
        self.server,self.root=server,Path(server.root);self.records=Records(server.root,server.store.workspace)
    @property
    def http(self):
        from .http_tasks import manager_for
        return manager_for(self.server)
    @property
    def capture(self):
        from .capture_tasks import manager_for
        return manager_for(self.server)
    # 先核分析与采集真实完成／清理，再从原分件重算结果；平台来源不能由导入声明或校准代替。
    def side(self,identifier):
        manager=self.http;state=manager.detail(identifier)
        if state['observed_status']!='completed' or not hs.released(manager.store.directory('tasks',identifier),state):
            c.fail('HTTP_RETEST_NOT_COMPLETED','分析未完成或退出/清理未确认，不能作为完成复测。',409)
        def load(name):return strict_json(manager.download(identifier,name))
        source,plan,har,result=load('source.json'),load('plan.json'),load('input.har'),load('result.json')
        saved,savedplan,_=manager.store.source(source['id'])
        if (source!=saved or source['id']!=state['request']['source_id'] or plan!=savedplan or source['har_sha256']!=state['request']['source_sha256']
            or plan['sha256']!=state['request']['plan_sha256'] or result['source_id']!=source['id']):
            c.fail('HTTP_RETEST_SOURCE','分析、冻结来源和计划绑定不一致。',409)
        if result['task_id']!=identifier or result['request_sha256']!=state['request_sha256']:
            c.fail('HTTP_RETEST_RESULT','归一结果与原分析请求不一致。',409)
        computed=HTTPMaterialsAdapter().parse({'source':source,'plan':plan,'har':har,'input_raw':manager.download(identifier,'input.har'),
            'stdout':manager.download(identifier,'stdout.json'),'header_checks':load('header-verifier.json')})
        if any(result.get(k)!=v for k,v in computed.items()):c.fail('HTTP_RETEST_RAW','原始生产者输出与归一结果不一致。',409)
        if source.get('source_kind')!='platform_capture' or not source.get('collection'):c.fail('HTTP_RETEST_CAPTURE_REQUIRED','需要独立现场采集来源，不以导入声明或校准代替。',409)
        ref=source['collection'];capture=self.capture.detail(ref['capture_id'])
        if (capture['observed_status']!='completed' or not cs.released(self.capture.store.directory(capture['id']),capture)
            or capture['source_id']!=source['id'] or capture['source_sha256']!=source['har_sha256']):
            c.fail('HTTP_RETEST_CAPTURE_STATE','采集来源、实际完成和清理未闭合。',409)
        raw=self.capture.download(capture['id'],'collection.json');collection=strict_json(raw)
        if (c.digest(raw)!=ref['sha256'] or collection['projection_sha256']!=source['har_sha256']
            or collection['capture_id']!=capture['id'] or collection['workspace']!=self.records.workspace
            or collection['capture_request_sha256']!=capture['request_sha256']
            or collection['target_image_id']!=capture['request']['target_image_id']):
            c.fail('HTTP_RETEST_COLLECTION','现场采集原件与本次投影摘要不一致。',409)
        if collection.get('target_revision'):
            for name in ('configuration-before.json','configuration-after.json'):
                revisions.verify_proof(strict_json(self.capture.download(capture['id'],name)),collection['target_revision'])
        return {'state':state,'source':source,'plan':plan,'har':har,'result':result,'collection':collection,'capture':capture}
    def public(self,side):
        state=side['state'];capture=side['capture'];ref=side['source']['collection']
        return {'task_id':state['id'],'source_id':side['source']['id'],'source_sha256':side['source']['har_sha256'],
            'source_kind':side['source']['source_kind'],'target_version':side['source']['target_version'],'plan_sha256':side['plan']['sha256'],
            'request_sha256':state['artifacts']['request.json']['sha256'],'result_sha256':state['artifacts']['result.json']['sha256'],
            'execution_identity':{k:deepcopy(state['request'].get(k)) for k in ('profile','recipe_sha256','image_id','tool_receipt_sha256')},
            'method_identity':method_identity(side),'coverage':deepcopy(side['result']['coverage']),
            'limitations':deepcopy(side['result']['limitations']),'upstream_gaps':deepcopy(side['result']['upstream_gaps']),
            'capture_id':capture['id'],'collection_sha256':ref['sha256'],'collection':deepcopy(side['collection']),
            'target_revision':side['source'].get('target_revision'),'status':state['observed_status'],'exit_confirmed':True,
            'source_pointer':'/log/entries/0/response/headers','material_artifact':'input.har',
            'analysis_artifacts':deepcopy(state['artifacts']),'capture_artifacts':deepcopy(capture['artifacts'])}
    # 仅绑定冻结旧候选、配置修订与预期，记录状态明确尚未复测。
    def create(self,payload,key):
        c.fields(payload,{'schema','base_task_id','base_observation_id','revision_id','revision_manifest_sha256','expectation_sha256'})
        c.schema(payload['schema'],'security-http-repair-create/v1')
        identifier=hs.stable_id(self.records.workspace,'hr',key)
        with hs.LOCK:
            old=self.records.replay('repairs',identifier,payload)
            if old:return old
            manifest,sha,expected,expected_sha=revisions.frozen(self.root)
            if (payload['revision_id']!=manifest['id'] or payload['revision_manifest_sha256']!=sha
                or payload['expectation_sha256']!=expected_sha or payload['base_task_id']!=expected['base_task_id']
                or payload['base_observation_id']!=expected['base_observation_id']):
                c.fail('HTTP_REPAIR_FROZEN_BINDING','旧候选、配置修订或冻结预期不一致。',409)
            side=self.side(payload['base_task_id'])
            if side['state']['artifacts']['result.json']['sha256']!=expected['base_result_sha256'] or side['source']['har_sha256']!=expected['base_source_sha256']:
                c.fail('HTTP_REPAIR_BASE_CHANGED','旧结果或来源与冻结预期不一致。',409)
            row=next((r for r in side['result']['observations'] if r['id']==payload['base_observation_id']),None)
            if not row or row['alert_ref']!='10038-1':c.fail('HTTP_REPAIR_CANDIDATE','找不到所选旧CSP配置候选。',409)
            record={'schema':'security-http-repair/v1','id':identifier,'workspace':self.records.workspace,
                'created_at':timestamp(),'actor':self.server.store.actor,'base':self.public(side),'base_observation':row,
                'revision':manifest,'revision_manifest_sha256':sha,'expectation':expected,'expectation_sha256':expected_sha,
                'status':'revision_frozen_not_retested','fixed_confirmed':False,'limitations':LIMITATIONS}
            return self.records.put('repairs',key,payload,record)
    # 要求关系冻结后独立新来源和新任务，旧依据及新请求／结果摘要不符就拒绝，不迁移到相似版本。
    def compare(self,repair_id,payload,key):
        c.fields(payload,{'schema','target_task_id','expected_target_request_sha256','expected_target_result_sha256'})
        c.schema(payload['schema'],'security-http-retest-compare/v1');c.sha(payload['expected_target_request_sha256']);c.sha(payload['expected_target_result_sha256'])
        joined={'repair_id':repair_id,'payload':payload};identifier=hs.stable_id(self.records.workspace,'hc',key)
        with hs.LOCK:
            old=self.records.replay('comparisons',identifier,joined)
            if old:return old
            repair=self.records.get('repairs',repair_id);r=repair['record'];base=self.side(r['base']['task_id']);target=self.side(payload['target_task_id'])
            if self.public(base)!=r['base']:c.fail('HTTP_RETEST_BASE_CHANGED','旧来源/候选证据已改变，未使用替代资料。',409)
            if (target['state']['artifacts']['request.json']['sha256']!=payload['expected_target_request_sha256']
                or target['state']['artifacts']['result.json']['sha256']!=payload['expected_target_result_sha256']):
                c.fail('HTTP_RETEST_TARGET_BINDING','新分析请求/结果摘要不一致。',409)
            if (datetime.fromisoformat(target['state']['request']['created_at'])<=datetime.fromisoformat(r['created_at'])
                or datetime.fromisoformat(target['source']['created_at'])<=datetime.fromisoformat(r['created_at'])):
                c.fail('HTTP_RETEST_ORDER','需要冻结修订关系之后的新采集和新分析。',409)
            ready=revisions.inspect(self.root);revision=revisions.binding(ready)
            if revision['manifest_sha256']!=r['revision_manifest_sha256'] or ready['expectation_sha256']!=r['expectation_sha256']:
                c.fail('HTTP_RETEST_REVISION_CHANGED','冻结配置或预期发生改变，旧关系不自动移到新版。',409)
            delta=compare_facts(base,target,r['expectation'],revision)
            record={'schema':'security-http-retest-comparison/v1','id':identifier,'workspace':self.records.workspace,
                'created_at':timestamp(),'actor':self.server.store.actor,'repair_id':repair_id,'repair_sha256':repair['record_sha256'],
                'base_observation_id':r['base_observation']['id'],'base':self.public(base),'target':self.public(target),
                'revision':revision,'expectation_sha256':r['expectation_sha256'],'delta':delta,'fixed_confirmed':False,'old_results_modified':False}
            return self.records.put('comparisons',key,joined,record)
    def detail(self,identifier):
        return {'repair':self.records.get('repairs',identifier),'comparisons':[v for v in self.records.items('comparisons') if v['record']['repair_id']==identifier]}

def manager_for(server):
    with server.security_task_manager_lock:
        manager=getattr(server,'http_retest_manager',None)
        if manager is None:manager=HTTPRetests(server);server.http_retest_manager=manager
        return manager
