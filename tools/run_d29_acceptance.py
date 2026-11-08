"""Authorized Stage 7 acceptance. Static calibration only; no applications."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import threading
import traceback
import time
import uuid
from product_console import __version__
from product_console.__main__ import ConsoleLifecycle
from tools.run_d28_acceptance import Acceptance as Prior, require, ROOT
from product_console.security.calibration_datasets import load
from product_console.security.contracts import digest


class Acceptance(Prior):
    def __init__(self,folder):
        self.folder=folder.resolve()
        require(self.folder.is_relative_to(ROOT/'runtime/d29/acceptance'),'FOLDER_SCOPE')
        self.cookie=self.csrf=None;self.trace_lock=threading.Lock()

    def post_raw(self,suffix,body,key,expected=(200,)):
        require(suffix.startswith(('calibration/','tasks','projects/','repairs/')) and '..' not in suffix,'POST_SCOPE')
        client=http.client.HTTPConnection('127.0.0.1',18769,timeout=90);raw=json.dumps(body,ensure_ascii=False).encode('utf-8')
        try:
            client.request('POST','/api/security/v1/'+suffix,body=raw,headers={'Cookie':self.cookie,'Origin':'http://127.0.0.1:18769',
                'X-Console-CSRF':self.csrf,'Idempotency-Key':key,'Content-Type':'application/json'})
            response=client.getresponse();data=response.read(64*1024*1024+1);require(len(data)<=64*1024*1024,'HTTP_BUDGET')
            with self.trace_lock,(self.folder/'api-trace.jsonl').open('ab') as stream:
                stream.write((json.dumps({'path':suffix,'method':'POST','status':response.status,'bytes':len(data),'sha256':digest(data),'request_sha256':digest(raw)})+'\n').encode())
            if response.status not in expected:self.save('http-failure-'+str(time.time_ns())+'.json',data)
            require(response.status in expected,'HTTP_POST:'+suffix+':'+str(response.status)+':'+data[:600].decode('utf-8',errors='replace'))
            return response.status,json.loads(data),data
        finally:client.close()

    def post(self,suffix,body,key=None,expected=(200,)):
        return self.post_raw(suffix,body,key or 'd29-'+uuid.uuid4().hex,expected)

    def before(self):
        owner=json.loads((ROOT/'runtime/d9/http-owner.json').read_bytes())
        require(owner['version']=='0.19.0rc2','INITIAL_VERSION')
        life=ConsoleLifecycle(ROOT,expected_version=owner['version'])
        self.save('before/platform.json',life.status());self.handshake(life,'before')
        for suffix in ('tasks','projects','calibration/catalog'):
            value,raw=self.get(suffix);self.save('before/'+suffix.replace('/','-')+'.json',raw)
            if suffix=='tasks':require(len(value['items'])==13,'INITIAL_TASKS')
            if suffix=='projects':
                require(len(value['items'])==5,'INITIAL_SOURCES')
                for row in value['items']:
                    _,raw=self.get('projects/'+row['id']);self.save('before/projects/'+row['id']+'.json',raw)
        seed=json.loads((ROOT/'runtime/d28/acceptance/stage6-20261030-021839-a409b42f/api/result.json').read_bytes())
        suffix='projects/'+seed['review_source']+'/findings/'+seed['issue_id']+'/reviews'
        _,raw=self.get(suffix);self.save('before/reviews.json',raw);self.save('before/review-path.json',{'path':suffix})

    def schema(self):
        self.handshake(ConsoleLifecycle(ROOT),'schema')
        seed=json.loads((ROOT/'runtime/d28/acceptance/stage6-20261030-021839-a409b42f/api/result.json').read_bytes())
        value,raw=self.get('projects/'+seed['review_source']+'/findings/'+seed['issue_id']+'/repairs')
        self.save('schema/get-before.json',raw);require(value['schema_ready'] is False,'GET_MUST_NOT_CREATE_TABLE')
        from product_console.security.retest_manage import prepare
        self.save('schema/preparation.json',prepare(ROOT))

    def calibrations(self):
        self.handshake(ConsoleLifecycle(ROOT),'calibrations');items=[]
        for dataset_id in ('sast-repair-revision-v1','sca-django-repair-revision-v1'):
            dataset=load(ROOT,dataset_id);root_label='calibrations/'+dataset_id;label=root_label
            finished=self.folder/root_label/'evaluation.json'
            if finished.is_file():
                evaluation=json.loads(finished.read_bytes());items.append({'dataset_id':dataset_id,'snapshot_id':evaluation['snapshot_id'],'task_id':evaluation['task_id'],'evaluation_id':evaluation['id']});continue
            imported=self.folder/root_label/'import.json'
            if imported.is_file():source=json.loads(imported.read_bytes())
            else:
                _,source,raw=self.post('calibration/datasets/'+dataset_id+'/import',{'schema':'security-calibration-import/v1','expected_dataset_sha256':dataset['sha256']})
                self.save(root_label+'/import.json',raw)
            if (self.folder/label/'final-state.json').exists():
                state=json.loads((self.folder/label/'final-state.json').read_bytes())
                require(state['status']=='failed' and state['cleanup_state']=='released_evidence_retained' and state['exit_confirmed'],'RETRY_REQUIRES_CLOSED_FAILED_ATTEMPT')
                label=root_label+'/retry-02'
                require(not (self.folder/label).exists(),'RETRY_ATTEMPT_ALREADY_EXISTS')
            sid=source['snapshot']['id'];method='semgrep' if dataset['engine']=='semgrep-ce' else 'osv'
            ready,raw=self.get('projects/'+sid+'/'+method+'-readiness');self.save(label+'/readiness.json',raw);require(ready['ready'],'ENGINE_NOT_READY')
            body={'schema':'security-run-request/v3' if method=='semgrep' else 'security-run-request/v2','snapshot_id':sid,'expected_plan_sha256':ready['expected_plan_sha256'],'engines':[dataset['engine']]}
            if method=='semgrep':body.update(expected_image_id=ready['tool']['image_id'],expected_rule_pack_sha256=ready['rule_pack']['sha256'],local_confirmed=True)
            else:body.update(expected_tool_sha256=ready['tool']['expected_sha256'],network_confirmed=True)
            key='d29-calibration-'+uuid.uuid4().hex
            tid='st-'+uuid.uuid5(uuid.NAMESPACE_URL,ConsoleLifecycle(ROOT).workspace+':'+method+':'+key).hex
            with (self.folder/'created-intents.jsonl').open('ab') as stream:stream.write((json.dumps({'task_id':tid,'snapshot_id':sid,'dataset_id':dataset_id,'evidence_label':label,'key':key,'payload':body})+'\n').encode())
            _,task,raw=self.post('tasks',body,key,expected=(202,));self.save(label+'/admission.json',raw);require(task['id']==tid,'TASK_ID')
            self.wait_task(tid,label)
            _,evaluation,raw=self.post('calibration/datasets/'+dataset_id+'/evaluate',{'schema':'security-calibration-evaluate/v1','expected_dataset_sha256':dataset['sha256'],'task_id':tid})
            self.save(root_label+'/evaluation.json',raw)
            if method=='semgrep':
                require(evaluation['groups'][1]['counts']['FN']==5,'OLD_MISSES_MUST_REMAIN')
                require(evaluation['groups'][0]['counts']=={'TP':7,'FP':0,'FN':0,'TN':9,'unassessable':0},'REVISED_PATTERN_ORACLE')
            else:require(evaluation['groups'][0]['counts']=={'TP':0,'FP':0,'FN':0,'TN':2,'unassessable':0},'REVISED_SINGLE_ADVISORY_ORACLE')
            items.append({'dataset_id':dataset_id,'snapshot_id':sid,'task_id':tid,'evaluation_id':evaluation['id'],'evidence_label':label})
        self.save('calibrations/result.json',{'passed':True,'items':items,'applications_executed':False})

    def api(self):
        self.handshake(ConsoleLifecycle(ROOT),'api')
        children=json.loads((self.folder/'calibrations/result.json').read_bytes())['items'];pairs=[]
        for child in children:
            sast=child['dataset_id'].startswith('sast')
            old_id='ss-22fc730daaba533fb8c3c94af2b9dde0' if sast else 'ss-bb18b23ed34d55828d9fcdf9ed5b93d7'
            listing,_=self.get('projects/'+old_id+'/findings')
            if sast:issue=next(row for row in listing['items'] if row['code']=='PY.DJANGO.DEBUG-001')
            else:
                normalized=json.loads((ROOT/'runtime/d28/acceptance/stage6-20261030-021839-a409b42f/calibrations/sca-django-cve-2023-36053/result.json').read_bytes())
                obs=next(row for row in normalized['observations'] if 'CVE-2023-36053' in [row['id'],*row.get('aliases',[])])
                issue=next(row for row in listing['items'] if row['code']==obs['id'] and row['source']['path']==obs['source']['path'])
            detail,_=self.get('projects/'+old_id+'/findings/'+issue['id']);occ=detail['occurrences'][0]
            target,_=self.get('projects/'+child['snapshot_id']);target=target['snapshot']
            path='projects/'+old_id+'/findings/'+issue['id']+'/repairs'
            body={'schema':'security-repair-request/v1','occurrence_id':occ['id'],'expected_result_sha256':occ['result_ref']['sha256'],'expected_previous_id':None,
                'target_snapshot_id':target['id'],'expected_target_source_sha256':target['source_sha256'],'expected_target_selection_sha256':target['selection_sha256'],
                'target_path':occ['source']['path'],'status':'planned','summary':'阶段7校准验收：记录独立修订来源，不是实际项目修复。',
                'evidence_note':'源码配置或历史公告边界的声明变化；未运行应用，未证明部署。','origin':'automated_acceptance'}
            key='d29-repair-'+uuid.uuid4().hex
            _,first,raw=self.post(path,body,key);self.save('api/'+child['dataset_id']+'/repair-first.json',raw)
            _,replay,_=self.post(path,body,key);require(first==replay,'REPAIR_REPLAY')
            _,second,raw=self.post(path,{**body,'expected_previous_id':first['id'],'status':'applied','summary':'阶段7校准验收：修订字节已经导入，声明已改，不作确认。'})
            self.save('api/'+child['dataset_id']+'/repair-second.json',raw)
            state,_=self.get('tasks/'+child['task_id'])
            compare={'schema':'security-retest-compare/v1','target_task_id':child['task_id'],'expected_target_request_sha256':state['artifacts']['request.json']['sha256'],
                     'expected_target_result_sha256':state['artifacts']['result.json']['sha256']}
            key='d29-compare-'+uuid.uuid4().hex
            _,report,raw=self.post('repairs/'+second['id']+'/compare',compare,key);self.save('api/'+child['dataset_id']+'/comparison.json',raw)
            require(report['delta']['focus']['status']=='not_observed' and report['fixed_confirmed'] is False,'NOT_OBSERVED_IS_NOT_FIX')
            _,replay,_=self.post('repairs/'+second['id']+'/compare',compare,key);require(report==replay,'COMPARISON_REPLAY')
            if sast:require(report['delta']['counts']=={'still_observed':8,'not_observed':1,'newly_observed':0,'incomparable':0},'SAST_EXPECTED_CORRESPONDENCE')
            for which in ('base','target'):
                source=self.http('/api/security/v1/repairs/'+second['id']+'/source/'+which)
                entry=second['base']['source'] if which=='base' else second['target_source']
                require(digest(source)==entry['sha256'],'SOURCE_DOWNLOAD_BINDING');self.save('api/'+child['dataset_id']+'/'+which+'-source.bin',source)
            self.post(path,body,expected=(409,))
            self.post(path,{**body,'expected_previous_id':second['id'],'expected_result_sha256':'0'*64},expected=(409,))
            self.post(path,{**body,'expected_previous_id':second['id'],'expected_target_source_sha256':'0'*64},expected=(409,))
            self.post(path,{**body,'expected_previous_id':second['id'],'target_path':'../outside.py'},expected=(400,))
            self.post(path,{**body,'expected_previous_id':second['id'],'target_snapshot_id':'ss-b844c3a01af25dd99a4519ab35f753fd',
                'expected_target_source_sha256':json.loads((self.folder/'before/projects/ss-b844c3a01af25dd99a4519ab35f753fd.json').read_bytes())['snapshot']['source_sha256'],
                'expected_target_selection_sha256':json.loads((self.folder/'before/projects/ss-b844c3a01af25dd99a4519ab35f753fd.json').read_bytes())['snapshot']['selection_sha256']},expected=(409,))
            self.post('repairs/'+second['id']+'/compare',{**compare,'target_task_id':occ['task_id']},expected=(409,))
            self.post('repairs/'+second['id']+'/compare',{**compare,'expected_target_request_sha256':'0'*64},expected=(409,))
            def submit(number):
                return self.post(path,{**body,'expected_previous_id':second['id'],'status':'needs_context','summary':'阶段7校准并发记录'+str(number)},expected=(200,409))[0]
            with ThreadPoolExecutor(max_workers=2) as pool:race=list(pool.map(submit,(1,2)))
            require(sorted(race)==[200,409],'REPAIR_CAS_RACE')
            context,raw=self.get(path);self.save('api/'+child['dataset_id']+'/context.json',raw)
            require(sorted(row['revision'] for row in context['repairs'])==[1,2,3],'REPAIR_HISTORY')
            require(len(context['comparisons'])==1 and context['comparisons'][0]==report,'OLD_COMPARISON_CHANGED')
            pairs.append({'dataset_id':child['dataset_id'],'old_snapshot_id':old_id,'issue_id':issue['id'],'occurrence_id':occ['id'],'path':path,
                'target_snapshot_id':child['snapshot_id'],'target_task_id':child['task_id'],'repair_id':second['id'],'comparison_id':report['id'],'concurrent_statuses':race})
        first=pairs[0]
        self.get('comparisons/rc-'+'0'*32,expected=404)
        self.get('comparisons/'+first['comparison_id']+'?unknown=1',expected=400)
        self.get('comparisons/'+first['comparison_id'],expected=401,authenticate=False)
        self.get('comparisons/'+first['comparison_id'],expected=403,cross_site=True)
        self.save('api/result.json',{'passed':True,'pairs':pairs,'new_actual_project_records':0})

    def failed_comparison(self):
        self.handshake(ConsoleLifecycle(ROOT),'failed-comparison')
        pair=json.loads((self.folder/'api/result.json').read_bytes())['pairs'][0]
        old_failure=json.loads((self.folder/'calibrations/sast-repair-revision-v1/final-state.json').read_bytes())
        state,_=self.get('tasks/'+old_failure['id'])
        require(state['status']=='failed' and state['result'] is None and state['exit_confirmed'],'REAL_FAILED_ATTEMPT')
        payload={'schema':'security-retest-compare/v1','target_task_id':state['id'],
                 'expected_target_request_sha256':state['artifacts']['request.json']['sha256'],'expected_target_result_sha256':None}
        _,report,raw=self.post('repairs/'+pair['repair_id']+'/compare',payload)
        self.save('failed-comparison/report.json',raw)
        require(report['delta']['focus']['status']=='incomparable' and report['delta']['counts']['not_observed']==0,'FAILED_MUST_NOT_BECOME_FIX')
        self.save('failed-comparison/result.json',{'passed':True,'task_id':state['id'],'comparison_id':report['id'],'not_observed':0,'fixed_confirmed':False})

    def readback(self,label):
        self.handshake(ConsoleLifecycle(ROOT),label)
        current={}
        pairs=json.loads((self.folder/'api/result.json').read_bytes())['pairs']
        for suffix in ('tasks','projects','calibration/catalog',*[pair['path'] for pair in pairs]):
            value,raw=self.get(suffix);current[suffix]=value
            name=suffix.replace('/','-');self.save(label+'/'+name+'.json',raw)
        for item in current['projects']['items']:
            suffix='projects/'+item['id'];value,raw=self.get(suffix);current[suffix]=value;self.save(label+'/sources/'+item['id']+'.json',raw)
        review_path=json.loads((self.folder/'before/review-path.json').read_bytes())['path']
        value,raw=self.get(review_path);current['old-reviews']=value;self.save(label+'/old-reviews.json',raw)
        for pair in pairs:
            context=current[pair['path']]
            for report in context['comparisons']:
                value,raw=self.get('comparisons/'+report['id']);require(value==report,'COMPARISON_DETAIL_CHANGED')
                self.save(label+'/comparisons/'+report['id']+'.json',raw)
            for repair in context['repairs']:
                for which in ('base','target'):
                    raw=self.http('/api/security/v1/repairs/'+repair['id']+'/source/'+which)
                    ref=repair['base']['source'] if which=='base' else repair['target_source']
                    require(digest(raw)==ref['sha256'],'REPAIR_FILE_CHANGED')
        return current

    def restart(self):
        before=self.readback('restart/before')
        life=ConsoleLifecycle(ROOT);stopped=life.stop();self.save('restart/stop.json',stopped)
        require(stopped['ok'] and stopped['http']['state']=='stopped' and stopped['http']['original_processes_absent'],'NORMAL_STOP_UNCONFIRMED')
        started=life.start();self.save('restart/start.json',started);require(started['ok'],'NORMAL_START_UNCONFIRMED')
        after=self.readback('restart/after');require(before==after,'RESTART_CHANGED_RECORDS')
        old_tasks=json.loads((self.folder/'before/tasks.json').read_bytes())['items'];tasks={row['id']:row for row in after['tasks']['items']}
        require(all(tasks[row['id']]==row for row in old_tasks),'OLD_TASK_CHANGED')
        old_sources=json.loads((self.folder/'before/projects.json').read_bytes())['items']
        for item in old_sources:require(after['projects/'+item['id']]==json.loads((self.folder/'before/projects'/(item['id']+'.json')).read_bytes()),'OLD_SOURCE_PLAN_CHANGED')
        require(after['old-reviews']==json.loads((self.folder/'before/reviews.json').read_bytes()),'OLD_REVIEW_CHANGED')
        expected=[report for dataset in json.loads((self.folder/'before/calibration-catalog.json').read_bytes())['items'] for report in dataset.get('evaluations',[])]
        actual={report['id']:report for dataset in after['calibration/catalog']['items'] for report in dataset.get('evaluations',[])}
        require(all(actual[row['id']]==row for row in expected),'OLD_EVALUATION_CHANGED')
        contexts=[after[pair['path']] for pair in json.loads((self.folder/'api/result.json').read_bytes())['pairs']]
        self.save('restart/result.json',{'passed':True,'all_tasks':len(tasks),'all_sources':len(after['projects']['items']),
            'old_tasks_unchanged':len(old_tasks),'old_sources_and_plans_unchanged':len(old_sources),'old_reviews_unchanged':4,'old_evaluations_unchanged':len(expected),
            'repair_records':sum(len(ctx['repairs']) for ctx in contexts),'comparison_records':sum(len(ctx['comparisons']) for ctx in contexts),'repair_source_downloads_checked':2*sum(len(ctx['repairs']) for ctx in contexts)})


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('phase',choices=('before','upgrade','schema','calibrations','api','failed_comparison','restart'))
    p.add_argument('--folder',type=Path,required=True);p.add_argument('--execute',action='store_true');p.add_argument('--label',default='upgrade')
    args=p.parse_args()
    if not args.execute:print(json.dumps({'executed':False}));return 0
    a=Acceptance(args.folder)
    try:
        if args.phase=='upgrade':a.upgrade(args.label)
        else:getattr(a,args.phase)()
    except Exception as exc:
        a.save('failure-'+args.phase+'-'+str(time.time_ns())+'.json',{'error':str(exc),'traceback':traceback.format_exc()});raise
    print(json.dumps({'phase':args.phase,'passed':True,'version':__version__}));return 0


if __name__=='__main__':raise SystemExit(main())
