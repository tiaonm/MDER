# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D11 real local HTTP/PG reference wiring; no target execution."""
from __future__ import annotations
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import uuid
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from verification.d10_http_checks import D10Checks
from product_console import __version__

class D11Checks(D10Checks):
    def reference_checks(self):
        records=self.request('GET','/api/history')[1]['items']
        subjects=self.request('GET','/api/subjects')[1]['items']
        choices=[('quality','project','d4-pytest','d4:pytest'),('security','asset_group','d7-method','d7-sqli-boolean-sqlite-v1')]
        for kind,subject_kind,capability,method in choices:
            subject=next(item for item in subjects if item['kind']==subject_kind)
            record=next(item for item in records if item['method']==method)
            original=self.request('GET','/api/history/'+record['id'])[1]
            check_id='reference-check'
            body={'subject_id':subject['id'],'kind':kind,'title':kind+' 历史参考工程计划',
                  'purpose':'检查产品资料接线，非目标执行。','scope':'历史参考','exclusions':'真实执行','constraints':'保持关闭',
                  'checks':[{'id':check_id,'capability_id':capability,'selection_reason':'已有方法历史',
                             'target':record['target'],'expected':'只核接线','expected_source':'固定历史材料',
                             'evidence_required':['原报告'],'unknowns':''}]}
            plan=self.request('POST','/api/plans',body,expected=201)[1]
            plan_id=plan['plan']['id']; digest=plan['revision']['body_sha256']
            path=f'/api/plans/{plan_id}/references?revision=1'
            empty=self.request('GET',path)[1]
            self.check(kind+'_empty_reference_set_v0',empty['reference_version']==0 and empty['refs']==[])
            payload={'plan_body_sha256':digest,'expected_reference_version':0,'refs':[{
                'check_id':check_id,'record_id':record['id'],'file_ids':[original['report_file_id']],
                'reason':'人工选择的历史参考，不能作为本计划执行结果。'}]}
            key=str(uuid.uuid4())
            saved=self.request('PUT',path,payload,key=key)[1]
            replay=self.request('PUT',path,payload,key=key)[1]
            self.check(kind+'_reference_saved_and_idempotent',saved['reference_version']==1 and replay['reference_version']==1)
            self.check(kind+'_reference_never_opens_execution',saved['reference_only'] and saved['execution_enabled'] is False)
            self.check(kind+'_four_explicit_comparison_axes',set(saved['refs'][0]['comparisons'])=={'method','target','target_version','profile'})
            self.check(kind+'_history_files_and_reason_bound',saved['refs'][0]['file_ids']==payload['refs'][0]['file_ids'] and saved['refs'][0]['reason']==payload['refs'][0]['reason'])
            self.request('PUT',path,payload,expected=409)
            self.check(kind+'_stale_reference_condition_rejected',True)
            for name,change in [('unknown_check',{'check_id':'absent'}),('unknown_file',{'file_ids':['absent']}),('cross_domain',{'record_id':next(item['id'] for item in records if item['domain']!=kind)})]:
                invalid=deepcopy(payload);invalid['expected_reference_version']=1;invalid['refs'][0].update(change)
                self.request('PUT',path,invalid,expected=404 if name=='unknown_file' else 400)
                self.check(kind+'_'+name+'_rejected',True)
            invalid={**payload,'plan_body_sha256':'0'*64,'expected_reference_version':1}
            self.request('PUT',path,invalid,expected=409)
            self.check(kind+'_wrong_plan_digest_rejected',True)
            self.request('PUT',path,{**payload,'expected_reference_version':1},auth=False,expected=403)
            self.check(kind+'_references_require_csrf',True)
            reverse=self.request('GET',f'/api/history/{record["id"]}/plan-references')[1]['items']
            self.check(kind+'_reverse_names_exact_plan_revision',any(item['plan_id']==plan_id and item['plan_revision']==1 for item in reverse))
            _,raw,headers=self.request('GET',f'/api/plans/{plan_id}/references/export?revision=1&reference_version=1',raw=True)
            exported=json.loads(raw)
            self.check(kind+'_export_download_exact_reference_version',exported['reference_version']==1 and 'attachment;' in headers.get('Content-Disposition','') and exported['reference_only'])
            reviewed=self.request('POST',f'/api/plans/{plan_id}/reviews',{'expected_version':plan['plan']['row_version'],'revision':1,'body_sha256':digest,'comment':'内容审阅不涵盖独立历史引用集。'})[1]
            changed={**payload,'expected_reference_version':1,'refs':[]}
            removed=self.request('PUT',path,changed)[1]
            self.check(kind+'_unlink_appends_reference_set',removed['reference_version']==2 and removed['refs']==[])
            older=self.request('GET',path+'&reference_version=1')[1]
            self.check(kind+'_prior_reference_version_retained',len(older['refs'])==1)
            versions=self.request('GET',f'/api/plans/{plan_id}/references/versions?revision=1')[1]['items']
            self.check(kind+'_reference_version_list',len(versions)==2)
            current_plan=self.request('GET',f'/api/plans/{plan_id}')[1]
            self.check(kind+'_references_do_not_mutate_content_review',current_plan['revision']['body_sha256']==digest and current_plan['plan']['row_version']==reviewed['plan']['row_version'] and current_plan['reviews'])
            self.request('PUT',path,{**payload,'expected_reference_version':2})
            new_plan=self.request('PUT',f'/api/plans/{plan_id}',{**body,'title':body['title']+' v2','expected_version':current_plan['plan']['row_version']})[1]
            new_refs=self.request('GET',f'/api/plans/{plan_id}/references?revision=2')[1]
            self.check(kind+'_new_plan_revision_has_no_inherited_references',new_refs['reference_version']==0 and new_refs['refs']==[] and not new_plan['reviews'])
            reverse=self.request('GET',f'/api/history/{record["id"]}/plan-references')[1]['items']
            matched=next(item for item in reverse if item['plan_id']==plan_id and item['plan_revision']==1)
            self.check(kind+'_reverse_keeps_old_content_title',matched['plan_title']==body['title'] and matched['current_plan_revision']==2 and matched['reference_version']==3)
            self.request('POST','/api/runs',{'plan_id':plan_id},expected=409)
        self.request('GET','/api/plans/unknown/references?revision=1',expected=404)
        self.request('GET',f'/api/plans/{plan_id}/references?revision=-1',expected=400)
        self.request('GET',f'/api/plans/{plan_id}/references?revision=1&reference_version=-1',expected=400)
        self.check('reference_missing_and_invalid_versions_explicit',True)

    def save(self,error=None):
        folder=ROOT/'runtime/d11/http-checks'/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8])
        folder.mkdir(parents=True)
        value={'schema':'d11-http-engineering/v1','version':__version__,'passed':error is None,'error':error,
               'started_at':self.started_at,'finished_at':datetime.now(timezone.utc).isoformat(),'checks':self.results,
               'engineering_workspace':self.store.workspace,'new_target_runs':0,'new_security_experiments':0,'human_effort':'unknown'}
        path=folder/'result.json';path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        print(json.dumps({'passed':error is None,'checks':len(self.results),'error':error,'result':str(path)},ensure_ascii=False))

if __name__=='__main__':
    checks=D11Checks();error=None
    try:
        checks.run();checks.plan_checks();checks.reference_checks()
    except Exception as exc:error=type(exc).__name__+': '+str(exc)
    finally:
        checks.stop_server();checks.save(error)
    raise SystemExit(1 if error else 0)
