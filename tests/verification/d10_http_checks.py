# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Real D10 HTTP regression and plan commands in an engineering workspace."""
from __future__ import annotations
from datetime import datetime, timezone
from copy import deepcopy
import json
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from verification.d9_checks import Checks
from product_console import __version__


class D10Checks(Checks):
    def plan_checks(self):
        subjects = self.request('GET', '/api/subjects')[1]['items']
        project = next(s for s in subjects if s['kind'] == 'project')
        asset = next(s for s in subjects if s['kind'] == 'asset_group')
        for kind, subject, capability in [('quality', project, 'd4-pytest'), ('security', asset, 'd6-dependencies')]:
            body = {'subject_id':subject['id'], 'kind':kind, 'title':f'D10 {kind} HTTP工程草稿（非执行）',
                    'purpose':'验证产品草稿与精确版本审阅接线，不运行目标。', 'scope':'工程登记资料', 'exclusions':'真实执行', 'constraints':'执行关闭',
                    'checks':[{'id':str(uuid.uuid4()), 'capability_id':capability, 'selection_reason':'验证能力与专业匹配',
                               'target':'engineering-only', 'expected':'', 'expected_source':'', 'evidence_required':[], 'unknowns':'预期来源未定'}]}
            key = str(uuid.uuid4())
            detail = self.request('POST','/api/plans',body,expected=201,key=key)[1]
            replay = self.request('POST','/api/plans',body,expected=201,key=key)[1]
            self.check(kind+'_plan_http_idempotency', detail['plan']['id'] == replay['plan']['id'])
            plan_id = detail['plan']['id']
            self.check(kind+'_draft_has_gaps_and_execution_closed', detail['gaps'] and not detail['execution_enabled'] and detail['plan']['review_state']=='draft')
            review = {'expected_version':detail['plan']['row_version'], 'revision':detail['revision']['number'],
                      'body_sha256':detail['revision']['body_sha256'], 'comment':'仅工程内容审阅；不是批准执行。'}
            reviewed = self.request('POST',f'/api/plans/{plan_id}/reviews',review)[1]
            self.check(kind+'_review_current_exact_digest', reviewed['plan']['review_state']=='reviewed' and not reviewed['execution_enabled'])
            self.request('POST',f'/api/plans/{plan_id}/reviews',review,expected=409)
            self.check(kind+'_stale_review_http_rejected',True)
            updated = self.request('PUT',f'/api/plans/{plan_id}',{**body,'title':body['title']+' v2','expected_version':reviewed['plan']['row_version']})[1]
            self.check(kind+'_new_revision_not_reviewed', updated['revision']['number']==2 and updated['plan']['review_state']=='draft')
            old = self.request('GET',f'/api/plans/{plan_id}?revision=1')[1]
            self.check(kind+'_prior_revision_and_review_retained', old['revision']['body_sha256']==detail['revision']['body_sha256'] and bool(old['reviews']))
            revisions = self.request('GET',f'/api/plans/{plan_id}/revisions')[1]['items']
            self.check(kind+'_version_list_http',len(revisions)==2)
            self.request('PUT',f'/api/plans/{plan_id}',{**body,'expected_version':1},expected=409)
        self.check('plan_list_two_domains',len(self.request('GET','/api/plans')[1]['items'])==2)
        large=deepcopy(body)
        large['checks']=[{**deepcopy(body['checks'][0]),'id':str(uuid.uuid4()),'expected':'预期'*1500} for _ in range(20)]
        self.check('large_plan_exceeds_old_body_limit',len(json.dumps(large,ensure_ascii=False).encode())>32768)
        large_result=self.request('POST','/api/plans',large,expected=201)[1]
        self.check('bounded_large_chinese_plan_saved',len(large_result['revision']['body']['checks'])==20)
        self.request('POST','/api/plans',{'oversize':'x'*524288},expected=413)
        self.check('plan_total_body_limit_enforced',True)
        self.request('GET','/api/plans/not-a-plan',expected=404)
        self.request('GET','/api/plans?kind=unsupported',expected=400)
        self.request('GET','/api/plans/'+plan_id+'?revision=-1',expected=400)
        self.check('plan_unknown_and_invalid_query_explicit',True)
        self.request('POST','/api/executions',{'plan_id':plan_id},expected=409)
        self.check('review_never_opens_execution',True)

    def save(self,error=None):
        folder=ROOT/'runtime/d10/http-checks'/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8])
        folder.mkdir(parents=True)
        value={'schema':'d10-http-engineering/v1','version':__version__,'passed':error is None,'error':error,
               'started_at':self.started_at,'finished_at':datetime.now(timezone.utc).isoformat(),'checks':self.results,
               'engineering_workspace':self.store.workspace,'new_target_runs':0,'new_security_experiments':0,'human_effort':'unknown'}
        path=folder/'result.json'
        path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        print(json.dumps({'passed':error is None,'checks':len(self.results),'error':error,'result':str(path)},ensure_ascii=False))


if __name__=='__main__':
    checks=D10Checks()
    error=None
    try:
        checks.run()
        checks.plan_checks()
    except Exception as exc:
        error=type(exc).__name__+': '+str(exc)
    finally:
        checks.stop_server()
        checks.save(error)
    raise SystemExit(1 if error else 0)
