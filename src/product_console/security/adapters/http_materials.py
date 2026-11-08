# HTTP材料编排保留平台头部规则与ZAP两个生产者，组合候选不能抹掉各自来源和缺口。
"""Versioned material orchestration; first-party facts and ZAP stay distinct."""
from copy import deepcopy
from .. import contracts as c
from .. import http_contracts as hc
from .. import http_header_checks as headers
from ..http_versions import MATERIAL_PROFILE
from .zap_http import ZAPHTTPAdapter

DESCRIPTOR=c.EngineDescriptor('http-materials',MATERIAL_PROFILE,'HTTP响应材料编排','2.0.0','1.0.0',
                              'zap-77+platform-http-headers-1.0.0','security-http-result/v2')


# 重算当前规则计划并作整体相等核对，旧计划仍可保存但不能当新版本执行授权。
def require_current_plan(source,plan):
    if plan!=hc.plan(source):
        c.fail('HTTP_PLAN_REIMPORT','这是旧版或不同规则的计划；旧结果可读，请以新材料记录重新生成并确认计划。',409)


class HTTPMaterialsAdapter:
    descriptor=DESCRIPTOR
    # 绑定材料、计划和方法版本；返回仅分析材料的执行规格，不在此发送HTTP。
    def prepare(self,request,context):
        source,plan=context['source'],context['plan']
        require_current_plan(source,plan)
        if (request.get('profile')!=MATERIAL_PROFILE or request['source_sha256']!=source['har_sha256']
                or request['plan_sha256']!=plan['sha256']):
            c.fail('HTTP_RUN_BINDING','编排方法、确认计划与原件版本不一致。',409)
        return {'schema':'security-http-material-specification/v2','method':MATERIAL_PROFILE,
                'send_requests':False,'network':'none','mode':'safe','header_verifier':headers.identity()}
    # 先重算平台头部原件，再解析ZAP分件；平台独立候选明确标生产者，不冒充上游告警。
    # 覆盖按计划逐方法投影，阴性确认固定不成立；缺头部事实保留indeterminate，不升为整体安全。
    def parse(self,artifacts):
        source,plan=artifacts['source'],artifacts['plan']
        require_current_plan(source,plan)
        proof=artifacts['header_checks']
        if proof!=headers.evaluate(source,artifacts['input_raw']):
            c.fail('HTTP_HEADER_PROOF','平台头部判定原件、规则身份或来源不一致。',409)
        zap=ZAPHTTPAdapter().parse(artifacts)
        if any(o['alert_ref']=='10021' for o in zap['observations']):
            c.fail('HTTP_ZAP_BODY_GUARD','固定ZAP规则在空正文投影上不应产生10021，未混入平台候选。',409)
        observations=[]
        for item in zap['observations']:
            row=deepcopy(item);row.update(rule_id=row['alert_ref'],raw_artifact='stdout.json',
                producer_kind='upstream_zap',reference_kind='zap_alert_ref')
            if source.get('source_kind')=='platform_capture':row['limitations']=list(source['limitations'])
            observations.append(row)
        for i,fact in enumerate(proof['results']):
            if not fact['state'].startswith('candidate_'):continue
            observations.append({'id':'ho-'+c.digest(c.encoded([source['id'],headers.RULE_ID,i,proof['producer']]))[:32],
                'engine':headers.ENGINE['id'],'engine_version':headers.ENGINE['version'],
                'method':headers.ENGINE['method'],'rule_package':headers.ENGINE['rule_pack'],
                'adapter_version':headers.ENGINE['adapter_version'],'rule_id':headers.RULE_ID,
                'producer_kind':'first_party_header_fact','reference_kind':'related_zap_category_not_zap_alert',
                'title':'内容类型保护头配置（平台独立规则）','alert_ref':'10021','plugin_id':None,
                'source_id':source['id'],'source_sha256':source['har_sha256'],'target_version':source['target_version'],
                'source_kind':source['source_kind'],'source_pointer':fact['source_pointer'],'message_id':None,
                'raw_artifact':'header-verifier.json','raw_pointer':f'/results/{i}',
                'raw_risk':None,'raw_confidence':None,'classification':'configuration_candidate',
                'conclusion':'待复核头部配置候选（非ZAP告警）','explanation':fact['reason'],
                'policy_sha256':proof['producer']['policy_sha256'],
                'limitations':list(source.get('limitations',hc.GAPS))+['平台规则只判定200响应的头部投影，不检查被省略的正文或浏览器实际效果。'],
                'source_location_type':'http_message','source_line':None})
        coverage=[]
        for method in plan['methods']:
            count=sum(x['alert_ref']==method['alert_ref'] for x in observations)
            indeterminate=method['alert_ref']=='10021' and any(x['state']=='indeterminate' for x in proof['results'])
            coverage.append({'alert_ref':method['alert_ref'],'rule_id':method.get('rule_id',method['alert_ref']),
                'engine':method['engine'],'engine_version':method['engine_version'],'rule_package':method['rule_package'],
                'applicable_entries':method['applicable_entry_count'],'observation_count':count,
                'state':'candidate_observed' if count else 'not_applicable' if not method['applicable'] else
                        'indeterminate' if indeterminate else 'required_value_observed' if method['alert_ref']=='10021'
                        else 'not_reported_with_gaps','negative_confirmation':False,'gaps':method['gaps']})
        return {'schema':DESCRIPTOR.output_schema,'engine':DESCRIPTOR.public(),
            'components':[zap['engine'],headers.ENGINE],'source_id':source['id'],'source_sha256':source['har_sha256'],
            'plan_sha256':plan['sha256'],'observations':observations,'coverage':coverage,'entry_map':zap['entry_map'],
            'outside_scope':zap['outside_scope'],'component_results':{'zap':zap},
            'upstream_gaps':[{'engine':'zap-http-passive','engine_version':'2.17.0','rule_package':'pscanrules/77',
                'alert_ref':'10021','state':'body_precondition_not_met','body_projection_bytes':0,
                'observation_count':0,'reason':'固定规则对空正文直接返回；平台独立规则没有改变ZAP原输出。'}],
            'limitations':list(source.get('limitations',hc.GAPS)),'conclusion':'配置候选按生产者分列；平台独立头部规则不冒充ZAP告警，不确认漏洞或整体安全。',
            'formal_evaluation':False}
