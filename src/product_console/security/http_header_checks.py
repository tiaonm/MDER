# 独立平台头部事实规则，不借ZAP编号把本地候选改称上游告警。
"""First-party header facts. Never a ZAP alert or a claim about omitted bodies."""
from pathlib import Path
from . import contracts as c

ENGINE = {"id":"platform-http-headers","name":"平台响应头配置判定","version":"1.0.0",
          "adapter_version":"1.0.0","method":"http-header-facts/v1",
          "rule_pack":"platform-http-headers/1.0.0","output_schema":"security-http-header-checks/v1"}
RULE_ID = "HTTP-HEADER-XCTO-001"
POLICY = {"id":RULE_ID,"version":"1.0.0","related_zap_alert_ref":"10021",
    "purpose":"对收到且声明完整的200响应头判定nosniff配置事实，不评价正文风险",
    "status":200,"required_header":"x-content-type-options","accepted_projection":"nosniff",
    "missing_header_requires_declared_complete":True,"uses_response_body":False,
    "not_a_zap_rule_or_vulnerability_confirmation":True}


# 政策摘要和当前实现字节摘要分列，改注释也会改变实现身份，不覆盖旧原件。
def identity():
    return {"engine":dict(ENGINE),"rule_id":RULE_ID,"policy":dict(POLICY),
        "policy_sha256":c.digest(c.encoded(POLICY)),
        "implementation_sha256":c.digest(Path(__file__).read_bytes())}


# 先核同摘要HAR和inventory；非200不适用，完整性未知不判缺头，nosniff存在也不称整体安全。
def evaluate(source, raw):
    from .http_contracts import load_har
    if type(raw) is not bytes or c.digest(raw)!=source['har_sha256']:
        c.fail('HTTP_HEADER_SOURCE','头部判定必须绑定收到的精确材料原件。',409)
    har,inventory=load_har(raw)
    if inventory!=source['inventory'] or type(source.get('headers_complete')) is not bool:
        c.fail('HTTP_HEADER_SOURCE','头部判定来源/完整性字段不一致。',409)
    rows=[]
    for i,entry in enumerate(har['log']['entries']):
        headers=entry['response']['headers'];values=[h['value'] for h in headers if h['name']=='x-content-type-options']
        if entry['response']['status']!=POLICY['status']:
            state,reason='not_applicable','本规则首版只判定200响应；其他状态未覆盖。'
        elif not source['headers_complete']:
            state,reason='indeterminate','提交者未声明相关头完整，不能把省略当成缺失。'
        elif not values:
            state,reason='candidate_header_missing','收到的完整头部投影中没有X-Content-Type-Options。'
        elif values==['nosniff']:
            state,reason='required_value_observed','收到的头部投影包含nosniff；不确认整体安全。'
        else:
            state,reason='candidate_nosniff_not_established','收到的投影未建立本规则要求的nosniff配置；不还原被投影的原值。'
        rows.append({'entry_index':i,'source_pointer':f'/log/entries/{i}/response/headers',
            'entry_sha256':c.digest(c.encoded(entry)),'state':state,'reason':reason,
            'rule_id':RULE_ID,'related_zap_alert_ref':'10021','observed_projection_values':values,
            'negative_confirmation':False})
    return {'schema':ENGINE['output_schema'],'producer':identity(),'source_id':source['id'],
            'source_sha256':source['har_sha256'],'body_used':False,'target_requests':0,'results':rows}
