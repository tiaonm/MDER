# 把同次文本证据与规则模型关联分开；模式规则不要求污染路径，也不凭模型补路径。
"""Pure historical evidence mapping. No installed package or pin lookup."""
from . import sql_text_evidence as text

# 规则决定是否需要真实trace，模型来源只引用契约摘要；用途仍须独立复核。
def evidence(raw,observations,reader,manifest):
    actual=text.map_evidence(raw,observations,reader)
    models={r['id']:r for r in manifest['rules']}
    contract=next(r['sha256'] for r in manifest['reference_files'] if r['path']=='model-contract.json')
    answer=[]
    for row,item in zip(observations,actual):
        required=models[row['rule_id']]['trace_required']
        answer.append({'dataflow_evidence':item if required else {
            'state':'pattern_only_no_trace_required','format':'semgrep-text/v1.179.0','raw_ref':None,
            'notice':'API/配置模式只保留原JSON及源码位置；不要求或补造污染路径。'},
            'model_origin':{'kind':'rule_model_association_not_engine_trace','contract_sha256':contract,
                'rule_id':row['rule_id'],'notice':'引擎实际起点以原文本为准，模型关联不是额外引擎路径。'},
            'usage_review':{'required':True,'declaration_is_not_verdict':True}})
    return answer

