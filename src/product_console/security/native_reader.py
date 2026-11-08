# 历史原生任务回读沿该任务保留的规则、模型和组合原件，不拿今天安装包替换旧依据。
"""Read an exact old native task using its retained rules/models/composition."""
import json
from . import contracts as c
from ..local_projects import ordinary
from .native_adapter import (NativeAdapter, validate_raw, validate_possible_candidate,
                             POSSIBLE_PREFIX)


# 选择计划、输入和封存包摘要先闭合，再重解析原stdout核规范结果；候选字段须与原规则及模型对应。
# 返回规则提示等级与静态路径，不把来源可读或模型对应当作已验证风险。
def read(request,result,raw,entries,directory):
    from .observation_readers import common, source_entry, require
    spec = request['specification']
    require(c.digest(c.encoded(request['selection_plan'])) == request['selection_sha256'] and request['selection_plan']['specification'] == spec,'NATIVE_READER_SELECTION')
    for entry in spec['inputs']:
        require(entry['path'] in entries and all(entry[k] == entries[entry['path']][k] for k in ('path','bytes','sha256')),'NATIVE_READER_INPUT')
    source=lambda e:ordinary(directory/'job/source'/c.relative_path(e['path'])).read_bytes()
    rules = json.loads(ordinary(directory/'rulepack-manifest.json').read_bytes())
    models = json.loads(ordinary(directory/'modelpack-manifest.json').read_bytes())
    require(c.digest(c.encoded(rules)) == spec['rule_pack_sha256'] and c.digest(c.encoded(models)) == spec['model_pack_sha256'],'NATIVE_READER_PACKS')
    manifest = ordinary(directory/'composition-manifest.json').read_bytes()
    require(c.digest(manifest) == spec['composition_sha256'],'NATIVE_READER_COMPOSITION')
    expected = NativeAdapter().parse({'stdout':ordinary(directory/'stdout.json').read_bytes(),'request':request,'reader':source})
    require(all(result.get(k) == value for k,value in expected.items()),'NATIVE_READER_NORMALIZED')
    rule_ids={r['id']:r for r in rules['rules']}; model_ids={m['id']:m for m in models['models']}
    mapped=[]
    for i,row in enumerate(result['observations']):
        rule=rule_ids[row['rule_id']]
        # 只给准确新假设模型添加固定前缀；不能借starts-with或模型名把普通候选伪装成已绑定。
        possible=validate_possible_candidate(row,spec)
        require(all(row[k] == ((POSSIBLE_PREFIX if possible and k in ('summary','reason') else '') + rule[v])
                    for k,v in (('summary','title'),('severity','severity'),('reason','reason'),('repair','repair'),('cwe','cwe'))),
                'NATIVE_READER_RULE_FIELDS')
        require(row['sink_model']['id'] in model_ids and model_ids[row['sink_model']['id']]['rule'] == rule['id'],'NATIVE_READER_SINK_MODEL')
        if row['source_model']: require(row['source_model']['id'] in model_ids and model_ids[row['source_model']['id']]['role'] == 'source','NATIVE_READER_SOURCE_MODEL')
        from .native_tool import project_format
        prefix='/rule_result'if project_format(spec.get('rule_pack'))else ''
        mapped.append({**common(row,source_entry(row,entries),i,prefix+'/observations/'+str(i)),
            'engine':'native-sast','method':'sast','code':row['rule_id'],'component':None,'cwe':row['cwe'],
            'start':row['start'],'end':row['end'],'location_precision':'line','severity':row['severity'],
            'severity_original':row['severity'],'severity_basis':'当前规则的提示等级，不是复核结论或影响评分。',
            'native_evidence':row['evidence'],'input_location':row['input_location'],'sink_location':row['sink_location'],
            'source_model':row['source_model'],'sink_model':row['sink_model'],'conditions':row['conditions'],
            'reason':row['reason'],'repair':row['repair']})
    return {'engine':'native-sast','method':'sast','engine_version':result['engine_version'],
        'adapter_version':result['adapter_version'],'tool_sha256':spec['composition_sha256'],
        'rule_pack':spec['rule_pack'],'rule_pack_sha256':spec['rule_pack_sha256'],'model_pack_sha256':spec['model_pack_sha256'],
        'image_id':spec['image_id'],'knowledge_version':spec['rule_pack']+' / 函数模型'+models['version'],
        'interval':result.get('execution_interval'),'rows':mapped}
