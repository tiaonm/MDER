# v5历史回读用原任务封存资料与流原件，当前规则安装和固定pin不替代历史依据。
"""Historical v5 readback uses each run's originals, not current pack pins."""
from . import contracts as c, sql_text_evidence as trace
from .adapters.osv import strict_json
from .process_crypto_evidence import evidence
from ..local_projects import ordinary

# 核活动配置、资料、源副本及包／选择摘要，再核文本与stderr相等，重算证据映射后才投影。
def read(request,result,raw,entries,directory):
    from .observation_readers import require,read_semgrep
    spec=request['specification'];pack_raw=ordinary(directory/'rulepack-manifest.json').read_bytes()
    binding_raw=ordinary(directory/'artifact-binding.json').read_bytes()
    selected_raw=ordinary(directory/'selection.json').read_bytes()
    manifest,binding,selected=map(strict_json,(pack_raw,binding_raw,selected_raw))
    require(c.digest(pack_raw)==spec['rule_pack_sha256']==result['rule_pack_sha256']
            and manifest['id']==spec['rule_pack']==result['rule_pack'],'PROCESS_CRYPTO_READER_PACK')
    require(c.digest(binding_raw)==spec['binding_sha256']==request['artifact_binding_sha256']==result['binding_sha256']
            and binding['rule_pack']['sha256']==spec['rule_pack_sha256'],'PROCESS_CRYPTO_READER_BINDING')
    require(c.digest(selected_raw)==spec['selection_plan_sha256'] and selected==request['selection_plan']
            and result['active_configs']==spec['active_configs']==selected['specification']['active_configs']
            and result['adapter_version']==selected['specification']['adapter_version']
            and result['dataset_id']==spec['dataset_id']==selected['dataset_id']
            and result['dataset_sha256']==spec['dataset_sha256']==selected['dataset_sha256'],'PROCESS_CRYPTO_READER_SELECTION')
    active={x['id'] for x in manifest['rules'] if x['config'] in spec['active_configs']}
    require(all(r['rule_id'] in active for r in result['observations']),'PROCESS_CRYPTO_READER_ACTIVE_RULES')
    for entry in spec['inputs']:
        data=ordinary(directory/'source'/c.relative_path(entry['path'])).read_bytes()
        require(len(data)==entry['bytes'] and c.digest(data)==entry['sha256'],'PROCESS_CRYPTO_READER_SOURCE_BYTES')
    require(result.get('skipped_rules')==raw.get('skipped_rules',[]),'PROCESS_CRYPTO_READER_SKIPPED_RULES')
    parsed=read_semgrep(request,result,raw,entries,directory)
    text=ordinary(directory/'dataflow.txt').read_bytes()
    require(text==ordinary(directory/'stderr.log').read_bytes() and c.digest(text)==result['raw_dataflow_sha256']
            and result['dataflow_format']=='semgrep-text/v1.179.0','PROCESS_CRYPTO_READER_SAME_STREAM')
    actual=evidence(text,result['observations'],lambda e:ordinary(directory/'source'/c.relative_path(e['path'])).read_bytes(),manifest)
    for projected,row,extras in zip(parsed['rows'],result['observations'],actual):
        require(all(row.get(k)==v for k,v in extras.items()),'PROCESS_CRYPTO_READER_EVIDENCE_CHANGED')
        projected.update(extras)
    return parsed
