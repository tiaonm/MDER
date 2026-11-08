"""旧平台任务只读复用判据：准确输入、模型及原结果闭合后才可接续展示。"""
from product_console.security import contracts as c

def validate_retained(request,result,state,selection_spec,snapshot,inputs,normalized):
    def require(ok,reason):
        if not ok:raise ValueError('D123_REUSE_'+reason)
    require(state.get('status')=='completed' and state.get('observed_status')=='completed'
            and state.get('exit_confirmed')is True and state.get('cleanup_state')=='released_evidence_retained','NOT_CLOSED_COMPLETED')
    require(state.get('id')==request.get('id')==result.get('task_id'),'TASK_ID')
    require(state.get('snapshot_id')==request.get('snapshot',{}).get('id')==result.get('snapshot_id')==snapshot['id'],'SNAPSHOT')
    require(request.get('workspace')==state.get('workspace'),'WORKSPACE')
    require(request.get('specification')==selection_spec and selection_spec.get('inputs')==inputs
            and selection_spec.get('source_execution')is False,'INPUT_OR_SELECTION')
    require(request.get('selection_sha256')==c.digest(c.encoded(request['selection_plan']))
            and request['selection_plan'].get('specification')==selection_spec,'SELECTION_BINDING')
    require(all(result.get(k)==selection_spec[k]for k in ('composition_sha256','rule_pack_sha256','model_pack_sha256')),'PACKAGE')
    # normalized来自原NativeAdapter.parse，不用旧标签或当前安装来替代旧stdout的解析。
    require(all(k in result and result[k]==v for k,v in normalized.items()),'NORMALIZED_RESULT')
