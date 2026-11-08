// 规则工作台的纯状态投影；按钮资格只做交互提示，不能替代服务端原件与通道准入。
// 项目切换发生在effect之前；渲染时先核作用域，避免短暂显示上一项目的结果。
// 快照不符立即隐藏旧视图，不能等异步effect清缓存后才隔离项目。
export function scopedRuleView(envelope,snapshot){return envelope?.snapshot===snapshot?envelope.value:null;}
// 缺schema或历史数组应报错，不把未读到的数据补为空历史。
export function checkRuleView(value){
  if(value?.schema!=='experience-rule-workbench/1'||typeof value.schema_ready!=='boolean'||!['experiences','drafts','evaluations','releases','runs'].every(k=>Array.isArray(value[k]))||!value.channels)throw new Error('经验规则响应结构不符，未把缺失数据当作空历史。');
  return value;
}
// 按调用方传入顺序逆向找同草稿评估，复制数组以免reverse修改原状态。
export function latestEvaluation(rows,draftId){return [...rows].reverse().find(x=>x.draft_id===draftId)||null;}
// 显示运行必须属于当前快照，不把同项目其他源码版本的结果混入。
export function snapshotRuns(rows,snapshot){return rows.filter(x=>x.snapshot_id===snapshot);}
// 这里仅控制实验通道按钮；服务端仍须重核草稿摘要、评估归属及当前发布前序版本。
export function canPublishExperiment(draft,evaluation,confirmed){return !!(draft&&evaluation?.draft_id===draft.id&&evaluation.passed===true&&confirmed===true);}
// 构造体绑定草稿SHA和当前前驱指针；固定experimental，不从页面绕过production门。
export function publishExperimentBody(draft,evaluation,pointer,confirmed){
  if(!canPublishExperiment(draft,evaluation,confirmed))throw new Error('实验发布需要当前草稿、通过的评估和本次明确确认。');
  return {evaluation_id:evaluation.id,expected_draft_sha256:draft.sha256,channel:'experimental',expected_channel_id:pointer?.id??null,confirm_publication:true};
}
// 必须本次明确确认；停用／回退都是追加指针事件，不删除旧release。
export function channelChangeBody(releaseId,pointer,confirmed){
  if(confirmed!==true)throw new Error('停用或回退需要本次明确确认。');
  // null表示停用，不删除旧发布；回退则必须明确给出保留的release_id。
  return {release_id:releaseId||null,expected_channel_id:pointer?.id??null,confirm_change:true};
}
