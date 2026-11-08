// AI页面的纯状态/作用域辅助函数，不发请求或派发模型；防止旧项目的异步结果串到新选择。
export const MODES = ['independent_review','gap_followup','candidate_review'];
// 这里只控制界面活动提示；服务端execution_unknown仍保留责任，不能由此集合判定资源已释放。
export const ACTIVE = new Set(['queued','dispatching','running']);
// 操作员和委托源码意见都与独立人工结论区分；未知来源不推定已由人审核。
export function reviewOriginLabel(origin){
  if(origin==='operator')return '操作员复核（非独立结论）';
  if(origin==='delegated_source_review')return '委托源码复核（非独立人工结论）';
  return origin ? '未识别审核来源（不推定人工）' : '尚未审核';
}
// JSON元组键绑定来源、分析任务和模式，不用字符串拼接制造含分隔符的碰撞。
export function scopeKey(snapshot,task,mode){return JSON.stringify([snapshot,task,mode]);}
// 缓存只在精确作用域相同才可显示；切换选择后的迟到回包不会沿用旧值。
export function scoped(envelope,key){return envelope?.key===key ? envelope.value : null;}
// 预览渲染前再核契约、快照/任务/模式和片段集合，结构不符不展示。
export function checkPreview(value,snapshot,task,mode){
  if(value?.schema!=='security-ai-context/1' || value.basis?.snapshot_id!==snapshot || value.analysis_task_id!==task || value.mode!==mode || !Array.isArray(value.snippets) || !value.id) throw new Error('AI预览作用域或结构不符，未显示旧项目内容。');
  return value;
}
// 详情回包必须同时属于当前来源与指定AI任务，不能只按最后一次请求时间取值。
export function checkJob(value,snapshot,id){
  if(value?.schema!=='security-ai-job-view/1'||value.job?.snapshot_id!==snapshot||value.job?.id!==id)throw new Error('AI结果不属于当前来源或任务。');
  return value;
}
