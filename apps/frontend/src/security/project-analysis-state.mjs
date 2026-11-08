// 项目级分析的纯响应绑定：快照／任务／分区／页码共同限定视图，读取失败不展示上一项目残值。
// Match the view DURING render, not only in a later effect. No I/O or cache.
// 复合身份用JSON编码，避免简单拼接分隔符产生同名碰撞。
export const scopeKey=({snapshotId,task,section,page})=>JSON.stringify([snapshotId,task,section,page]);
// 根schema、分析ID与summary绑定均须一致；计数、has_more及分区必需数组不补默认值。
export function bindPage(value,scope){
 if(value?.schema!=='security-project-analysis-page/1'||value.section!==scope.section||value.page!==scope.page||
    value.summary?.task_id!==scope.task||value.summary?.basis?.snapshot_id!==scope.snapshotId||
    typeof value.analysis_id!=='string'||!value.analysis_id||value.analysis_id!==value.summary?.analysis_id||!Array.isArray(value.items)||
    !Number.isInteger(value.total)||value.total<0||typeof value.has_more!=='boolean'){
   throw new Error('分析分区与当前项目、运行、页签或页码不一致，未显示其他数据。');
 }
 for(const row of value.items){
   const lists=scope.section==='plans'?['rule_ids','conditions']:scope.section==='contexts'?['snippets']:
     ['imports','calls'].includes(scope.section)?['targets']:[];
   if(!row||lists.some(k=>!Array.isArray(row[k])))throw new Error('分析分区字段不完整，未将缺失数据当作正常结果。');
 }
 return {key:scopeKey(scope),value};
}
// 渲染期间精确匹配作用域；异步请求晚到不能覆盖当前所选页面。
export const currentPage=(bound,scope)=>bound?.key===scopeKey(scope)?bound.value:null;
// 源码片段必须绑定同一分析及快照，且明确标为不可信目标数据。
export function bindSource(value,scope,analysisId){
 if(value?.schema!=='security-project-source/1'||typeof analysisId!=='string'||!analysisId||value.analysis_id!==analysisId||
    value.source?.span?.snapshot_id!==scope.snapshotId||value.source?.untrusted_source!==true){
   throw new Error('源码片段与当前分析不一致，未显示其他运行的片段。');
 }
 return {key:scopeKey(scope),value};
}
// 片段还需当前analysisId一致，同任务切换分析后旧源码也不能残留。
export const currentSource=(bound,scope,analysisId)=>bound?.key===scopeKey(scope)&&bound.value.analysis_id===analysisId?bound.value:null;
