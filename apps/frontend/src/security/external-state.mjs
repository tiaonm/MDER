// 外部资料的纯交互守卫；所有来源、原件及发布准入仍由服务端重新核对。
const SHA=/^[0-9a-f]{64}$/;
const IMPORT_KEYS=['name','recipe_sha256','files','cases'];

// 本机JSON只允许登记契约字段；不接受用independent_external等自报标签替代证据。
export function checkDatasetImport(value,recipeSha,{allowDependencies=false}={}){
  // 依赖字段只在所选新版显式开放；旧调用不因升级而扩大接收范围。
  const hasDependencies=!!value&&typeof value==='object'&&Object.hasOwn(value,'dependency_files');
  const keys=[...IMPORT_KEYS,...(allowDependencies&&hasDependencies?['dependency_files']:[])];
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).sort().join('|')!==keys.sort().join('|'))throw new Error('资料JSON字段不符合当前方法；不能自报独立准入、审核通过或跨版本依赖。');
  if(typeof value.name!=='string'||!value.name.trim()||value.name.length>160||!SHA.test(value.recipe_sha256)||value.recipe_sha256!==recipeSha)throw new Error('资料名称或准确配方摘要不符；没有静默改成当前方法。');
  if(!Array.isArray(value.files)||value.files.length<1||value.files.length>32||!Array.isArray(value.cases)||value.cases.length<1||value.cases.length>64)throw new Error('资料需有1—32份文件和1—64项预期；原始字节及来源由服务端继续核验。');
  if(hasDependencies&&(!Array.isArray(value.dependency_files)||value.dependency_files.length<1||value.dependency_files.length>16))throw new Error('版本上下文需要1—16份当前方法允许的声明材料，不计为检测用例。');
  return value;
}

// 当前选项必须是准确approved版本；切换版本后不复用旧批准或旧评估。
export function approvedDatasets(data){return (data?.items||[]).filter(row=>row.status==='approved');}
export function evaluationForDataset(rows,draftId,version=''){
  return [...rows].reverse().find(row=>row.draft_id===draftId&&(version?row.dataset_version===version:!row.dataset_version))||null;
}

// 审核确认是操作者对来源/预期/编写隔离的声明，不是平台自动证明独立性。
export function datasetReviewBody(row,status,note,checks={}){
  if(!['approved','rejected','withdrawn'].includes(status)||!row?.id||typeof note!=='string'||note.trim().length<20)throw new Error('请写至少20字的具体审核说明并选择准确资料版本。');
  const body={expected_previous_id:row.id,status,note:note.trim(),confirm_origin:checks.origin===true,confirm_oracle:checks.oracle===true,confirm_separation:checks.separation===true};
  if(status==='approved'&&!(body.confirm_origin&&body.confirm_oracle&&body.confirm_separation))throw new Error('批准前须分别确认原件来源、预期依据与开发隔离；不自动勾选。');
  return body;
}

// 三方身份闭合：准确草稿、准确资料版本/摘要、服务端晋级结论缺一不可。
export function productionEligible(draft,evaluation,dataset){
  return !!(draft&&evaluation&&dataset?.status==='approved'&&evaluation.draft_id===draft.id&&evaluation.draft_sha256===draft.sha256
    &&evaluation.dataset_version===dataset.id&&evaluation.dataset_sha256===dataset.sha256
    &&evaluation.engine_sha256===draft.engine_sha256&&evaluation.passed===true
    &&evaluation.independent_external===true&&evaluation.promotion_eligible===true);
}

// 正式发布与实验发布是两次不同的明确选择，绝不共用勾选或通道前驱。
export function productionPublishBody(draft,evaluation,dataset,pointer,confirmed){
  if(!productionEligible(draft,evaluation,dataset)||confirmed!==true)throw new Error('正式发布需要准确外部资料评估及本次独立确认。');
  return {evaluation_id:evaluation.id,expected_draft_sha256:draft.sha256,channel:'production',expected_channel_id:pointer?.id??null,confirm_publication:true};
}

// 展示时不默认打印所有base64；解码仅作为只读文本，React会转义而不会执行源码。
export function sourceText(file){
  try{return new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(file.content_base64),c=>c.charCodeAt(0)));}
  catch{return '无法按UTF-8显示本份原件；没有以空内容替代，服务端仍须核原字节。';}
}
