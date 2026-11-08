// 已完成任务的效果对照状态；只绑定原件和登记预期，不接受浏览器自报检测成绩。
const SHA=/^[0-9a-f]{64}$/;
const ID=/^eer-[0-9a-f]{64}$/;
const object=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
const identity=value=>typeof value==='string'&&value.length>0&&value.length<=160&&!/[\u0000-\u0020/?#]/.test(value);
const fail=message=>{throw new Error(message);};
const SCHEMA='security-engine-run-evaluation-request/1';
const DATASET_KEYS='cases,files,id,name,schema,separation,workspace';
const OUTCOMES=['tp','fp','fn','tn','gap_matched','gap_mismatch','unknown'];
const RUN_KEYS=['workspace','task_id','snapshot_id','engine_version','result_sha256','input_sha256','rule_pack','adapter_version',
  'composition_sha256','rule_pack_sha256','model_pack_sha256'].sort().join(',');
const version=value=>typeof value==='string'&&value.length<=160&&value.trim().length>0&&!/[\u0000-\u001f]/.test(value);

// 规范化仅用于本地请求身份；真正的原字节、可信来源与处理覆盖仍由M读器验证。
function canonical(value){
  if(value===null||typeof value==='string'||typeof value==='boolean')return JSON.stringify(value);
  if(typeof value==='number'&&Number.isFinite(value))return JSON.stringify(value);
  if(Array.isArray(value))return '['+value.map(canonical).join(',')+']';
  if(object(value))return '{'+Object.keys(value).sort().map(key=>JSON.stringify(key)+':'+canonical(value[key])).join(',')+'}';
  fail('评价资料必须为有限JSON值；未构造带隐藏字段的请求。');
}
export function evaluationDatasetToken(dataset){
  if(!object(dataset)||dataset.schema!=='security-engine-evaluation-dataset/1'||
     Object.keys(dataset).sort().join(',')!==DATASET_KEYS||!Array.isArray(dataset.files)||!dataset.files.length||dataset.files.length>32||
     !Array.isArray(dataset.cases)||!dataset.cases.length||dataset.cases.length>128)fail('请选择现有评价资料格式；资料不能携带观测、覆盖或完成标志。');
  const token=canonical(dataset);
  if(new TextEncoder().encode(token).length>2*1024*1024)fail('评价资料超过2MiB，未提交。');
  return token;
}
export function runEvaluationScopeKey(scope){
  return JSON.stringify([scope.snapshotId,scope.taskId,scope.resultSha,scope.datasetToken]);
}
export function runEvaluationBody(view,snapshotId,dataset,confirmed){
  if(confirmed!==true||view?.snapshot_id!==snapshotId||view.available!==true||view.dispatch_allowed!==false||
     !identity(view.task_id)||view.selected_run?.id!==view.task_id||!SHA.test(view.selected_run?.result_sha256||''))
    fail('请明确确认仅对照该次已完成原件；没有可核结果时不能生成成绩。');
  const token=evaluationDatasetToken(dataset);
  return {schema:SCHEMA,task_id:view.task_id,expected_result_sha256:view.selected_run.result_sha256,dataset:JSON.parse(token)};
}
export async function runEvaluationRequestKey(body){
  if(!object(body)||Object.keys(body).sort().join(',')!=='dataset,expected_result_sha256,schema,task_id'||
     body.schema!==SCHEMA||!identity(body.task_id)||!SHA.test(body.expected_result_sha256||''))fail('评价请求身份不完整，未创建随机替代请求。');
  const token=evaluationDatasetToken(body.dataset);
  if(!globalThis.crypto?.subtle)fail('当前环境无法计算请求摘要，未提交。');
  const raw=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify([body.task_id,body.expected_result_sha256,token])));
  // 1.1要求真实运行方法绑定，不能复用旧中间版未保存run_binding的幂等回执。
  return 'engine-evaluation-v1.1:'+Array.from(new Uint8Array(raw),value=>value.toString(16).padStart(2,'0')).join('');
}
export const evaluationOutcomes=Object.freeze({tp:'候选符合正例',fp:'正常例出现候选，需复核',fn:'完整处理但未见预期候选',tn:'本机制正常例对照',
  gap_matched:'预期缺口仍保留',gap_mismatch:'预期缺口不符',unknown:'处理或依据不足，未知'});

export function bindRunEvaluation(value,scope){
  const report=value?.report;
  if(value?.schema!=='security-engine-run-evaluation-record/1'||value.snapshot_id!==scope.snapshotId||value.task_id!==scope.taskId||
     value.result_sha256!==scope.resultSha||!SHA.test(value.dataset_sha256||'')||!SHA.test(value.sha256||'')||!ID.test(value.id||'')||
     !object(report)||!Array.isArray(report.cases)||!report.cases.length||report.cases.length>128||!object(report.counts)||
     report.production_admission!==false||report.model_calls!==0||report.metrics?.eligible!==false||
     report.metrics.precision!==null||report.metrics.recall!==null||!Array.isArray(report.unlabelled_candidate_ids)||
     !Number.isInteger(report.candidate_observed_count)||report.candidate_observed_count<0||
     !object(report.qualification)||!object(report.coverage_summary))fail('效果对照回执与准确来源、原件或非发布边界不一致。');
  const expected=`/api/security/v1/projects/${encodeURIComponent(scope.snapshotId)}/engine-integration/evaluations/${value.id}`;
  if(value.download_url!==expected)fail('评价原件链接不属于当前项目和记录。');
  const dataset=JSON.parse(scope.datasetToken),expectedCases=new Map(dataset.cases.map(row=>[row.id,row]));
  const run=report.run_binding;
  // 工作区、精确任务及全部方法摘要同时闭合；版本文字相似不能替代原字节身份。
  if(value.version!=='source-run-evaluation-records/0.1.1'||report.method_version!=='source-run-comparison/0.1.1'||
     !object(run)||Object.keys(run).sort().join(',')!==RUN_KEYS||!identity(run.workspace)||run.workspace!==dataset.workspace||
     run.task_id!==scope.taskId||run.snapshot_id!==scope.snapshotId||run.result_sha256!==scope.resultSha||
     ['result_sha256','input_sha256','composition_sha256','rule_pack_sha256','model_pack_sha256'].some(field=>!SHA.test(run[field]||''))||
     ['engine_version','rule_pack','adapter_version'].some(field=>!version(run[field])))fail('真实任务的方法版本、工作区或规则/模型摘要未完整绑定。');
  if(report.cases.length!==expectedCases.size)fail('对照用例数量与本次选择的资料不一致。');
  const ids=new Set(),counts=Object.fromEntries(OUTCOMES.map(key=>[key,0]));
  for(const row of report.cases){
    if(!identity(row?.case_id)||ids.has(row.case_id)||!identity(row.mechanism)||typeof row.path!=='string'||!row.path||
       !Object.hasOwn(evaluationOutcomes,row.outcome)||!['positive','normal','gap'].includes(row.expected)||
       typeof row.processing_complete!=='boolean'||!Array.isArray(row.candidate_ids)||row.candidate_ids.some(id=>!identity(id))||
       !Array.isArray(row.reasons)||row.reasons.some(reason=>typeof reason!=='string')||!Array.isArray(row.evidence))
      fail('逐例结果缺少准确身份、未知状态或覆盖依据，未显示为对照通过。');
    const expectedCase=expectedCases.get(row.case_id);
    if(!expectedCase||['path','mechanism','expected'].some(field=>row[field]!==expectedCase[field]))fail('逐例结果不属于本次准确资料或登记预期。');
    for(const ref of row.evidence)if(!SHA.test(ref?.artifact_sha256||'')||typeof ref.pointer!=='string'||!ref.pointer.startsWith('/'))
      fail('逐例原件定位不完整。');
    ids.add(row.case_id);counts[row.outcome]++;
  }
  if(OUTCOMES.some(key=>!Number.isInteger(report.counts[key])||report.counts[key]<0||report.counts[key]!==counts[key]))fail('逐例结果与分母计数不一致。');
  return {key:runEvaluationScopeKey(scope),value};
}
// 在渲染阶段就隐藏跨数据集/任务结果；不等effect下一帧才清除旧成绩。
export const currentRunEvaluation=(bound,scope)=>bound?.key===runEvaluationScopeKey(scope)?bound.value:null;
