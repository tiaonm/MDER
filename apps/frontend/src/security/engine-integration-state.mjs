// 引擎接入面板只消费同快照、同运行的只读投影；不猜测未知版本兼容，也不从空值推断安全。
const SCHEMA='security-engine-integration-view/1';
const SHA=/^[0-9a-f]{64}$/;
const identity=value=>typeof value==='string'&&value.length>0&&value.length<=160&&!/[\x00-\x20/?#]/.test(value);
const object=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
const fail=message=>{throw new Error(message);};
const optionalText=(row,keys)=>keys.every(key=>row[key]===undefined||row[key]===null||typeof row[key]==='string');

// 自动选取与明确选取分属两个身份，防止“选择旧失败运行”被服务端或迟到响应悄悄换成最新成功。
export const integrationKey=({snapshotId,run=''})=>JSON.stringify([snapshotId,run||null]);
export function bindIntegration(value,scope){
  if(value?.schema!==SCHEMA||value.snapshot_id!==scope.snapshotId||typeof value.available!=='boolean'||
     value.dispatch_allowed!==false||!SHA.test(value.view_sha256||'')||!Array.isArray(value.runs)||
     !(value.task_id===null||identity(value.task_id))){
    fail('引擎接入响应的来源、版本或只读身份不完整，未展示其他项目数据。');
  }
  const ids=new Set();
  for(const row of value.runs){
    if(!object(row)||!identity(row.id)||typeof row.status!=='string'||!row.status||typeof row.usable!=='boolean'||ids.has(row.id)||
       !optionalText(row,['rule_pack','composition_sha256','model_pack_sha256','adapter_version','notice'])){
      fail('运行历史字段不完整或标识重复，未将无法核实的任务当作零候选。');
    }
    ids.add(row.id);
  }
  if(scope.run&&value.task_id!==scope.run)fail('返回的运行不是明确选择的版本，未回退到最新结果。');
  if(value.task_id!==null&&!ids.has(value.task_id))fail('所选运行不在当前来源历史中。');
  if(value.selected_run!=null&&(!object(value.selected_run)||value.selected_run.id!==value.task_id)){
    fail('当前运行详情与选择身份不一致。');
  }
  if(value.selected_run!=null){
    const indexed=value.runs.find(row=>row.id===value.selected_run.id);
    if(!indexed||indexed.status!==value.selected_run.status||indexed.usable!==value.selected_run.usable||
       !optionalText(value.selected_run,['rule_pack','composition_sha256','model_pack_sha256','adapter_version','notice'])){
      fail('运行详情与保留历史状态冲突，未借用另一运行的成功状态。');
    }
  }
  if(!optionalText(value,['notice'])||value.method!=null&&(!object(value.method)||
     !optionalText(value.method,['rule_pack','version','adapter_version','composition_sha256','model_pack_sha256']))){
    fail('方法身份或状态文字格式无效，未使用不完整投影。');
  }
  if(value.available&&(!object(value.basis)||value.basis.snapshot_id!==scope.snapshotId||
     !object(value.selected_run)||value.selected_run.usable!==true)){
    fail('可用结果缺少准确来源或可用运行证明。');
  }
  if(value.counts!=null&&(!object(value.counts)||Object.values(value.counts).some(v=>!Number.isInteger(v)||v<0))){
    fail('结果计数无效，未用默认零掩盖缺失证据。');
  }
  if(value.gaps!=null&&!Array.isArray(value.gaps))fail('覆盖缺口格式无效。');
  if(value.candidates!=null&&(!Array.isArray(value.candidates)||value.candidates.length>25||
     value.candidates.some(row=>!object(row)||!identity(row.id)||!optionalText(row,['rule_id','summary','severity','reason','repair','evidence_url','result_sha256'])))){
    fail('候选摘要不完整或超出本页25条上界，未混用其他运行的问题。');
  }
  return {key:integrationKey(scope),value};
}

// 渲染时重复匹配，不依赖effect稍后清空旧数据；请求失败时旧视图也不能作为新视图使用。
export const currentIntegration=(bound,scope)=>bound?.key===integrationKey(scope)?bound.value:null;
export const countLabel=value=>Number.isInteger(value)&&value>=0?String(value):'未提供';

// 准备只是生成精确输入/已有执行请求模板；这里不接受或构造启动、发布、模型调用动作。
export function preparationBody(value,confirmed){
  if(confirmed!==true||value?.schema!==SCHEMA||!SHA.test(value.view_sha256||'')||value.dispatch_allowed!==false||
     !(value.task_id===null||identity(value.task_id))){
    fail('请先明确确认当前来源与版本，仅准备接入材料，不运行检查。');
  }
  return {schema:'security-engine-integration-prepare/1',task_id:value.task_id,
    expected_view_sha256:value.view_sha256};
}
// 同一准确视图固定幂等键，断连、刷新和组件重挂载后仍回读原准备；不得用新UUID重复创建不明状态的请求。
// 摘要由服务端绑定快照、任务、方法和获准经验，服务端幂等表再按认证工作区隔离。
export function preparationRequestKey(view){
  if(view?.schema!==SCHEMA||!SHA.test(view.view_sha256||''))fail('准备请求缺少准确视图摘要，未创建新的幂等身份。');
  return 'engine-prepare:'+view.view_sha256;
}
export function bindPreparation(value,scope,view){
  const digest=value?.view_sha256??value?.expected_view_sha256;
  if(value?.schema!=='security-engine-integration-preparation/1'||value.snapshot_id!==scope.snapshotId||
     value.task_id!==view?.task_id||digest!==view?.view_sha256||value.dispatch_allowed!==false||
     typeof value.prepared!=='boolean')fail('准备回执与当前来源、运行或方法版本不一致，未使用旧请求模板。');
  return {key:integrationKey(scope),viewSha:view.view_sha256,value};
}
export const currentPreparation=(bound,scope,view)=>bound?.key===integrationKey(scope)&&bound.viewSha===view?.view_sha256?bound.value:null;

// 工件链接仅允许已登记任务的同源API下载地址，不直接使用目标材料里的URL或javascript链接。
export function artifactLinks(run){
  if(!identity(run?.id)||!Array.isArray(run.artifacts))return [];
  const prefix=`/api/security/v1/tasks/${encodeURIComponent(run.id)}/artifacts/`;
  return run.artifacts.filter(ref=>object(ref)&&typeof ref.download_url==='string'&&
    ref.download_url.startsWith(prefix)&&/^[a-zA-Z0-9._-]+$/.test(ref.download_url.slice(prefix.length))&&
    typeof ref.artifact==='string'&&SHA.test(ref.sha256||''));
}

// 只导航到本页已有组件，不创建另一套问题详情或对未收到的E交接宣称就绪。
export const sectionLinks=snapshotId=>({findings:`#security-findings-${snapshotId}`,map:`#security-map-${snapshotId}`,experience:`#security-ai-${snapshotId}`});

// 服务端返回完整同源URL；只有本项目/本运行/本候选的准确路径可交给现有API包装，避免重复BASE或跨域取材。
export function candidateEvidencePath(candidate,scope,view){
  if(!identity(candidate?.id)||!identity(view?.task_id))fail('候选没有准确运行身份，不能定位。');
  const path=`/projects/${encodeURIComponent(scope.snapshotId)}/engine-integration/runs/${encodeURIComponent(view.task_id)}/candidates/${encodeURIComponent(candidate.id)}`;
  if(candidate.evidence_url!=='/api/security/v1'+path)fail('候选证据地址与当前项目、运行或候选不一致。');
  return path;
}
const evidenceKey=(scope,view,candidateId)=>JSON.stringify([integrationKey(scope),view?.view_sha256,candidateId]);
export function bindCandidateEvidence(value,scope,view,candidate){
  const expected=candidate?.result_sha256??view?.selected_run?.result_sha256;
  if(value?.schema!=='security-engine-candidate-evidence/1'||value.snapshot_id!==scope.snapshotId||
     value.task_id!==view?.task_id||value.candidate_id!==candidate?.id||!SHA.test(expected||'')||
     value.result_sha256!==expected||value.candidate?.id!==candidate.id||!object(value.basis)||!Array.isArray(value.sources)){
    fail('候选证据与当前来源、运行、候选或结果摘要不一致。');
  }
  // 仅比较当前视图实际提供的版本身份；缺失值不补成同一方法，跨文件片段仍分别保留源码SHA。
  for(const key of ['snapshot_id','composition_sha256','rule_pack_sha256','model_pack_sha256']){
    if(view.basis?.[key]!=null&&value.basis[key]!==view.basis[key])fail('候选证据的方法身份已变化，未继承旧结果。');
  }
  for(const row of value.sources){
    const source=row?.source;
    if(!object(source)||typeof source.path!=='string'||source.untrusted_source!==true||
       source.span?.snapshot_id!==scope.snapshotId||!SHA.test(source.span?.file_sha256||'')||
       typeof(source.text??source.display_text)!=='string')fail('源码片段缺少准确来源或不可信资料标识。');
  }
  return {key:evidenceKey(scope,view,candidate.id),value};
}
export const currentCandidateEvidence=(bound,scope,view,candidateId)=>bound?.key===evidenceKey(scope,view,candidateId)?bound.value:null;

// 浏览器文件选择不上传；解析后只有显式预检按钮才POST纯JSON资料，不在页面加载时提交或分析源码。
export function checkEvaluationFile(file){
  if(!file||typeof file.name!=='string'||!file.name.toLowerCase().endsWith('.json')||
     !Number.isInteger(file.size)||file.size<=0||file.size>2*1024*1024)fail('请选择非空JSON资料文件，大小不得超过2MiB。');
  return file;
}
export function evaluationPreviewBody(dataset){
  if(!object(dataset))fail('评价资料必须是JSON对象，不接受命令、网址或数组作为资料。');
  return {dataset};
}
export function bindEvaluationPreview(value,scope,fileId){
  if(value?.schema!=='security-engine-evaluation-preview/1'||value.snapshot_id!==scope.snapshotId||
     value.production_eligible!==false||!SHA.test(value.manifest_sha256||'')||
     !Number.isInteger(value.file_count)||value.file_count<0||!Number.isInteger(value.case_count)||value.case_count<0||
     !identity(fileId))fail('资料预检回执身份或计数无效，未把预检当成正式效果通过。');
  return {key:JSON.stringify([integrationKey(scope),fileId]),value};
}
export const currentEvaluationPreview=(bound,scope,fileId)=>bound?.key===JSON.stringify([integrationKey(scope),fileId])?bound.value:null;
