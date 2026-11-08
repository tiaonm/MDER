// M侧只构造受限草稿意图及验证原件身份，不提供Permit/机制映射，也不把分类当作新检测器通过。
const SHA=/^[0-9a-f]{64}$/;
const DRAFT_ID=/^ekd-[0-9a-f]{64}$/;
const identity=value=>typeof value==='string'&&value.length>0&&value.length<=160&&!/[\x00-\x20/?#]/.test(value);
const object=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
const fail=message=>{throw new Error(message);};
const SCHEMA='security-engine-kernel-draft-request/1';
export const kernelMechanisms=Object.freeze({
  'request-code-write':'请求内容写入源码',
  'sql-query-structure':'SQL查询结构',
  'outbound-destination':'外部请求目标',
  'shell-command-text':'解释器命令文本',
});
export const kernelDecisions=Object.freeze({
  existing_recipe:'可表达为已有配方草稿',
  new_model:'需要新增函数模型草稿',
  manual_implementation:'需人工实现或映射审核',
});

// items由服务端核当前审核与来源；前端只取同快照交接，不靠旧缓存或自填approved标记补放行。
export function kernelExperiences(view,snapshotId){
  if(!object(view)||view.snapshot_id!==snapshotId||view.available!==true||!SHA.test(view.view_sha256||'')||
     !identity(view.task_id)||!Array.isArray(view.experience?.items))return [];
  return view.experience.items.filter(row=>object(row)&&identity(row.id));
}
export function kernelLanguages(view,experienceVersion){
  const row=kernelExperiences(view,view?.snapshot_id).find(item=>item.id===experienceVersion);
  const source=row?.scope?.languages,target=view?.experience?.languages;
  if(!Array.isArray(source)||!Array.isArray(target))return [];
  return ['python','javascript'].filter(language=>source.includes(language)&&target.includes(language));
}

export const kernelScopeKey=scope=>JSON.stringify([scope.snapshotId,scope.viewSha,scope.taskId,
  scope.experienceVersion,scope.mechanism,scope.language]);
export function kernelDraftBody(view,snapshotId,experienceVersion,intent,confirmed){
  if(confirmed!==true||view?.snapshot_id!==snapshotId||view.available!==true||view.dispatch_allowed!==false||
     !SHA.test(view.view_sha256||'')||!identity(view.task_id)){
    fail('请先核对当前可用来源，并明确确认仅生成草稿、不运行或发布。');
  }
  if(!kernelExperiences(view,snapshotId).some(row=>row.id===experienceVersion))fail('经验版本不在当前获准交接中。');
  if(!object(intent)||Object.keys(intent).sort().join(',')!=='exception_codes,language,mechanism,targets'||
     !Object.hasOwn(kernelMechanisms,intent.mechanism)||!kernelLanguages(view,experienceVersion).includes(intent.language)||
     !Array.isArray(intent.exception_codes)||intent.exception_codes.length!==0||!Array.isArray(intent.targets)||intent.targets.length!==0){
    fail('草稿意图超出当前机制、语言或只读范围；前端不能自报许可、映射或目标。');
  }
  return {schema:SCHEMA,task_id:view.task_id,experience_version:experienceVersion,
    expected_view_sha256:view.view_sha256,intent:{mechanism:intent.mechanism,language:intent.language,exception_codes:[],targets:[]}};
}

// 对固定字段顺序重新构造哈希输入，不受JS对象插入顺序影响；断连或重挂载后同一意图仍复用同一幂等键。
export async function kernelDraftRequestKey(body){
  if(body?.schema!==SCHEMA||!identity(body.task_id)||!identity(body.experience_version)||!SHA.test(body.expected_view_sha256||'')||
     !object(body.intent)||Object.keys(body).sort().join(',')!=='expected_view_sha256,experience_version,intent,schema,task_id'||
     Object.keys(body.intent).sort().join(',')!=='exception_codes,language,mechanism,targets'||
     !Object.hasOwn(kernelMechanisms,body.intent.mechanism)||!['python','javascript'].includes(body.intent.language)||
     !Array.isArray(body.intent.exception_codes)||body.intent.exception_codes.length!==0||
     !Array.isArray(body.intent.targets)||body.intent.targets.length!==0)fail('草稿请求没有完整固定身份，未创建随机幂等键。');
  if(!globalThis.crypto?.subtle)fail('当前浏览器无法生成可靠请求摘要，未提交草稿。');
  const canonical=JSON.stringify([body.expected_view_sha256,body.task_id,body.experience_version,
    {mechanism:body.intent.mechanism,language:body.intent.language,exception_codes:[],targets:[]}]);
  const bytes=await globalThis.crypto.subtle.digest('SHA-256',new TextEncoder().encode(canonical));
  return 'engine-kernel:'+Array.from(new Uint8Array(bytes),n=>n.toString(16).padStart(2,'0')).join('');
}

export function bindKernelDraft(value,scope){
  const draft=value?.result?.draft;
  if(value?.schema!=='security-engine-kernel-draft/1'||value.snapshot_id!==scope.snapshotId||
     value.task_id!==scope.taskId||value.view_sha256!==scope.viewSha||value.experience_version!==scope.experienceVersion||
     !DRAFT_ID.test(value.id||'')||!SHA.test(value.sha256||'')||value.executable!==false||value.production_admission!==false||
     value.model_calls!==0||!object(draft)||!Object.hasOwn(kernelDecisions,draft.decision)||
     typeof draft.reason!=='string'||!draft.reason||draft.executable!==false||draft.production_admission!==false){
    fail('引擎草稿回执与当前来源、经验或非执行边界不一致，未接收为新能力。');
  }
  const expected=`/api/security/v1/projects/${encodeURIComponent(scope.snapshotId)}/engine-integration/kernel-drafts/${value.id}`;
  if(value.download_url!==expected)fail('草稿原件链接不属于当前来源与准确记录。');
  return {key:kernelScopeKey(scope),value};
}
export const currentKernelDraft=(bound,scope)=>bound?.key===kernelScopeKey(scope)?bound.value:null;
export function kernelReason(reason){
  return reason==='source_mechanism_mapping_not_approved'?
    '当前源码经验尚无获准的机制映射，需要映射审核或人工实现；这不是测试失败，也不表示已经学会。':reason;
}
