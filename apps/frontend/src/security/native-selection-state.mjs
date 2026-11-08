// 原生分析的版本、选择和待确认请求保持同一身份；任何缺项都不默认回落旧包。
const SHA=/^[0-9a-f]{64}$/;
const object=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
const identity=value=>typeof value==='string'&&value.length>0&&value.length<=160&&!/[\x00-\x20/?#]/.test(value);
const fail=message=>{throw new Error(message);};
export const I2_REVISION='e0007-i2';
export const I2_PACK='e-development-mechanisms/0.1.0-rc1';
export const I3_REVISION='e0008-i3';
export const I3_PACK='e-development-mechanisms/0.2.0-rc1';
export const I3_REPAIR_REVISION='e0010-i3';
export const I3_PROJECT_REVISION='e0011-i3';
export const I3_PATH_REVISION='e0012-i3';
export const I3_PIPELINE_REVISION='e0013-i3';
export const I3_PIPELINE_PACK='e-development-mechanisms/0.2.1-rc1';
export const I3_QUERY_REVISION='e0014-i3';
export const I3_QUERY_PACK='e-development-mechanisms/0.2.2-rc1';
export const I3_EVALUATION_REVISION='e0015-i3';
export const I3_EVALUATION_PACK='e-development-mechanisms/0.2.3-rc1';
// 显式新版本与旧pending隔离；后端未登记准确制品时仍不可执行。
export const I3_DATAFLOW_REVISION='e0016-i3';
export const I3_DATAFLOW_PACK='e-development-mechanisms/0.2.4-rc1';
// 算法修订有独立revision；同规则字节不意味着可以继承上一组成的效果成绩。
export const I3_PYTHON_REVISION='e0017-i3';
export const I3_PYTHON_PACK=I3_DATAFLOW_PACK;
// 同名成员身份修订另有请求键；只有后端准确登记E18实际制品后才能就绪。
export const I3_NAMESPACE_REVISION='e0018-i3';
export const I3_NAMESPACE_PACK=I3_DATAFLOW_PACK;
// 参数get与索引另版修订；后端尚未准确登记时只显示未就绪，不借旧版成绩。
export const I3_PARAMETER_REVISION='e0019-i3';
export const I3_PARAMETER_PACK=I3_DATAFLOW_PACK;
// E20身份与默认值合并修订独立选择；未登记实际组成时保持未就绪，不迁移旧pending。
export const I3_IDENTITY_REVISION='e0020-i3';
export const I3_IDENTITY_PACK=I3_DATAFLOW_PACK;
// 标准库普通值与继承元数据另版选择；后端准确制品未到齐时不能沿旧readiness运行。
export const I3_METADATA_REVISION='e0021-i3';
export const I3_METADATA_PACK=I3_DATAFLOW_PACK;
export const POSSIBLE_NATIVE_SINK_MODEL='e-i3.possible-sequelize-query';
// 只按准确模型身份加醒目标识，不把普通unknown.query或旧规则候选改叫可能风险。
export const possibleNativeRisk=row=>row?.engine==='native-sast'&&
  row?.sink_model?.id===POSSIBLE_NATIVE_SINK_MODEL;
// UI仅开放明确登记的候选；兼容性运行器内部revision不成为用户可恢复或可执行的选择。
const CANDIDATES=Object.freeze({
  [I2_REVISION]:Object.freeze({revision:I2_REVISION,shortLabel:'I2',pack:I2_PACK,
    adapter:'native-i2-adapter/0.1.0-rc1',label:'I2 三机制开发包（工程候选）'}),
  [I3_REVISION]:Object.freeze({revision:I3_REVISION,shortLabel:'I3',pack:I3_PACK,
    adapter:'native-i3-adapter/0.1.0-rc1',label:'I3 四机制开发包（工程候选）'}),
  // 修订版有独立选择/幂等身份；不替换旧请求，也不把内部兼容包开放成用户选项。
  [I3_REPAIR_REVISION]:Object.freeze({revision:I3_REPAIR_REVISION,shortLabel:'I3',pack:I3_PACK,
    adapter:'native-i3-adapter/0.1.0-rc1',label:'I3 形状缺口修订（工程候选）'}),
  [I3_PROJECT_REVISION]:Object.freeze({revision:I3_PROJECT_REVISION,shortLabel:'I3',pack:I3_PACK,
    adapter:'native-i3-adapter/0.1.0-rc1',label:'I3 项目入口修订（工程候选）'}),
  // 路径修订继续用独立请求身份；不迁移旧pending，也不放行内部兼容运行版本。
  [I3_PATH_REVISION]:Object.freeze({revision:I3_PATH_REVISION,shortLabel:'I3',pack:I3_PACK,
    adapter:'native-i3-adapter/0.1.0-rc1',label:'I3 路径传播修订（工程候选）'}),
  // 新包拥有独立选择身份；不把旧待确认请求或既有成绩迁移到修订版。
  [I3_PIPELINE_REVISION]:Object.freeze({revision:I3_PIPELINE_REVISION,shortLabel:'I3',pack:I3_PIPELINE_PACK,
    adapter:'native-i3-adapter/0.1.0-rc1',label:'I3 绑定与候选链路修订（工程候选）'}),
  // 新旧查询包不共用pending身份；目录未就绪时保留不可执行状态，不能借旧包补位。
  [I3_QUERY_REVISION]:Object.freeze({revision:I3_QUERY_REVISION,shortLabel:'I3',pack:I3_QUERY_PACK,
    adapter:'native-i3-adapter/0.1.0-rc1',label:'I3 查询与命令链路修订（工程候选）'}),
  // 可见选择不等于制品就绪；后端仍须准确增量SHA登记，绝不以占位摘要放行。
  [I3_EVALUATION_REVISION]:Object.freeze({revision:I3_EVALUATION_REVISION,shortLabel:'I3',pack:I3_EVALUATION_PACK,
    adapter:'native-i3-adapter/0.1.0-rc1',label:'I3 真实求值与可能风险修订（工程候选）'}),
  [I3_DATAFLOW_REVISION]:Object.freeze({revision:I3_DATAFLOW_REVISION,shortLabel:'I3',pack:I3_DATAFLOW_PACK,
    adapter:'native-i3-adapter/0.1.0-rc1',label:'I3 入口与跨文件数据流修订（工程候选）'}),
  [I3_PYTHON_REVISION]:Object.freeze({revision:I3_PYTHON_REVISION,shortLabel:'I3',pack:I3_PYTHON_PACK,
    adapter:'native-i3-adapter/0.1.0-rc1',label:'I3 Python实例与参数链路修订（工程候选）'}),
  [I3_NAMESPACE_REVISION]:Object.freeze({revision:I3_NAMESPACE_REVISION,shortLabel:'I3',pack:I3_NAMESPACE_PACK,
    adapter:'native-i3-adapter/0.1.0-rc1',label:'I3 Python集合身份修订（工程候选）'}),
  [I3_PARAMETER_REVISION]:Object.freeze({revision:I3_PARAMETER_REVISION,shortLabel:'I3',pack:I3_PARAMETER_PACK,
    adapter:'native-i3-adapter/0.1.0-rc1',label:'I3 参数返回与索引修订（工程候选）'}),
  [I3_IDENTITY_REVISION]:Object.freeze({revision:I3_IDENTITY_REVISION,shortLabel:'I3',pack:I3_IDENTITY_PACK,
    adapter:'native-i3-adapter/0.1.0-rc1',label:'I3 参数身份与默认分支修订（工程候选）'}),
  [I3_METADATA_REVISION]:Object.freeze({revision:I3_METADATA_REVISION,shortLabel:'I3',pack:I3_METADATA_PACK,
    adapter:'native-i3-adapter/0.1.0-rc1',label:'I3 库值与继承元数据修订（工程候选）'}),
});
export const nativeRevision=value=>value===undefined||value===null||value===''?'':
  typeof value==='string'&&Object.hasOwn(CANDIDATES,value)?value:fail('未登记的原生引擎版本，未回落默认版本。');
export function nativeCandidateChoices(rows,selectedRevision=''){
  const selected=nativeRevision(selectedRevision),seen=new Set(),values=[];
  for(const row of Array.isArray(rows)?rows:[]){
    if(!object(row)||typeof row.revision!=='string'||!Object.hasOwn(CANDIDATES,row.revision))continue;
    if(seen.has(row.revision))fail('候选版本目录重复，未猜测应采用哪一项。');
    seen.add(row.revision);
    // 名称来自本地有限目录，不把后端任意label或作者通过数当成效果准入标记。
    values.push({...row,...CANDIDATES[row.revision]});
  }
  if(selected&&!seen.has(selected))values.push({...CANDIDATES[selected],ready:false,
    notice:'原待确认版本未在本次目录中就绪；只保留原请求，不套用其他版本。'});
  return values;
}
const validRules=value=>Array.isArray(value)&&value.length>0&&value.length<=128&&
  value.every(item=>typeof item==='string'&&/^native\.[a-z][a-z0-9_.-]{0,99}$/.test(item))&&new Set(value).size===value.length;
const fields=(value,expected)=>object(value)&&Object.keys(value).sort().join(',')===[...expected].sort().join(',');
export const nativeScopeKey=(snapshotId,revision)=>JSON.stringify([snapshotId,nativeRevision(revision)]);

// null仅表示显式选择该候选包内全部规则；它绝不是空选择或任意包的默认规则许可。
export function nativeSelectionBody(revision,selectedRules){
  const selected=nativeRevision(revision);
  if(selectedRules!==null&&!validRules(selectedRules))fail('规则选择为空、重复或无效。');
  if(!selected){
    if(selectedRules===null)fail('默认规则就绪使用只读入口，不将null发送给旧选择协议。');
    return {schema:'security-native-select-request/v1',selected_rules:[...selectedRules]};
  }
  return {schema:'security-native-select-request/v2',engine_revision:selected,
    selected_rules:selectedRules===null?null:[...selectedRules]};
}

// 读取结果不能跨快照或跨版本沿用；即使未准入也保留原缺口，而不是制造ready=true。
export function bindNativeReadiness(value,snapshotId,revision){
  const selected=nativeRevision(revision),spec=value?.selection?.specification;
  if(!object(value)||value.snapshot_id!==snapshotId||typeof value.ready!=='boolean')fail('适用计划不属于当前快照。');
  if(spec){
    if(nativeRevision(spec.engine_revision)!==selected)fail('适用计划的引擎版本发生变化，未套用旧选择。');
    if(selected&&(spec.rule_pack!==CANDIDATES[selected].pack||spec.adapter_version!==CANDIDATES[selected].adapter)){
      fail('所选候选规则或适配器身份不符。');
    }
    for(const key of ['composition_sha256','rule_pack_sha256','model_pack_sha256']){
      if(!SHA.test(spec[key]||''))fail('适用计划缺少固定制品摘要。');
    }
    // 回执若同时携带制品目录身份，展示与执行必须是同一包；不让旧tool元数据混入新计划。
    if(value.ready&&!object(value.tool))fail('就绪声明缺少可读制品资料。');
    if(object(value.tool))for(const key of ['rule_pack','adapter_version','composition_sha256','rule_pack_sha256','model_pack_sha256']){
      if(Object.hasOwn(value.tool,key)&&value.tool[key]!==spec[key])fail('制品目录与本次计划身份不一致。');
    }
    if(!validRules(spec.selected_rules))fail('适用计划没有有效规则集合。');
    if(!SHA.test(value.expected_plan_sha256||'')||!SHA.test(value.expected_selection_sha256||''))fail('适用计划缺少选择摘要。');
  }else if(value.ready){fail('缺少选择的就绪声明不能启动分析。');}
  return {key:nativeScopeKey(snapshotId,selected),value};
}
export const currentNativeReadiness=(bound,snapshotId,revision)=>
  bound?.key===nativeScopeKey(snapshotId,revision)?bound.value:null;

export function nativeRunBody(ready,snapshotId,revision,confirmed){
  if(confirmed!==true)fail('请明确确认本次版本、源码与规则。');
  const selected=nativeRevision(revision);
  bindNativeReadiness(ready,snapshotId,selected);
  if(ready.ready!==true||!ready.selection)fail('当前版本尚未准入或材料未就绪。');
  const spec=ready.selection.specification;
  return {schema:selected?'security-native-run-request/v2':'security-native-run-request/v1',snapshot_id:snapshotId,
    expected_plan_sha256:ready.expected_plan_sha256,expected_selection_sha256:ready.expected_selection_sha256,
    expected_composition_sha256:spec.composition_sha256,selected_rules:[...spec.selected_rules],
    engines:['native-sast'],local_confirmed:true,...(selected?{engine_revision:selected}:{})};
}

// 旧v1随机幂等键继续保留；新增请求用完整版本/快照/选择身份生成稳定键，不因断连另建任务。
function validBody(body){
  const common=['schema','snapshot_id','expected_plan_sha256','expected_selection_sha256','expected_composition_sha256',
    'selected_rules','engines','local_confirmed'];
  const version=body?.schema==='security-native-run-request/v1'?'':
    body?.schema==='security-native-run-request/v2'&&typeof body.engine_revision==='string'&&
      Object.hasOwn(CANDIDATES,body.engine_revision)?body.engine_revision:null;
  return version!==null&&fields(body,version?[...common,'engine_revision']:common)&&identity(body.snapshot_id)&&
    (version===''||body.engine_revision===version)&&body.local_confirmed===true&&
    Array.isArray(body.engines)&&body.engines.length===1&&body.engines[0]==='native-sast'&&validRules(body.selected_rules)&&
    ['expected_plan_sha256','expected_selection_sha256','expected_composition_sha256'].every(k=>SHA.test(body[k]||''));
}
export function restoreNativePending(value,snapshotId){
  if(!fields(value,['key','body'])||!identity(value.key)||value.key.length>128||!validBody(value.body)||
    value.body.snapshot_id!==snapshotId)return null;
  return {key:value.key,body:structuredClone(value.body)};
}
export function pendingRevision(pending){
  return pending?.body?.schema==='security-native-run-request/v2'?nativeRevision(pending.body.engine_revision):'';
}
export function nativePendingMatches(pending,ready,snapshotId,revision){
  const saved=restoreNativePending(pending,snapshotId);
  if(!saved)return false;
  try{
    const current=nativeRunBody(ready,snapshotId,revision,true),body=saved.body;
    return Object.keys(current).every(k=>k==='selected_rules'?
      JSON.stringify([...current[k]].sort())===JSON.stringify([...body[k]].sort()):
      JSON.stringify(current[k])===JSON.stringify(body[k]))&&Object.keys(current).length===Object.keys(body).length;
  }catch{return false;}
}
export async function nativeRunKey(body,attemptId){
  if(!validBody(body))fail('请求身份不完整，未创建替代幂等键。');
  if(typeof attemptId!=='string'||!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(attemptId)){
    fail('显式运行批次身份缺失，未把后续复测合并到旧任务。');
  }
  if(!globalThis.crypto?.subtle)fail('当前浏览器无法生成稳定请求身份，未启动分析。');
  const input=JSON.stringify([attemptId,body.schema,body.snapshot_id,body.engine_revision||'',body.expected_plan_sha256,
    body.expected_selection_sha256,body.expected_composition_sha256,[...body.selected_rules].sort(),body.engines,body.local_confirmed]);
  const raw=await globalThis.crypto.subtle.digest('SHA-256',new TextEncoder().encode(input));
  return 'native:'+Array.from(new Uint8Array(raw),byte=>byte.toString(16).padStart(2,'0')).join('');
}

// generation同时隔离选规则、换版本和卸载后的返回；旧请求的finally也不能释放新请求的busy状态。
export function nativeResponseCurrent(ticket,scope,generation){
  return Boolean(ticket&&ticket.scope===scope&&ticket.generation===generation);
}
