// 规则页的只读证据投影与显式JS首次分析条件；它不执行源码，也不能替代服务端准入。
export const JS_FLOW_ID='javascript-request-flow/0.1.0-rc1';
export const JS_FLOW_V2_ID='javascript-request-flow/0.2.0-rc1';
export const JS_FLOW_V3_ID='javascript-request-flow/0.3.0-rc1';
// rc2修订必须由用户显式选择；旧结果及反馈来源不随新版登记自动升级。
export const JS_FLOW_V3_R2_ID='javascript-request-flow/0.3.0-rc2';
// 显式登记的版本共同显示JS能力；来源/目标的精确匹配仍由独立函数守住。
export const isJavaScriptFlow=id=>[JS_FLOW_ID,JS_FLOW_V2_ID,JS_FLOW_V3_ID,JS_FLOW_V3_R2_ID].includes(id);
const SHA=/^[a-f0-9]{64}$/;
const PY_DEPENDENCY_IDS=new Set(['python-request-deserialization/0.2.0-rc1',
  'python-request-deserialization/0.3.0-rc1','python-request-deserialization/0.4.0-rc1',
  'python-request-deserialization/0.5.0-rc1']);
const PY_RUNTIME_IDS=new Set(['python-request-deserialization/0.4.0-rc1','python-request-deserialization/0.5.0-rc1']);

// 目录缺失语言时不凭项目名补Python；JS不能借Python资料表单扩大外部输入范围。
export function recipePresentation(row){
  const language=row?.recipe?.language??row?.language;
  return {language:language==='python'?'Python':language==='javascript'?'JavaScript':'语言尚未明确',
    isJavaScript:isJavaScriptFlow(row?.id)&&language==='javascript',
    externalDatasets:language==='python',
    dependencyMaterials:language==='python'&&PY_DEPENDENCY_IDS.has(row?.id),
    runtimeMaterials:language==='python'&&PY_RUNTIME_IDS.has(row?.id)};
}

// 首次分析不要求伪造一条旧经验；仍须显式确认准确快照、方法、摘要及服务端ready状态。
export function canAnalyzeFixedRecipe(snapshotId,row,confirmed){
  return typeof snapshotId==='string'&&snapshotId.length>0&&recipePresentation(row).isJavaScript&&
    row.ready===true&&typeof row.recipe_sha256==='string'&&SHA.test(row.recipe_sha256)&&confirmed===true;
}
export function fixedAnalysisBody(snapshotId,row,confirmed){
  if(!canAnalyzeFixedRecipe(snapshotId,row,confirmed))throw new Error('固定JS方法分析需要当前快照、准确就绪版本和本次确认。');
  return {snapshot_id:snapshotId,recipe_id:row.id,expected_recipe_sha256:row.recipe_sha256,confirm_static_analysis:true};
}

// E旧字段只记录登记/遍历，不是函数体进入数。缺数值不补0，也不推断分析覆盖分母。
export function routeCallbackView(scope){
  const value=scope?.route_callback_count;
  return {label:'已登记/遍历回调（不代表函数体已分析）',
    count:Number.isInteger(value)&&value>=0?value:null};
}

// 新字段只说明真正进入过回调函数体；不代表整个函数体/项目完成分析，更不是覆盖率分母。
// 旧版本没有此原件字段时保持未知，不用登记数、候选数或跳过数倒推。
export function routeCallbackBodyView(scope){
  const value=scope?.route_callback_body_count;
  return {label:'实际进入函数体的回调（不代表完整分析覆盖率）',
    count:Number.isInteger(value)&&value>=0?value:null};
}

const ROLE_LABELS={request_input:'来源输入',static_import:'静态导入',static_declaration:'静态声明',
  function_call:'函数调用',argument_binding:'参数绑定',function_parameter:'函数参数',function_return:'函数返回',
  preserving_transform:'传播变换',propagation:'传播',deserialization_sink:'调用目的',sink:'调用目的',
  sql_sink:'SQL调用目的',command_sink:'命令文本调用目的',ssrf_sink:'出站地址调用目的',gap:'关系缺口'};
const text=value=>typeof value==='string'&&value.length?value:null;

// 坐标只展示生产者给出的原值；不能把缺失行号补成1，或从名称猜一个目标文件。
export function evidencePoint(value){
  const row=value&&typeof value==='object'?value:{};
  const start=Number.isInteger(row.start_line)&&row.start_line>0?row.start_line:null;
  const end=Number.isInteger(row.end_line)&&row.end_line>=start?row.end_line:null;
  const lo=Number.isInteger(row.start_byte)&&row.start_byte>=0?row.start_byte:null;
  const hi=Number.isInteger(row.end_byte)&&row.end_byte>=lo?row.end_byte:null;
  return {path:text(row.path),sha:typeof row.source_sha256==='string'&&SHA.test(row.source_sha256)?row.source_sha256:null,
    location:start===null?'精确行位置未提供':end===null?`第${start}行（结束行未提供）`:`第${start}—${end}行`,
    bytes:lo===null||hi===null?'精确字节范围未提供':`${lo}—${hi}`,
    role:text(row.role),roleLabel:ROLE_LABELS[row.role]||text(row.role)||'角色未提供',
    runtimeBindingProven:row.runtime_binding_proven===true};
}

// 保持原证据顺序，不重排成一条看似已闭合的数据流；空链仍明确显示缺证据。
export function candidateEvidence(item){
  return (Array.isArray(item?.evidence)?item.evidence:[]).map(evidencePoint);
}

// 大项目先显示100条并明确剩余数量；完整原件仍由工作台原有折叠区保留。
export function crossFileView(rows){
  const original=Array.isArray(rows)?rows:[];
  return {total:original.length,hidden:Math.max(0,original.length-100),cards:original.slice(0,100).map((row,index)=>{
    const points=(Array.isArray(row?.evidence)?row.evidence:[]).map(evidencePoint);
    const status=text(row?.status)||'unknown';
    return {index,kind:text(row?.kind)||'关系类型未提供',status,
      statusLabel:status==='unknown'?'关系未闭合':`静态关系：${status}（不证明运行绑定）`,
      sourcePath:text(row?.source_path),targetPath:text(row?.target_path),
      targetSha:typeof row?.target_sha256==='string'&&SHA.test(row.target_sha256)?row.target_sha256:null,
      symbol:text(row?.imported_symbol)||text(row?.binding),destination:text(row?.destination)||text(row?.target_api),
      precision:text(row?.source_precision)||text(row?.resolution_basis),reason:Array.isArray(row?.reason)?row.reason.filter(x=>typeof x==='string').join('；'):text(row?.reason),
      declaration:row?.declaration_evidence?evidencePoint(row.declaration_evidence):null,points};
  })};
}

// 经验目标语言不会改变来源事实。旧结果可以回读，但不能仅凭Python片段把JS按钮视为可提交。
export function feedbackRecipeMatch(run,target){
  return !!run&&!!target&&typeof run.recipe_id==='string'&&run.recipe_id===target.id;
}
