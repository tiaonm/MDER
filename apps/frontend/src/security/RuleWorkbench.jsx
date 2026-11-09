// 经验转规则的草稿、评估、实验发布与回退界面；正式准入仍是独立服务端证据门。
import React,{useEffect,useRef,useState} from 'react';
import {request} from './api.js';
import {scopedRuleView,checkRuleView,snapshotRuns,canPublishExperiment,publishExperimentBody,channelChangeBody} from './rule-state.mjs';
import ExternalDatasetPanel from './ExternalDatasetPanel.jsx';
import StaticFeedbackPanel from './StaticFeedbackPanel.jsx';
import {recipePresentation,canAnalyzeFixedRecipe,fixedAnalysisBody,crossFileView,candidateEvidence,isJavaScriptFlow,routeCallbackView,routeCallbackBodyView} from './js-flow-state.mjs';
import {approvedDatasets,evaluationForDataset,productionEligible,productionPublishBody} from './external-state.mjs';

const BASE='/ai/rules';
const key=()=>crypto.randomUUID();
const code=value=><pre>{JSON.stringify(value,null,2)}</pre>;

// 证据卡只回显已保存坐标和关系精度，不凭一个目标名称拼接不存在的数据流。
function EvidencePoint({point}){
  return <li><strong>{point.roleLabel}</strong> · <code>{point.path||'原文件未提供'}</code> · {point.location} · 字节 {point.bytes}
    <div>源码SHA <code>{point.sha||'原摘要未提供'}</code></div>
  </li>;
}
function EvidenceChain({item}){
  const points=candidateEvidence(item);
  return <div className="rule-evidence-chain"><p>来源 → 传播 → 调用目的：按原件顺序展示；顺序本身不证明全部关系闭合。</p>
    {points.length?<ol>{points.map((point,index)=><EvidencePoint key={index} point={point}/>)}</ol>:<p>未提供精确传播证据，不能从调用名称补成完整链。</p>}
  </div>;
}
function CrossFileEvidence({run}){
  const view=crossFileView(run.cross_file_evidence),scope=run.analysis_scope,callbacks=routeCallbackView(scope),bodies=routeCallbackBodyView(scope);
  return <details className="rule-cross-file"><summary>跨文件适用范围、导入图和预算（不是完整语言证明）</summary>
    <p>静态关系 {view.total} 项；模块 {scope.module_count??'未提供'} 个；调用 {scope.call_count??'未提供'} 项。记录条数不是漏洞数。</p>
    {/* 登记与函数体进入是生产者不同计数；旧版本缺字段保持未知，不能拿登记数替代分析覆盖。 */}
    {isJavaScriptFlow(run.recipe_id)&&<p>{callbacks.label}：{callbacks.count??'未提供'} 项；函数体进入/跳过及其原因以原件为准，不能由此数推算已分析数量。</p>}
    {isJavaScriptFlow(run.recipe_id)&&<p>{bodies.label}：{bodies.count??'未提供'} 项；进入后的路径、跳过原因和证据仍以本次原件为准。</p>}
    <p>解析／范围依据：{scope.resolution_basis||scope.runtime_resolution||'本次原件未提供'}；实际Node或Python模块加载、运行入口及部署身份未由本页证明。</p>
    {view.cards.map(row=><article key={row.index} className="rule-cross-file-relation"><h5>{row.kind} · {row.statusLabel}</h5>
      <p>原文件 <code>{row.sourcePath||'原件未提供'}</code> → 目标文件 <code>{row.targetPath||'原件未提供'}</code>{row.symbol&&<> · 符号 <code>{row.symbol}</code></>}</p>
      {row.destination&&<p>调用目的 <code>{row.destination}</code></p>}{row.targetSha&&<p>目标源码SHA <code>{row.targetSha}</code></p>}
      {row.precision&&<p>精度／依据：{row.precision}</p>}{row.reason&&<p>未闭合原因：{row.reason}</p>}
      {!!row.points.length&&<ol>{row.points.map((point,index)=><EvidencePoint key={index} point={point}/>)}</ol>}
      {row.declaration&&<><p>唯一静态声明证据（不证明运行绑定）</p><ol><EvidencePoint point={row.declaration}/></ol></>}
    </article>)}
    {!!view.hidden&&<p>为保持页面可读，另外{view.hidden}条仍在下方完整原件；本页没有删除或改变覆盖分母。</p>}
    <details><summary>完整范围、预算及跨文件原件</summary>{code({analysis_scope:scope,cross_file_evidence:run.cross_file_evidence})}</details>
    <details><summary>解析器退出与E摘要边界回执（非目标运行证明）</summary>{code({parser_receipts:run.parser_receipts,parser_output_refs:run.parser_output_refs,e_summary_evidence:run.e_summary_evidence,e_summary_file_bindings:run.e_summary_file_bindings,context_evidence:run.context_evidence,parser_original_stdout_stored:run.parser_original_stdout_stored})}</details>
  </details>;
}

// 与现有AI页共用认证/CSRF入口；此组件不调用模型，也不在加载时触发规则运行。
export default function RuleWorkbench({snapshotId}){
  const [envelope,setEnvelope]=useState(null),[experience,setExperience]=useState(''),[draftId,setDraftId]=useState('');
  const [recipeId,setRecipeId]=useState(''),[fixedConfirmed,setFixedConfirmed]=useState(false);
  const [confirmed,setConfirmed]=useState(false),[changeConfirmed,setChangeConfirmed]=useState(false),[rollback,setRollback]=useState('');
  const [datasetVersion,setDatasetVersion]=useState(''),[productionConfirmed,setProductionConfirmed]=useState(false);
  const [busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
  const current=useRef(snapshotId),epoch=useRef(0);current.current=snapshotId;
  // 规则总览只按当前快照消费，历史发布及运行另保留原版本，不从其他项目继承成绩。
  const data=scopedRuleView(envelope,snapshotId);
  // 目录保留旧default字段；新方法只能显式选择，不能因增加配方自动替换旧方法。
  const defaultRecipeId=data?.recipe?`${data.recipe.id}/${data.recipe.version}`:'';
  const recipeOptions=data?.recipes|| (data?.recipe?[{id:defaultRecipeId,recipe:data.recipe,recipe_sha256:data.recipe_sha256,ready:true}]:[]);
  const selectedRecipe=recipeOptions.find(row=>row.id===(recipeId||defaultRecipeId))||null;
  const selectedRecipeSha=selectedRecipe?.ready?selectedRecipe.recipe_sha256:null;
  const methodPresentation=recipePresentation(selectedRecipe);
  // 无范围的历史经验只能用于旧默认，不能因同为Python就套用新增反序列化机制。
  const applicableExperiences=(data?.experiences||[]).filter(row=>selectedRecipe?.experience_versions?
    selectedRecipe.experience_versions.includes(row.id):(row.rule_recipe_ids||[defaultRecipeId]).includes(recipeId||defaultRecipeId));
  const draft=data?.drafts.find(x=>x.id===draftId)||null;
  // 评估明确属于选中草稿；切草稿／评估／通道前件会清确认，不能以旧勾选批准新版本。
  const evaluation=draft?evaluationForDataset(data?.evaluations||[],draft.id,datasetVersion):null;
  const datasets=approvedDatasets(data?.datasets).filter(row=>row.recipe_sha256===(draft?.recipe_sha256||selectedRecipeSha)),dataset=datasets.find(x=>x.id===datasetVersion)||null;
  const productionPointer=data?.channels?.production||null;
  const productionReady=productionEligible(draft,evaluation,dataset);
  const pointer=data?.channels?.experimental||null;
  const runs=snapshotRuns(data?.runs||[],snapshotId);
  const releases=(data?.releases||[]).filter(x=>x.channel==='experimental');

  async function reload(){
    // 同时核请求轮次与项目身份：较晚返回的旧读取不能顶替当前项目的状态。
    const at=++epoch.current,scope=snapshotId;
    try{
      const value=checkRuleView(await request(BASE));
      if(at!==epoch.current||current.current!==scope)return;
      setEnvelope({snapshot:scope,value});setError('');
      setExperience(prev=>value.experiences.some(x=>x.id===prev)?prev:'');
      setDraftId(prev=>value.drafts.some(x=>x.id===prev)?prev:'');
      setDatasetVersion(prev=>approvedDatasets(value.datasets).some(x=>x.id===prev)?prev:'');
    }catch(e){if(at===epoch.current&&current.current===scope)setError(e.message);}
  }
  useEffect(()=>{
    setExperience('');setRecipeId('');setDraftId('');setDatasetVersion('');setProductionConfirmed(false);setConfirmed(false);setChangeConfirmed(false);setRollback('');setBusy(false);setError('');setNotice('');
    reload();return()=>{epoch.current++;};
  },[snapshotId]);
  useEffect(()=>{setConfirmed(false);},[recipeId,draftId,evaluation?.id,pointer?.id]);
  // 首次固定方法确认也绑定项目与配方摘要，切换时不继承旧确认。
  useEffect(()=>{setFixedConfirmed(false);},[snapshotId,recipeId,selectedRecipeSha]);
  useEffect(()=>{setChangeConfirmed(false);},[pointer?.id,rollback]);
  // 正式发布不能复用实验勾选；任一草稿/资料/评估/正式前驱变化均重新确认。
  useEffect(()=>{setProductionConfirmed(false);},[recipeId,draftId,draft?.sha256,datasetVersion,evaluation?.id,productionPointer?.id]);

  // 切换方法清除旧草稿、资料和所有发布/回退确认；读取历史不继承旧勾选。
  function chooseRecipe(id){setFixedConfirmed(false);setRecipeId(id);setExperience('');setDraftId('');setDatasetVersion('');setConfirmed(false);setProductionConfirmed(false);setChangeConfirmed(false);setRollback('');setNotice('');}
  function chooseDraft(id){const row=data?.drafts.find(item=>item.id===id);setDraftId(id);setExperience('');setDatasetVersion('');setConfirmed(false);setProductionConfirmed(false);setChangeConfirmed(false);setRollback('');if(row?.recipe)setRecipeId(`${row.recipe.id}/${row.recipe.version}`);}

  // 所有写入由显式操作发起；页面切项目后不应用旧响应，连接失败只要求回读而不自动重复派发。
  async function mutate(path,body,message,after){
    const scope=snapshotId;setBusy(true);setError('');setNotice('');
    try{
      const value=await request(BASE+path,{body,key:key(),timeout:120000});
      if(current.current!==scope)return;
      if(after)after(value);
      setNotice(message);setConfirmed(false);setChangeConfirmed(false);setProductionConfirmed(false);await reload();return value;
    // 连接中断不代表服务端没有提交；只提示回读，不自动再派发一次写请求。
    }catch(e){if(current.current===scope)setError(e.message+' 刷新核对实际状态，不要直接重复提交。');}
    finally{if(current.current===scope)setBusy(false);}
  }
  function analyzeFixed(){return mutate('/source-analysis',fixedAnalysisBody(snapshotId,selectedRecipe,fixedConfirmed),'已保存固定JS方法的本次源码分析；不需要伪造经验、不发布规则、不调用AI。',()=>setFixedConfirmed(false));}
  function create(){return mutate('/drafts',{experience_version:experience,recipe_id:selectedRecipe.id,expected_recipe_sha256:selectedRecipeSha},'规则草稿已保存，未评估或发布。',value=>setDraftId(value.id));}
  function evaluate(){return mutate('/drafts/'+draft.id+'/evaluate',{expected_draft_sha256:draft.sha256},'已保存本次实际评估；作者资料不等于外部保留集。',()=>setDatasetVersion(''));}
  function evaluateExternal(){return mutate('/drafts/'+draft.id+'/evaluate',{expected_draft_sha256:draft.sha256,dataset_version:datasetVersion},'已保存所选准确资料版本的实际评估；不以登记或审核标签补真实效果。');}
  function trial(){return mutate('/drafts/'+draft.id+'/trial',{snapshot_id:snapshotId,expected_draft_sha256:draft.sha256},'当前项目只读规则试用已保存；不调用AI、不启动目标，命中仍为候选。');}
  function publish(){return mutate('/drafts/'+draft.id+'/publish',publishExperimentBody(draft,evaluation,pointer,confirmed),'实验发布记录已保存；未获得正式通道准入。');}
  function publishProduction(){return mutate('/drafts/'+draft.id+'/publish',productionPublishBody(draft,evaluation,dataset,productionPointer,productionConfirmed),'正式发布记录已保存；实际通道和版本以回读原件为准。');}
  // 通道变更携带准确前序id，避免另一窗口已发布时被当前旧界面静默覆盖。
  function change(releaseId){return mutate('/channels/experimental',channelChangeBody(releaseId,pointer,changeConfirmed),releaseId?'实验通道回退已保存，旧结果保留。':'实验通道已停用，旧发布与结果保留。');}
  function runRelease(release){return mutate('/releases/'+release.id+'/run',{snapshot_id:snapshotId,channel:'experimental',expected_channel_id:pointer.id},'已保存当前项目的显式实验规则运行；没有调用AI。');}

  return <section className="sec-card rule-workbench" aria-label="经验转规则与发布">
    <h2>经验转规则、评估与发布</h2>
    <p>经验只提供审查依据。规则从项目源码重新计算候选；草稿、评估、试用、发布和回退均须显式操作，打开页面不会执行。</p>
    <button type="button" className="secondary" onClick={reload} disabled={busy}>刷新规则与发布历史（不运行）</button>
    {error&&<p className="sec-error" role="alert">{error}</p>}{notice&&<p role="status">{notice}</p>}
    {!data?<p>读取规则工作区状态；未显示旧项目运行。</p>:<>
      <p>{data.notice}</p>
      {!data.schema_ready?<p className="sec-notice">规则存储尚未准备；读取不会创建表、评估或运行项目。</p>:<>
        <p><strong>当前项目：</strong><code>{snapshotId}</code>。当前选择为限定的{methodPresentation.language}源码条件审查，不代表任意语言或安全问题均已覆盖。</p>
        <label>当前规则配方<select aria-label="当前规则配方" value={recipeId||defaultRecipeId} onChange={e=>chooseRecipe(e.target.value)} disabled={busy}>
          {recipeOptions.map(row=><option key={row.id} value={row.id} disabled={!row.ready&&!recipePresentation(row).isJavaScript}>{row.id}{row.ready?'':' · 版本材料未就绪'}</option>)}
        </select></label>
        <details><summary>固定方法、适用范围与摘要</summary>{code({recipe:selectedRecipe?.recipe,recipe_sha256:selectedRecipeSha})}</details>
        {selectedRecipe?.id==='python-request-deserialization/0.3.0-rc1'&&<p className="sec-notice">这是保留的旧版本，存在Python次版本及位置专用签名模型限制；新分析请显式选择0.4.0-rc1。旧源码、预期和结果仍保留，不把旧成绩转给新方法。</p>}
        {methodPresentation.externalDatasets?<ExternalDatasetPanel key={`${snapshotId}:${recipeId||defaultRecipeId}`} data={data.datasets} recipeSha={selectedRecipeSha} busy={busy} onMutate={mutate} allowDependencies={methodPresentation.dependencyMaterials} allowRuntimeMaterial={methodPresentation.runtimeMaterials}/>:<p>本轮JS使用已登记快照与固定内部资料；外部独立评价入口尚未开放，不借Python资料入口接收JS或扩展运行声明。</p>}
        {methodPresentation.isJavaScript&&<article className="rule-fixed-source"><h3>按固定JS方法开始源码分析</h3>
          <p>首次分析不需要已有经验；只按当前明确配方处理本项目已登记快照，不运行目标，不发布规则。新结果再进入下方静态反馈审核。</p>
          {/* 允许查看未就绪JS方法的原因，但确认和执行仍由ready与后端资源门阻止。 */}
          {!selectedRecipe?.ready&&<p className="sec-notice" role="status">当前JS方法未就绪：{selectedRecipe?.availability?.reason||selectedRecipe?.reason||'固定解析器或版本制品尚未闭合'}。未执行源码分析；不可把此状态当作未发现问题。</p>}
          {selectedRecipe?.availability&&<details><summary>解析器制品与缺失条件原件</summary>{code(selectedRecipe.availability)}</details>}
          <label><input type="checkbox" aria-label="确认固定JS源码分析" checked={fixedConfirmed} onChange={e=>setFixedConfirmed(e.target.checked)} disabled={busy||!selectedRecipe?.ready}/>确认本项目、当前JS配方与准确摘要；只执行这一次静态分析</label>
          <button type="button" onClick={analyzeFixed} disabled={busy||!canAnalyzeFixedRecipe(snapshotId,selectedRecipe,fixedConfirmed)}>按固定JS方法分析（不调用AI）</button>
        </article>}
        <h3>1. 从已审核经验生成规则草稿</h3>
        <label>已审核经验<select aria-label="规则来源经验" value={experience} onChange={e=>setExperience(e.target.value)} disabled={busy}>
          <option value="">请选择已明确审核适用此配方的经验</option>{applicableExperiences.map(x=><option key={x.id} value={x.id}>{x.title} · {x.id}</option>)}
        </select></label>
        <button type="button" onClick={create} disabled={busy||!experience||!selectedRecipeSha||!applicableExperiences.some(row=>row.id===experience)}>生成版本化规则草稿</button>
        <label>规则草稿<select aria-label="规则草稿" value={draftId} onChange={e=>chooseDraft(e.target.value)} disabled={busy}>
          <option value="">请选择草稿查看与操作</option>{data.drafts.map(x=><option key={x.id} value={x.id}>{x.id} · {x.recipe?.id||'固定方法'} · {x.sha256}</option>)}
        </select></label>
        {draft&&<article className="rule-draft"><h3>2. 评估与当前项目试用</h3>
          <p>草稿 <code>{draft.id}</code> · SHA <code>{draft.sha256}</code></p>
          <p>内部固定资料按当前准确配方的版本实算，实际正例、正常例、缺口和分母见评价原件，不沿用另一配方的用例数量。它不是外部独立保留集；外部资料须另行登记、审核并实际评估，通过不自动发布。</p>
          <button type="button" onClick={evaluate} disabled={busy}>执行固定正负例评估</button>
          <label>外部评估资料版本<select aria-label="外部评估资料版本" value={datasetVersion} onChange={e=>setDatasetVersion(e.target.value)} disabled={busy}><option value="">内部固定资料（不是外部保留集）</option>{datasets.map(x=><option key={x.id} value={x.id}>{x.name} · {x.id}</option>)}</select></label>
          <button type="button" className="secondary" disabled={busy||!datasetVersion||!dataset} onClick={evaluateExternal}>执行所选外部资料评估</button>
          <button type="button" className="secondary" onClick={trial} disabled={busy||!snapshotId}>仅在当前项目试用草稿（不调用AI）</button>
          {evaluation&&<div className="rule-evaluation"><h4>最近评估：{evaluation.passed?'当前资料通过':'当前资料未通过'}</h4>
            <p>外部资料依据：{evaluation.independent_external===true?'依操作者声明核对的准确外部版本':'未具备'}；正式准入：{evaluation.promotion_eligible===true?'具备本次评估条件，仍须批准':'不具备；预期/分层/缺口不得靠标签补齐'}。</p>{code(evaluation)}</div>}
          <details><summary>草稿原件、经验版本与适用边界</summary>{code(draft)}</details>
          <h3>3. 显式实验发布（不是正式准入）</h3>
          <label><input type="checkbox" aria-label="确认实验发布" checked={confirmed} onChange={e=>setConfirmed(e.target.checked)} disabled={busy}/>确认仅向本工作区实验通道发布当前准确版本；不将作者评估当作外部独立验证</label>
          <button type="button" onClick={publish} disabled={busy||!canPublishExperiment(draft,evaluation,confirmed)}>确认发布到实验通道</button>
          {/* 正式准入由准确外部评估及当前版本条件共同约束；不自动继承实验确认。 */}
          <label><input type="checkbox" aria-label="确认准确版本正式发布" checked={productionConfirmed} onChange={e=>setProductionConfirmed(e.target.checked)} disabled={busy||!productionReady}/>确认正式发布当前草稿SHA、所选外部资料与本次评估；不扩大语言/范围，不清除原覆盖缺口</label>
          <button type="button" className="secondary" onClick={publishProduction} disabled={busy||!productionReady||!productionConfirmed} title="正式发布还需要准确外部资料、实际评估、适用范围及本次批准">{productionReady?'确认发布到正式通道':'正式发布尚未开放：等待外部独立评估'}</button>
          <p>正式通道当前版本：<code>{productionPointer?.release_id||'未启用'}</code>。资料过期/撤回或身份变化后，服务端会重新拒绝，不以页面按钮作为凭证。</p>
        </article>}
        <h3>实验通道、停用与回退</h3>
        <p>当前发布：<code>{pointer?.release_id||'未启用'}</code> · 通道版本 <code>{pointer?.id||'无'}</code></p>
        {pointer?.release_id&&releases.filter(x=>x.id===pointer.release_id).map(release=><button key={release.id} type="button" onClick={()=>runRelease(release)} disabled={busy||!snapshotId}>用当前实验发布检查当前项目（不调用AI）</button>)}
        <label>回退目标<select aria-label="实验回退发布" value={rollback} onChange={e=>setRollback(e.target.value)} disabled={busy}>
          <option value="">请选择保留的旧实验发布</option>{releases.filter(x=>x.id!==pointer?.release_id).map(x=><option key={x.id} value={x.id}>{x.id} · 草稿{x.draft_id}</option>)}
        </select></label>
        <label><input type="checkbox" aria-label="确认实验通道变更" checked={changeConfirmed} onChange={e=>setChangeConfirmed(e.target.checked)} disabled={busy}/>确认变更准确通道版本；保留旧发布、旧运行与失败原件</label>
        <button type="button" className="secondary" onClick={()=>change(null)} disabled={busy||!pointer?.release_id||!changeConfirmed}>停用实验通道</button>
        <button type="button" className="secondary" onClick={()=>change(rollback)} disabled={busy||!rollback||!changeConfirmed}>回退到所选旧发布</button>
        <StaticFeedbackPanel snapshotId={snapshotId} runs={runs} recipe={selectedRecipe} onChanged={reload}/>
        <h3>当前项目规则运行与证据</h3>
        {!runs.length&&<p>当前项目尚无本入口运行。未运行不等于未发现。</p>}
        {runs.slice().reverse().map(run=><article className="rule-run" key={run.id}><h4>{run.id} · {run.state||'已保存'}</h4>
          <p>{typeof run.summary==='string'?run.summary:'候选、缺口及来源见本次原件；不作为确认漏洞。'}</p>
          <p>候选 {(run.candidates||[]).length} 条 · 缺口 {(run.gaps||[]).length} 项；输入版本、方法和字节位置分别保留。</p>
          {/* 方法缺口与其他语言限制分开显示，不能将分母缩小后宣传完整安全覆盖。 */}
          {run.coverage_limitations&&<p>其他语义限制 {run.coverage_limitations.length} 项，仍保留原位；无本方法候选不等于这些关系已分析。依赖材料仅为声明，不证明已安装。</p>}
          {/* E边界复用和整套原生引擎验收分开，确定异常也不是安全漏洞或未测结论。 */}
          {run.engine_reuse&&<div className="rule-engine-reuse"><p>{isJavaScriptFlow(run.recipe_id)?'本次JS分析的E复用／解析依赖以原件为准；静态源码关系不代表目标应用运行或E21原生验收通过。':'本次实际复用E参数绑定与返回摘要；正文由M有界AST适配处理。原生解析器未运行，不代表完整E引擎或E21通过。'}</p><details><summary>E摘要依赖、实际版本与调用证据</summary>{code({engine_reuse:run.engine_reuse,e_summary_evidence:run.e_summary_evidence})}</details></div>}
          {/* 解释器版本仅来自本份获准声明；不能借宿主版本让未知目标变为已确认。 */}
          {run.analysis_scope&&<CrossFileEvidence run={run}/>}
          {/* 平台覆盖行是派生显示；E原始半开边界单独保留，不回写公共跨度。 */}
          {run.coordinate_representation&&<details><summary>原始E坐标与平台覆盖行投影依据</summary>{code({coordinate_representation:run.coordinate_representation,engine_original_output_sha256:run.engine_original_output_sha256,engine_original_output:run.engine_original_output})}</details>}
          {Array.isArray(run.binding_error_evidence)&&<details><summary>调用参数绑定异常（不是输入类型错误） · {run.binding_error_evidence.length}项</summary>{code(run.binding_error_evidence)}</details>}
          {Array.isArray(run.runtime_resolution)&&<details><summary>Python次版本声明与适用条件（不证明部署）</summary>{code({runtime_resolution:run.runtime_resolution,runtime_evidence:run.runtime_evidence})}</details>}
          {Array.isArray(run.type_evidence)&&<details><summary>类型与确定异常证明（不是漏洞告警） · {run.type_evidence.length}项</summary>{!run.type_evidence.length&&<p>本次没有确定异常证明；零项不代表全部输入类型均已确认，其他缺口仍按原件保留。</p>}{code(run.type_evidence)}</details>}
          {!!run.dependency_evidence?.length&&<details><summary>依赖版本来源与作用域</summary>{code(run.dependency_evidence)}</details>}
          {(run.candidates||[]).map((item,i)=><figure key={item.id||i}><figcaption><code>{item.path}:{item.start_line}—{item.end_line}</code> · {item.classification||'candidate_only'} · SHA {item.source_sha256}</figcaption>{item.destination&&<p>调用目的 <code>{item.destination}</code></p>}<EvidenceChain item={item}/><details><summary>候选证据原件</summary>{code(item.evidence||item)}</details></figure>)}
          <details><summary>本次运行原件、证据与全部覆盖缺口</summary>{code(run)}</details>
        </article>)}
        <details><summary>全部草稿、评估、发布与通道历史（只读）</summary>{code({drafts:data.drafts,evaluations:data.evaluations,releases:data.releases,channels:data.channels})}</details>
      </>}
    </>}
  </section>;
}
