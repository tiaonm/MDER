// AI审查界面把预览、明确外发、任务候选及经验审核分开；展示结果不替代正式规则或安全确认。
import React,{useEffect,useRef,useState} from 'react';
import {request} from './api.js';
import {scopeKey,scoped,checkPreview,checkJob,ACTIVE,reviewOriginLabel} from './ai-state.mjs';
import './ai.css';
import RuleWorkbench from './RuleWorkbench.jsx';

const modes={independent_review:'独立审查未报告区域',gap_followup:'跟进已定位缺口',candidate_review:'复核规则候选'};
const states={queued:'排队',dispatching:'派发中',running:'审查中',completed:'已完成（仍为候选）',failed:'失败',provider_blocked:'供应商未放行（未重试或切换）',cancelled:'已取消',timed_out:'超时',interrupted:'平台重启中断，未重跑',execution_unknown:'退出责任待核'};
const labels={pending:'待确认',approved:'已审核提示',rejected:'已否决',withdrawn:'已撤回',expired:'已过期',source_inactive:'派生来源已失效'};
const route=(snapshot)=>'/projects/'+encodeURIComponent(snapshot)+'/ai';
const key=()=>crypto.randomUUID();
// transport_sha256 is over the server's canonical context bytes, not JS key order.

// 设置读取不推理；密钥仅在本机表单提交，保存时清空本页secret状态，不把未知费用显示为0。
function ProviderSettings({status,onReload,onError}){
  const [provider,setProvider]=useState('codex_pro'),[model,setModel]=useState(''),[secret,setSecret]=useState(''),[enabled,setEnabled]=useState(true),[busy,setBusy]=useState(false);
  const row=status?.providers?.find(x=>x.provider===provider);
  useEffect(()=>{setModel(row?.model|| (provider==='deepseek_api'?'deepseek-flash':''));setEnabled(row?.enabled??true);setSecret('');},[provider,row?.revision]);
  async function probe(){setBusy(true);try{await request('/ai/codex/probe',{body:{},key:key(),timeout:70000});await onReload();}catch(e){onError(e.message);}finally{setBusy(false);}}
  async function save(e){e.preventDefault();setBusy(true);const api_key=secret||null;setSecret('');try{await request('/ai/settings',{body:{provider,model,enabled,api_key,expected_revision:row?.revision??null},key:key()});await onReload();}catch(e){onError(e.message);}finally{setBusy(false);}}
  return <details className="ai-settings"><summary>模型通道与本机配置</summary><p>{status?.notice}</p>
    <p>当前只有两个通道；其他服务只预留接口。读取设置不会调用模型。</p>
    <button type="button" className="secondary" onClick={probe} disabled={busy||!status?.schema_ready}>核对Codex本机登录与模型（不推理）</button>
    <form onSubmit={save}><label>通道<select aria-label="AI配置通道" value={provider} onChange={e=>setProvider(e.target.value)}><option value="codex_pro">Codex Pro · 共享订阅额度</option><option value="deepseek_api">DeepSeek · 独立API</option></select></label>
      <label>准确模型ID<input aria-label="AI准确模型" value={model} onChange={e=>setModel(e.target.value)} list="ai-models" required maxLength={120}/></label>
      <datalist id="ai-models">{row?.known_models?.map(x=><option key={x.model} value={x.model}/>)}</datalist>
      {provider==='deepseek_api'&&<label>本机API密钥<input aria-label="DeepSeek本机密钥" type="password" value={secret} onChange={e=>setSecret(e.target.value)} autoComplete="new-password" placeholder={row?.configured?'已配置；留空保持原密钥':'仅本机填写，不发聊天'}/></label>}
      <label><input type="checkbox" checked={enabled} onChange={e=>setEnabled(e.target.checked)}/>启用该通道（不会自动运行）</label>
      <button disabled={busy||!status?.schema_ready} type="submit">保存本机配置</button>
    </form><p>DeepSeek官方获取位置：<a href="https://platform.deepseek.com/api_keys" target="_blank" rel="noreferrer">API密钥控制台</a>。不会自动消费、自动切换或双跑；订阅额度/未知费用不显示为0。</p>
  </details>;
}

// 经验审核以expected_previous_id绑定当前版本，只追加意见；旧版本和不同审核来源继续可见。
function Experiences({items,history,ruleRecipes,onChange,onError}){
  const [note,setNote]=useState('已核对本条来源、适用条件与未知项，仅作为复核提示，不作为确认漏洞或正式规则。'),[busy,setBusy]=useState(false);
  const [origin,setOrigin]=useState('operator');
  async function review(row,status,refinement=null){setBusy(true);try{await request('/ai/experiences/'+row.experience_id+'/review',{body:{expected_previous_id:row.id,status,note,days:180,origin,refinement},key:key()});await onChange();}catch(e){onError(e.message);}finally{setBusy(false);}}
  // 新版本只起待复核分支；复用已核AI原件，不派发模型，也不继承旧范围批准。
  async function derive(row,target){setBusy(true);try{await request('/ai/experiences/'+row.experience_id+'/derive-recipe-scope',{body:{expected_previous_id:row.id,recipe_id:target.id,expected_recipe_sha256:target.recipe_sha256,confirm_derivation:true},key:key()});await onChange();}catch(e){onError(e.message);}finally{setBusy(false);}}
  return <details><summary>经验库 · {items.length} 条最新版本</summary><p>平台已提出内容和依据，你只确认取舍；待确认项不进入新任务。撤回后旧结果、旧引用不改写。委托源码复核单列来源，不冒充独立人工结论。</p>
    <label>本次复核说明<textarea aria-label="经验复核说明" value={note} onChange={e=>setNote(e.target.value)}/></label>
    <label>本次经验审核来源<select aria-label="本次经验审核来源" value={origin} onChange={e=>setOrigin(e.target.value)} disabled={busy}><option value="operator">操作员本人复核</option><option value="delegated_source_review">明确委托的源码复核（非独立人工结论）</option></select></label>
    {items.map(row=><ExperienceEntry key={row.id} row={row} ruleRecipes={ruleRecipes} busy={busy} review={review} derive={derive}/>)}
    <details className="ai-experience-history"><summary>经验历史版本（只读） · {history.length} 条</summary>{history.map(row=><article key={row.id}><h4>{row.title} · 第{row.revision}版 · {labels[row.status]||row.status}</h4><p>{reviewOriginLabel(row.review_origin)} · {row.review_actor||'旧版未记录提交身份'}</p><pre>{JSON.stringify(row,null,2)}</pre></article>)}</details>
  </details>;
}

// 待确认经验可修条件／例外后审核为提示，获准经验撤回只停止后续复用，不改旧引用。
function ExperienceEntry({row,ruleRecipes,busy,review,derive}){
  const [kind,setKind]=useState(row.kind),[conditions,setConditions]=useState(row.conditions.join('\n')),[exceptions,setExceptions]=useState(row.exceptions.join('\n'));
  // 历史无范围只对应旧默认；新增配方须由本次审核选择，不听模型标题自动归类。
  const legacyRecipe='python-request-code-write/0.1.0-rc1';
  const [recipeIds,setRecipeIds]=useState(row.rule_recipe_ids||(row.requested_recipe_id?[row.requested_recipe_id]:[legacyRecipe]));
  // 派生分支只可审核其明确请求的准确版本，不能借分支控件扩大成整个家族。
  const choices=(ruleRecipes||[]).filter(option=>!row.requested_recipe_id||option.id===row.requested_recipe_id);
  const [versionTarget,setVersionTarget]=useState(''),[deriveConfirmed,setDeriveConfirmed]=useState(false);
  const versionTargets=row.version_derivation_targets||[],target=versionTargets.find(option=>option.id===versionTarget);
  // 提交后清掉本次分支选择/确认；即使连接中断，也先回读而不复用旧勾选。
  async function deriveVersion(){await derive(row,target);setDeriveConfirmed(false);setVersionTarget('');}
  const validRecipes=recipeIds.length>0&&recipeIds.every(id=>choices.some(option=>option.id===id&&option.ready));
  const lines=value=>value.split('\n').map(x=>x.trim()).filter(Boolean);
  return <article className="ai-experience"><h4>{row.title} · {labels[row.effective_status||row.status]}</h4><p>{row.explanation}</p><p>条件：{row.conditions.join('；')||'未列明确条件，须复核'}</p><p>例外/未知：{row.exceptions.join('；')||'未列出，不代表没有'}</p><small>{row.kind} · 第{row.revision}版 · 模型{row.model} · 来源{row.source_job}<br/>适用：{JSON.stringify(row.scope)}<br/>到期：{row.expires_at||'未审核'}</small>
    {row.status==='pending'&&<><details><summary>必要时更正类型、条件和例外（已由平台预填）</summary><label>经验类型<select aria-label="经验类型" value={kind} onChange={e=>setKind(e.target.value)}><option value="risk_pattern">条件性风险线索</option><option value="false_positive">误报/正常例外提示</option><option value="model_gap">模型或信息缺口</option>{row.comparison_id&&<option value="repair_pair">修复比较线索</option>}</select></label><label>适用条件<textarea aria-label="经验适用条件" value={conditions} onChange={e=>setConditions(e.target.value)}/></label><label>正常例外与未知<textarea aria-label="经验例外与未知" value={exceptions} onChange={e=>setExceptions(e.target.value)}/></label></details>
      <fieldset disabled={busy}><legend>经验允许使用的规则配方（本次明确审核）</legend>{choices.map(option=><label key={option.id}><input type="checkbox" aria-label={`经验允许配方 ${option.id}`} checked={recipeIds.includes(option.id)} disabled={!option.ready} onChange={e=>setRecipeIds(prior=>e.target.checked?[...prior,option.id]:prior.filter(id=>id!==option.id))}/>{option.id}{option.ready?'':' · 材料未就绪'}</label>)}</fieldset>
      {!validRecipes&&<p className="sec-notice">至少明确选择一项已登记且可用的规则配方；不能由Python语言或模型意见推断适用机制。</p>}
      <button disabled={busy||!validRecipes} type="button" onClick={()=>review(row,'approved',{kind,conditions:lines(conditions),exceptions:lines(exceptions),recipe_ids:recipeIds})}>我已复核，审核为提示</button><button disabled={busy} className="secondary" type="button" onClick={()=>review(row,'rejected')}>否决</button></>}
    {row.status==='approved'&&<button disabled={busy} className="secondary" type="button" onClick={()=>review(row,'withdrawn')}>撤回，停止后续复用</button>}
    {row.status==='approved'&&versionTargets.length>0&&<fieldset disabled={busy}><legend>同机制新版本复核（不改旧批准）</legend>
      <label>新版本复核目标<select aria-label={`新版本复核目标 ${row.experience_id}`} value={versionTarget} onChange={e=>{setVersionTarget(e.target.value);setDeriveConfirmed(false);}}><option value="">显式选择同机制更新版</option>{versionTargets.map(option=><option key={option.id} value={option.id}>{option.id} · {option.recipe_sha256}</option>)}</select></label>
      <label><input type="checkbox" aria-label={`确认新版本复核分支 ${row.experience_id}`} checked={deriveConfirmed} onChange={e=>setDeriveConfirmed(e.target.checked)}/>仅生成待复核的新分支；不调用模型、不自动审核、不扩大旧经验范围</label>
      <button type="button" className="secondary" disabled={!target||!deriveConfirmed||busy} onClick={deriveVersion}>创建新版本待复核分支</button>
    </fieldset>}
    {row.derived_from_experience_version&&<p>新版本分支来源 <code>{row.derived_from_experience_version}</code> · 目标准确版本 <code>{row.requested_recipe_id}</code>。来源/目标摘要随记录保留，旧批准未被改写。</p>}
    {row.review_note&&<p>复核说明（随经验复用）：{row.review_note}</p>}
    <p className="ai-review-origin">审核来源：{reviewOriginLabel(row.review_origin)} · 提交身份：{row.review_actor||'未记录（旧版）'}</p><p>获准规则配方：{row.requested_recipe_id&&!row.rule_recipe_ids?'尚未获准，须单独复核本分支请求版本':(row.rule_recipe_ids||[legacyRecipe]).join('；')}（旧记录缺字段不代表允许新机制）</p>
    <details><summary>源码引用与版本</summary><pre>{JSON.stringify({references:row.references,basis:row.basis,comparison_id:row.comparison_id},null,2)}</pre></details>
  </article>;
}

// 快照、分析任务和审查模式共同组成scope，预览与任务详情只显示对应scope的数据。
export default function AIWorkbench({snapshotId}){
  const [status,setStatus]=useState(null),[overview,setOverview]=useState(null),[contexts,setContexts]=useState([]),[jobs,setJobs]=useState([]),[experiences,setExperiences]=useState([]),[experienceHistory,setExperienceHistory]=useState([]),[ruleRecipes,setRuleRecipes]=useState([]);
  const [mode,setMode]=useState('independent_review'),[provider,setProvider]=useState('codex_pro'),[selected,setSelected]=useState([]),[preview,setPreview]=useState(null),[confirmed,setConfirmed]=useState(false);
  const [chosenJob,setChosenJob]=useState(''),[detail,setDetail]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
  const [compareOld,setCompareOld]=useState(''),[compareOptions,setCompareOptions]=useState([]),[comparison,setComparison]=useState(null),[repairNote,setRepairNote]=useState('基于两次原件对比；未重报不单独认定已修复。');
  const epoch=useRef(0),current=useRef(''),detailScope=useRef('');const task=overview?.task_id||'',scope=scopeKey(snapshotId,task,mode);current.current=scope;detailScope.current=JSON.stringify([snapshotId,chosenJob]);
  // 异步返回必须经过当前scope门；模式／分析任务变化会清选择和外发确认，不继承旧预览授权。
  const visiblePreview=scoped(preview,scope),visibleDetail=scoped(detail,JSON.stringify([snapshotId,chosenJob]));
  // 递增epoch忽略过期总览响应；任务、经验及比较选项只读刷新，不自动触发模型。
  async function reload(){const at=++epoch.current;setError('');try{
    const [s,o,j,x,comparisons]=await Promise.all([request('/ai/status'),request('/projects/'+snapshotId+'/analysis'),request(route(snapshotId)),request('/ai/experiences'),request(route(snapshotId)+'/comparison-options')]);
    if(at!==epoch.current)return;setStatus(s);setOverview(o);setJobs(j.items);setExperiences(x.items);setExperienceHistory(x.history||[]);setRuleRecipes(x.rule_recipes||[]);setCompareOptions(comparisons.items);
    if(o.available){const rows=await request(route(snapshotId)+'/regions/'+o.task_id);if(at===epoch.current&&rows.analysis_task_id===o.task_id)setContexts(rows.items);}else setContexts([]);
  }catch(e){if(at===epoch.current)setError(e.message);}}
  useEffect(()=>{reload();return()=>{epoch.current++;};},[snapshotId]);
  useEffect(()=>{setSelected([]);setPreview(null);setConfirmed(false);},[mode,task]);
  async function loadJob(id){const expected=JSON.stringify([snapshotId,id]);try{const value=checkJob(await request('/ai/jobs/'+id),snapshotId,id);if(detailScope.current===expected)setDetail({key:expected,value});}catch(e){if(detailScope.current===expected)setError(e.message);}}
  useEffect(()=>{setDetail(null);if(chosenJob)loadJob(chosenJob);},[chosenJob,snapshotId]);
  useEffect(()=>{if(!visibleDetail||!ACTIVE.has(visibleDetail.state.state))return;const timer=setTimeout(()=>{loadJob(chosenJob);request(route(snapshotId)).then(x=>setJobs(x.items)).catch(e=>setError(e.message));},3000);return()=>clearTimeout(timer);},[visibleDetail,chosenJob,snapshotId]);
  async function prepare(){const expected=scope;setBusy(true);setError('');setConfirmed(false);try{const value=checkPreview(await request(route(snapshotId)+'/preview',{body:{analysis_task_id:task,mode,context_ids:selected},key:key()}),snapshotId,task,mode);if(current.current===expected)setPreview({key:expected,value});}catch(e){if(current.current===expected)setError(e.message);}finally{setBusy(false);}}
  async function start(){if(!visiblePreview||!confirmed)return;setBusy(true);setError('');try{const value=await request(route(snapshotId),{body:{analysis_task_id:task,mode,context_ids:selected,provider,context_sha256:visiblePreview.transport_sha256,confirm_external:true,expected_settings_revision:status.providers.find(x=>x.provider===provider)?.revision},key:key()});setChosenJob(value.id);setPreview(null);setConfirmed(false);setNotice('任务已提交；未调用另一通道。');await reload();}catch(e){setError(e.message);}finally{setBusy(false);}}
  async function cancel(){try{await request('/ai/jobs/'+chosenJob+'/cancel',{body:{},key:key()});setNotice('取消已请求；只有退出回执才算本地停止。远端用量未证实为零。');await loadJob(chosenJob);}catch(e){setError(e.message);}}
  async function propose(row){try{await request('/ai/jobs/'+chosenJob+'/propose',{body:{finding_id:row.id},key:key()});setNotice('平台已生成经验提案，未自动审核或发布规则。');await reload();}catch(e){setError(e.message);}}
  async function compare(){const expected=JSON.stringify([snapshotId,chosenJob]);try{const [old_job_id,repair_id]=JSON.parse(compareOld);const value=await request('/ai/comparisons',{body:{old_job_id,new_job_id:chosenJob,repair_id,repair_note:repairNote},key:key()});if(detailScope.current===expected)setComparison({key:expected,value});}catch(e){if(detailScope.current===expected)setError(e.message);}}
  async function proposeComparison(){const value=scoped(comparison,JSON.stringify([snapshotId,chosenJob]));if(!value)return;try{await request('/ai/comparisons/'+value.id+'/propose',{body:{},key:key()});setNotice('平台已从新旧比较生成待审核经验，未认定修复或发布规则。');await reload();}catch(e){setError(e.message);}}
  return <section className="sec-card ai-workbench" aria-label="AI审查与经验"><h2>AI审查与来源问题</h2><p>在规则结果之外，审查适用区域、跟进缺口或复核候选；不启动目标应用，不替模型确认漏洞。</p>
    <button type="button" className="secondary" onClick={reload} disabled={busy}>刷新AI配置与历史（不运行）</button>
    {error&&<p role="alert" className="sec-error">{error}</p>}{notice&&<p role="status">{notice}</p>}
    {status&&!status.schema_ready&&<p className="sec-notice">AI存储未准备；原规则与历史可照常使用，读取不会自动迁移。</p>}
    <ProviderSettings status={status} onReload={reload} onError={setError}/>
    <div className="ai-controls"><label>审查类型<select aria-label="AI审查类型" value={mode} onChange={e=>setMode(e.target.value)}>{Object.entries(modes).map(([id,label])=><option key={id} value={id}>{label}</option>)}</select></label>
      <label>本次模型通道<select aria-label="本次AI通道" value={provider} onChange={e=>{setProvider(e.target.value);setConfirmed(false);}}><option value="codex_pro">Codex Pro</option><option value="deepseek_api">DeepSeek API</option></select></label></div>
    {overview?.available?<><small>取材基于已核项目分析 {task}，源码/规则/模型摘要独立保留。</small><fieldset><legend>选择1—4个同类区域，先预览再外发</legend>{contexts.filter(x=>x.kind===mode).map(row=><label className="ai-context" key={row.id}><input type="checkbox" checked={selected.includes(row.id)} disabled={busy||(!selected.includes(row.id)&&selected.length>=4)} onChange={e=>{setSelected(e.target.checked?[...selected,row.id]:selected.filter(x=>x!==row.id));setPreview(null);setConfirmed(false);}}/><span><strong>{row.focus_name}</strong> {row.reason}<code>{row.locations?.map(s=>s.path+':'+s.start_line+'—'+s.end_line).join('；')}</code></span></label>)}</fieldset>
      <button type="button" disabled={busy||!selected.length||!status?.schema_ready} onClick={prepare}>生成本次获准材料预览</button></>:<p className="sec-notice">此来源尚无已核项目地图/上下文；AI入口不会自动替你运行源码检查。</p>}
    {visiblePreview&&<article className="ai-preview"><h3>外发前材料与用量方案</h3><p>{visiblePreview.snippets.length}个脱敏片段，{visiblePreview.experiences.length}条审核经验。费用未固定上限，任务仍有明确字节、回合和时间上界。</p><pre>{JSON.stringify(visiblePreview.budget,null,2)}</pre>
      <details><summary>查看全部本次材料、引用及覆盖缺口</summary><pre>{JSON.stringify(visiblePreview,null,2)}</pre></details>
      <label><input type="checkbox" checked={confirmed} onChange={e=>setConfirmed(e.target.checked)}/>确认通过{provider==='codex_pro'?'Codex Pro共享额度':'DeepSeek独立API'}外发这些获准项目材料；供应商留存按其政策，单任务不双跑</label>
      <button type="button" disabled={busy||!confirmed||!status?.providers?.find(x=>x.provider===provider)?.enabled} onClick={start}>开始本次AI审查</button></article>}
    <h3>AI运行历史与问题（独立来源，不改规则告警）</h3><label>选择AI任务<select aria-label="AI运行历史" value={chosenJob} onChange={e=>{setChosenJob(e.target.value);setComparison(null);}}><option value="">选择运行查看原件</option>{jobs.map(j=><option key={j.id} value={j.id}>{modes[j.mode]} · {j.model} · {states[j.state.state]||j.state.state} · {j.id}</option>)}</select></label>
    {visibleDetail&&<article><h3>{states[visibleDetail.state.state]||visibleDetail.state.state}</h3><p>来源 {visibleDetail.job.provider} / {visibleDetail.job.model} · 本地退出 {String(visibleDetail.state.local_exit_confirmed??false)} · 费用 {visibleDetail.state.monetary_cost??'未知／订阅消耗未折现'}</p><pre>{JSON.stringify(visibleDetail.provider_receipt?.usage??visibleDetail.state.usage??null,null,2)}</pre>
      {ACTIVE.has(visibleDetail.state.state)&&<button type="button" onClick={cancel}>停止此AI任务</button>}
      {visibleDetail.state.error&&<p className="sec-error">{visibleDetail.state.error}；失败原件保留，未自动重跑。</p>}
      {visibleDetail.result&&<><p>{visibleDetail.result.summary}</p><ul>{visibleDetail.result.coverage_limits.map((x,i)=><li key={i}>{x}</li>)}</ul>
        {visibleDetail.result.findings.map(row=><article className="ai-finding" key={row.id}><h4>{row.title} · AI待复核候选</h4><p>{row.explanation}</p><p>意见：{row.disposition}；引用已核，语义未确认。</p><p>成立条件：{row.conditions.join('；')||'未列出'}</p><p>未知：{row.unknowns.join('；')||'未列出，不代表已排除'}</p>
          {row.references.map((r,i)=><figure key={i}><figcaption><code>{r.path}:{r.quote_start_line}</code> · SHA {r.source_sha256}</figcaption><pre>{r.quote}</pre></figure>)}
          {row.original_candidates?.length>0&&<details><summary>关联原规则观察（不改判）</summary><pre>{JSON.stringify(row.original_candidates,null,2)}</pre></details>}
          <button type="button" className="secondary" onClick={()=>propose(row)}>由此生成待审核经验</button></article>)}
        <a href={'/api/security/v1/ai/jobs/'+chosenJob+'/artifacts/result.json'} download>下载AI结果与引用</a> · <a href={'/api/security/v1/ai/jobs/'+chosenJob+'/artifacts/context.json'} download>下载本次上下文</a>
        <details><summary>关联旧运行与修复说明</summary><label>旧AI运行<select aria-label="旧AI运行" value={compareOld} onChange={e=>setCompareOld(e.target.value)}><option value="">请选择不同旧运行或已登记修复关联</option>{compareOptions.filter(j=>j.job_id!==chosenJob).map(j=><option value={JSON.stringify([j.job_id,j.repair_id])} key={j.job_id+':'+j.repair_id}>{j.job_id} · {j.model} · {j.repair_id||'同一源码'}</option>)}</select></label><p>新源码先沿现有修复记录关联再分析；这里不按相似名称合并，不自动重跑。</p><textarea aria-label="AI复测说明" value={repairNote} onChange={e=>setRepairNote(e.target.value)}/><button type="button" onClick={compare} disabled={!compareOld}>保存原件对比（不重新检查）</button>{scoped(comparison,JSON.stringify([snapshotId,chosenJob]))&&<><pre>{JSON.stringify(scoped(comparison,JSON.stringify([snapshotId,chosenJob])),null,2)}</pre><button type="button" onClick={proposeComparison}>由比较生成待审核经验</button></>}</details>
      </>}
      <details><summary>绑定、阶段事件与退出事实</summary><pre>{JSON.stringify({job:visibleDetail.job,events:visibleDetail.events},null,2)}</pre></details></article>}
    <Experiences items={experiences} history={experienceHistory} ruleRecipes={ruleRecipes} onChange={reload} onError={setError}/>
    {/* 规则发布与AI审查共享来源工作区，但所有执行/通道变更均需显式操作。 */}
    <RuleWorkbench snapshotId={snapshotId}/>
  </section>;
}
