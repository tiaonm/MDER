// 静态经验回流不依赖模型任务；所有证据来自服务端回核的准确运行，读取不执行分析。
import React,{useEffect,useRef,useState} from 'react';
import {request} from './api.js';
import {currentRegionPreview} from './feedback-state.mjs';
import {recipePresentation,feedbackRecipeMatch,evidencePoint} from './js-flow-state.mjs';

const BASE='/ai/static-feedback';
const json=value=><pre>{JSON.stringify(value,null,2)}</pre>;
const lines=value=>value.split('\n').map(x=>x.trim()).filter(Boolean);

export default function StaticFeedbackPanel({snapshotId,runs,recipe,onChanged}){
  const [history,setHistory]=useState(null),[runId,setRunId]=useState(''),[options,setOptions]=useState(null);
  const [choice,setChoice]=useState(''),[category,setCategory]=useState('risk_pattern');
  const [regionStart,setRegionStart]=useState('1'),[regionEnd,setRegionEnd]=useState('1'),[customRegion,setCustomRegion]=useState(null);
  const [title,setTitle]=useState(''),[explanation,setExplanation]=useState(''),[conditions,setConditions]=useState(''),[exceptions,setExceptions]=useState('');
  const [confirmed,setConfirmed]=useState(false),[reviewed,setReviewed]=useState(''),[note,setNote]=useState('');
  const [busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
  const epoch=useRef(0),optionEpoch=useRef(0),regionEpoch=useRef(0),current=useRef(snapshotId);current.current=snapshotId;
  // 页面/项目切换使旧响应失效；不把上一项目的引用或确认套到新项目。
  async function reload(){
    const at=++epoch.current,scope=snapshotId;
    try{const row=await request(BASE);if(at===epoch.current&&current.current===scope)setHistory(row);}
    catch(e){if(at===epoch.current&&current.current===scope)setError(e.message);}
  }
  useEffect(()=>{setRunId('');setOptions(null);setChoice('');setConfirmed(false);setReviewed('');setError('');reload();return()=>{epoch.current++;optionEpoch.current++;regionEpoch.current++;};},[snapshotId]);
  useEffect(()=>{regionEpoch.current++;setConfirmed(false);setReviewed('');setCustomRegion(null);},[recipe?.id,runId,choice,category,regionStart,regionEnd]);
  async function selectRun(id){
    setRunId(id);setOptions(null);setChoice('');setConfirmed(false);setError('');
    // 证据选项和经验历史独立编号；选运行不能让尚未返回的历史读取永久失效。
    const scope=snapshotId,at=++optionEpoch.current;
    if(!id)return;
    try{const value=await request(`${BASE}/runs/${id}/options`);if(at===optionEpoch.current&&current.current===scope)setOptions(value);}
    catch(e){if(at===optionEpoch.current&&current.current===scope)setError(e.message);}
  }
  // 服务端限定准确定位列表；客户端不自行制造source span或把未知位置补成行1。
  const choices=options?.items||[];
  const sourceChoice=choices[Number(choice)]&&choice!==''?choices[Number(choice)]:null;
  const previewMatches=currentRegionPreview(customRegion,{runId,resultSha:options?.source_sha256,
    path:sourceChoice?.references?.[0]?.path,start:regionStart,end:regionEnd});
  const selected=(previewMatches?customRegion:null)||sourceChoice;
  const targetPresentation=recipePresentation(recipe),sourceRun=runs.find(row=>row.id===runId);
  // 旧Python衍生范围规则保持；新JS首次来源只接同一准确配方，不借Python审核当JS经验。
  const exactJsSource=!targetPresentation.isJavaScript||feedbackRecipeMatch(sourceRun,recipe);
  async function previewRegion(){
    const scope=snapshotId,at=++regionEpoch.current;setConfirmed(false);setError('');
    try{const value=await request(`${BASE}/runs/${runId}/region`,{body:{expected_source_sha256:options.source_sha256,
      path:sourceChoice.references[0].path,start_line:Number(regionStart),end_line:Number(regionEnd)},key:crypto.randomUUID()});
      if(at===regionEpoch.current&&current.current===scope)setCustomRegion(value);
    }catch(e){if(at===regionEpoch.current&&current.current===scope)setError(e.message);}
  }
  async function mutate(path,body,message){
    const scope=snapshotId;setBusy(true);setError('');setNotice('');
    try{await request(BASE+path,{body,key:crypto.randomUUID(),timeout:120000});if(current.current===scope){setNotice(message);setConfirmed(false);setReviewed('');await reload();await onChanged?.();}}
    catch(e){if(current.current===scope)setError(e.message+' 请刷新核对是否已提交，不自动重试。');}
    finally{if(current.current===scope)setBusy(false);}
  }
  function propose(){
    return mutate('',{source_run_id:runId,expected_source_sha256:options.source_sha256,
      category,locator:selected.locator,references:selected.references,title,explanation,
      conditions:lines(conditions),exceptions:lines(exceptions),target_recipe_id:recipe.id,
      expected_target_recipe_sha256:recipe.recipe_sha256,confirm_proposal:confirmed},'已保存待审核静态经验；没有调用模型或发布规则。');
  }
  // 状态转换由服务端再次核验；界面只提供当前版本允许的动作，避免无效重复批准。
  function review(row,status){
    return mutate(`/${row.experience_id}/review`,{expected_previous_id:row.id,status,days:90,note,
      origin:'delegated_source_review',recipe_ids:status==='approved'?[row.requested_recipe_id]:[]},'已追加本次受托审核；旧审核保留，不代表独立评价或规则发布。');
  }
  return <section aria-label="静态结果经验回流" className="sec-card">
    <h3>静态结果 → 待审核经验 → 规则草稿</h3>
    <p>不需要AI结果。先回核本次源码与引用，再记录风险模式、误报、漏项或模型缺口；批准只是准确配方的经验范围，不自动修改算法或发布。</p>
    <button type="button" className="secondary" onClick={reload} disabled={busy}>刷新静态经验（不运行）</button>
    {error&&<p role="alert">{error}</p>}{notice&&<p role="status">{notice}</p>}
    {history?.schema_ready===false&&<p>静态反馈存储尚未显式准备；页面读取不会迁移数据库。</p>}
    <label>来源静态运行<select aria-label="来源静态运行" value={runId} onChange={e=>selectRun(e.target.value)} disabled={busy}>
      <option value="">选择当前项目已提交运行</option>{runs.map(row=><option key={row.id} value={row.id}>{row.id} · {row.recipe_id}</option>)}
    </select></label>
    {options&&<>
      <p>来源摘要 <code>{options.source_sha256}</code>；引用均指向源快照原始字节，不是运行时确认。</p>
      <label>原件证据定位<select aria-label="原件证据定位" value={choice} onChange={e=>{setChoice(e.target.value);const row=choices[Number(e.target.value)];if(row)setCategory(row.suggested_kind||row.categories?.[0]||'risk_pattern');}} disabled={busy}>
        <option value="">选择准确候选、缺口或源码区间</option>{choices.map((x,i)=><option key={i} value={String(i)}>{x.label||`${x.locator.kind} ${x.locator.index}`}</option>)}
      </select></label>
      {sourceChoice?.locator.kind==='region'&&<div>
        <p>漏项意见须明确实际源码区间；预览只回读原件，不证明存在漏项。</p>
        <label>起始行<input aria-label="漏项起始行" type="number" min="1" value={regionStart} onChange={e=>setRegionStart(e.target.value)}/></label>
        <label>结束行<input aria-label="漏项结束行" type="number" min="1" value={regionEnd} onChange={e=>setRegionEnd(e.target.value)}/></label>
        <button type="button" className="secondary" disabled={busy} onClick={previewRegion}>回读所选源码区间（不检查）</button>
      </div>}
      {selected&&<details open><summary>跨文件原坐标、源码摘要与片段</summary>
        <ol>{(selected.references||[]).map((ref,index)=>{const point=evidencePoint(ref);return <li key={index}><strong>{point.roleLabel}</strong> · <code>{point.path||'原文件未提供'}</code> · {point.location} · 字节 {point.bytes}<p>SHA <code>{point.sha||'原摘要未提供'}</code></p>{typeof ref.quote==='string'&&<pre>{ref.quote}</pre>}</li>;})}</ol>
        <details><summary>准确引用原件</summary>{json(selected.references)}</details>
      </details>}
      <label>经验类型<select aria-label="静态经验类型" value={category} onChange={e=>setCategory(e.target.value)} disabled={busy}>
        <option value="risk_pattern">条件风险模式</option><option value="false_positive">误报反馈</option><option value="model_gap">模型缺口</option><option value="missed_finding">漏项反馈</option>
      </select></label>
      <label>标题<input aria-label="静态经验标题" value={title} maxLength={160} onChange={e=>setTitle(e.target.value)}/></label>
      <label>复核说明<textarea aria-label="静态经验说明" value={explanation} maxLength={4000} onChange={e=>setExplanation(e.target.value)}/></label>
      <label>适用条件（每行一项）<textarea aria-label="静态经验条件" value={conditions} maxLength={4000} onChange={e=>setConditions(e.target.value)}/></label>
      <label>例外与未确认项（每行一项）<textarea aria-label="静态经验例外" value={exceptions} maxLength={4000} onChange={e=>setExceptions(e.target.value)}/></label>
      <p>目标配方 <code>{recipe?.id||'请先在规则工作台选择准确版本'}</code> · {targetPresentation.language}</p>
      {!exactJsSource&&<p role="status">当前来源不是这一准确JS配方；可以回读旧证据，但不能把旧Python／其他方法经验作为本次JS提案提交。</p>}
      <label><input type="checkbox" aria-label="确认静态经验提案" checked={confirmed} onChange={e=>setConfirmed(e.target.checked)}/>确认引用与条件；只创建pending，不宣称已确认漏洞</label>
      <button type="button" disabled={busy||!exactJsSource||!selected||!title.trim()||!explanation.trim()||!conditions.trim()||!confirmed||!recipe?.ready||!selected?.categories?.includes(category)||(sourceChoice?.locator.kind==='region'&&!previewMatches)} onClick={propose}>保存静态经验提案（不调用AI）</button>
    </>}
    <label>本次审核说明<textarea aria-label="静态经验审核说明" value={note} maxLength={4000} onChange={e=>setNote(e.target.value)}/></label>
    {(history?.items||[]).filter(row=>row.basis?.snapshot_id===snapshotId).map(row=><article key={row.id}>
      <h4>{row.title} · {row.effective_status||row.status}</h4><p><code>{row.id}</code> · {row.category||row.kind} · {row.requested_recipe_id}</p>
      <details><summary>来源、适用范围、修订与全部证据</summary>{json(row)}</details>
      <label><input type="checkbox" checked={reviewed===row.id} onChange={e=>setReviewed(e.target.checked?row.id:'')}/>我已核对本版原件，按受托源码复核记录本次意见（不是独立人工认证）</label>
      <button type="button" disabled={busy||reviewed!==row.id||!note.trim()||!['pending','rejected'].includes(row.status)} onClick={()=>review(row,'approved')}>批准准确配方经验</button>
      <button type="button" className="secondary" disabled={busy||reviewed!==row.id||!note.trim()||row.status!=='pending'} onClick={()=>review(row,'rejected')}>记录不采纳</button>
      <button type="button" className="secondary" disabled={busy||reviewed!==row.id||!note.trim()||row.status!=='approved'} onClick={()=>review(row,'withdrawn')}>撤回并保留历史</button>
    </article>)}
    <details><summary>静态经验历史（与AI来源分开）</summary>{json(history)}</details>
  </section>;
}
