// 原生分析的显式版本、规则选择和任务责任面板；读取计划不派发检查。
import React, {useEffect, useRef, useState} from 'react';
import {request} from './api.js';
import {I3_PACK,bindNativeReadiness,currentNativeReadiness,nativeCandidateChoices,nativePendingMatches,nativeResponseCurrent,
  nativeRevision,nativeRunBody,nativeRunKey,nativeScopeKey,nativeSelectionBody,pendingRevision,
  restoreNativePending} from './native-selection-state.mjs';

const ended=new Set(['completed','failed','cancelled','timed_out']);

// 快照变更即卸载旧作用域，阻止旧poll/POST完成回调污染新项目。
export default function NativeTasks({snapshotId}) {
  return <NativeTaskScope key={snapshotId} snapshotId={snapshotId}/>;
}

function NativeTaskScope({snapshotId}) {
  const storage=`security-native-pending-${snapshotId}`;
  const [pending,setPending]=useState(()=>{
    try{return restoreNativePending(JSON.parse(sessionStorage.getItem(storage)||'null'),snapshotId);}catch{return null;}
  });
  const [revision,setRevision]=useState(()=>pendingRevision(pending));
  const [bound,setBound]=useState(null),[revisions,setRevisions]=useState([]);
  const [tasks,setTasks]=useState([]),[known,setKnown]=useState(false),[chosen,setChosen]=useState([]);
  const [confirmed,setConfirmed]=useState(false),[busy,setBusy]=useState(false);
  const [error,setError]=useState(''),[notice,setNotice]=useState('');
  const mounted=useRef(false),generation=useRef(0),submitting=useRef(false);
  const scope=nativeScopeKey(snapshotId,revision),scopeRef=useRef(scope);scopeRef.current=scope;
  const ready=currentNativeReadiness(bound,snapshotId,revision);

  // 票据覆盖刷新、换版本和规则选择；旧请求无论成功、失败还是finally都不能写入新作用域。
  async function load(selectedRevision=revision,ids=null) {
    const selected=nativeRevision(selectedRevision);
    const ticket={scope:nativeScopeKey(snapshotId,selected),generation:++generation.current};
    const current=()=>mounted.current&&nativeResponseCurrent(ticket,scopeRef.current,generation.current);
    setBound(null);setConfirmed(false);setBusy(true);setError('');
    try{
      const path=`/projects/${snapshotId}/native-${selected||ids!==null?'selection':'readiness'}`;
      const value=await request(path,selected||ids!==null?
        {body:nativeSelectionBody(selected,ids),key:crypto.randomUUID()}:undefined);
      if(!current())return;
      setBound(bindNativeReadiness(value,snapshotId,selected));
      setChosen(value.selection?.specification.selected_rules||[]);
      if(Array.isArray(value.revisions))setRevisions(nativeCandidateChoices(value.revisions));
    }catch(e){if(current()){setBound(null);setError(e.message);}}
    finally{if(current())setBusy(false);}
  }

  useEffect(()=>{
    mounted.current=true;
    load(revision);
    let timer;
    async function poll(){
      try{const value=await request('/tasks');if(mounted.current){setTasks(value.items);setKnown(true);}}
      catch(e){if(mounted.current){setKnown(false);setError(e.message);}}
      if(mounted.current)timer=setTimeout(poll,3000);
    }
    poll();
    return()=>{mounted.current=false;++generation.current;clearTimeout(timer);};
  },[]);

  function changeRevision(value){
    if(pending||submitting.current)return;
    const selected=nativeRevision(value);
    scopeRef.current=nativeScopeKey(snapshotId,selected);
    setRevision(selected);setChosen([]);setNotice('版本已改变；需重新核对计划并确认，不自动启动。');
    load(selected);
  }
  function select(ids){
    if(pending||submitting.current)return;
    setChosen(ids);setConfirmed(false);
    if(!ids.length){
      ++generation.current;
      // 空选择保留规则复选框供用户重新选择，但清掉可执行票据，绝不把空集合解释为全部。
      setBound(current=>current?{...current,value:{...current.value,ready:false,expected_selection_sha256:null,
        selection:{...current.value.selection,specification:{...current.value.selection.specification,selected_rules:[]}}}}:null);
      setBusy(false);return;
    }
    load(revision,ids);
  }

  // 完整请求及确定性幂等键先保存，响应丢失只恢复同一请求；不套用当前最新包重建旧请求。
  async function start(){
    if(!ready?.ready||!confirmed||!known||submitting.current)return;
    if(pending&&!nativePendingMatches(pending,ready,snapshotId,revision)){
      setError('待确认请求与当前固定计划不同；先核对旧任务，不套用新版本重发。');return;
    }
    submitting.current=true;setBusy(true);setError('');
    try{
      const body=pending?.body||nativeRunBody(ready,snapshotId,revision,confirmed);
      const value=pending||{key:await nativeRunKey(body,crypto.randomUUID()),body};
      if(!mounted.current)return;
      setPending(value);
      // 没有可恢复的浏览器存储就先不POST，避免刷新后遗失幂等键而再建任务。
      try{sessionStorage.setItem(storage,JSON.stringify(value));}
      catch{throw new Error('浏览器未能保存原请求标识，本次尚未提交；请保留本页并核对存储设置。');}
      const task=await request('/tasks',value);
      if(!mounted.current)return;
      setNotice(`已登记 ${task.id}；请等待运行、退出和清理记录。`);
      setPending(null);sessionStorage.removeItem(storage);setConfirmed(false);
      const updated=await request('/tasks');if(mounted.current){setTasks(updated.items);setKnown(true);}
    }catch(e){if(mounted.current)setError(e.message+' 本页保留原请求标识与选择，不自动换包或重复运行。');}
    finally{submitting.current=false;if(mounted.current)setBusy(false);}
  }

  // 控制回执不是退出证明，只有原ID退出/移除及helper核清后才视为责任释放。
  async function control(task,action){
    setBusy(true);setError('');
    try{
      await request(`/tasks/${task.id}/${action}`,{key:crypto.randomUUID(),body:{schema:'security-task-control/v1'}});
      const updated=await request('/tasks');if(!mounted.current)return;
      setTasks(updated.items);setKnown(true);setNotice('请求已保存；只有退出与清理回执闭合才算资源已释放。');
    }catch(e){if(mounted.current)setError(e.message);}
    finally{if(mounted.current)setBusy(false);}
  }
  function clearPending(){
    setPending(null);sessionStorage.removeItem(storage);setConfirmed(false);
    setNotice('本页待确认标识已结束；服务器任务、原件和旧结果不删除。');
  }
  const active=tasks.some(t=>!ended.has(t.observed_status)||t.cleanup_state!=='released_evidence_retained');
  const plan=ready?.selection,spec=plan?.specification;
  const stalePending=Boolean(pending&&!nativePendingMatches(pending,ready,snapshotId,revision));
  const candidates=nativeCandidateChoices(revisions,revision),candidate=candidates.find(row=>row.revision===revision);
  return <section className="sec-card sec-native" aria-label="原生源码风险分析">
    <header><h2>原生源码风险分析 · 规则与函数模型</h2>
      <button className="secondary" disabled={busy} onClick={()=>load()}>刷新原生条件</button></header>
    <p>读取已导入Python/JavaScript字节，按固定接口语义与数据关系提出候选。源码只读、容器无网络；不运行项目、不调用AI，不替代已有OSV/Semgrep方法。</p>
    <label>原生引擎版本 <select aria-label="原生引擎版本" value={revision} disabled={busy||Boolean(pending)} onChange={e=>changeRevision(e.target.value)}>
      <option value="">D112 已验默认版本</option>
      {candidates.map(row=><option key={row.revision} value={row.revision}>{row.label}</option>)}
    </select></label>
    {candidate&&<p>{candidate.shortLabel}为显式工程候选，不能沿用旧包的准入或效果成绩。{candidate.notice||'以当前版本、工作区和材料条件为准。'}</p>}
    {candidate?.pack===I3_PACK&&<p>I3要求有依据的框架入口角色及准确参数/对象槽位；熟悉的req/request名字、路径规范化或作者轻量检查都不能证明来源、净化或原生效果。动态或未建模关系继续保留缺口。</p>}
    {error&&<p className="sec-error" role="alert">{error}</p>}{notice&&<p role="status">{notice}</p>}
    {plan?<><p>{spec.inputs.length}份源码；引擎 {spec.tool.version}；规则 {spec.rule_pack}，函数模型 {ready.tool.model_version}（{ready.tool.model_count}条记录）；适配器 {spec.adapter_version}。</p>
      <p>{plan.why}</p><p>{plan.expected}</p>
      <fieldset disabled={busy||Boolean(pending)}><legend>显式选择本次规则（选择不启动）</legend>
        {ready.tool.rules.map(r=><label key={r.id} className="sec-confirm"><input type="checkbox" checked={chosen.includes(r.id)} onChange={e=>select(e.target.checked?[...chosen,r.id]:chosen.filter(x=>x!==r.id))}/>{r.title} · {r.cwe}<small>{r.reason}</small></label>)}
      </fieldset>
      <details><summary>适用前提、固定身份与覆盖缺口</summary><ul>{[...plan.conditions,...ready.gaps].map((g,i)=><li key={i}>{g}</li>)}</ul>
        <dl><dt>规则摘要</dt><dd><code>{spec.rule_pack_sha256}</code></dd><dt>函数模型摘要</dt><dd><code>{spec.model_pack_sha256}</code></dd><dt>组合制品摘要</dt><dd><code>{spec.composition_sha256}</code></dd><dt>本次选择摘要</dt><dd><code>{ready.expected_selection_sha256}</code></dd></dl>
        <ul>{spec.inputs.slice(0,100).map(f=><li key={f.path}><code>{f.path}</code> · {f.sha256}</li>)}</ul><p>展示前100份，完整范围随任务保存；未纳入文件不算已检查。</p>
      </details>
      <label className="sec-confirm"><input type="checkbox" checked={confirmed} disabled={busy} onChange={e=>setConfirmed(e.target.checked)}/>确认本次源码、规则/函数模型与本地受限环境；风险候选仍需复核。</label>
      <button disabled={busy||!ready.ready||!confirmed||!known||active||!chosen.length||stalePending} onClick={start}>{pending?'继续同一次原生请求':candidate?`按${candidate.shortLabel}候选生成地图、计划并分析`:spec.rule_pack==='native-source/0.2.0-rc1'?'生成项目地图、计划并分析':'开始原生源码分析'}</button>
    </>:<p>{busy?'正在读取独立适用计划；读取不启动分析。':ready?'固定制品、当前工作区或支持源码未就绪。':'尚无当前版本的有效选择；空集合或读取失败不当作已就绪。'}</p>}
    {!plan&&ready?.gaps?.length>0&&<ul>{ready.gaps.map((gap,i)=><li key={i}>{gap}</li>)}</ul>}
    {pending&&<><p>待确认原请求版本：{pendingRevision(pending)||'D112默认'}；规则：{pending.body.selected_rules.join('、')}；摘要 {pending.body.expected_selection_sha256}。不套用新的选择。</p>
      {stalePending&&<p className="sec-notice">当前计划与原请求不同或未就绪；未自动换包重发，请先核对任务记录。</p>}
      <button disabled={busy||active} className="secondary" onClick={clearPending}>结束本页请求标识</button></>}
    {active&&<p>已有任务活动或责任待核，不同时运行多个引擎。</p>}
    <h3>本快照原生运行记录</h3>{tasks.filter(t=>t.engine==='native-sast'&&t.snapshot_id===snapshotId).map(t=><article className="sec-task" key={t.id}>
      <h4><code>{t.id}</code> · {t.observed_status}</h4><p>分析 {t.analysis_state}；退出确认 {t.exit_confirmed?'是':'未确认'}；收尾 {t.cleanup_state}</p>
      {t.error&&<p className="sec-error">{t.error}</p>}{t.result&&<p>{t.result.observation_count}条候选，处理{t.result.scanned_file_count}/{t.result.selected_file_count}份。{t.result.conclusion}</p>}
      {!ended.has(t.status)&&<button disabled={busy} onClick={()=>control(t,'stop')}>停止本次原生分析</button>}
      {t.observed_status==='execution_unknown'&&<button disabled={busy} onClick={()=>control(t,'reconcile')}>核对原任务收尾</button>}
      <details><summary>本次证据原件</summary>{Object.keys(t.artifacts).map(name=><p key={name}><a href={`/api/security/v1/tasks/${t.id}/artifacts/${name}`} download>{name}</a></p>)}</details>
    </article>)}
    <p>结果进入下方问题列表；原观察、源码版本和旧运行不互相覆盖。完成分析后刷新问题列表。</p>
  </section>;
}
