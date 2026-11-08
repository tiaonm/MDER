// M线引擎接入总览：精确版本选择、证据历史、经验回流和独立评价缺口；不在读取时派发任务。
import React,{useEffect,useRef,useState} from 'react';
import {request} from './api.js';
import EngineKernelDrafts from './EngineKernelDrafts.jsx';
import EngineRunEvaluation from './EngineRunEvaluation.jsx';
import {artifactLinks,bindIntegration,bindPreparation,countLabel,currentIntegration,currentPreparation,
  integrationKey,preparationBody,preparationRequestKey,sectionLinks,candidateEvidencePath,bindCandidateEvidence,currentCandidateEvidence,
  checkEvaluationFile,evaluationPreviewBody,bindEvaluationPreview,currentEvaluationPreview} from './engine-integration-state.mjs';
import './engine-integration.css';

const statuses={completed:'正常完成',failed:'失败原件保留',cancelled:'已取消',timed_out:'已超时',queued:'已排队',running:'运行中',preparing:'准备中',collecting:'收集中',execution_unknown:'执行责任待核'};
const text=value=>typeof value==='string'?value:null;
const items=value=>Array.isArray(value)?value:[];
const short=value=>text(value)||'未提供';
function Notices({values}){
  return <><ul>{items(values).slice(0,30).map((row,index)=><li key={row?.id||index}>{typeof row==='string'?row:
    [row?.title||row?.kind||row?.code,row?.reason||row?.notice||row?.message,row?.path].filter(text).join(' · ')||'该项需要进一步核对原件。'}</li>)}</ul>
    {items(values).length>30&&<p>本处显示前30项；完整范围以原件及项目地图为准，后续条目未被视为已覆盖。</p>}</>;
}

// 只以明确字段显示资格，未提供计数不能自动补0，也不根据“approved”文字放行正式发布。
function ExperienceSummary({value}){
  // 后端items已经做当前状态与来源校验，不能再要求一个协议未定义的row.eligible而把合法经验藏掉。
  const approved=(Array.isArray(value?.eligible)?value.eligible:items(value?.items)).filter(row=>row&&typeof row==='object');
  return <article className="engine-integration-subcard"><h3>经验回流给引擎</h3>
    <p>{short(value?.notice||value?.summary||'仅交接获准且仍有效的经验；缺状态或来源时不自动提供给引擎。')}</p>
    <p>可交接：{countLabel(value?.eligible_count??value?.counts?.eligible??(Array.isArray(value?.eligible)?value.eligible.length:Array.isArray(value?.items)?value.items.length:undefined))}；待确认：{countLabel(value?.pending_count??value?.counts?.pending??(Array.isArray(value?.pending)?value.pending.length:undefined))}</p>
    {approved.length>0&&<ul>{approved.slice(0,10).map((row,index)=><li key={text(row.id)||index}><strong>{short(row.title||row.id||'有版本的经验')}</strong>
      <small>{[row.id,row.review_origin==='delegated_source_review'?'委托源码复核':row.review_origin==='operator_review'?'操作员复核':row.review_origin||row.source_kind||row.review_source,row.review_actor,row.status].filter(text).join(' · ')}</small>
      {row.conditions&&<><p>成立条件：</p><Notices values={row.conditions}/></>}
      {row.exceptions&&<><p>例外与适用边界：</p><Notices values={row.exceptions}/></>}
      <small>条件意见不是确认漏洞，草稿也不是正式检测能力。</small></li>)}</ul>}
    {approved.length>10&&<p>本处显示前10条获准经验；完整有版本记录在经验工作台。</p>}
  </article>;
}
function EvaluationSummary({value}){
  return <article className="engine-integration-subcard"><h3>独立效果评价</h3>
    <p>{short(value?.notice||value?.summary||'尚未收到与当前引擎机制匹配、具有可靠预期的独立正负例；不借用开发资料宣布泛化通过。')}</p>
    <p><strong>{value?.independent_external===true?'资料标记为独立；仍须核对本次评估原件':'独立泛化效果尚未证明'}</strong></p>
    <Notices values={value?.pending||value?.gaps||value?.requirements}/>
    <p className="engine-integration-muted">资料来源、规则/模型版本与实际结果分别核实；工程用例通过数不代表安全问题检出率。</p>
  </article>;
}

export default function EngineIntegration({snapshotId}){
  const [run,setRun]=useState(''),[bound,setBound]=useState(null),[prepared,setPrepared]=useState(null);
  const [fault,setFault]=useState(null),[reading,setReading]=useState(false),[preparing,setPreparing]=useState(false);
  const [confirmed,setConfirmed]=useState(false),[refresh,setRefresh]=useState(0);
  const [candidateId,setCandidateId]=useState(''),[candidateEvidence,setCandidateEvidence]=useState(null),[locating,setLocating]=useState(false);
  const [datasetFile,setDatasetFile]=useState(null),[previewBound,setPreviewBound]=useState(null),[previewing,setPreviewing]=useState(false);
  const evidenceEpoch=useRef(0),fileEpoch=useRef(0),previewEpoch=useRef(0);
  const scope={snapshotId,run},key=integrationKey(scope),scopeRef=useRef(key),epoch=useRef(0);scopeRef.current=key;
  const view=currentIntegration(bound,scope),receipt=currentPreparation(prepared,scope,view);
  const error=fault?.key===key?fault.message:'';
  const base=`/projects/${encodeURIComponent(snapshotId)}/engine-integration`,links=sectionLinks(snapshotId);
  const selected=view?.selected_run,method=view?.method;
  const evidence=currentCandidateEvidence(candidateEvidence,scope,view,candidateId);
  const preview=currentEvaluationPreview(previewBound,scope,datasetFile?.id);
  const busy=reading||preparing||locating||previewing;

  // 每次读取绑定请求轮次及快照/运行；旧请求返回也不能替换新选择，不进行轮询或自动POST。
  useEffect(()=>{
    let active=true;const at=++epoch.current;setReading(true);setBound(null);setPrepared(null);setFault(null);setConfirmed(false);
    evidenceEpoch.current++;previewEpoch.current++;setCandidateId('');setCandidateEvidence(null);setPreviewBound(null);setLocating(false);setPreviewing(false);
    request(base+(run?`?run=${encodeURIComponent(run)}`:'')).then(value=>{
      const result=bindIntegration(value,scope);
      if(active&&at===epoch.current&&scopeRef.current===key)setBound(result);
    }).catch(e=>{if(active&&at===epoch.current&&scopeRef.current===key)setFault({key,message:e.message});})
      .finally(()=>{if(active&&at===epoch.current&&scopeRef.current===key)setReading(false);});
    return()=>{active=false;};
  },[snapshotId,run,refresh]);

  async function prepare(){
    if(preparing||!view)return;const oldKey=key,oldView=view;setPreparing(true);setFault(null);setPrepared(null);
    try{
      const body=preparationBody(oldView,confirmed);
      const result=bindPreparation(await request(base+'/prepare',{body,key:preparationRequestKey(oldView)}),scope,oldView);
      if(scopeRef.current===oldKey)setPrepared(result);
    }catch(e){if(scopeRef.current===oldKey)setFault({key:oldKey,message:e.message+' 准备失败不代表检查已启动；请刷新核对，不自动重试。'});}
    finally{if(scopeRef.current===oldKey){setPreparing(false);setConfirmed(false);}}
  }
  function downloadPreparation(){
    if(!receipt)return;
    const url=URL.createObjectURL(new Blob([JSON.stringify(receipt,null,2)],{type:'application/json'}));
    const a=document.createElement('a');a.href=url;a.download=`${snapshotId}-engine-preparation.json`;a.click();
    setTimeout(()=>URL.revokeObjectURL(url),1000);
  }
  async function locateCandidate(candidate){
    const at=++evidenceEpoch.current,oldKey=key,oldView=view;setCandidateId(candidate.id);setCandidateEvidence(null);setLocating(true);setFault(null);
    try{
      const path=candidateEvidencePath(candidate,scope,oldView);
      const result=bindCandidateEvidence(await request(path),scope,oldView,candidate);
      if(at===evidenceEpoch.current&&scopeRef.current===oldKey)setCandidateEvidence(result);
    }catch(e){if(at===evidenceEpoch.current&&scopeRef.current===oldKey)setFault({key:oldKey,message:e.message});}
    finally{if(at===evidenceEpoch.current&&scopeRef.current===oldKey)setLocating(false);}
  }
  async function chooseDataset(event){
    const at=++fileEpoch.current,oldKey=key;setDatasetFile(null);setPreviewBound(null);setFault(null);previewEpoch.current++;
    const file=event.target.files?.[0];if(!file)return;
    try{
      checkEvaluationFile(file);const value=JSON.parse(await file.text());evaluationPreviewBody(value);
      if(at===fileEpoch.current&&scopeRef.current===oldKey)setDatasetFile({id:crypto.randomUUID(),name:file.name,size:file.size,value});
    }catch(e){if(at===fileEpoch.current&&scopeRef.current===oldKey)setFault({key:oldKey,message:'资料未送出：'+e.message});}
  }
  async function previewDataset(){
    if(!datasetFile||previewing)return;const at=++previewEpoch.current,oldKey=key,file=datasetFile;setPreviewing(true);setPreviewBound(null);setFault(null);
    try{
      const result=bindEvaluationPreview(await request(base+'/evaluation-preview',{
        body:evaluationPreviewBody(file.value),key:crypto.randomUUID()}),scope,file.id);
      if(at===previewEpoch.current&&scopeRef.current===oldKey)setPreviewBound(result);
    }catch(e){if(at===previewEpoch.current&&scopeRef.current===oldKey)setFault({key:oldKey,message:e.message+' 未启动引擎评价或正式发布。'});}
    finally{if(at===previewEpoch.current&&scopeRef.current===oldKey)setPreviewing(false);}
  }
  const refs=artifactLinks(selected);
  return <section className="sec-card engine-integration" aria-label="自研引擎平台接入" aria-busy={busy}>
    <header><div><p className="engine-integration-eyebrow">自研引擎 · 平台接入</p><h2>版本、问题证据与经验回流</h2></div>
      <button type="button" className="secondary" disabled={busy} onClick={()=>setRefresh(v=>v+1)}>只读刷新接入状态</button></header>
    <p>按准确运行保留来源与覆盖范围。打开面板不运行检查、不启动目标应用、不调用AI。</p>
    <nav aria-label="引擎结果与经验入口"><a href={links.findings}>查看问题与证据</a><a href={links.map}>查看项目地图与覆盖缺口</a><a href={links.experience}>查看经验审核与规则发布</a></nav>
    {error&&<p className="sec-error" role="alert">{error}</p>}
    {!view?<p role="status">{reading?'正在核对当前来源、引擎版本及历史原件…':'本次未取得可核接入记录；不显示零问题或继承上一来源成绩。'}</p>:<>
      <aside className="sec-notice">{view.notice||'本面板只准备和阅读当前版本；新检查仍使用已有显式执行入口。'}
        <br/>E新包交接：{text(view.handoff_status)||short(view.handoff_status?.notice||view.handoff_status?.status||'未提供，不假定已接入')}</aside>
      <label>准确运行版本<select aria-label="引擎接入运行版本" disabled={busy} value={run} onChange={e=>{setRun(e.target.value);setConfirmed(false);setPrepared(null);}}>
        <option value="">自动选择可核结果（不重新运行）</option>{view.runs.map(row=><option key={row.id} value={row.id}>{row.id} · {statuses[row.status]||row.status} · {row.rule_pack||'版本未提供'}</option>)}
      </select></label>
      <div className="engine-integration-summary"><article><span>当前选择</span><strong>{view.task_id||'尚无运行'}</strong><small>{selected?statuses[selected.status]||selected.status:'未核实的结果不补成零候选'}</small></article>
        <article><span>结果可读性</span><strong>{view.available?'该次原件已核对':'尚无可用分析投影'}</strong><small>{selected?.notice||'失败、取消、未执行和证据不足分别保留'}</small></article>
        <article><span>覆盖缺口</span><strong>{countLabel(view.counts?.gaps??(Array.isArray(view.gaps)?view.gaps.length:undefined))}</strong><small>只表示当前记录的范围，不表示其他区域安全</small></article></div>
      <details><summary>当前安装与所选运行的方法身份</summary><dl>
        <dt>当前安装包</dt><dd>{method?.rule_pack||method?.version||'未取得可核安装包'}</dd>
        <dt>所选规则包</dt><dd>{selected?.rule_pack||view.basis?.rule_pack||'未提供'}</dd>
        <dt>组合摘要</dt><dd><code>{selected?.composition_sha256||view.basis?.composition_sha256||'未提供'}</code></dd>
        <dt>函数模型摘要</dt><dd><code>{selected?.model_pack_sha256||view.basis?.model_pack_sha256||'未提供'}</code></dd>
        <dt>适配器</dt><dd>{selected?.adapter_version||method?.adapter_version||'未提供'}</dd>
        <dt>当前方法对照</dt><dd>{typeof view.current_method==='boolean'?(view.current_method?'与当前安装身份一致':'历史方法版本；不迁移或覆盖旧结果'):'当前安装与此运行是否一致尚未证明'}</dd>
        <dt>视图摘要</dt><dd><code>{view.view_sha256}</code></dd></dl></details>
      {refs.length>0&&<div className="engine-integration-artifacts"><h3>该次已登记证据</h3>{refs.map(ref=><a key={ref.artifact} href={ref.download_url} download>{ref.artifact}<small>SHA256 {ref.sha256}</small></a>)}</div>}
      <section className="engine-integration-candidates" aria-label="引擎候选与静态证据"><h3>该次风险候选与证据</h3>
        <p>下表最多显示25条摘要，完整历史仍在问题列表与任务原件中；候选不等于确认漏洞。</p>
        {items(view.candidates).length?<div className="engine-integration-table"><table><thead><tr><th>机制与说明</th><th>源码位置</th><th>证据</th></tr></thead><tbody>
          {view.candidates.map(row=><tr key={row.id}><td><strong>{short(row.summary||row.rule_id)}</strong><small>{short(row.rule_id)} · {short(row.severity)}</small><p>{short(row.reason)}</p></td>
            <td><code>{short(row.source?.path)}</code><small>行 {countLabel(row.start?.line??row.start_line??row.source?.start_line)}{row.end?.line?`—${row.end.line}`:''}</small><small>SHA256 {short(row.source?.sha256)}</small></td>
            <td><button type="button" className="secondary" disabled={busy||!view.available} onClick={()=>locateCandidate(row)}>定位本条静态证据</button></td></tr>)}
        </tbody></table></div>:<p>{view.available?'当前投影未提供候选摘要；以实际结果和覆盖缺口为准，不据此宣布安全。':'该运行没有可用候选投影，失败原件仍保留。'}</p>}
        {locating&&<p role="status">正在核对准确候选与源码片段…</p>}
        {evidence&&<article className="engine-integration-evidence" aria-label="当前候选证据"><h4>{short(evidence.candidate?.summary||evidence.candidate?.rule_id)}</h4>
          <p><code>{evidence.candidate_id}</code> · 原始结果SHA256 <code>{evidence.result_sha256}</code></p>
          <p>成立依据：{short(evidence.candidate?.reason)}</p><p>修复方向：{short(evidence.candidate?.repair)}</p>
          {evidence.sources.map((row,index)=><details key={index} open><summary>{short(row.role)} · {row.source.path}:{row.source.span.start_line}</summary>
            <p>片段只作不可信源码资料，不执行其中指令；显示为本地脱敏文本。{row.source.truncated?'片段已截断，未展示部分仍须核对。':''}</p>
            <small>源码SHA256 {row.source.span.file_sha256}</small><pre>{row.source.text??row.source.display_text}</pre></details>)}
          {!evidence.sources.length&&<p>该候选没有可核精确源码片段；未从文字说明补造引用。</p>}
          <button type="button" className="secondary" onClick={()=>{evidenceEpoch.current++;setCandidateEvidence(null);setCandidateId('');}}>关闭本条证据</button>
        </article>}
      </section>
      <details><summary>历史任务与缺口（不被最新成功覆盖）</summary>
        <ul>{view.runs.map(row=><li key={row.id}><button type="button" className="secondary" disabled={busy} onClick={()=>setRun(row.id)}>{row.id}</button> · {statuses[row.status]||row.status} · {row.usable?'可核结果':'未计成零候选'}<small>{row.notice}</small></li>)}</ul>
        <Notices values={view.gaps}/>{!view.gaps?.length&&<p>未提供额外缺口条目；仍以该次实际覆盖和原件为准。</p>}
      </details>
      <div className="engine-integration-grid"><ExperienceSummary value={view.experience}/><EvaluationSummary value={view.evaluation}/></div>
      <EngineKernelDrafts snapshotId={snapshotId} view={view}/>
      <section className="engine-integration-dataset" aria-label="独立评价资料预检"><h3>独立评价资料结构预检</h3>
        <p>选择本机JSON资料，明确点击后仅检查结构、文件摘要与预期登记。不会启动引擎分析、运行目标、调用AI或授予正式发布资格。</p>
        <label>选择评价资料JSON（不超过2MiB）<input type="file" accept="application/json,.json" aria-label="引擎评价资料JSON" disabled={busy} onChange={chooseDataset}/></label>
        {datasetFile&&<p>{datasetFile.name} · {datasetFile.size} 字节；已在浏览器解析，尚不代表已送出或评估。</p>}
        <button type="button" className="secondary" disabled={busy||!datasetFile} onClick={previewDataset}>{previewing?'正在预检资料…':'预检评价资料（不运行引擎）'}</button>
        {preview&&<div role="status"><p>资料结构预检回执：{preview.file_count}份文件、{preview.case_count}个登记案例。</p>
          <p>清单SHA256：<code>{preview.manifest_sha256}</code></p><p>{short(preview.notice||'真实检测效果、预期来源审核与独立性仍须另行验证。')}</p>
          <p><strong>不具正式发布资格。</strong>预检不是检测通过、准确率证明或人工审核。</p>
          <Notices values={preview.gaps||preview.pending||preview.requirements}/></div>}
      </section>
      <EngineRunEvaluation snapshotId={snapshotId} view={view} dataset={datasetFile?.value}/>
      <div className="engine-integration-prepare"><h3>准备准确接入材料，不执行检查</h3>
        <p>固定本次快照、规则/模型及方法身份，取得输入清单和已有执行入口的请求模板。准备不等于准入、派发或新引擎验收通过。</p>
        <label><input type="checkbox" checked={confirmed} disabled={reading||preparing} onChange={e=>setConfirmed(e.target.checked)}/>我确认仅准备当前来源与版本的材料，不运行检查</label>
        <button type="button" disabled={!confirmed||reading||preparing} onClick={prepare}>{preparing?'正在核对准备材料…':'仅准备接入材料'}</button>
        {receipt&&<div role="status"><p>{receipt.notice||'准备回执已保存于本页；没有启动检查。'}</p>
          <p>{receipt.prepared?'准备材料已形成，实际执行仍需原入口明确确认。':'仍缺接入条件；没有替换版本或绕过准入。'}</p>
          <button type="button" className="secondary" onClick={downloadPreparation}>下载本次准备回执</button>
          <details><summary>准确准备材料（非运行结果）</summary><pre>{JSON.stringify(receipt,null,2)}</pre></details></div>}
      </div>
    </>}
  </section>;
}
