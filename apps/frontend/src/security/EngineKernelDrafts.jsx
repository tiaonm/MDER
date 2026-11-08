// 通过M入口显式调用准确E经验纯核，结果仅为不可执行草稿；不调用模型、不启动项目或激活规则。
import React,{useEffect,useRef,useState} from 'react';
import {request} from './api.js';
import {bindKernelDraft,currentKernelDraft,kernelDecisions,kernelDraftBody,kernelDraftRequestKey,
  kernelExperiences,kernelLanguages,kernelMechanisms,kernelReason,kernelScopeKey} from './kernel-draft-state.mjs';

const text=value=>typeof value==='string'?value:'未提供';

export default function EngineKernelDrafts({snapshotId,view}){
  const [experience,setExperience]=useState(''),[mechanism,setMechanism]=useState('request-code-write'),[language,setLanguage]=useState('');
  const [confirmedKey,setConfirmedKey]=useState(null),[bound,setBound]=useState(null),[fault,setFault]=useState(null),[busy,setBusy]=useState(false);
  const scope={snapshotId,viewSha:view?.view_sha256,taskId:view?.task_id,experienceVersion:experience,mechanism,language};
  const key=kernelScopeKey(scope),current=useRef(key),epoch=useRef(0),inflight=useRef(null);current.current=key;
  const available=kernelExperiences(view,snapshotId),languages=kernelLanguages(view,experience);
  const selected=available.find(row=>row.id===experience),result=currentKernelDraft(bound,scope),confirmed=confirmedKey===key;
  const error=fault?.key===key?fault.message:'';
  // 接收新快照、运行或视图摘要时，旧确认/旧草稿在渲染期间已不可见；effect仅清理交互状态。
  useEffect(()=>{epoch.current++;inflight.current=null;setBusy(false);setConfirmedKey(null);setBound(null);setFault(null);setExperience('');setLanguage('');
    return()=>{epoch.current++;};},[snapshotId,view?.task_id,view?.view_sha256]);

  async function create(){
    if(inflight.current)return;
    const at=++epoch.current,oldKey=key,oldScope=scope;inflight.current=at;setBusy(true);setFault(null);setBound(null);
    try{
      const body=kernelDraftBody(view,snapshotId,experience,{mechanism,language,exception_codes:[],targets:[]},confirmed);
      const idempotency=await kernelDraftRequestKey(body);
      // 哈希计算期间切换来源，尚未发出的请求直接作废；已经发出也不会把旧回执显示到新来源。
      if(at!==epoch.current||current.current!==oldKey)return;
      const value=await request(`/projects/${encodeURIComponent(snapshotId)}/engine-integration/kernel-drafts`,{body,key:idempotency});
      const record=bindKernelDraft(value,oldScope);
      if(at===epoch.current&&current.current===oldKey)setBound(record);
    }catch(e){if(at===epoch.current&&current.current===oldKey)setFault({key:oldKey,message:e.message+' 不自动重试；再次提交相同意图会复用原请求身份。'});}
    finally{if(inflight.current===at)inflight.current=null;if(at===epoch.current&&current.current===oldKey){setBusy(false);setConfirmedKey(null);}}
  }
  const draft=result?.result?.draft,kernel=draft?.kernel||result?.result?.kernel;
  return <section className="engine-integration-subcard" aria-label="E纯核经验草稿" aria-busy={busy}>
    <h3>从获准经验生成引擎草稿</h3>
    <p>本入口接入E的经验提炼纯核，不是完整源码分析器的原生验收。只返回“已有配方、需新增模型、需人工实现”三类草稿，不运行检测、不发布规则、不调用AI。</p>
    <p>真实源码经验的机制映射默认不获准，前端不能填写许可来放行；出现“需人工实现或映射审核”是明确能力缺口，不是失败，也不算已经学会。</p>
    {error&&<p className="sec-error" role="alert">{error}</p>}
    {!available.length?<p>当前来源没有可用于本入口的获准有效经验，或尚无可用分析；不会借用旧来源经验或自动生成草稿。</p>:<>
      <label>准确经验版本<select aria-label="纯核草稿经验版本" disabled={busy} value={experience} onChange={e=>{
        setExperience(e.target.value);setLanguage(kernelLanguages(view,e.target.value)[0]||'');setConfirmedKey(null);}}>
        <option value="">请选择当前获准经验</option>{available.map(row=><option key={row.id} value={row.id}>{text(row.title)} · {row.id}</option>)}
      </select></label>
      <label>拟表达机制<select aria-label="纯核草稿机制" disabled={busy} value={mechanism} onChange={e=>{setMechanism(e.target.value);setConfirmedKey(null);}}>
        {Object.entries(kernelMechanisms).map(([id,title])=><option key={id} value={id}>{title}</option>)}
      </select></label>
      <label>经验与项目共有语言<select aria-label="纯核草稿语言" disabled={busy||!experience||!languages.length} value={language} onChange={e=>{setLanguage(e.target.value);setConfirmedKey(null);}}>
        {!languages.length&&<option value="">尚无可核共有语言</option>}{languages.map(id=><option key={id} value={id}>{id}</option>)}
      </select></label>
      {selected&&<p>来源经验 <code>{selected.id}</code>；原记录摘要 <code>{text(selected.payload_sha256)}</code>。{text(selected.review_origin)} · {text(selected.review_actor)}</p>}
      <label><input type="checkbox" style={{display:'inline-block',width:'auto',marginRight:8}} checked={confirmed} disabled={busy||!selected||!language} onChange={e=>setConfirmedKey(e.target.checked?key:null)}/>仅草稿，不运行或发布</label>
      <button type="button" disabled={busy||!confirmed||!selected||!languages.includes(language)} onClick={create}>{busy?'正在生成不可执行草稿…':'生成引擎草稿（不执行）'}</button>
    </>}
    {result&&<article className="engine-integration-evidence" aria-label="当前E纯核草稿分类">
      <h4>{kernelDecisions[draft.decision]}</h4><p>{kernelReason(draft.reason)}</p>
      <dl><dt>M草稿记录</dt><dd><code>{result.id}</code></dd><dt>原件SHA256</dt><dd><code>{result.sha256}</code></dd>
        <dt>来源经验</dt><dd><code>{result.experience_version}</code></dd><dt>准确运行</dt><dd><code>{result.task_id}</code></dd>
        <dt>视图摘要</dt><dd><code>{result.view_sha256}</code></dd><dt>E草稿身份</dt><dd><code>{typeof draft.identity==='string'?draft.identity:JSON.stringify(draft.identity??null)}</code></dd>
        <dt>纯核版本</dt><dd>{text(kernel?.version)}</dd><dt>纯核实现摘要</dt><dd><code>{text(kernel?.implementation_sha256)}</code></dd></dl>
      <p>{text(result.notice)}</p><p><strong>不可执行 · 无生产准入 · 模型调用0。</strong>三类结果均须后续审查、实现及效果验证，不继承旧规则成绩。</p>
      <a href={result.download_url} download>下载这份准确草稿原件</a>
    </article>}
  </section>;
}
