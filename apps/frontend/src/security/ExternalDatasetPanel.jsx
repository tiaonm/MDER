// 本组件只处理本机资料、显示来源与显式审核；不发模型请求或自动访问资料URL。
import React,{useEffect,useRef,useState} from 'react';
import {checkDatasetImport,datasetReviewBody,sourceText} from './external-state.mjs';

export default function ExternalDatasetPanel({data,recipeSha,busy,onMutate,allowDependencies=false,allowRuntimeMaterial=false}){
  const [prepared,setPrepared]=useState(null),[selected,setSelected]=useState(''),[note,setNote]=useState('');
  const [checks,setChecks]=useState({origin:false,oracle:false,separation:false}),[error,setError]=useState('');
  const readerEpoch=useRef(0),row=(data?.items||[]).find(x=>x.id===selected)||null;
  // 资料版本变化即清确认；组件因项目切换卸载后，旧文件读取不再应用到新项目。
  useEffect(()=>{setChecks({origin:false,oracle:false,separation:false});setNote('');setError('');},[selected]);
  useEffect(()=>{setSelected(prev=>(data?.items||[]).some(x=>x.id===prev)?prev:'');},[data?.items]);
  useEffect(()=>()=>{readerEpoch.current++;},[]);
  async function choose(event){
    const file=event.target.files?.[0],at=++readerEpoch.current;setPrepared(null);setError('');
    if(!file)return;
    try{
      // 浏览器层限制JSON体积；服务端仍逐份核原字节及1MiB总量，不以此代替权威限额。
      if(file.size>2*1024*1024)throw new Error('资料JSON超过2MiB，未读取或提交。');
      const value=checkDatasetImport(JSON.parse(await file.text()),recipeSha,{allowDependencies});
      if(at===readerEpoch.current)setPrepared({name:file.name,value});
    }catch(e){if(at===readerEpoch.current)setError(e.message);}
  }
  async function register(){
    if(!prepared)return;
    try{checkDatasetImport(prepared.value,recipeSha,{allowDependencies});setError('');const result=await onMutate('/datasets',prepared.value,'外部资料已登记为待审核；没有自动证明独立性、运行或发布。');if(result?.id)setPrepared(null);}
    catch(e){setError(e.message);}
  }
  async function review(status){
    try{const body=datasetReviewBody(row,status,note,checks);setError('');await onMutate('/datasets/'+encodeURIComponent(row.dataset_id)+'/review',body,'资料审核版本已保存；来源声明和范围随记录保留。');setChecks({origin:false,oracle:false,separation:false});}
    catch(e){setError(e.message);}
  }
  function toggle(name,value){setChecks(old=>({...old,[name]:value}));}
  return <section className="external-datasets" aria-label="外部评估资料">
    <h3>外部评估资料接入</h3>
    <p>登记不等于准入。URL、许可证或“独立”标签不自动证明来源与预期；当前开发项目不得换名充当外部保留集。</p>
    {!data?.schema_ready?<p className="sec-notice">外部资料存储尚未准备；读取不会自动建表或提交审核。</p>:<>
      <label>选择本机外部资料JSON<input aria-label="外部资料JSON" type="file" accept="application/json,.json" onChange={choose} disabled={busy}/></label>
      <p>格式：name、当前准确recipe_sha256、files、cases。文件需保留原字节base64及SHA、固定版本原件URL和许可证；每项预期有文件、原行区间及依据，不由模型临时补标准。</p>
      {allowDependencies&&<p>此版本另可提供 dependency_files：准确requirements.txt原件、来源和摘要。它只是依赖声明，不证明已安装，不计为源码检测区段。</p>}
      {allowRuntimeMaterial&&<p>此版本另支持 .python-version 准确原字节声明：只识别已建模的3.12或3.14；缺失或不明版本保留缺口，不使用本机版本代替目标。</p>}
      {prepared&&<p>已读取 <strong>{prepared.name}</strong>：{prepared.value.files.length}份源码、{prepared.value.dependency_files?.length||0}份版本材料、{prepared.value.cases.length}项预期。尚未提交或评估。</p>}
      <button type="button" className="secondary" disabled={busy||!prepared} onClick={register}>登记资料为待审核</button>
      <label>资料准确版本<select aria-label="外部资料准确版本" value={selected} onChange={e=>setSelected(e.target.value)} disabled={busy}><option value="">请选择资料查看与审核</option>{(data.items||[]).map(x=><option key={x.id} value={x.id}>{x.name} · 第{x.revision}版 · {x.status} · {x.id}</option>)}</select></label>
      {row&&<article className="external-dataset-record">
        <h4>{row.name} · {row.status} · 第{row.revision}版</h4>
        <p>资料SHA <code>{row.sha256}</code>；审核来源 <code>{row.review_origin||'尚未审核'}</code>。外部作者来源和独立预期需分别核对；未知或污染不能当准入。</p>
        {/* 总览省略base64；只提供认证同源的准确版本下载，不自动请求或追随外部来源URL。 */}
        <p><a href={'/api/security/v1/ai/rules/datasets/'+encodeURIComponent(row.id)} download>下载这版外部资料原件JSON</a>（含原字节；不是总览投影）</p>
        <details><summary>原文件来源、准确版本、摘要和许可证</summary>{row.files.map(file=><article key={file.id}><h4><code>{file.path}</code></h4><pre>{JSON.stringify({id:file.id,sha256:file.sha256,origin:file.origin},null,2)}</pre><details><summary>只读查看源码文本（不执行）</summary><pre>{sourceText(file)}</pre></details></article>)}</details>
        {!!row.dependency_files?.length&&<details><summary>依赖版本材料（声明，不是安装证明）</summary>{row.dependency_files.map(file=><article key={file.id}><h4><code>{file.path}</code></h4><pre>{JSON.stringify({id:file.id,bytes:file.bytes,sha256:file.sha256,origin:file.origin},null,2)}</pre></article>)}</details>}
        <details><summary>固定预期、原行位置与依据</summary><pre>{JSON.stringify(row.cases,null,2)}</pre></details>
        <label>外部资料审核说明<textarea aria-label="外部资料审核说明" value={note} onChange={e=>setNote(e.target.value)} disabled={busy} placeholder="具体说明原件来源、预期依据、开发隔离及仍存在的限制，至少20字"/></label>
        {row.status==='pending'&&<>
          <label><input aria-label="确认外部原件来源" type="checkbox" checked={checks.origin} onChange={e=>toggle('origin',e.target.checked)} disabled={busy}/>我已核对固定版本的原件URL、完整字节摘要和使用许可</label>
          <label><input aria-label="确认独立预期依据" type="checkbox" checked={checks.oracle} onChange={e=>toggle('oracle',e.target.checked)} disabled={busy}/>我已复核逐项预期及依据，未知预期不补成通过</label>
          <label><input aria-label="确认开发资料隔离" type="checkbox" checked={checks.separation} onChange={e=>toggle('separation',e.target.checked)} disabled={busy}/>我已确认资料与规则开发/调参资料分离，没有把已用开发项目改名重复登记</label>
          <p>以上是操作者的明确声明，不是平台独立人工真值；批准资料也不自动运行评估或发布规则。</p>
          <button type="button" disabled={busy||note.trim().length<20||!checks.origin||!checks.oracle||!checks.separation} onClick={()=>review('approved')}>确认审核这版外部资料</button>
          <button type="button" className="secondary" disabled={busy||note.trim().length<20} onClick={()=>review('rejected')}>否决这版资料</button>
        </>}
        {row.status==='approved'&&<button type="button" className="secondary" disabled={busy||note.trim().length<20} onClick={()=>review('withdrawn')}>撤回资料，停止后续准入复用</button>}
        {row.review_note&&<p>原审核说明：{row.review_note}</p>}
      </article>}
      <details><summary>外部资料版本历史（只读）</summary>
        {(data.history||[]).map(version=><p key={version.id}><a href={'/api/security/v1/ai/rules/datasets/'+encodeURIComponent(version.id)} download>下载历史准确版本 {version.id} 原件JSON</a></p>)}
        <pre>{JSON.stringify((data.history||[]).map(({files,...row})=>({...row,files:files?.map(({content_base64,...file})=>file)})),null,2)}</pre>
      </details>
    </>}
    {error&&<p className="sec-error" role="alert">{error}</p>}
  </section>;
}
