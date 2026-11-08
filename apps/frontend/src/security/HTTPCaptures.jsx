// 固定本地响应采集入口；目录／历史刷新与显式采集、取消、核清操作分开。
import React,{useEffect,useState} from 'react';
import {request} from './api.js';
// 变更配置修订会清确认；提交时固定profile／工具回执及可选修订身份，不能靠展示标签替代版本。
export default function HTTPCaptures({onSource}) {
  const [catalog,setCatalog]=useState(null),[items,setItems]=useState([]),[confirm,setConfirm]=useState(false);
  const [busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
  const [revision,setRevision]=useState('original');
  async function load(){const [a,b]=await Promise.all([request('/http/captures/catalog'),request('/http/captures')]);setCatalog(a);setItems(b.items);}
  // 初次挂载只读目录与任务；实际部署需按钮及明确确认，不由effect自动启动。
  useEffect(()=>{load().catch(e=>setError(e.message));},[]);
  async function act(fn){setBusy(true);setError('');try{await fn();await load();}catch(e){setError(e.message);}finally{setBusy(false);}}
  // 提交回执与exit_confirmed分别展示，只有退出已确认的材料才能从此入口选用。
  return <section className="sec-card">
    <h3>固定本地应用 · 单次普通响应采集</h3>
    <p>Juice Shop 20.3.0 / Node 22.23.4；在本地目标容器网络空间仅 GET http://127.0.0.1:13080/，每次最多一次。通过Docker管理通道采集，不发布Windows宿主端口，不提供宿主浏览器访问。不跟随跳转，不访问其他路径、参数、账号或页面资源。</p>
    <p>采集完成或取消后，普通停止并清理本次容器与网络；不保留在线目标。响应正文只限量读取计算摘要，不保存正文；保存脱敏响应头与来源版本，不改旧材料。</p>
    <p>{catalog?.reason}</p>
    <label>固定目标配置<select value={revision} disabled={busy} onChange={e=>{setRevision(e.target.value);setConfirm(false);}}>
      <option value="original">原始20.3.0，保留原行为</option>
      {catalog?.target_revisions?.map(row=><option key={row.id} value={row.id} disabled={!row.ready}>{row.manifest.version_label} · {row.ready?'已准备':'未准备'}</option>)}
    </select></label>
    <label><input type="checkbox" checked={confirm} disabled={busy} onChange={e=>setConfirm(e.target.checked)}/>确认部署该固定本地版本、采集一次 GET /，随后停止清理</label>
    <button type="button" disabled={busy||!catalog?.ready||!confirm} onClick={()=>act(async()=>{
      const chosen=revision==='original'?null:catalog.target_revisions.find(r=>r.id===revision);
      const body={schema:chosen?'security-http-capture-run/v2':'security-http-capture-run/v1',
        profile_sha256:catalog.profile.sha256,tool_receipt_sha256:catalog.tool_receipt_sha256,confirm_local_get_only:true};
      if(chosen){body.target_revision_id=chosen.id;body.revision_receipt_sha256=chosen.receipt_sha256;}
      const v=await request('/http/captures',{key:'capture-'+crypto.randomUUID(),body});
      setNotice('已提交 '+v.id+'；提交回执不等于完成。');setConfirm(false);
    })}>部署并采集一次 GET /，随后清理</button>
    <button type="button" className="secondary" disabled={busy} onClick={()=>act(load)}>刷新采集记录，不启动目标</button>
    {error&&<p className="sec-error" role="alert">{error}</p>}{notice&&<p role="status">{notice}</p>}
    {items.map(t=><article className="sec-card" key={t.id}>
      <h4>{t.id}</h4><p>采集状态 {t.status}；当前显示 {t.observed_status}；实际退出确认 {t.exit_confirmed?'是':'否'}；GET 请求意图 {t.get_attempts}/1</p>
      <p>目标配置：{t.request.target_revision?.version_label||'原始20.3.0'}；镜像 {t.request.target_image_id}</p>
      {t.note&&<p>{t.note}</p>}{t.error&&<p className="sec-error">{t.error}</p>}
      {t.source_id&&<button type="button" disabled={busy||!t.exit_confirmed} onClick={()=>onSource(t.source_id)}>选用这份平台采集材料</button>}
      {!t.exit_confirmed&&['stop','reconcile'].map(op=><button type="button" key={op} disabled={busy} onClick={()=>act(()=>request('/http/captures/'+t.id+'/'+op,
        {key:'capture-'+op+'-'+t.id,body:{schema:'security-http-control/v1'}}))}>{op==='stop'?'请求取消，继续核对实际清理':'核对原资源，不重部署'}</button>)}
      <p className="http-artifact-links">{Object.keys(t.artifacts).map(name=><a key={name} href={'/api/security/v1/http/captures/'+t.id+'/artifacts/'+name}>{name}</a>)}</p>
    </article>)}
  </section>;
}
