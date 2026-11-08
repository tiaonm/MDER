// HTTP修订关系与原件对比界面；保存比较不部署目标、不分析新材料，也不自动确认完整修复。
import React,{useEffect,useState} from 'react';
import {request} from './api.js';
const root='/http/retests';
const evidence=(task,name)=>'/api/security/v1/http/tasks/'+task+'/artifacts/'+name;
const collected=(id,name)=>'/api/security/v1/http/captures/'+id+'/artifacts/'+name;
export default function HTTPRetests({onSource}) {
  const [catalog,setCatalog]=useState(null),[repairs,setRepairs]=useState([]),[selected,setSelected]=useState(''),[detail,setDetail]=useState(null);
  const [tasks,setTasks]=useState([]),[sources,setSources]=useState([]),[target,setTarget]=useState('');
  const [busy,setBusy]=useState(false),[error,setError]=useState('');
  // 读取冻结修订目录、历史、独立分析和材料来源，复测所需新任务必须在其他执行入口先形成。
  async function load(id=selected) {
    const [cat,history,runs,materials]=await Promise.all([request(root+'/catalog'),request(root+'/repairs'),request('/http/tasks'),request('/http/sources')]);
    setCatalog(cat);setRepairs(history.items);setTasks(runs.items);setSources(materials.items);
    if(id){setDetail(await request(root+'/repairs/'+id));setSelected(id);}
  }
  useEffect(()=>{load().catch(e=>setError(e.message));},[]);
  async function act(fn){setBusy(true);setError('');try{await fn();}catch(e){setError(e.message);}finally{setBusy(false);}}
  // 关联固定旧候选、修订manifest和预期摘要，不因展示名称相同就关联任意版本。
  async function create(){await act(async()=>{
    const e=catalog.expectation;
    const v=await request(root+'/repairs',{key:'http-repair-'+catalog.manifest_sha256.slice(0,40),body:{schema:'security-http-repair-create/v1',
      base_task_id:e.base_task_id,base_observation_id:e.base_observation_id,revision_id:catalog.id,
      revision_manifest_sha256:catalog.manifest_sha256,expectation_sha256:catalog.expectation_sha256}});
    await load(v.record.id);
  });}
  // 比较携带确切新任务请求及结果摘要，由服务端核原件；前端候选筛选不能代替准入。
  async function compare(){const t=tasks.find(r=>r.id===target);if(!t)return;
    await act(async()=>{await request(root+'/repairs/'+selected+'/compare',{key:'http-compare-'+selected+'-'+target,
      body:{schema:'security-http-retest-compare/v1',target_task_id:target,
        expected_target_request_sha256:t.artifacts['request.json'].sha256,expected_target_result_sha256:t.artifacts['result.json'].sha256}});await load(selected);});
  }
  function side(value,label){return <section className="sec-card"><h4>{label}</h4>
    <p>{value.target_version} · {value.source_kind} · {value.status} · 退出确认{value.exit_confirmed?'是':'否'}</p>
    <p>来源 {value.source_id}；采集 {value.capture_id}；分析 {value.task_id}</p>
    <p>源摘要 <code>{value.source_sha256}</code>；结果摘要 <code>{value.result_sha256}</code></p>
    <p>网络空间 {value.collection.network_namespace}；GET {value.collection.http_get_attempts}/1；不发布宿主端口。</p>
    <button type="button" className="secondary" onClick={()=>onSource(value.source_id)}>查看{label}材料与计划</button>
    <a href={collected(value.capture_id,'collection.json')}>采集来源与版本</a>{' '}
    <a href={evidence(value.task_id,'input.har')}>响应头投影</a>{' '}<a href={evidence(value.task_id,'stdout.json')}>规则原输出</a>
    <ul>{value.coverage.map(r=><li key={r.alert_ref}>{r.engine} {r.engine_version} · {r.rule_package} · {r.rule_id}：{r.state} / 候选{r.observation_count}</li>)}</ul>
  </section>;}
  return <section className="sec-card">
    <h3>HTTP配置修订与复测对比</h3>
    <p>先冻结修订/预期并关联旧候选，再采集新配置、确认计划、显式分析；本入口只记录和比较证据，不自动部署或运行。</p>
    <p>只判断同GET /响应的CSP头存在性，不保证策略有效、页面资源兼容或全站已修复。旧候选、规则和覆盖缺口不改。</p>
    {error&&<p role="alert" className="sec-error">{error}</p>}
    {catalog&&<div><p>冻结配置 {catalog.manifest.version_label} · {catalog.manifest_sha256}</p>
      <p>预期 {catalog.expectation_sha256}：旧CSP候选1条；新200 HTML、nosniff保留、CSP头存在、无Set-Cookie，正文摘要/字节数不变。</p>
      <button type="button" disabled={busy} onClick={create}>关联冻结修订与旧CSP候选，不运行</button></div>}
    <button type="button" className="secondary" disabled={busy} onClick={()=>act(()=>load())}>刷新HTTP修订与比较记录</button>
    <label>已保存的HTTP修订关系<select value={selected} disabled={busy} onChange={e=>act(()=>load(e.target.value))}>
      <option value="">请选择</option>{repairs.map(v=><option key={v.record.id} value={v.record.id}>{v.record.id} · {v.record.revision.version_label}</option>)}
    </select></label>
    {detail&&<div><p>关系 {detail.repair.record.id}；旧候选 {detail.repair.record.base_observation.id}；旧记录仍保留。</p>
      <a href={'/api/security/v1/http/tasks/'+detail.repair.record.base.task_id+'/observations/'+detail.repair.record.base_observation.id}>旧候选消息证据</a>
      <label>选择独立的新分析<select value={target} disabled={busy} onChange={e=>setTarget(e.target.value)}><option value="">请选择已完成的新运行</option>
        {tasks.filter(t=>t.status==='completed'&&t.exit_confirmed&&sources.find(s=>s.id===t.request.source_id)?.target_revision?.id===catalog?.id)
          .map(t=><option key={t.id} value={t.id}>{t.id} · {t.request.source_id}</option>)}</select></label>
      <button type="button" disabled={busy||!target} onClick={compare}>由原件生成HTTP复测对比，不运行</button>
      {detail.comparisons.map(v=>{const r=v.record;return <article className="sec-card" key={r.id}>
        <h4>{r.id} · {r.delta.verdict}</h4><p>{r.delta.conclusion}</p>
        <p>旧候选 {r.delta.base_candidate_count} → 新候选 {r.delta.target_candidate_count}；不作完整修复或整体阴性确认。</p>
        <a href={'/api/security/v1/http/retests/comparisons/'+r.id}>比较原件与摘要JSON</a>
        <div className="sec-methods">{side(r.base,'旧版')}{side(r.target,'修订版')}</div>
        <details><summary>两侧覆盖缺口与上游限制</summary><ul>{[...r.delta.reasons,...r.delta.limitations].map((s,i)=><li key={i}>{s}</li>)}</ul>
          <p>{JSON.stringify(r.delta.upstream_gaps)}</p></details>
      </article>;})}
    </div>}
  </section>;
}
