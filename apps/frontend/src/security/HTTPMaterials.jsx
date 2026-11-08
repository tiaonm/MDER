// HTTP材料导入、计划批准和显式离线分析界面；脱敏投影不当作完整HTTP原文或目标重放。
import React,{useEffect,useRef,useState} from 'react';
import {request} from './api.js';
import {prepareHTTP} from './http-intake.js';
import HTTPCaptures from './HTTPCaptures.jsx';
import HTTPRetests from './HTTPRetests.jsx';
import './HTTPMaterials.css';

const prefix='/http';
const artifact=(id,name)=>'/api/security/v1/http/tasks/'+encodeURIComponent(id)+'/artifacts/'+encodeURIComponent(name);
export default function HTTPMaterials() {
  const [sources,setSources]=useState([]),[tasks,setTasks]=useState([]),[selected,setSelected]=useState('');
  const [detail,setDetail]=useState(null),[preview,setPreview]=useState(null),[tool,setTool]=useState(null);
  const [taskDetails,setTaskDetails]=useState({});
  const [name,setName]=useState('Juice Shop响应头材料'),[version,setVersion]=useState('20.3.0');
  const [collector,setCollector]=useState('用户提供的本地HAR；非平台现场采集'),[kind,setKind]=useState('operator_import');
  const [complete,setComplete]=useState(false),[redacted,setRedacted]=useState(false),[confirmed,setConfirmed]=useState(false);
  const [busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
  const uploadKey=useRef(null),runKey=useRef(null),ticket=useRef(0);
  // 来源、任务和工具准备分别读取；保存材料及读取详情不会直接启动分析。
  async function load(id=selected) {
    const values=await Promise.all([request(prefix+'/sources'),request(prefix+'/tasks'),request(prefix+'/catalog')]);
    setSources(values[0].items);setTasks(values[1].items);setTool(values[2].readiness);
    if(id) {const d=await request(prefix+'/sources/'+id);setDetail(d);setSelected(id);}
    else {setSelected('');setDetail(null);}
  }
  useEffect(()=>{load().catch(e=>setError(e.message));},[]);
  async function action(fn) {
    setBusy(true);setError('');setNotice('');
    try {await fn();} catch(e) {setError(e.message);} finally {setBusy(false);}
  }
  // 文件选择票据只接受最后一次异步预处理，换文件即清旧投影、上传键与保密确认。
  async function choose(event) {
    const seq=++ticket.current;
    setPreview(null);uploadKey.current=null;setRedacted(false);
    const file=event.target.files?.[0];
    if(!file) return;
    await action(async()=>{
      const value=await prepareHTTP(file);
      if(seq===ticket.current){setPreview(value);uploadKey.current='http-import-'+crypto.randomUUID();}
    });
  }
  // 只上传已预览并确认的脱敏HAR和来源声明，浏览器原文件摘要仍是声明而非服务端原件证明。
  async function upload() {
    if(!preview||!redacted) return;
    await action(async()=>{
      const body={schema:'security-http-intake/v1',name,target_version:version,source_kind:kind,collector,
        captured_at:preview.captured_at,headers_complete:complete,redaction_confirmed:true,
        local_original_sha256:preview.local_original_sha256,original_entry_count:preview.original_entry_count,
        excluded_entry_count:preview.excluded_entry_count,har_base64:preview.har_base64};
      const value=await request(prefix+'/sources',{body,key:uploadKey.current});
      setNotice('已保存收到的脱敏投影与平台适用计划，没有启动ZAP。');
      setConfirmed(false);setPreview(null);uploadKey.current=null;
      await load(value.source.id);
    });
  }
  // 批准明确绑定本份HAR与计划摘要；计划确认和后续执行分开，不能互相代替。
  async function approve() {
    if(!detail||!confirmed) return;
    await action(async()=>{
      await request(prefix+'/sources/'+selected+'/confirm',{key:'http-confirm-'+selected+'-'+detail.plan.sha256.slice(0,24),
        body:{schema:'security-http-confirm/v1',source_sha256:detail.source.har_sha256,
          plan_sha256:detail.plan.sha256,confirmed:true}});
      await load(selected);setNotice('适用计划已确认；尚未启动工具。');
    });
  }
  // 只对兼容且已有批准的材料提交固定摘要请求；失败保留runKey，成功后才清本页重放身份。
  async function run() {
    if(!detail||!detail.approvals.length) return;
    if(!detail.plan_compatible) return;
    runKey.current ||= 'http-run-'+crypto.randomUUID();
    await action(async()=>{
      const value=await request(prefix+'/tasks',{key:runKey.current,body:{schema:'security-http-run/v1',
        source_id:selected,approval_id:detail.approvals[detail.approvals.length-1].id,
        source_sha256:detail.source.har_sha256,plan_sha256:detail.plan.sha256,
        tool_receipt_sha256:tool.receipt_sha256,confirm_no_target_requests:true}});
      runKey.current=null;setNotice('任务已提交：'+value.id+'；提交回执不等于分析或停止完成。');
      await load(selected);
    });
  }
  // 取消ACK不当实际停止，核清也不重跑旧分析；历史退出与证据按服务端事实展示。
  async function control(task,operation) {
    await action(async()=>{
      await request(prefix+'/tasks/'+task.id+'/'+operation,{key:'http-'+operation+'-'+task.id,
        body:{schema:'security-http-control/v1'}});
      await load(selected);setNotice(operation==='stop'?'取消已请求；须继续核对实际退出与清理。':'已请求核对；没有重跑旧任务。');
    });
  }
  // 下载当前浏览器投影供检查，不生成新的目标请求或分析结果。
  function downloadProjection() {
    const url=URL.createObjectURL(new Blob([preview.text],{type:'application/json'}));
    const a=document.createElement('a');a.href=url;a.download='http-headers-projection.har';a.click();
    setTimeout(()=>URL.revokeObjectURL(url),1000);
  }
  return <section className="sec-card http-materials">
    <header><div><h2>独立HTTP响应材料</h2><p>材料 → 平台提出适用计划 → 用户确认 → 显式分析。无需源码项目，不重放消息。</p></div>
      <button type="button" className="secondary" disabled={busy} onClick={()=>action(()=>load())}>刷新HTTP材料与任务</button></header>
    <aside className="sec-notice">首版仅固定本地origin的GET /响应头投影。原始请求头、正文、Cookie值不上传；缺失正文可能影响规则，零告警不等于没有问题。接线结果与方法效果分开记录。</aside>
    {error&&<p className="sec-error" role="alert">{error}</p>}
    {notice&&<p role="status">{notice}</p>}
    <HTTPCaptures onSource={id=>action(async()=>{setConfirmed(false);runKey.current=null;await load(id);})}/>
    <HTTPRetests onSource={id=>action(async()=>{setConfirmed(false);runKey.current=null;await load(id);})}/>
    <h3>1．准备独立材料</h3>
    <div className="sec-form-grid">
      <label>材料名称<input disabled={busy} value={name} maxLength={160} onChange={e=>setName(e.target.value)}/></label>
      <label>目标版本声明<input disabled={busy} value={version} maxLength={160} onChange={e=>setVersion(e.target.value)}/></label>
      <label>材料用途<select disabled={busy} value={kind} onChange={e=>setKind(e.target.value)}>
        <option value="operator_import">用户导入材料</option><option value="calibration">固定对照材料，不是目标实测</option></select></label>
      <label>采集来源说明<input disabled={busy} value={collector} maxLength={160} onChange={e=>setCollector(e.target.value)}/></label>
    </div>
    <label>选择HAR文件<input type="file" accept=".har,.json" disabled={busy} onChange={choose}/></label>
    {preview&&<div className="sec-preview">
      <p>原文件 {preview.original_entry_count} 条；投影纳入 {preview.entry_count} 条GET /；明确排除 {preview.excluded_entry_count} 条。未上传其他路径或原始正文。</p>
      <p>投影SHA256：<code>{preview.projection_sha256}</code>；原文件摘要仅为浏览器声明，不当服务端原件摘要。</p>
      <button type="button" className="secondary" disabled={busy} onClick={downloadProjection}>下载脱敏投影供查看</button>
      <label><input type="checkbox" disabled={busy} checked={complete} onChange={e=>setComplete(e.target.checked)}/>我能确认原导出未省略这三类相关响应头；不确定就不勾选</label>
      <label><input type="checkbox" disabled={busy} checked={redacted} onChange={e=>setRedacted(e.target.checked)}/>已阅读范围与损失说明，确认提交投影及上述来源说明不含秘密</label>
      <button type="button" disabled={busy||!redacted||!name.trim()||!version.trim()||!collector.trim()} onClick={upload}>保存材料并由平台形成适用计划</button>
    </div>}
    <h3>2．阅读平台计划并确认</h3>
    <label>已保存材料<select disabled={busy} value={selected} onChange={e=>action(async()=>{
      setConfirmed(false);runKey.current=null;await load(e.target.value);
    })}><option value="">请选择</option>{sources.map(row=><option key={row.id} value={row.id}>{row.name} · {row.target_version} · {row.source_kind}</option>)}</select></label>
    {detail&&detail.source.id===selected&&<div>
      <dl><dt>来源</dt><dd>{detail.source.source_kind} · {detail.source.provenance}</dd>
        <dt>材料摘要</dt><dd><code>{detail.source.har_sha256}</code></dd>
        <dt>计划摘要</dt><dd><code>{detail.plan.sha256}</code></dd></dl>
      {detail.source.collection&&<p>采集记录 {detail.source.collection.capture_id} · 网络空间 {detail.source.collection.network_namespace} · 不发布宿主端口。
        <a href={'/api/security/v1/http/captures/'+detail.source.collection.capture_id+'/artifacts/collection.json'}>查看本次采集来源与版本证据</a></p>}
      <a href={'/api/security/v1/http/sources/'+selected+'/material'}>下载平台收到的投影原件</a>
      <div className="sec-methods">{detail.plan.methods.map(row=><article className="sec-card" key={row.alert_ref}>
        <h4>{row.name} · 规则 {row.rule_id||row.alert_ref} · {row.applicable?'适用候选':'本材料不适用'}</h4>
        <p>生产者 {row.engine} {row.engine_version}；关联分类 {row.alert_ref}。</p>
        <p>{row.reason}</p><p>适用消息：{row.applicable_entry_count}；规则包 {row.rule_package}</p>
        <p>{row.expected_basis}</p>
        <details><summary>执行条件、来源及覆盖缺口</summary>
          <ul>{[...row.conditions,...row.gaps].map((text,i)=><li key={i}>{text}</li>)}</ul>
          <ul>{row.sources.map((ref,i)=><li key={i}><code>{ref.pointer}</code> · {ref.entry_sha256}</li>)}</ul>
        </details>
      </article>)}</div>
      <label><input type="checkbox" disabled={busy} checked={confirmed} onChange={e=>setConfirmed(e.target.checked)}/>我已阅读平台提出的规则、预期与缺口，确认本版计划</label>
      {!detail.plan_compatible&&<p role="status">这是历史计划：旧结果照常可读，但不自动套用新规则。请把相同材料作为新记录接入，再阅读并确认新计划。</p>}
      <button type="button" disabled={busy||!confirmed||!detail.plan_compatible} onClick={approve}>确认这份材料的适用计划</button>
      <p>已保存确认 {detail.approvals.length} 份；确认不等于执行。</p>
      <h3>3．显式分析与状态记录</h3>
      <p>镜像准备：{tool?.ready?'已有准备身份回执，准备不代表效果验证':'尚未具备'}。{tool?.reason}</p>
      <button type="button" disabled={busy||!tool?.ready||!detail.approvals.length||!detail.plan_compatible} onClick={run}>仅分析这份响应材料，不发送目标请求</button>
    </div>}
    <h3>HTTP材料任务与证据</h3>
    {!tasks.length&&<p>尚无HTTP任务；旧OSV/Semgrep记录仍在原入口保留。</p>}
    {tasks.filter(t=>!selected||t.request.source_id===selected).map(summary=>{const task={...taskDetails[summary.id],...summary,result:taskDetails[summary.id]?.result||null};return <article className="sec-card" key={task.id}>
      <h4>{task.id}</h4><p>记录状态：{task.status}；当前显示：{task.observed_status}</p>
      <p>实际退出确认：{task.exit_confirmed?'是':'尚未确认'}；取消请求：{task.cancel_requested?'已记录':'无'}。</p>
      {task.note&&<p>{task.note}</p>}{task.error&&<p className="sec-error">{task.error}</p>}
      <button type="button" className="secondary" disabled={busy} onClick={()=>action(async()=>{
        const value=await request(prefix+'/tasks/'+task.id);setTaskDetails(previous=>({...previous,[task.id]:value}));
      })}>读取此任务结果与证据</button>
      {!task.exit_confirmed&&<div>
        <button type="button" disabled={busy} onClick={()=>control(task,'stop')}>请求取消，不视为已停止</button>
        <button type="button" className="secondary" disabled={busy} onClick={()=>control(task,'reconcile')}>核对原资源，不重跑</button>
      </div>}
      <p className="http-artifact-links">{Object.keys(task.artifacts).map(name=><a key={name} href={artifact(task.id,name)}>{name}</a>)}</p>
      {task.result&&<div><p>{task.result.conclusion}</p>
        {task.result.upstream_gaps?.map((gap,i)=><p key={i}>上游范围保留：{gap.engine} · {gap.alert_ref} · {gap.reason}</p>)}
        <ul>{task.result.coverage.map((row,i)=><li key={i}>规则{row.rule_id||row.alert_ref}{row.engine?' · '+row.engine:''}：适用{row.applicable_entries}条，观察{row.observation_count}条；{row.state}；不作阴性确认</li>)}</ul>
        {task.result.observations.length>100&&<p>共{task.result.observations.length}条候选，页面显示前100条；完整集合保留在result.json。</p>}
        {task.result.observations.slice(0,100).map(row=><details key={row.id}><summary>{row.title} · {row.alert_ref} · {row.conclusion}</summary>
          {row.explanation&&<p>{row.explanation}</p>}
          <dl><dt>生产者/规则</dt><dd>{row.engine} {row.engine_version} · {row.rule_package} · {row.rule_id||row.alert_ref}</dd>
            <dt>关联编号含义</dt><dd>{row.producer_kind==='first_party_header_fact'?'10021仅为关联分类；这是平台独立判定，不是ZAP告警':'ZAP原告警编号'}</dd>
            <dt>来源/目标版本</dt><dd>{row.source_kind} · {row.target_version}</dd>
            <dt>消息证据</dt><dd>{row.source_pointer} · {row.message_id?('ZAP消息'+row.message_id):'投影原件直接定位，不声明ZAP消息'}</dd>
            <dt>生产原件位置</dt><dd>{row.raw_artifact||'stdout.json'}{row.raw_pointer}</dd></dl>
          <p>这是HTTP消息定位，不是源码行号，也不是漏洞确认。</p>
          <a href={'/api/security/v1/http/tasks/'+task.id+'/observations/'+row.id}>查看此候选对应的消息头证据JSON</a>
          <ul>{row.limitations.map((text,i)=><li key={i}>{text}</li>)}</ul>
        </details>)}
      </div>}
    </article>;})}
  </section>;
}

