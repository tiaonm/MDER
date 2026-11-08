// 源码静态候选执行面板；固定引擎／规则与本次源范围独立绑定，原始结果和清理责任分列。
import React, {useEffect, useRef, useState} from 'react';
import {request} from './api.js';
import './tasks.css';
import SQLRuleSelection from './SQLRuleSelection.jsx';
import ProcessCryptoRuleSelection from './ProcessCryptoRuleSelection.jsx';

const terminal=new Set(['completed','failed','cancelled','timed_out']);
const labels={queued:'已排队',preparing:'准备源码副本',creating_container:'创建受限容器',container_created:'容器身份已核',running:'正在检查',collecting:'保存结果',stopping:'正在停止',completed:'运行结束',failed:'失败',cancelled:'已取消',timed_out:'已超时',execution_unknown:'状态待核'};
const artifactLabels={'request.json':'请求与来源绑定','invocation.json':'实际参数与隔离profile','source-manifest.json':'本次源码范围','rulepack-manifest.json':'实际规则包身份','stdout.json':'原始Semgrep JSON','stderr.log':'原始运行日志','result.json':'源码候选与覆盖缺口','container-receipt.json':'容器退出与移除回执','management-index.json':'管理命令原件索引','reconciliation.json':'中断收尾核对回执'};

export default function SemgrepTasks({snapshotId}) {
  const [ready,setReady]=useState(null),[tasks,setTasks]=useState([]),[known,setKnown]=useState(false);
  const [busy,setBusy]=useState(false),[confirmed,setConfirmed]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
  const [results,setResults]=useState({}),[hasPending,setHasPending]=useState(false);
  const alive=useRef(true),pending=useRef(null),storageKey=`security-semgrep-request-${snapshotId}`;
  useEffect(()=>{
    alive.current=true;
    try {const v=sessionStorage.getItem(storageKey);if(v && /^[0-9a-f-]{36}$/.test(v)){pending.current=v;setHasPending(true);}} catch {}
    request(`/projects/${snapshotId}/semgrep-readiness`).then(v=>{if(alive.current)setReady(v);}).catch(e=>{if(alive.current)setError(e.message);});
    let timer;
    async function poll(){
      try {const v=await request('/tasks');if(alive.current){setTasks(v.items);setKnown(true);}}
      catch(e){if(alive.current){setKnown(false);setError(e.message);}}
      if(alive.current)timer=setTimeout(poll,3000);
    }
    poll();return ()=>{alive.current=false;clearTimeout(timer);};
  },[snapshotId]);
  // 刷新只读准备条件和台账，不自动拉镜像、换规则或启动工具。
  async function refresh(){
    setBusy(true);setError('');
    try {setReady(await request(`/projects/${snapshotId}/semgrep-readiness`));setTasks((await request('/tasks')).items);setKnown(true);}
    catch(e){setError(e.message);}finally{setBusy(false);}
  }
  // 明确确认且台账已知后才提交固定摘要；失败保留同一次重放键，不据网络报错重新创建。
  async function start(){
    if(!ready?.ready || !confirmed || busy || !known)return;
    setBusy(true);setError('');setNotice('');pending.current=pending.current || crypto.randomUUID();setHasPending(true);
    try{sessionStorage.setItem(storageKey,pending.current);}catch{}
    try{
      const value=await request('/tasks',{key:`security-semgrep-${pending.current}`,body:{schema:'security-run-request/v3',snapshot_id:snapshotId,expected_plan_sha256:ready.expected_plan_sha256,expected_image_id:ready.tool.image_id,expected_rule_pack_sha256:ready.rule_pack.sha256,engines:['semgrep-ce'],local_confirmed:true}});
      setNotice(`已返回任务 ${value.id}；不是检查完成或安全结论。`);
      pending.current=null;setHasPending(false);try{sessionStorage.removeItem(storageKey);}catch{}
      setTasks((await request('/tasks')).items);setKnown(true);
    }catch(e){setError(`${e.message} 请求标识已保留；可继续同一次请求，不自动改引擎或规则。`);}finally{setBusy(false);}
  }
  // 取消ACK不等于容器退出，显式核清也不补造原分析结果。
  async function control(task,kind){
    setBusy(true);setError('');
    try{
      await request(`/tasks/${task.id}/${kind}`,{key:`security-${kind}-${task.id}`,body:{schema:'security-task-control/v1'}});
      setNotice(kind==='stop'?'停止请求已保存；等待原容器退出和移除事实。':'已返回核对响应；不会补造原分析。');setTasks((await request('/tasks')).items);
    }catch(e){setError(e.message);}finally{setBusy(false);}
  }
  // 按原任务读取已有归一结果；前100条仅展示，完整集合留在原件。
  async function show(task){
    try{const value=await request(`/tasks/${task.id}/artifacts/result.json`);setResults(old=>({...old,[task.id]:value}));}catch(e){setError(e.message);}
  }
  // 全任务台账里的未知或保留责任都阻止开始，不将未读完整台账视作没有任务。
  const active=tasks.some(t=>!terminal.has(t.observed_status)||t.cleanup_state!=='released_evidence_retained');
  const own=tasks.filter(t=>t.snapshot_id===snapshotId && t.engine==='semgrep-ce');
  return <section className="sec-card sec-semgrep"><header><h2>Semgrep源码检查 · 阶段4</h2><button className="secondary" disabled={busy} onClick={refresh}>刷新源码检查条件</button></header>
    <p>只读Python/JavaScript副本，固定首包8规则；不安装依赖、不运行项目、不加载项目规则，容器网络关闭。旧计划和旧OSV结果不改写。</p>
    {error&&<p className="sec-error" role="alert">{error}</p>}{notice&&<p className="sec-notice" role="status">{notice}</p>}
    {ready ? <>
      <p>Semgrep CE {ready.tool.version}：{ready.tool.reason}</p><p>规则包 {ready.rule_pack.id}：{ready.rule_pack.validation}</p>
      <p>新任务执行环境：{ready.execution_profile || '未提供，需刷新版本'}；旧任务不自动升级。</p>
      <p>本次选择 {ready.inputs.length} 份源码；任务表{ready.task_schema_ready?'已准备':'尚未准备'}。准备回执不证明Docker当前活动，启动时会核实际镜像。</p>
      <details><summary>工具与规则身份</summary><p><code>{ready.tool.image}</code></p><p>固定config摘要 <code>{ready.tool.config_digest || ready.tool.image_id}</code></p><p>固定manifest摘要 <code>{ready.tool.manifest_digest}</code></p><p>Docker返回ID（准备回执） <code>{ready.tool.docker_image_id || '尚未准备'}</code></p><p>规则包SHA256 <code>{ready.rule_pack.sha256}</code></p>
        <ul>{ready.rule_pack.rules.map(r=><li key={r.id}><strong>{r.id}</strong> · {r.language} · {r.cwe}<p>{r.model}</p><p>{r.limitation}</p></li>)}</ul></details>
      <details><summary>本次源码与限制</summary><ul>{ready.inputs.slice(0,100).map(r=><li key={r.path}>{r.path} · {r.sha256}</li>)}</ul><p>前100份为展示，完整集合保存在新任务原件。</p><ul>{ready.gaps.map((g,i)=><li key={i}>{g}</li>)}</ul></details>
      <label className="sec-confirm"><input type="checkbox" checked={confirmed} disabled={busy} onChange={e=>setConfirmed(e.target.checked)}/>{ready.notice}我确认开始本次源码检查。</label>
      <button disabled={busy||!ready.ready||!confirmed||!known||active} onClick={start}>{hasPending?'继续同一次源码请求':'开始源码检查'}</button>
      {hasPending&&<button className="secondary" disabled={busy||active} onClick={()=>{pending.current=null;setHasPending(false);try{sessionStorage.removeItem(storageKey);}catch{}setNotice('只结束本页请求标识；服务器原件保留。');}}>结束本页请求，保留原件</button>}
      {active&&<p>已有任务活动或责任待核；不能同时启动OSV或Semgrep。</p>}{!known&&<p>任务台账未读完整，不能当作没有任务。</p>}
    </> : <p>正在读取条件；读取失败不当作已就绪。</p>}
    <SQLRuleSelection snapshotId={snapshotId} active={active||busy} known={known} refresh={refresh}/>
    <ProcessCryptoRuleSelection key={snapshotId} snapshotId={snapshotId} active={active||busy} known={known} refresh={refresh}/>
    <h3>本快照源码检查记录</h3>{!own.length&&<p>尚无本快照的源码任务；不会继承旧快照成绩或自动启动。</p>}
    {own.map(task=>{const result=results[task.id],ended=terminal.has(task.status);return <article className="sec-task" key={task.id}>
      <h4><code>{task.id}</code> · {labels[task.observed_status]||task.observed_status}</h4>
      <dl><dt>登记</dt><dd>{task.index_state==='committed'?'已提交任务':'未提交原件，不当作执行'}</dd><dt>解析</dt><dd>{task.analysis_state}</dd><dt>退出确认</dt><dd>{task.exit_confirmed?'是':'未确认'}</dd><dt>资源</dt><dd>{task.cleanup_state==='released_evidence_retained'?'容器/运行占用已释放，源码副本与证据保留':task.cleanup_state}</dd><dt>停止请求</dt><dd>{task.cancel_requested?'已收到；不等于退出':'未请求'}</dd><dt>容器ID</dt><dd><code>{task.container?.id||'尚无已核身份'}</code></dd><dt>退出码</dt><dd>{task.exit_code??'尚无'}</dd></dl>
      {task.note&&<p className="sec-notice">{task.note}</p>}{task.error&&<p className="sec-error">{task.error}</p>}
      {task.result&&<p>已选择 {task.result.selected_file_count} 份／引擎报告处理 {task.result.scanned_file_count} 份；候选 {task.result.observation_count} 条。{task.result.conclusion}</p>}
      {!ended&&<button className="secondary" disabled={busy} onClick={()=>control(task,'stop')}>请求停止源码检查</button>}
      {task.observed_status==='execution_unknown'&&<button className="secondary" disabled={busy} onClick={()=>control(task,'reconcile')}>核对中断任务收尾</button>}
      {task.result&&<button className="secondary" onClick={()=>show(task)}>查看源码候选与缺口</button>}
      {ended&&<ul>{Object.entries(task.artifacts).map(([name,ref])=><li key={name}><a href={`/api/security/v1/tasks/${task.id}/artifacts/${name}`} download>{artifactLabels[name]||name}</a> · {ref.bytes} 字节 · SHA256 <code>{ref.sha256}</code></li>)}</ul>}
      {result&&<details open><summary>本次候选（前100条；完整结果见下载）</summary><p>实际包：{result.rule_pack} · {result.rule_pack_sha256}</p><p>{result.coverage}</p><ul>{result.gaps.map((g,i)=><li key={i}>{g}</li>)}</ul>
        <p>未处理源码 {result.unscanned_files.length} 份；引擎事项 {result.tool_errors.length} 项。</p>
        {result.observations.slice(0,100).map((row,i)=><div className="sec-observation" key={`${row.fingerprint}-${i}`}><strong>{row.rule_id} · {row.cwe} · 待复核</strong><p>{row.summary}</p><p><code>{row.source.path}</code> · 行 {row.start.line}–{row.end.line} · SHA256 {row.source.sha256}</p><pre style={{whiteSpace:'pre-wrap'}}>{row.context.text}</pre><p>{row.limitation}</p></div>)}
      </details>}
    </article>;})}
    <p>没有自动修复或运行时确认。失败、空输出、未知版本不能当作零候选成功。原始输出可能包含源码或本机路径，只用于本地证据，不是已清洗客户报告。</p>
  </section>;
}
