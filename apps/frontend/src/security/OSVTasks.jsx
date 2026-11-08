// 依赖公告任务面板；公告匹配候选、分析状态与真实进程收尾独立，不把零匹配表述为安全。
import React, {useEffect, useRef, useState} from 'react';
import {request} from './api.js';
import './tasks.css';

const terminal = new Set(['completed','failed','cancelled','timed_out']);
const labels = {queued:'已排队',preparing:'准备输入',launching_suspended:'绑定进程身份',running:'正在检查',collecting:'保存结果',stopping:'正在停止',completed:'运行结束',failed:'失败',cancelled:'已取消',timed_out:'已超时',execution_unknown:'状态待核'};
const artifactLabels = {'request.json':'请求与输入绑定','invocation.json':'实际参数','input-compatibility.json':'输入兼容与原件映射','stdout.json':'原始OSV JSON','stderr.log':'原始运行日志','result.json':'组件与公告记录','process-receipt.json':'退出与清理回执'};
const base = '/api/security/v1';

export default function OSVTasks({snapshotId}) {
  const [ready,setReady] = useState(null), [tasks,setTasks] = useState([]), [error,setError] = useState('');
  const [notice,setNotice] = useState(''), [busy,setBusy] = useState(false), [confirmed,setConfirmed] = useState(false);
  const [tasksKnown,setTasksKnown] = useState(false);
  const [observations,setObservations] = useState({});
  const alive = useRef(true), pending = useRef(null);
  const storageKey = `security-osv-request-${snapshotId}`;
  useEffect(()=>{
    alive.current=true;
    try {const value=sessionStorage.getItem(storageKey);if(value && /^[0-9a-f-]{36}$/.test(value)) pending.current=value;} catch {}
    async function initial() {
      try {const value=await request(`/projects/${snapshotId}/osv-readiness`);if(alive.current)setReady(value);}
      catch(e){if(alive.current)setError(e.message);}
    }
    initial();
    let timer;
    async function poll() {
      try {const value=await request('/tasks');if(alive.current){setTasks(value.items);setTasksKnown(true);}}
      catch(e){if(alive.current){setTasksKnown(false);setError(e.message);}}
      if(alive.current)timer=setTimeout(poll,3000);
    }
    poll();
    return ()=>{alive.current=false;clearTimeout(timer);};
  },[snapshotId]);
  // 只读重新取得当前工具／计划及任务台账，读取失败不会自动准备环境。
  async function refresh() {
    setError('');setBusy(true);
    try {setReady(await request(`/projects/${snapshotId}/osv-readiness`));setTasks((await request('/tasks')).items);setTasksKnown(true);}
    catch(e){setError(e.message);}finally{setBusy(false);}
  }
  // 未完整读台账或未确认联网时不提交；重放键先保留，服务端仍须核本次输入和工具摘要。
  async function start() {
    if(!ready?.ready || !confirmed || busy || !tasksKnown) return;
    setError('');setNotice('');setBusy(true);
    pending.current=pending.current || crypto.randomUUID();
    try {sessionStorage.setItem(storageKey,pending.current);} catch {}
    try {
      const value=await request('/tasks',{key:`security-osv-${pending.current}`,body:{schema:'security-run-request/v2',snapshot_id:snapshotId,expected_plan_sha256:ready.expected_plan_sha256,expected_tool_sha256:ready.tool.expected_sha256,engines:['osv-scanner'],network_confirmed:true}});
      setNotice(`已返回任务 ${value.id}；提交响应不等于检查完成。`);
      pending.current=null;try {sessionStorage.removeItem(storageKey);} catch {}
      setTasks((await request('/tasks')).items);
      setTasksKnown(true);
    }catch(e){setError(`${e.message} 请求标识已保留，可用同一项目继续同一次请求。`);}finally{setBusy(false);}
  }
  // 取消请求与实际停止分开，显式核清只针对原任务，不在此补做分析。
  async function control(task,kind) {
    setBusy(true);setError('');
    try {await request(`/tasks/${task.id}/${kind}`,{body:{schema:'security-task-control/v1'},key:`security-${kind}-${task.id}`});setNotice(kind==='stop'?'停止请求已保存；等待实际退出和清理回执。':'核对请求已返回，请查看最新任务事实。');setTasks((await request('/tasks')).items);}
    catch(e){setError(e.message);}finally{setBusy(false);}
  }
  // 结果原件按任务读取并缓存展示，下载／查看本身不产生新检查。
  async function showResult(task) {
    try {const value=await request(`/tasks/${task.id}/artifacts/result.json`);setObservations(old=>({...old,[task.id]:value}));}
    catch(e){setError(e.message);}
  }
  // 即使登记状态终结，只要当前观察未知或资源回执未闭合仍阻止新任务。
  const active = tasks.some(task=>!terminal.has(task.observed_status) || task.cleanup_state!=='released_evidence_retained');
  return <section className="sec-card sec-osv"><header><h2>OSV依赖检查 · 阶段3</h2><button className="secondary" disabled={busy} onClick={refresh}>刷新执行条件</button></header>
    <p>原导入计划保持不变。下面按当前工具字节和本次输入核依赖检查条件；源码检查使用独立Semgrep面板。</p>
    {error && <p className="sec-error" role="alert">{error}</p>}{notice && <p className="sec-notice" role="status">{notice}</p>}
    {ready ? <><p>OSV {ready.tool.version}：{ready.tool.reason}</p><p>任务表：{ready.task_schema_ready?'已准备':'尚未准备'}；可准入依赖文件：{ready.inputs.length}。</p>
      <ul>{ready.inputs.map(row=><li key={row.path}><code>{row.path}</code> · SHA256 {row.sha256}</li>)}{ready.gaps.map((gap,i)=><li key={i}>{gap}</li>)}</ul>
      <label className="sec-confirm"><input type="checkbox" checked={confirmed} disabled={busy} onChange={e=>setConfirmed(e.target.checked)}/>{ready.network_notice}我确认开始这次依赖检查。</label>
      <button disabled={busy || !confirmed || !ready.ready || active || !tasksKnown} onClick={start}>{pending.current?'继续同一次请求':'开始依赖检查'}</button>
      {pending.current && <button className="secondary" disabled={busy || active} onClick={()=>{pending.current=null;try{sessionStorage.removeItem(storageKey);}catch{}setNotice('只结束本页请求标识；服务器任务和原件未删除。下一次会创建新请求。');}}>结束本页请求，保留原件</button>}
      {active && <p>已有任务活动或责任待核，不能另起任务；可查看任务、请求停止或显式核对收尾。</p>}
      {!tasksKnown && <p>任务台账尚未完整读取，不当作没有任务；暂不开放开始。</p>}
    </> : <p>正在读取当前条件；读取失败不当作已就绪。</p>}
    <h3>本项目任务记录</h3>
    {tasks.filter(task=>task.snapshot_id===snapshotId && (task.engine || 'osv-scanner')==='osv-scanner').map(task=>{
      const result=observations[task.id], ended=terminal.has(task.status);
      return <article className="sec-task" key={task.id}><h4><code>{task.id}</code> · {labels[task.observed_status] || task.observed_status}</h4>
        <dl><dt>登记</dt><dd>{task.index_state==='committed'?'已提交任务':'未提交原件，不当作一次执行'}</dd><dt>结果解析</dt><dd>{task.analysis_state}</dd><dt>退出已确认</dt><dd>{task.exit_confirmed?'是':'未确认'}</dd><dt>资源收尾</dt><dd>{task.cleanup_state==='released_evidence_retained'?'进程/占用已释放，输入及证据保留':task.cleanup_state}</dd><dt>停止请求</dt><dd>{task.cancel_requested?'已收到；实际状态以上述回执为准':'未请求'}</dd><dt>退出码</dt><dd>{task.exit_code ?? '尚无'}</dd></dl>
        {task.note && <p className="sec-notice">{task.note}</p>}
        {task.error && <p className="sec-error">{task.error}</p>}
        {task.result && <p>组件 {task.result.package_count} 条 · 公告匹配候选 {task.result.observation_count} 条。{task.result.conclusion}</p>}
        {!ended && <button className="secondary" disabled={busy} onClick={()=>control(task,'stop')}>请求停止</button>}
        {(task.observed_status==='execution_unknown' || task.status==='execution_unknown') && <button className="secondary" disabled={busy} onClick={()=>control(task,'reconcile')}>核对中断任务收尾</button>}
        {task.result && <button className="secondary" onClick={()=>showResult(task)}>查看组件与公告</button>}
        {ended && <ul>{Object.keys(task.artifacts).map(name=><li key={name}><a href={`${base}/tasks/${task.id}/artifacts/${name}`} download>{artifactLabels[name] || name}</a> · {task.artifacts[name].bytes} 字节 · SHA256 <code>{task.artifacts[name].sha256}</code></li>)}</ul>}
        {result && <details open><summary>结果明细（前100条，完整内容见下载）</summary><p>{result.coverage} · {result.analysis_state}</p><ul>{result.gaps.map((gap,i)=><li key={i}>{gap}</li>)}</ul>
          {result.observations.slice(0,100).map((row,i)=><div className="sec-observation" key={`${row.fingerprint}-${i}`}><strong>{row.id} · {row.package.name} {row.package.version}</strong><p>{row.summary}</p><p><code>{row.source.path}</code> · {row.classification}</p></div>)}
          <details><summary>组件清单前100条</summary><ul>{result.packages.slice(0,100).map((row,i)=><li key={i}>{row.ecosystem} · {row.name} {row.version} · {row.source.path}</li>)}</ul></details>
        </details>}
      </article>;
    })}
    <p>退出码1可能表示命中公告，不单独当工具故障；仍须原JSON可解析。零匹配不代表项目安全。原始输出可能含本机路径，只是本地原件，不是已清洗客户报告。</p>
  </section>;
}
