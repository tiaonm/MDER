// 修复声明、独立新运行及观察对比分开记录；未再观察到不是自动确认修复。
import React,{useEffect,useRef,useState} from 'react';
import {request} from './api.js';
import './repairs.css';

const labels={still_observed:'仍观察到',not_observed:'未再观察到',newly_observed:'新观察到',incomparable:'无法比较'};
const states={planned:'计划处理',applied:'声明已改（非确认修复）',needs_context:'待补资料'};
function download(value){
  const url=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)],{type:'application/json'}));
  const a=document.createElement('a');a.href=url;a.download=value.id+'-comparison.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
// 展示两侧来源、方法身份和覆盖差异，分页只是阅读范围，不改变完整比较原件。
function Report({report}){
  const [filter,setFilter]=useState(''),[page,setPage]=useState(0);
  const rows=report.delta.rows.filter(row=>!filter||row.status===filter),shown=rows.slice(page*40,page*40+40);
  return <article className="retest-report" aria-label="复测对比报告">
    <header><h4>本次对应观察：{report.delta.focus.label}</h4><button type="button" className="secondary" onClick={()=>download(report)}>下载本次对比JSON</button></header>
    <p className="sec-notice"><strong>没有自动确认修复。</strong>{report.delta.focus.reason} {report.notice}</p>
    <p>比较记录 <code>{report.id}</code> · 处理记录第{report.repair_revision}版 · {report.created_at}</p>
    <div className="repair-pair">{[['base','旧运行'],['target','新运行']].map(([key,name])=><section key={key}><h4>{name}</h4><code>{report[key].task_id}</code><p>来源 {report[key].snapshot.id}</p><small>源码SHA {report[key].snapshot.source_sha256}<br/>结果SHA {report[key].result_sha256||'没有正常归一结果'}</small><p>{report[key].status} · {report[key].cleanup_state}</p>
      <details><summary>{name}的工具、规则、区间与覆盖</summary><pre>{JSON.stringify({identity:report[key].identity,coverage:report[key].coverage},null,2)}</pre>
        {report[key].artifacts.map(ref=><p key={ref.artifact}><a href={ref.download_url} download>{ref.artifact}</a> · SHA {ref.sha256}</p>)}
      </details></section>)}</div>
    {Boolean(report.delta.basis_changes.length)&&<p className="sec-error">工具、规则或环境身份变化/未知，保留不可比较，不继承旧结论。</p>}
    <p>{Object.entries(report.delta.counts).map(([name,n])=>`${labels[name]} ${n}`).join(' / ')}。计数是观察对应项，不是已修复漏洞数。</p>
    <details><summary>来源和覆盖差异</summary><pre>{JSON.stringify({source:report.delta.source_delta,basis:report.delta.basis_changes,base_excluded:report.delta.base_excluded,target_excluded:report.delta.target_excluded},null,2)}</pre></details>
    <details><summary>两侧保留的覆盖缺口（{report.delta.gaps.length}）</summary><ul>{report.delta.gaps.map((gap,i)=><li key={i}>{gap}</li>)}</ul></details>
    <label>比较分类筛选<select aria-label="比较分类筛选" value={filter} onChange={e=>{setFilter(e.target.value);setPage(0);}}><option value="">全部</option>{Object.entries(labels).map(([name,text])=><option key={name} value={name}>{text}</option>)}</select></label>
    <p>匹配{rows.length}项，当前显示{shown.length}项；完整内容见本次JSON。</p>
    <div className="repair-table-scroll"><table><thead><tr><th>旧观察</th><th>新观察</th><th>对应情况与依据</th></tr></thead><tbody>{shown.map((row,i)=><tr key={i}>
      <td>{row.base?<><code>{row.base.code}</code><p>{row.base.source.path}{row.base.start?':'+row.base.start.line:''}</p><a href={row.base.raw_ref.download_url} download>旧原JSON</a></>:'没有已匹配旧观察'}</td>
      <td>{row.target.map(item=><div key={item.id}><code>{item.code}</code><p>{item.source.path}{item.start?':'+item.start.line:''}</p><a href={item.raw_ref.download_url} download>新原JSON</a></div>)}{!row.target.length&&'没有已匹配新观察'}</td>
      <td><strong>{row.label}</strong><p>{row.reason}</p>{Boolean(row.related_target.length)&&<small>另有{row.related_target.length}个相关候选，不强行归并。</small>}</td>
    </tr>)}</tbody></table></div>
    <div className="repair-pagination"><button type="button" disabled={!page} onClick={()=>setPage(page-1)}>上一组比较</button><span>第{page+1}组</span><button type="button" disabled={(page+1)*40>=rows.length} onClick={()=>setPage(page+1)}>下一组比较</button></div>
  </article>;
}

export default function RepairWorkbench({snapshotId,issueId,occurrence}){
  const [data,setData]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
  const [targetId,setTargetId]=useState(''),[targetPath,setTargetPath]=useState(occurrence.source.path);
  const [status,setStatus]=useState('planned'),[summary,setSummary]=useState(''),[note,setNote]=useState(''),[origin,setOrigin]=useState('operator');
  const [repairId,setRepairId]=useState(''),[taskId,setTaskId]=useState(''),[reportId,setReportId]=useState(''),[pending,setPending]=useState(null);
  const serial=useRef(0);const path=`/projects/${snapshotId}/findings/${issueId}/repairs`;
  // 按序号仅应用当前读取，保留的旧内容有错误说明，不把读取失败当空历史。
  async function load(){
    const token=++serial.current;setBusy(true);setError('');
    try{const value=await request(path);if(token===serial.current)setData(value);}
    catch(exc){if(token===serial.current)setError(exc.message);}
    finally{if(token===serial.current)setBusy(false);}
  }
  useEffect(()=>{load();return()=>{++serial.current;};},[snapshotId,issueId]);
  const history=(data?.repairs||[]).filter(row=>row.base.id===occurrence.id).sort((a,b)=>b.revision-a.revision);
  const selectedRepair=history.find(row=>row.id===repairId)||history[0];
  const target=data?.targets.find(row=>row.id===targetId);
  const tasks=(data?.tasks||[]).filter(row=>row.snapshot_id===selectedRepair?.target_snapshot.id&&row.id!==occurrence.task_id);
  const reports=(data?.comparisons||[]).filter(row=>history.some(item=>item.id===row.repair_id));
  const report=reports.find(row=>row.id===reportId)||reports[0];
  useEffect(()=>{setTaskId('');},[selectedRepair?.id]);
  // 第一次固定操作类型／路径／body／key，失败保留pending；另一类写操作不能覆盖未知原请求。
  async function write(type,endpoint,body){
    const intent=pending||{type,path:endpoint,body,key:'security-retest-'+crypto.randomUUID()};
    if(intent.type!==type)return;setPending(intent);setBusy(true);setError('');
    try{const saved=await request(intent.path,{body:intent.body,key:intent.key});setPending(null);
      if(type==='repair'){setRepairId(saved.id);setSummary('');setNote('');setNotice(`已追加第${saved.revision}版处理记录；旧结果不变。`);}
      else{setReportId(saved.id);setNotice('已保存本次观察对比；没有运行引擎或自动确认修复。');}
      await load();
    }catch(exc){setError(exc.message+' 保留原请求标识；先刷新核对，不能据错误推断未提交。');}
    finally{setBusy(false);}
  }
  // 处理记录绑定原观察结果摘要、前版意见和明确新快照／路径，不按名称自动映射。
  function save(event){
    event.preventDefault();if(!target&&!pending)return;
    write('repair',path,pending?.body||{schema:'security-repair-request/v1',occurrence_id:occurrence.id,
      expected_result_sha256:occurrence.result_ref.sha256,expected_previous_id:history[0]?.id||null,
      target_snapshot_id:target.id,expected_target_source_sha256:target.source_sha256,expected_target_selection_sha256:target.selection_sha256,
      target_path:targetPath,status,summary,evidence_note:note,origin});
  }
  // 只选择关联新快照的独立任务并提交原请求／结果摘要，比较入口不重跑引擎。
  function compare(){
    const task=tasks.find(row=>row.id===taskId);if(!task&&!pending)return;
    write('compare',`/repairs/${selectedRepair.id}/compare`,pending?.body||{schema:'security-retest-compare/v1',target_task_id:task.id,
      expected_target_request_sha256:task.artifacts['request.json'].sha256,expected_target_result_sha256:task.artifacts['result.json']?.sha256||null});
  }
  return <section className="repair-workbench" aria-label="修复记录与复测对比" aria-busy={busy}>
    <header><h4>阶段7 · 修复记录与复测对比</h4><button type="button" className="secondary" disabled={busy} onClick={load}>刷新处理与比较</button></header>
    <p>关联当前这次原观察、新源码与独立新运行。声明已改不等于已确认修复；文件被排除、解析缺口或规则变化不能用来关闭问题。</p>
    {error&&<p role="alert" className="sec-error">{error} 旧记录继续保留，当前内容可能为上次读取。</p>}{notice&&<p className="sec-notice" role="status">{notice}</p>}
    {data&&!data.schema_ready&&<p className="sec-error">新修复表尚未显式准备；没有自动迁移，原结果不变。</p>}
    <form onSubmit={save}>
      <label>明确关联的新源码<select aria-label="明确关联的新源码" value={targetId} disabled={busy||Boolean(pending)} onChange={e=>setTargetId(e.target.value)}><option value="">选择已导入来源，不按名称自动关联</option>{data?.targets.map(row=><option key={row.id} value={row.id}>{row.name} · {row.version_label} · {row.id}</option>)}</select></label>
      {target&&<small>新来源SHA {target.source_sha256}；选择SHA {target.selection_sha256}{target.source_sha256===data.targets.find(row=>row.id===snapshotId)?.source_sha256?'；来源字节与旧版相同，不声称有源码改动。':''}</small>}
      <label>对应的新文件路径<input aria-label="对应的新文件路径" value={targetPath} disabled={busy||Boolean(pending)} onChange={e=>setTargetPath(e.target.value)} required maxLength={512}/></label>
      <label>处理状态<select aria-label="处理状态" value={status} disabled={busy||Boolean(pending)} onChange={e=>setStatus(e.target.value)}>{Object.entries(states).map(([id,text])=><option key={id} value={id}>{text}</option>)}</select></label>
      {data?.targets.find(row=>row.id===snapshotId)?.calibration&&<label>处理记录来源<select aria-label="处理记录来源" value={origin} disabled={busy||Boolean(pending)} onChange={e=>setOrigin(e.target.value)}><option value="operator">操作者声明</option><option value="automated_acceptance">校准工程验收（非实际项目处理）</option></select></label>}
      <label>处理说明<textarea aria-label="处理说明" value={summary} disabled={busy||Boolean(pending)} onChange={e=>setSummary(e.target.value)} required maxLength={4000}/></label>
      <label>处理依据<textarea aria-label="处理依据" value={note} disabled={busy||Boolean(pending)} onChange={e=>setNote(e.target.value)} required maxLength={4000}/></label>
      <button type="submit" disabled={busy||Boolean(error)||!data?.schema_ready||!target||!summary.trim()||!note.trim()||pending?.type==='compare'}>{pending?.type==='repair'?'继续同一次处理请求':'追加处理记录'}</button>
    </form>
    {pending&&<div><button type="button" disabled={busy} onClick={()=>write(pending.type,pending.path,pending.body)}>重试已保留的同一次请求</button><button type="button" disabled={busy} className="secondary" onClick={()=>{setPending(null);setNotice('只结束本页重试标识；服务器已保存的记录未删除。');}}>结束本页重试，保留原记录</button></div>}
    <details className="repair-history"><summary>当前原观察的处理历史（{history.length}）</summary>{history.map(row=><article key={row.id}><strong>第{row.revision}版 · {states[row.status]}</strong><p>{row.summary}</p><p>依据：{row.evidence_note}</p><small>{row.actor} · {row.origin} · {row.created_at}</small><p>旧SHA {row.base.source.sha256}<br/>新SHA {row.target_source?.sha256||'未纳入目标文件，保留覆盖缺口'}</p><a href={`/api/security/v1/repairs/${row.id}/source/base`} download>下载该记录旧文件</a>{row.target_source&&<> · <a href={`/api/security/v1/repairs/${row.id}/source/target`} download>下载该记录新文件</a></>}</article>)}</details>
    {selectedRepair&&<div className="repair-compare-controls">
      <label>本次依据的处理版本<select aria-label="本次依据的处理版本" value={selectedRepair.id} disabled={busy||Boolean(pending)} onChange={e=>setRepairId(e.target.value)}>{history.map(row=><option key={row.id} value={row.id}>第{row.revision}版 · {row.target_snapshot.name} · {row.id}</option>)}</select></label>
      <label>新来源的独立运行<select aria-label="新来源的独立运行" value={taskId} disabled={busy||Boolean(pending)} onChange={e=>setTaskId(e.target.value)}><option value="">选择确切的新任务</option>{tasks.map(row=><option key={row.id} value={row.id}>{row.engine} · {row.observed_status} · {row.created_at} · {row.id}</option>)}</select></label>
      {!tasks.length&&<p className="sec-notice">关联的新来源尚无独立新运行；保存处理记录不会执行引擎。先在该来源的执行面板完成检查，再刷新这里。</p>}
      <button type="button" disabled={busy||Boolean(error)||!taskId||pending?.type==='repair'} onClick={compare}>{pending?.type==='compare'?'继续同一次比较请求':'保存本次观察对比（不运行引擎）'}</button>
    </div>}
    {!!reports.length&&<label>保存的比较历史<select aria-label="保存的比较历史" value={report?.id||''} disabled={busy} onChange={e=>setReportId(e.target.value)}>{reports.map(row=><option key={row.id} value={row.id}>{row.created_at} · 处理第{row.repair_revision}版 · {row.delta.focus.label} · {row.id}</option>)}</select></label>}
    {report&&<Report key={report.id} report={report}/>}
  </section>;
}
