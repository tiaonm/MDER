// 来源绑定的解释与复核意见界面；原工具观察不改写，也不跨运行继承人工意见。
import React, {useEffect, useRef, useState} from 'react';
import {request} from './api.js';

const labels={needs_context:'需补材料',retain_candidate:'保留候选意见',false_positive:'误报意见',not_applicable:'不适用意见'};

// 快照／问题变化使旧load响应失效，选中occurrence决定复核所绑定的原结果摘要。
export default function FindingAssessment({snapshotId,issueId,occurrenceId}) {
  const [data,setData]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
  const [decision,setDecision]=useState('needs_context'),[reason,setReason]=useState(''),[evidence,setEvidence]=useState(''),[pending,setPending]=useState(null),[origin,setOrigin]=useState('operator');
  const serial=useRef(0),current=useRef(null);
  const path=`/projects/${snapshotId}/findings/${issueId}`;
  async function load(){
    const token=++serial.current;setBusy(true);setError('');
    try {const value=await request(path+'/assessment');if(token===serial.current)setData(value);}
    catch(exc){if(token===serial.current)setError(exc.message);}
    finally {if(token===serial.current)setBusy(false);}
  }
  useEffect(()=>{load();return()=>{++serial.current;};},[snapshotId,issueId]);
  const row=data?.occurrences.find(item=>item.id===occurrenceId);
  current.current=row;
  // 首次固定原观察、前件版本和请求键；失败保留pending以重放同一请求，不据网络异常判定未保存。
  async function save(event){
    event.preventDefault();if(!row)return;
    const body=pending?.body || {schema:'security-review-request/v1',occurrence_id:row.id,expected_result_sha256:row.result_ref.sha256,
      expected_previous_id:row.reviews[0]?.id || null,decision,reason,evidence_note:evidence,origin};
    const intent=pending || {key:'security-review-'+crypto.randomUUID(),body};setPending(intent);setBusy(true);setError('');
    try {
      const saved=await request(path+'/reviews',{body:intent.body,key:intent.key});
      setPending(null);setReason('');setEvidence('');setNotice(`已追加第${saved.revision}版意见；原观察未改写。`);
      await load();
    }catch(exc){setError(exc.message+' 保留同一次请求；先刷新核对，不能据报错推定未保存。');}
    finally{setBusy(false);}
  }
  // 没有对应原观察时不给复核表单，避免对缺失来源追加无绑定意见。
  if(!row)return <section className="finding-assessment"><h4>平台解释与复核意见</h4>{error?<p className="sec-error">{error}</p>:<p>正在读取有来源的解释…</p>}<button type="button" className="secondary" disabled={busy} onClick={load}>刷新解释与复核</button></section>;
  const explanation=row.explanation;
  return <section className="finding-assessment" aria-label="问题解释与复核意见" aria-busy={busy}>
    <header><h4>平台解释 · {explanation.title}</h4><button type="button" className="secondary" disabled={busy} onClick={load}>刷新解释与复核</button></header>
    {error&&<p className="sec-error" role="alert">{error} 当前保留上次读取内容，不补为已核实。</p>}{notice&&<p className="sec-notice" role="status">{notice}</p>}
    <small>解释版本 {explanation.version} · {explanation.origin}；绑定当前所选原观察，不替换其原文。</small>
    <h4>已核事实</h4><ul>{explanation.facts.map((text,index)=><li key={index}>{text}</li>)}</ul>
    <h4>可能影响（尚需条件成立）</h4><p>{explanation.possible_impact}</p>
    <h4>可能误报或不适用的条件</h4><ul>{explanation.possible_false_positive_conditions.map((text,index)=><li key={index}>{text}</li>)}</ul>
    <h4>改进建议</h4><ul>{explanation.recommended_improvements.map((text,index)=><li key={index}>{text}</li>)}</ul>
    <h4>待补材料</h4><ul>{explanation.needs_confirmation.map((text,index)=><li key={index}>{text}</li>)}</ul>
    <details><summary>解释依据与边界</summary><p>{explanation.notice}</p><ul>{explanation.references.map(url=><li key={url}><a href={url} target="_blank" rel="noreferrer">{url}</a></li>)}</ul><pre>{JSON.stringify(explanation.evidence,null,2)}</pre></details>
    <p className="sec-notice">本复核视图的准确率、召回率与漏项率：未知。{data.accuracy.reason}</p>
    <h4>来源绑定的复核意见（只追加）</h4><p>仅绑定当前任务和原观察；源码依据复核与操作者意见分别标明，不是独立人工验收；不会将工具候选改成已确认漏洞。</p>
    {!data.assessment_schema_ready&&<p className="sec-error">复核表未显式准备；未自动迁移，解释及旧结果仍可阅读。</p>}
    <form onSubmit={save}>
      {data.snapshot.calibration&&<label>意见来源<select aria-label="意见来源" value={origin} disabled={busy||Boolean(pending)} onChange={event=>setOrigin(event.target.value)}><option value="operator">操作者意见</option><option value="automated_acceptance">校准工程验收（非实际项目判断）</option></select></label>}
      <label>复核意见<select aria-label="复核意见" value={decision} disabled={busy||Boolean(pending)} onChange={event=>setDecision(event.target.value)}>{Object.entries(labels).map(([id,text])=><option key={id} value={id}>{text}</option>)}</select></label>
      <label>复核理由<textarea aria-label="复核理由" required maxLength={4000} value={reason} disabled={busy||Boolean(pending)} onChange={event=>setReason(event.target.value)}/></label>
      <label>依据说明<textarea aria-label="依据说明" required maxLength={4000} value={evidence} disabled={busy||Boolean(pending)} onChange={event=>setEvidence(event.target.value)} placeholder="说明原证据为何支持该意见；不需要重填平台已经分析的来源和缺口"/></label>
      <button type="submit" disabled={busy||Boolean(error)||!data.assessment_schema_ready||!row.source_evidence.available||!reason.trim()||!evidence.trim()}>{pending?'继续同一次复核请求':'追加复核意见'}</button>
      {pending&&<button type="button" className="secondary" disabled={busy} onClick={()=>{setPending(null);setNotice('只结束本页重试标识；已保存的记录未删除。');}}>结束本页请求，保留记录</button>}
    </form>
    <details className="review-history"><summary>该次原观察的复核历史（{row.reviews.length}）</summary>
      {row.reviews.map(record=><article className="sec-task" key={record.id}><strong>第{record.revision}版 · {labels[record.decision]}</strong><p>{record.reason}</p><p>依据：{record.evidence_note}</p><small>{record.actor} · {record.origin==='source_review'?'源码依据复核（非独立人工验收）':record.origin} · {record.created_at}</small><code>{record.id}</code>{!record.basis_current&&<p className="sec-error">当前依据未闭合；保留历史意见但不当作现状。</p>}</article>)}
      {!row.reviews.length&&<p>还没有该次原观察的意见；没有从其他版本继承。</p>}
    </details>
  </section>;
}
