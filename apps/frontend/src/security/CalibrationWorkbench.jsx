// 固定对照的导入与既有结果评价界面；对照指标不作为客户项目的安全评分。
import React,{useEffect,useRef,useState} from 'react';
import {request} from './api.js';
import './assessment.css';

// null／undefined保持未知分母，不用0或100%掩盖不可评价状态。
const percent=value=>value===null||value===undefined?'未知/无分母':`${(100*value).toFixed(1)}%`;
const classNames={TP:'命中预期',FP:'误报对照',FN:'漏项对照',TN:'正常对照',unassessable:'不可评价'};

// 单元证据由用户显式定位，读取失败保留错误，不从替代文件补齐。
function CaseEvidence({evaluationId,caseId}){
  const [data,setData]=useState(null),[error,setError]=useState(''),[busy,setBusy]=useState(false);
  async function locate(){setBusy(true);setError('');try{setData(await request(`/calibration/evaluations/${evaluationId}/cases/${caseId}`));}catch(exc){setError(exc.message);}finally{setBusy(false);}}
  return <div><button type="button" className="secondary" disabled={busy} onClick={locate}>核对该单元来源</button>{error&&<p className="sec-error">{error} 未用替代文件补齐。</p>}
    {data&&<><small>SHA256 {data.source.sha256} · 行 {data.source.start_line}—{data.source.end_line}{data.source.truncated?'（片段受限，完整来源可下载）':''}</small><pre className="case-source-context">{data.source.text}</pre><a href={`/api/security/v1/calibration/evaluations/${evaluationId}/cases/${caseId}/source`} download>下载该单元来源文件</a><p>{data.notice}</p></>}</div>;
}

// 按冻结单元分层展示TP／FP／FN／TN及不可评价；导出是已有评价JSON，不产生新引擎运行。
function Report({value}){
  const [filter,setFilter]=useState('all');
  function download(){const url=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)],{type:'application/json'}));const anchor=document.createElement('a');anchor.href=url;anchor.download=value.id+'-evaluation.json';anchor.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
  return <article className="calibration-report" aria-label="固定对照评价报告">
    <header><h3>{value.dataset_name}</h3><button type="button" className="secondary" onClick={download}>下载评价JSON</button></header>
    <p className="sec-notice">这是有限对照集的成绩，不是实际项目安全评分。{value.overall_accuracy_reason}</p>
    <dl><dt>评价记录</dt><dd><code>{value.id}</code></dd><dt>对照版本</dt><dd>{value.dataset_version}<small>{value.dataset_sha256}</small></dd><dt>来源</dt><dd><code>{value.snapshot_id}</code><small>{value.source_sha256}</small></dd><dt>运行</dt><dd>{value.task_id}</dd><dt>引擎/适配器</dt><dd>{value.engine} {value.engine_version} / {value.adapter_version || '未记录'}</dd><dt>规则/工具身份</dt><dd>{value.rule_pack || '在线公告返回正文'}<small>{value.rule_pack_sha256 || value.tool_sha256}</small></dd><dt>查询/执行区间</dt><dd>{value.interval?.join(' → ') || '未记录'}</dd><dt>原结果摘要</dt><dd><code>{value.result_sha256}</code></dd></dl>
    {value.groups.map(group=><section className="calibration-metrics" key={group.id}><h4>{group.name}</h4><p>TP {group.counts.TP} / FP {group.counts.FP} / FN {group.counts.FN} / TN {group.counts.TN} / 不可评价 {group.counts.unassessable}</p>
      <p>查准率 {percent(group.precision)} · 召回率 {percent(group.recall)} · 正确分类率 {percent(group.accuracy)} · F1 {percent(group.f1)}</p>
      <p>正常对照误报率 {percent(group.false_positive_rate)} · 告警中误报占比 {percent(group.false_discovery_rate)} · 漏项率 {percent(group.false_negative_rate)}</p>
      <p>分母可核比例 {group.evaluated_units}/{group.total_units}（{percent(group.coverage)}）；不把不可评价单元算正常对照或漏项，不代表覆盖了全部安全问题。</p></section>)}
    <label>对照分类筛选<select aria-label="对照分类筛选" value={filter} onChange={event=>setFilter(event.target.value)}><option value="all">全部判定单元</option>{Object.entries(classNames).map(([id,text])=><option value={id} key={id}>{text}</option>)}</select></label>
    <div className="calibration-table-scroll"><table><thead><tr><th>单元 / 来源</th><th>预期</th><th>实际观察</th><th>相对分类与依据</th></tr></thead><tbody>{value.cases.filter(row=>filter==='all'||row.classification===filter).map(row=><tr key={row.case.id}><td><strong>{row.case.id}</strong><small>{row.case.stratum}</small><code>{row.case.path}</code></td><td>{row.case.expected?'应观察到对应候选':'不应观察到对应候选'}</td><td>{row.detected===null?'未能评价':row.detected?`${row.matches.length}条对应观察`:'未观察到对应候选'}</td><td><strong>{classNames[row.classification]}</strong><p>{row.gap || row.case.reason}</p><p>{row.diagnostic}</p><details><summary>原预期和证据定位</summary><pre>{JSON.stringify(row.case.expected_source,null,2)}</pre><CaseEvidence key={value.id+row.case.id} evaluationId={value.id} caseId={row.case.id}/>{row.matches.map(match=><p key={match.id}><a href={match.raw_ref.download_url} download>原工具JSON</a><small>Pointer {match.raw_ref.pointer} · SHA256 {match.raw_ref.sha256}</small></p>)}</details></td></tr>)}</tbody></table></div>
    <details><summary>额外未标注观察（{value.extra_unlabelled_observations.length}，未擅自算真报/误报）</summary><p>未纳入冻结预期的告警保持未知；有限对照精度不能代表所有返回告警的精度。</p><pre>{JSON.stringify(value.extra_unlabelled_observations,null,2)}</pre></details>
    <details><summary>选择策略、来源与覆盖缺口</summary><pre>{JSON.stringify(value.selection,null,2)}</pre><ul>{[...value.gaps,...value.limitations].map((text,index)=><li key={index}>{text}</li>)}</ul><ul>{value.references.map(ref=><li key={ref.url}><a href={ref.url} target="_blank" rel="noreferrer">{ref.title}</a></li>)}</ul></details>
  </article>;
}

// 目录读取用token过滤迟到响应，导入／评价操作分别保留幂等intent。
export default function CalibrationWorkbench({onInspectSource,blocked=false}){
  const [data,setData]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
  const [selectedTasks,setSelectedTasks]=useState({}),[report,setReport]=useState(null);
  const token=useRef(0),intents=useRef({});
  async function load(){const serial=++token.current;setBusy(true);setError('');try{const result=await request('/calibration/catalog');if(serial===token.current)setData(result);}catch(exc){if(serial===token.current)setError(exc.message);}finally{if(serial===token.current)setBusy(false);}}
  useEffect(()=>{load();return()=>{++token.current;};},[]);
  // 网络失败保留同一次body与key，避免把未知提交结果当未保存后另起评价；输入不同须先核历史。
  async function act(dataset,action){
    const body=action==='import'?{schema:'security-calibration-import/v1',expected_dataset_sha256:dataset.sha256}:
      {schema:'security-calibration-evaluate/v1',expected_dataset_sha256:dataset.sha256,task_id:selectedTasks[dataset.id]};
    const id=dataset.id+':'+action;const pending=intents.current[id];
    if(pending&&JSON.stringify(pending.body)!==JSON.stringify(body)){setError('仍保留未确认请求。先刷新核对历史，或结束本页重试标识；不会覆盖记录。');return;}
    const intent=pending||{key:'security-calibration-'+crypto.randomUUID(),body};intents.current[id]=intent;setBusy(true);setError('');
    try{const saved=await request(`/calibration/datasets/${dataset.id}/${action}`,{body:intent.body,key:intent.key});delete intents.current[id];
      if(action==='evaluate'){setReport(saved);setNotice('评价已按冻结预期计算并追加；没有重新运行引擎。');}else{setNotice('固定对照来源已登记，尚未执行引擎；与实际项目分开。');}
      await load();
    }catch(exc){setError(exc.message+' 保留同一次请求标识，先刷新核对。');}finally{setBusy(false);}
  }
  return <section className="sec-card calibration-center" aria-label="准确性与覆盖评价" aria-busy={busy}>
    <header><h2>阶段6 · 问题解释与准确性评价</h2><button type="button" className="secondary" disabled={busy||blocked} onClick={load}>刷新固定对照与评价</button></header>
    <p>实际问题的解释与复核在下方候选详情中；这里单独保存固定对照成绩，不把用户项目混进校准分母。</p>
    {error&&<p className="sec-error" role="alert">{error}</p>}{notice&&<p className="sec-notice" role="status">{notice}</p>}
    {data&&<><p className="sec-notice">{data.notice}</p>{!data.assessment_schema_ready&&<p className="sec-error">复核/评价表尚未显式准备；此入口未自动迁移或写入。</p>}
      <div className="calibration-grid">{data.items.map(dataset=><article className="calibration-dataset" key={dataset.id}>
        <h3>{dataset.name || dataset.id}</h3>{dataset.available?<><small>对照 {dataset.version} · {dataset.engine}</small><code>{dataset.sha256}</code><p>{dataset.cases.length} 个预选判定单元，来源/语义分层计分。</p>
          <details><summary>固定依据与选择范围</summary><pre>{JSON.stringify(dataset.selection,null,2)}</pre><ul>{dataset.references.map(ref=><li key={ref.url}><a href={ref.url} target="_blank" rel="noreferrer">{ref.title}</a></li>)}</ul><ul>{dataset.limitations.map((text,index)=><li key={index}>{text}</li>)}</ul></details>
          <button type="button" disabled={busy||blocked||!data.assessment_schema_ready} onClick={()=>act(dataset,'import')}>登记固定对照材料（不运行）</button>
          {dataset.snapshots.map(source=><p key={source.id}><button className="secondary" type="button" disabled={busy||blocked} onClick={()=>onInspectSource(source.id)}>查看校准来源与执行入口</button><small>{source.id}</small></p>)}
          <label>已完成的校准运行<select aria-label={'校准运行 '+dataset.id} value={selectedTasks[dataset.id]||''} disabled={busy||blocked} onChange={event=>setSelectedTasks(current=>({...current,[dataset.id]:event.target.value}))}><option value="">选择已有运行，不自动开始检查</option>{dataset.tasks.map(task=><option value={task.id} disabled={task.observed_status!=='completed'} key={task.id}>{task.id} · {task.observed_status} · {task.analysis_state}</option>)}</select></label>
          <button type="button" disabled={busy||blocked||!data.assessment_schema_ready||!selectedTasks[dataset.id]} onClick={()=>act(dataset,'evaluate')}>从原结果生成评价（不运行引擎）</button>
        </>:<p className="sec-error">固定材料当前无法核实：{dataset.error}；旧评价仍保留。</p>}
        <details><summary>该对照集的评价历史（{dataset.evaluations.length}）</summary>{dataset.evaluations.map(value=><p key={value.id}><button type="button" className="secondary" onClick={()=>setReport(value)}>查看评价 {value.id}</button><small>{value.created_at} · {value.engine_version} · {value.rule_pack || '公告对照'}</small></p>)}</details>
      </article>)}</div><details><summary>指标公式与零分母</summary><pre>{JSON.stringify(data.metric_definitions,null,2)}</pre></details>
      <button type="button" className="secondary" disabled={busy} onClick={()=>{intents.current={};setNotice('仅结束本页未确认请求标识；来源、任务与旧评价未删除。');}}>结束本页重试标识，保留服务器记录</button>
    </>}
    {!data&&!error&&<p>正在读取固定对照与历史；不会启动引擎。</p>}
    {report&&<><button type="button" className="secondary" onClick={()=>setReport(null)}>关闭评价详情</button><Report key={report.id} value={report}/></>}
  </section>;
}
