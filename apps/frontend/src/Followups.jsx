// 问题、操作者处理说明及复测比较分别展示；一次通过或填写备注不会自动关闭来源缺口。
import React, {useCallback, useEffect, useRef, useState} from 'react';
import './Followups.css';

const list = value => Array.isArray(value) ? value : [];
const hash = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const time = value => !value || Number.isNaN(new Date(value).getTime()) ? '时间未提供' : new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}).format(new Date(value));
const newest = values => [...values].sort((a,b) => String(b.created_at || '').localeCompare(String(a.created_at || '')) || String(b.id).localeCompare(String(a.id)));
const text = value => value == null ? '尚未提供' : typeof value === 'string' ? value : typeof value === 'boolean' ? value ? '是' : '否' : Array.isArray(value) ? value.map(text).join('；') : typeof value === 'object' ? JSON.stringify(value) : String(value);
const status = value => ({queued:'等待执行',running:'运行中',cancel_requested:'已请求停止',completed:'已完成',failed:'测试未通过',error:'处理出错',cancelled:'已停止',execution_unknown:'执行状态待核实'}[value] || '状态待核对');
const outcome = value => ({passed:'通过',failed:'失败',error:'错误',errors:'错误',skipped:'跳过'}[value] || text(value));
const kind = value => ({platform:'平台处理',target:'目标修改',environment:'环境调整',documentation:'材料补充'}[value] || text(value));
const runLabel = value => `${time(value.created_at)} · ${status(value.status)} · ${value.producer_version || '版本待核'} · ${value.id}`;
const caseLabel = value => value && typeof value === 'object' ? [value.classname,value.name].filter(Boolean).join(' · ') || text(value.key) : text(value);
const safeReport = value => typeof value === 'string' && /^\/api\/followups\/comparisons\/fc-[0-9a-f]{32}\/report$/.test(value);

// 20秒为浏览器等待上限；断连时提交结果仍未知，幂等键由调用方保留，不自动换键重发。
async function request(path, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(),20000);
  try {
    const response = await fetch(path,{credentials:'same-origin',cache:'no-store',...options,signal:controller.signal,headers:{Accept:'application/json',...options.headers}});
    let value;
    try {value = await response.json();} catch {throw new Error(`响应无法读取（HTTP ${response.status}），请刷新后核对。`);}
    if (!response.ok) throw new Error(value.error?.message || '操作未完成，请刷新后核对。');
    return value;
  } catch (problem) {
    if (problem.name === 'AbortError' || problem instanceof TypeError) throw new Error(options.method === 'POST' ? '连接中断或超时，提交是否完成尚未确认；请先刷新核对，相同请求标识保留用于原样重试。' : '暂时无法读取资料，请刷新后核对。');
    throw problem;
  } finally {clearTimeout(timer);}
}

// 回包先核同对象、结构和摘要形状；真正原件／语义验证由服务端负责，UI检查不是验收凭证。
function validData(value, subjectId) {
  const catalog = value?.catalog;
  return catalog?.subject?.id === subjectId && Number.isInteger(catalog.subject.row_version) && catalog.subject.row_version > 0 && hash(catalog.sha256)
    && Array.isArray(catalog.jobs) && catalog.jobs.every(item => typeof item.id === 'string' && hash(item.evidence_sha256) && typeof item.evidence_ready === 'boolean')
    && ['issues','gaps'].every(key => Array.isArray(catalog[key]) && catalog[key].every(item => typeof item.id === 'string' && hash(item.sha256) && typeof item.title === 'string'))
    && Array.isArray(value.repairs) && value.repairs.every(item => typeof item.id === 'string' && hash(item.sha256) && typeof item.issue?.id === 'string')
    && Array.isArray(value.comparisons) && value.comparisons.every(item => typeof item.id === 'string' && hash(item.sha256) && item.baseline && item.candidate && item.analysis);
}

// 展示原件位置及摘要作为文本，不把任意材料path直接变成可访问宿主文件链接。
function Sources({items}) {
  return <details className="followup-sources"><summary>查看来源与摘要（{list(items).length}）</summary>{list(items).length ? items.map((item,index) => <div key={`${item.path || index}:${index}`}><strong>{item.label || '来源记录'}</strong><p><code>{item.path || '引用位置待核对'}</code></p><p>SHA256 <code>{item.sha256 || '摘要待核对'}</code></p></div>) : <p>来源尚未补齐，不能据此确认问题已解决。</p>}</details>;
}

// 空缺口列表只能表示未提供，不在此推断全覆盖；处理备注与原缺口保持分离。
function Gaps({items,title = '保留的覆盖缺口与待确认项'}) {
  return <section className="followup-gaps" aria-label={title}><h4>{title} <span>{list(items).length}</span></h4><p>处理备注或一次通过不会删除这些条目；需按各自来源补齐证据。</p>{list(items).length ? <div className="followup-gap-list">{items.map((item,index) => <article key={item.id || index} data-gap-id={item.id}><h5>{item.title || '待确认事项'}</h5><p>{text(item.explanation)}</p>{item.next_action && <p><strong>下一动作：</strong>{text(item.next_action)}</p>}<Sources items={item.source_refs}/></article>)}</div> : <p>当前未提供可展示的缺口清单；这不代表已经完整覆盖。</p>}</section>;
}

// 任务状态、JUnit数、报告可用和证据就绪是四类事实，缺summary不补0。
function RunFacts({value,title}) {
  return <article className="followup-run-facts"><h5>{title}</h5><dl><dt>任务</dt><dd><code>{value.id}</code></dd><dt>运行时间</dt><dd>{time(value.created_at)}</dd><dt>平台版本</dt><dd>{value.producer_version || '尚未提供'}</dd><dt>任务状态</dt><dd>{status(value.status)}</dd><dt>JUnit记录</dt><dd>{value.summary ? `通过 ${value.summary.passed} · 失败 ${value.summary.failed} · 错误 ${value.summary.errors} · 跳过 ${value.summary.skipped} · 共 ${value.summary.total}` : '尚无足够结果，不补造通过数'}</dd><dt>报告</dt><dd>{value.report_available === true ? '有已核对的报告' : '报告不可用或尚未确认'}</dd><dt>证据</dt><dd>{value.evidence_ready === true ? '具备本次对比所需事实' : '事实仍有缺口'}</dd></dl><Sources items={value.source_refs}/></article>;
}

// 下载只接本地比较接口；条件差异、增减用例和当前原件失效声明都留在正面。
function Comparison({value}) {
  const analysis = value.analysis || {};
  const cases = analysis.cases || {};
  const report = safeReport(value.report_url) ? value.report_url : `/api/followups/comparisons/${encodeURIComponent(value.id)}/report`;
  return <section className="followup-comparison" aria-label="保存的复测对比" data-comparison-id={value.id}><header><div><h4>{analysis.title || '复测对比'}</h4><p>{time(value.created_at)}</p></div><a className="button secondary small" href={report} download>下载对比报告</a></header>
    <p className="followup-conclusion">{text(analysis.explanation)}</p>
    {(value.evidence_current === false || value.source_current === false) && <p className="followup-warning">原比较记录仍保留，但当前来源无法核实；不能把这份历史记录当作问题已解决或当前已核实的结论。</p>}
    <div className="followup-run-pair"><RunFacts value={value.baseline} title="基线运行"/><RunFacts value={value.candidate} title="后续运行"/></div>
    <h5>对比条件</h5><div className="followup-table-wrap"><table><thead><tr><th>条件</th><th>基线</th><th>后续</th><th>是否相同</th></tr></thead><tbody>{list(analysis.dimensions).map((item,index) => <tr key={item.key || index}><th>{item.label || item.key || '条件'}</th><td>{text(item.before)}</td><td>{text(item.after)}</td><td>{item.equal === true ? '相同' : item.equal === false ? '不同' : '待核对'}</td></tr>)}</tbody></table></div>
    <h5>逐项结果</h5><p>共同条目 {list(cases.shared).length} 项 · 新增 {list(cases.added).length} 项 · 缺少 {list(cases.removed).length} 项。数量变化不自动等于问题修复。</p>
    <div className="followup-table-wrap followup-case-table"><table><thead><tr><th>用例名称</th><th>基线观察</th><th>后续观察</th></tr></thead><tbody>{list(cases.shared).map((item,index) => <tr key={item.key || index}><th><code>{caseLabel(item)}</code></th><td>{outcome(item.before)}</td><td>{outcome(item.after)}</td></tr>)}{list(cases.added).map((item,index) => <tr key={`added:${index}`}><th><code>{caseLabel(item)}</code></th><td>原运行未包含</td><td>{item?.after || item?.outcome ? outcome(item.after || item.outcome) : '新增条目，详见后续原件'}</td></tr>)}{list(cases.removed).map((item,index) => <tr key={`removed:${index}`}><th><code>{caseLabel(item)}</code></th><td>{item?.before || item?.outcome ? outcome(item.before || item.outcome) : '原运行包含'}</td><td>后续未包含</td></tr>)}</tbody></table></div>
    {analysis.summary && <p className="followup-summary">共同条目中观察发生变化 {text(analysis.summary.changed)} 项；基线报告{analysis.summary.report_before === true ? '可用' : '未确认可用'}，后续报告{analysis.summary.report_after === true ? '可用' : '未确认可用'}。</p>}
    {list(analysis.limitations).length > 0 && <ul className="followup-limits">{analysis.limitations.map((item,index) => <li key={index}>{text(item)}</li>)}</ul>}
    {value.notice && <p>{value.notice}</p>}
    <Gaps items={value.remaining_gaps} title="本次对比仍保留的缺口"/>
  </section>;
}

// 每个对象独立维护选择及请求状态，写锁防重复点击，sequence防过时异步响应覆盖。
function SubjectFollowups({subjectId}) {
  const [data,setData] = useState(null), [loading,setLoading] = useState(true), [fresh,setFresh] = useState(false);
  const [pending,setPending] = useState(''), [error,setError] = useState(''), [notice,setNotice] = useState('');
  const [issueId,setIssueId] = useState(''), [changeKind,setChangeKind] = useState('platform'), [description,setDescription] = useState(''), [revisionRef,setRevisionRef] = useState('');
  const [baselineId,setBaselineId] = useState(''), [candidateId,setCandidateId] = useState(''), [repairId,setRepairId] = useState(''), [comparisonId,setComparisonId] = useState('');
  const [newJob,setNewJob] = useState(null);
  const alive = useRef(false), sequence = useRef(0), writing = useRef(false), keys = useRef(new Map()), unconfirmedRetest = useRef(null);
  // 读取失败撤销fresh但保留旧资料供回看，不允许在旧来源未确认时继续写记录。
  const load = useCallback(async (preferredComparison = null) => {
    const current = ++sequence.current; setLoading(true); setFresh(false); setError('');
    try {
      const value = await request(`/api/followups?subject_id=${encodeURIComponent(subjectId)}`);
      if (!alive.current || sequence.current !== current) return false;
      if (!validData(value,subjectId)) throw new Error('问题与复测资料的来源或版本尚未确认，请保留现有记录并刷新核对。');
      const recordItems=[...value.catalog.issues,...value.catalog.gaps];
      setData(value); setIssueId(previous => recordItems.some(item=>item.id===previous) ? previous : recordItems[0]?.id || '');
      setBaselineId(previous=>value.catalog.jobs.some(item=>item.id===previous)?previous:'');
      setCandidateId(previous=>value.catalog.jobs.some(item=>item.id===previous)?previous:'');
      setComparisonId(previous=>value.comparisons.some(item=>item.id===preferredComparison)?preferredComparison:value.comparisons.some(item=>item.id===previous)?previous:newest(value.comparisons)[0]?.id || '');
      setFresh(true); return true;
    } catch (problem) {if (alive.current && sequence.current===current) setError(problem.message || '读取未完成，请刷新核对。'); return false;}
    finally {if (alive.current && sequence.current===current) setLoading(false);}
  },[subjectId]);
  useEffect(()=>{alive.current=true;load();return()=>{alive.current=false;++sequence.current;};},[load]);
  const catalog=data?.catalog, issues=list(catalog?.issues), jobs=newest(list(catalog?.jobs)), repairs=newest(list(data?.repairs));
  const recordItems=[...issues,...list(catalog?.gaps)];
  const issue=recordItems.find(item=>item.id===issueId), baseline=jobs.find(item=>item.id===baselineId), candidate=jobs.find(item=>item.id===candidateId);
  // 只允许关联这次基线任务的处理记录，不能把另一任务的修复说明借来配对。
  const eligibleRepairs=repairs.filter(item=>item.issue?.job_id===baselineId);
  const repair=eligibleRepairs.find(item=>item.id===repairId);
  const comparison=list(data?.comparisons).find(item=>item.id===comparisonId);
  const busy=loading || Boolean(pending), availability=data?.retest_availability;
  const retestBody=baseline && catalog ? JSON.stringify({subject_id:subjectId,subject_version:catalog.subject.row_version,baseline_job_id:baseline.id,expected_baseline_sha256:baseline.evidence_sha256,repair_id:repair?.id || null}) : null;
  // 先前复测未确认且选择变更时阻止新正文派发，不能用新任务掩盖原请求责任。
  const unresolvedChanged=Boolean(unconfirmedRetest.current && unconfirmedRetest.current!==retestBody);
  const canRetest=fresh && !busy && baseline?.evidence_ready===true && catalog?.import_id && availability?.ready===true && !unresolvedChanged;
  // UI先要求两个不同且后续登记更晚的任务；其他严格同条件比较仍由服务端重核。
  const ordered=baseline && candidate && baseline.id!==candidate.id && Number.isFinite(Date.parse(baseline.created_at)) && Date.parse(candidate.created_at)>Date.parse(baseline.created_at);
  const canCompare=fresh && !busy && ordered;
  const canRecord=fresh && !busy && issue && description.trim() && revisionRef.trim();
  // 说明、比较与复测用不同URL／正文指纹和幂等键，服务端返回准确所选对象绑定后才清键。
  async function mutate(action) {
    if (writing.current || (action==='repair'&&!canRecord) || (action==='comparison'&&!canCompare) || (action==='retest'&&!canRetest)) return;
    let body;
    if(action==='repair') body=JSON.stringify({subject_id:subjectId,subject_version:catalog.subject.row_version,issue_id:issue.id,expected_issue_sha256:issue.sha256,change_kind:changeKind,description:description.trim(),revision_ref:revisionRef.trim()});
    else if(action==='comparison') body=JSON.stringify({subject_id:subjectId,subject_version:catalog.subject.row_version,baseline_job_id:baseline.id,candidate_job_id:candidate.id,expected_baseline_sha256:baseline.evidence_sha256,expected_candidate_sha256:candidate.evidence_sha256,repair_id:repair?.id || null});
    else body=retestBody;
    const path=`/api/followups/${{repair:'repairs',comparison:'comparisons',retest:'retests'}[action]}`;
    const keyId=`${path}:${body}`;
    if(!keys.current.has(keyId)) keys.current.set(keyId,crypto.randomUUID());
    writing.current=true;++sequence.current;setPending(action);setError('');setNotice('');
    // 发送前保留未确认正文，成功回执才能清除；超时不代表新任务不存在。
    if(action==='retest') unconfirmedRetest.current=body;
    let completed=false;
    try {
      const session=await request('/api/session');
      if(!alive.current)return;
      const value=await request(path,{method:'POST',headers:{'Content-Type':'application/json','X-Console-CSRF':session.csrf_token,'Idempotency-Key':keys.current.get(keyId)},body});
      if(action==='repair' && (!value.id || !hash(value.sha256) || value.issue?.id!==issue.id)) throw new Error('处理记录的响应来源尚未确认，请刷新核对。');
      if(action==='comparison' && (!value.id || !hash(value.sha256) || value.baseline?.id!==baseline.id || value.candidate?.id!==candidate.id)) throw new Error('对比响应未绑定所选两次运行，请刷新核对。');
      if(action==='retest' && (!/^d18-[0-9a-f]{32}$/.test(value.job?.id || '') || value.job.project_id!==subjectId || value.job.import_id!==catalog.import_id)) throw new Error('复测响应尚未确认，请刷新任务核对，不重复新建请求。');
      completed=true;keys.current.delete(keyId);
      // 登记成功只触发任务列表刷新，实际测试结果和清理必须等该任务原件，不在此宣布完成。
      if(action==='retest')unconfirmedRetest.current=null;
      if(!alive.current)return;
      const message=action==='repair'?'处理记录已追加保存；问题原文和覆盖缺口保持原样，尚不表示修复已验证。':action==='comparison'?'对比已保存；旧运行与覆盖缺口均保留。':'新复测任务已登记；实际结果及停止清理请查看本次任务。';
      setNotice(message);
      if(action==='repair') {setRepairId(value.id);setDescription('');setRevisionRef('');}
      if(action==='retest') {setNewJob(value.job);setCandidateId(value.job.id);document.dispatchEvent(new CustomEvent('console:imported-tests-changed',{detail:{jobId:value.job.id,importId:catalog.import_id}}));}
      const ok=await load(action==='comparison'?value.id:null);
      if(alive.current&&!ok)setNotice(`${message}最新资料尚需刷新核对。`);
    } catch(problem) {if(alive.current){setError(problem.message || '操作未确认，请刷新核对。');setFresh(false);if(completed)setNotice('提交响应已确认，最新资料尚需刷新。');}}
    finally {writing.current=false;if(alive.current)setPending('');}
  }
  return <div className="followup-subject" aria-busy={busy}><header><div><h3>{catalog?.subject?.name || '问题与复测资料'}</h3><p>平台按来源整理问题与缺口；处理记录和复测对比分开保存。</p></div><button type="button" className="work-text-link" disabled={busy} onClick={()=>{setNotice('');load();}}>刷新问题与复测</button></header>
    {error&&<p className="work-message work-message--error" role="alert">{error}{data&&' 以下保留上次读取的记录，尚未确认当前状态。'}</p>}{notice&&<p className="work-message" role="status">{notice}</p>}
    {loading&&!data&&<p>正在读取问题、处理记录和复测结果…</p>}
    {catalog&&<><section className="followup-issues" aria-label="平台整理的问题说明"><h4>平台整理的问题说明 <span>{issues.length}</span></h4>{issues.length?<div className="followup-issue-list">{issues.map(item=><article key={item.id} data-issue-id={item.id}><h5>{item.title}</h5><p>{text(item.explanation)}</p><dl><dt>预期与依据</dt><dd>{text(item.expected)}</dd><dt>实际观察</dt><dd>{text(item.actual)}</dd><dt>适用范围</dt><dd>{text(item.scope)}</dd><dt>下一动作</dt><dd>{text(item.next_action)}</dd></dl><Sources items={item.source_refs}/></article>)}</div>:<p>当前没有可展示的问题条目；覆盖缺口仍在下方保留。</p>}</section>
      <Gaps items={catalog.gaps}/>
      <section className="followup-repairs" aria-label="处理与修复记录"><h4>处理与修复记录</h4><p>只补充做过什么及版本引用，平台保留问题的原始说明；备注不能替代实际复测。</p>{recordItems.length>0&&<form onSubmit={event=>{event.preventDefault();mutate('repair');}}><div className="followup-form-grid"><label>选择问题或待确认项<select aria-label="选择问题或待确认项" value={issueId} disabled={busy} onChange={event=>setIssueId(event.target.value)}>{recordItems.map(item=><option key={item.id} value={item.id}>{item.title}</option>)}</select></label><label>处理类型<select aria-label="处理类型" value={changeKind} disabled={busy} onChange={event=>setChangeKind(event.target.value)}>{['platform','target','environment','documentation'].map(value=><option key={value} value={value}>{kind(value)}</option>)}</select></label></div><label>处理说明<textarea aria-label="处理说明" value={description} onChange={event=>setDescription(event.target.value)} disabled={busy} maxLength={2000} rows={3} required placeholder="说明实际做过的处理及仍待核实的部分"/></label><label>版本或材料引用<input aria-label="版本或材料引用" value={revisionRef} onChange={event=>setRevisionRef(event.target.value)} disabled={busy} maxLength={256} required placeholder="例如发布版本或已保存的材料编号"/></label><button className="button secondary small" type="submit" disabled={!canRecord}>{pending==='repair'?'正在保存…':'追加处理记录'}</button></form>}
      <div className="followup-repair-history">{repairs.length?repairs.map(item=><article key={item.id} data-repair-id={item.id}><header><strong>{item.issue?.title || '问题处理记录'}</strong><time>{time(item.created_at)}</time></header><p>{kind(item.change_kind)} · {item.revision_ref || '版本引用待核对'}</p><p className="followup-preserve-lines">{item.description}</p><p className="followup-note">{item.notice || '这是处理登记，不表示问题已经验证解决。'}</p>{(item.evidence_current === false || item.source_current === false)&&<p className="followup-warning">这份处理记录仍保留，但当前来源无法核实；不能据此确认问题已解决。</p>}</article>):<p>尚无处理记录；原问题和缺口仍保留。</p>}</div></section>
      <section className="followup-retest" aria-label="新复测与前后对比"><h4>新复测与前后对比</h4><p>选定基线后，可单独创建新复测；结果产生后再保存前后对比。报告流程改善与目标行为变化分别说明。</p>{jobs.length>0?<><div className="followup-form-grid"><label>基线运行<select aria-label="基线运行" value={baselineId} disabled={busy} onChange={event=>{setBaselineId(event.target.value);setRepairId('');}}><option value="">请选择旧运行</option>{jobs.map(item=><option key={item.id} value={item.id}>{runLabel(item)}</option>)}</select></label><label>关联处理记录<select aria-label="关联处理记录" value={repair?.id || ''} disabled={busy || !baseline} onChange={event=>setRepairId(event.target.value)}><option value="">不关联处理记录</option>{eligibleRepairs.map(item=><option key={item.id} value={item.id}>{time(item.created_at)} · {kind(item.change_kind)} · {item.revision_ref}</option>)}</select></label></div>
      {baseline&&<p className="followup-note">基线状态：{status(baseline.status)}；源码 <code>{baseline.source_sha256 || '待核对'}</code>。旧结果保持原样。</p>}
      {!catalog.import_id&&<p className="followup-warning">当前对象没有本轮已适配的导入项目执行入口，材料待确认项继续保留。</p>}
      {availability?.ready!==true&&<p className="followup-warning">{availability?.reason || '当前复测执行条件尚未确认，请刷新核对。'}</p>}
      {baseline&&baseline.evidence_ready!==true&&<p className="followup-warning">基线事实尚不完整，不能据此创建本轮复测。</p>}
      {unresolvedChanged&&<p className="followup-warning">前次复测请求的结果尚未确认，所选内容已经变化；请先核对原任务并按原选择重试，避免重复创建。</p>}
      <div className="followup-actions"><button type="button" className="button primary small" disabled={!canRetest} onClick={()=>mutate('retest')}>{pending==='retest'?'正在登记…':'发起新复测'}</button>{newJob&&<button type="button" className="work-text-link" onClick={()=>document.dispatchEvent(new CustomEvent('console:view-request',{detail:{view:'tests',projectId:subjectId,jobId:newJob.id}}))}>查看本次复测任务 →</button>}</div>
      {newJob&&<p className="followup-note">新任务 <code>{newJob.id}</code> 已登记。完成后刷新本区，再选择后续运行保存比较。</p>}
      <label>后续运行<select aria-label="后续运行" value={candidateId} disabled={busy} onChange={event=>setCandidateId(event.target.value)}><option value="">请选择新的运行</option>{jobs.map(item=><option key={item.id} value={item.id}>{runLabel(item)}</option>)}</select></label>
      {baseline&&candidate&&!ordered&&<p className="followup-warning">后续运行必须是另一条记录，且登记时间晚于基线；旧记录不会被覆盖。</p>}
      <button type="button" className="button secondary small" disabled={!canCompare} onClick={()=>mutate('comparison')}>{pending==='comparison'?'正在比较…':'保存前后对比'}</button></>:<p>当前没有可用于此流程的质量运行记录；材料类待确认项仍可查看并记录处理。</p>}</section>
      <section className="followup-comparison-history" aria-label="复测对比历史"><h4>复测对比历史</h4>{list(data.comparisons).length?<><label>查看已保存对比<select aria-label="查看已保存对比" value={comparisonId} disabled={busy} onChange={event=>setComparisonId(event.target.value)}>{newest(data.comparisons).map(item=><option key={item.id} value={item.id}>{time(item.created_at)} · {item.analysis?.title || item.id}</option>)}</select></label>{comparison&&<Comparison value={comparison}/>}</>:<p>尚无已保存对比。新增运行不会自动替代旧结果或关闭问题。</p>}</section>
      {list(catalog.limitations).length>0&&<details className="followup-limits"><summary>本入口的适用范围</summary><ul>{catalog.limitations.map((item,index)=><li key={index}>{text(item)}</li>)}</ul></details>}
    </>}
  </div>;
}

// 切对象用key重新挂载SubjectFollowups，隔离上一对象的选择／幂等键／未确认状态。
export default function Followups({subjects = [],subjectId = null}) {
  const [selectedId,setSelectedId]=useState('');
  const visibleSubjects=list(subjects).filter(item=>typeof item.id==='string' && ['project','asset_group'].includes(item.kind));
  const currentId=subjectId || (visibleSubjects.some(item=>item.id===selectedId)?selectedId:'');
  return <section className="followups" aria-label="问题、修复与复测"><header><div><h2>问题、修复与复测</h2><p>从已有记录解释问题，保存处理经过，对照新旧运行，并保留覆盖缺口。</p></div></header>{!subjectId&&<label className="followup-object-select">选择项目或资产<select aria-label="选择问题与复测对象" value={currentId} onChange={event=>setSelectedId(event.target.value)}><option value="">请选择项目或资产</option>{visibleSubjects.map(item=><option key={item.id} value={item.id}>{item.name} · {item.kind==='asset_group'?'独立资产':'项目'}</option>)}</select></label>}{currentId?<SubjectFollowups key={currentId} subjectId={currentId}/>:<p className="followup-empty">选择对象后，平台将按已保存事实列出问题、处理记录及覆盖缺口。</p>}</section>;
}
