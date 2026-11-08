// 导入测试任务的显式启动／取消与只读观察界面；页面轮询截止不改变服务端任务状态或资源责任。
import React, {useCallback, useEffect, useRef, useState} from 'react';
import './ImportedTestExecution.css';

// 该集合控制自动轮询；execution_unknown虽不再自动轮询，仍由retained独立阻止新启动。
const ACTIVE = ['queued','running','cancel_requested'];
const STATUSES = {queued:'等待执行',running:'运行中',cancel_requested:'已请求停止',completed:'已完成',failed:'测试未通过',error:'执行出错',cancelled:'已停止',execution_unknown:'执行状态待核实'};
const PHASES = {queued:'等待执行',preparing:'核对执行条件',verifying_inputs:'核对本次输入',verifying_source:'核对本次源码',verifying_dependencies:'核对依赖条件',creating_container:'准备执行资源',starting_container:'启动执行资源',collecting:'收集实际测试',pytest:'运行项目测试',running:'运行项目测试',collecting_results:'保存本次结果',stopping:'核实停止',cleaning:'核实清理',publishing:'整理报告',sealing:'封存本次结果',finished:'本次处理结束',cancel_requested:'等待停止确认',responsibility_retained:'保留资源责任',restart_review_required:'需核查重启前任务',worker_not_started:'执行线程未启动',report_error:'报告处理待核对',pre_execution_error:'执行前条件未满足'};
const WINDOW = 10 * 60 * 1000;
const time = value => !value || Number.isNaN(new Date(value).getTime()) ? '尚未记录' : new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}).format(new Date(value));
const newest = values => [...values].sort((a,b) => String(b.created_at || '').localeCompare(String(a.created_at || '')) || String(b.id).localeCompare(String(a.id)));
const validJob = item => item && /^d18-[0-9a-f]{32}$/.test(item.id) && typeof item.import_id === 'string' && typeof item.project_id === 'string' && /^[0-9a-f]{64}$/.test(item.source_sha256) && Number.isInteger(item.plan_revision) && item.plan_revision > 0 && Number.isInteger(item.environment_revision) && item.environment_revision > 0 && (item.reason == null || typeof item.reason === 'string') && (item.project_name == null || typeof item.project_name === 'string') && Object.hasOwn(STATUSES,item.status) && [item.summary,item.supplemental_summary].every(summary => summary == null || ['passed','failed','errors','skipped','total'].every(key => Number.isInteger(summary[key]) && summary[key] >= 0));
const retained = job => job.status === 'execution_unknown' || job.cleanup?.responsibility_retained === true;

// 单次HTTP超时只终止浏览器等待，不能据此宣称启动未提交或停止已完成。
async function request(path, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(),20000);
  try {
    const response = await fetch(path,{credentials:'same-origin',cache:'no-store',...options,signal:controller.signal,headers:{Accept:'application/json',...options.headers}});
    let value;
    try {value = await response.json();} catch {throw new Error(`响应无法读取（HTTP ${response.status}），请刷新状态核对。`);}
    if (!response.ok) throw new Error(value.error?.message || '请求未完成，请刷新状态核对。');
    return value;
  } catch (problem) {
    if (problem.name === 'AbortError') throw new Error(options.method === 'POST' ? '请求超时，操作是否成立尚未确认。请刷新任务；相同请求标识已保留。' : '读取超时，保留上次事实，请刷新状态。');
    if (problem instanceof TypeError) throw new Error(options.method === 'POST' ? '连接中断，操作是否成立尚未确认。请刷新任务后核对。' : '暂时无法连接本机服务，保留上次读取的事实。');
    throw problem;
  } finally {clearTimeout(timer);}
}

// 预览流按字节最多1MiB并限20秒，截断会显式标记；预览不能代替完整原件或结果包。
async function textArtifact(path) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(),20000);
  try {
    const response = await fetch(path,{credentials:'same-origin',cache:'no-store',signal:controller.signal,headers:{Accept:'text/plain'}});
    if (!response.ok) throw new Error(`资料当前无法读取（HTTP ${response.status}），请刷新任务后核对。`);
    const reader = response.body?.getReader();
    if (!reader) throw new Error('当前浏览器无法预览，请下载对应资料。');
    const decoder = new TextDecoder('utf-8');
    const limit = 1024 * 1024;
    let content = '', bytes = 0, truncated = false;
    while (true) {
      const value = await reader.read();
      if (value.done) break;
      const remaining = limit - bytes;
      if (value.value.byteLength > remaining) {
        content += decoder.decode(value.value.slice(0,remaining),{stream:true});
        truncated = true; await reader.cancel(); break;
      }
      content += decoder.decode(value.value,{stream:true}); bytes += value.value.byteLength;
    }
    content += decoder.decode();
    return {content,truncated};
  } catch (problem) {
    if (problem.name === 'AbortError') throw new Error('预览超过20秒尚未完成，请刷新后重试。');
    if (problem instanceof TypeError) throw new Error('资料连接中断，当前预览未确认。');
    throw problem;
  } finally {clearTimeout(timer);}
}

// 只翻译既有任务状态，未知值保留待核，不映射成成功。
function Status({value}) {
  return <span className={`imported-run-status imported-run-status--${value}`}>{STATUSES[value] || '状态未提供'}</span>;
}

// 只显示本次有效JUnit四类及总数，无summary不借旧任务／静态声明补零。
function Counts({summary, label = '本次JUnit记录统计'}) {
  if (!summary) return <p className="imported-run-muted">尚无有效JUnit统计，不能由旧任务或静态声明补齐。</p>;
  return <div className="imported-run-counts" aria-label={label}>{[['passed','通过'],['failed','失败'],['errors','错误'],['skipped','跳过'],['total','本次记录数']].map(([key,name]) => <div key={key}><strong>{Number.isInteger(summary[key]) && summary[key] >= 0 ? summary[key] : '未提供'}</strong><span>{name}</span></div>)}</div>;
}

// 从未创建、退出确认、移除确认与保留责任分别显示，ACK不能代替cleaned。
function Cleanup({value}) {
  if (!value) return <p className="imported-run-muted">尚无收尾回执，等待本次停止与清理事实。</p>;
  if (value.cleanup_state === 'not_created') return <p className="imported-run-muted">本次未创建执行资源，无需停止或移除。</p>;
  return <div className={`imported-run-cleanup ${value.responsibility_retained ? 'is-retained' : ''}`} aria-label="本次停止与清理事实"><h5>停止与清理</h5><dl><dt>退出确认</dt><dd>{value.exit_confirmed === true ? '已确认退出' : '尚未确认退出'}</dd><dt>移除确认</dt><dd>{value.removed === true ? '已确认移除' : '尚未确认移除'}</dd><dt>资源责任</dt><dd>{value.responsibility_retained === true ? '保留责任，需先核实原资源' : value.cleanup_state === 'cleaned' ? '收尾已核清' : '以原件为准，尚待核对'}</dd></dl>{value.responsibility_retained && <p>当前不能再次运行，也不会自动重试。</p>}</div>;
}

// 回包链接必须精确等于该任务本地API路径，不跟随任意远程或跨任务链接。
function artifact(job, kind) {
  const expected = `/api/imported-tests/${encodeURIComponent(job.id)}/${kind}`;
  return job[`${kind}_url`] === expected ? expected : null;
}

// 任务读取、写入与预览各有独立序号／锁；组件卸载只丢弃晚到响应，不自动取消服务端业务。
export default function ImportedTestExecution({project}) {
  const alive = useRef(false);
  const sequence = useRef(0);
  const writing = useRef(false);
  const deadline = useRef(Date.now() + WINDOW);
  const readFailures = useRef(0);
  const keys = useRef(new Map());
  const unconfirmedStart = useRef(null);
  const previewSequence = useRef(0);
  const [catalog,setCatalog] = useState([]);
  const [jobs,setJobs] = useState([]);
  const [loading,setLoading] = useState(true);
  const [fresh,setFresh] = useState(false);
  const [pending,setPending] = useState('');
  const [errors,setErrors] = useState([]);
  const [notice,setNotice] = useState('');
  const [pollNotice,setPollNotice] = useState('');
  const [paused,setPaused] = useState(false);
  const [selectedId,setSelectedId] = useState('');
  const [preview,setPreview] = useState(null);
  const [previewLoading,setPreviewLoading] = useState(false);
  const [previewError,setPreviewError] = useState('');
  // 目录和任务分别allSettled读取，某边失败保留旧资料并取消fresh；写入期间不发静默刷新抢状态。
  const load = useCallback(async (quiet = false) => {
    if (quiet && writing.current) return false;
    const current = ++sequence.current;
    if (!quiet) {setLoading(true); setFresh(false); readFailures.current = 0; deadline.current = Date.now() + WINDOW; setPaused(false); setPollNotice('');}
    const results = await Promise.allSettled([request('/api/imported-tests/catalog'),request('/api/imported-tests')]);
    if (!alive.current || current !== sequence.current) return false;
    const problems = [];
    if (results[0].status === 'fulfilled' && Array.isArray(results[0].value.items)) setCatalog(results[0].value.items);
    else problems.push(results[0].status === 'rejected' ? results[0].reason.message : '执行条件清单的格式未能确认。');
    if (results[1].status === 'fulfilled' && Array.isArray(results[1].value.items) && results[1].value.items.every(validJob)) {
      const rows = newest(results[1].value.items);
      setJobs(rows);
      setSelectedId(previous => rows.some(item => item.id === previous && item.import_id === project.id) ? previous : rows.find(item => item.import_id === project.id)?.id || '');
    } else problems.push(results[1].status === 'rejected' ? results[1].reason.message : '任务记录的类型或来源未能确认。');
    setErrors(problems); setFresh(problems.length === 0); setLoading(false);
    if (quiet && problems.length) {
      readFailures.current++;
      if (readFailures.current >= 3) {setPaused(true); setPollNotice('连续三次读取未完成，已暂停自动刷新。当前任务事实未因此改变，请手动刷新。');}
      else setPollNotice('本次状态暂未完整刷新，保留上次读取的事实。');
    } else if (!problems.length) {readFailures.current = 0; setPollNotice('');}
    return problems.length === 0;
  },[project.id]);
  useEffect(() => {
    alive.current = true; load();
    const changed = event => {if (!writing.current) {if (event.detail?.importId === project.id && typeof event.detail?.jobId === 'string') setSelectedId(event.detail.jobId); load(true);}};
    document.addEventListener('console:imported-tests-changed',changed);
    return () => {alive.current = false; ++sequence.current; ++previewSequence.current; document.removeEventListener('console:imported-tests-changed',changed);};
  },[load]);
  // 全任务列表中的活动也阻止当前项目启动，不能只因当前项目列表为空就认为执行域空闲。
  const active = jobs.some(job => ACTIVE.includes(job.status));
  useEffect(() => {
    if (!active || paused) return;
    let stopped = false, timer;
    // 两秒轮询、十分钟总窗，隐藏页面不读；连续三次读取失败暂停刷新，不改变原事实。
    const tick = async () => {
      if (stopped || readFailures.current >= 3) return;
      if (Date.now() >= deadline.current) {setPaused(true); setPollNotice('自动刷新已达到10分钟上限。任务状态未因此改变，请手动刷新。'); return;}
      if (!document.hidden) await load(true);
      if (!stopped) timer = setTimeout(tick,2000);
    };
    timer = setTimeout(tick,2000);
    return () => {stopped = true; clearTimeout(timer);};
  },[active,paused,load]);
  useEffect(() => {++previewSequence.current; setPreview(null); setPreviewError(''); setPreviewLoading(false);},[selectedId]);
  const config = catalog.find(item => item.import_id === project.id && item.project_id === project.project_id && item.source_sha256 === project.source_sha256);
  const selected = jobs.find(job => job.id === selectedId && job.import_id === project.id);
  const ownJobs = jobs.filter(job => job.import_id === project.id);
  const hasRetained = jobs.some(retained);
  const createBody = config ? JSON.stringify({import_id:project.id,expected_project_version:config.project_version,expected_source_sha256:config.source_sha256,expected_plan_revision:config.plan_revision,expected_environment_revision:config.environment_revision}) : null;
  // 原启动未确认且输入变化时不发新正文，先保留原请求责任。
  const staleUnconfirmed = Boolean(unconfirmedStart.current && unconfirmedStart.current !== createBody);
  const busy = loading || Boolean(pending);
  const canStart = fresh && config?.ready === true && Number.isInteger(config.project_version) && Number.isInteger(config.plan_revision) && config.plan_revision > 0 && Number.isInteger(config.environment_revision) && config.environment_revision > 0 && !active && !hasRetained && !staleUnconfirmed;
  // 启动和取消各自稳定幂等键；收到同快照合法任务回包后才清键，服务端仍须重核实际准入。
  async function mutate(action, job = null) {
    if (writing.current || (action === 'start' && !canStart) || (action === 'cancel' && (!job || !['queued','running'].includes(job.status)))) return;
    writing.current = true; ++sequence.current; setPending(action); setErrors([]); setNotice('');
    const body = action === 'start' ? createBody : '{}';
    const keyId = `${action}:${job?.id || project.id}:${body}`;
    if (!keys.current.has(keyId)) keys.current.set(keyId,crypto.randomUUID());
    if (action === 'start') unconfirmedStart.current = body;
    let confirmed = false;
    try {
      const session = await request('/api/session');
      if (!alive.current) return;
      const result = await request(action === 'start' ? '/api/imported-tests' : `/api/imported-tests/${encodeURIComponent(job.id)}/cancel`,{method:'POST',headers:{'Content-Type':'application/json','X-Console-CSRF':session.csrf_token,'Idempotency-Key':keys.current.get(keyId)},body});
      if (!validJob(result) || result.import_id !== project.id || result.source_sha256 !== project.source_sha256) throw new Error('响应已收到，任务来源或状态尚无法确认，请刷新后核对。');
      confirmed = true; keys.current.delete(keyId);
      if (action === 'start') unconfirmedStart.current = null;
      if (!alive.current) return;
      setJobs(previous => newest([result,...previous.filter(item => item.id !== result.id)])); setSelectedId(result.id);
      deadline.current = Date.now() + WINDOW; setPaused(false); readFailures.current = 0;
      // 成功响应仅表示请求登记／取消锁存；通知措辞不声称测试通过或资源已经结束。
      const message = action === 'start' ? '本次测试请求已登记，实际结果和收尾以任务记录为准。' : '停止请求已提交，仍需等待原资源退出与清理确认。';
      setNotice(message);
      const refreshed = await load();
      if (alive.current && !refreshed) setNotice(`${message}最新状态尚未完整读取，请刷新后核对。`);
      document.dispatchEvent(new Event('console:imported-tests-changed'));
    } catch (problem) {
      if (alive.current) {setErrors([problem.message || '本次操作未确认，请刷新状态。']); setFresh(false); if (confirmed) setNotice('操作响应已确认，最新任务记录尚需刷新。');}
    } finally {writing.current = false; if (alive.current) setPending('');}
  }
  // 预览用独立序号匹配当前任务，切换任务／关闭预览后晚到内容不能显示在新任务下。
  async function showArtifact(job, kind) {
    const path = artifact(job,kind);
    if (!path) return;
    const current = ++previewSequence.current;
    setPreviewLoading(true); setPreviewError(''); setPreview(null);
    try {
      const value = await textArtifact(path);
      if (alive.current && current === previewSequence.current) setPreview({jobId:job.id,label:kind === 'report' ? '本次测试报告' : '本次执行日志',...value});
    } catch (problem) {if (alive.current && current === previewSequence.current) setPreviewError(problem.message || '资料预览未完成。');}
    finally {if (alive.current && current === previewSequence.current) setPreviewLoading(false);}
  }
  return <section className="imported-execution" aria-label="导入项目的真实测试执行" aria-busy={busy}>
    <header><div><h3>运行导入项目的测试</h3><p>绑定本次源码、画像计划和环境，先核依赖与隔离，再实际收集和运行。</p></div><button type="button" className="work-text-link" disabled={busy} onClick={() => {setNotice(''); load();}}>刷新测试状态</button></header>
    {errors.length > 0 && <div className="work-message work-message--error" role="alert">{errors.map((value,index) => <p key={index}>{value}</p>)}{jobs.length > 0 && <p>以下保留上次读取的事实，当前状态尚未完整确认。</p>}</div>}
    {notice && <p className="work-message work-message--success" role="status">{notice}</p>}
    {pollNotice && <p className="work-message" role="status">{pollNotice}</p>}
    {config && <p className="imported-run-binding">源码 <code title={config.source_sha256}>{config.source_sha256.slice(0,12)}</code> · 计划 {config.plan_revision ? `v${config.plan_revision}` : '尚未形成'} · 环境 {config.environment_revision ? `v${config.environment_revision}` : '尚未配置'}</p>}
    <div className="imported-run-start"><button id="imported-test-start" type="button" className="button primary small" disabled={busy || !canStart} onClick={() => mutate('start')}>{pending === 'start' ? '正在登记本次测试…' : unconfirmedStart.current ? '重试同一测试请求' : '运行导入项目测试'}</button><span>修改计划或环境后，请先刷新测试状态。</span></div>
    {!loading && !config?.ready && <p className="imported-run-blocked">{config?.blocked_reason || '当前导入项目尚不满足本轮执行条件，请先核对画像计划与运行环境。'}</p>}
    {hasRetained && <p className="work-message imported-run-responsibility">有执行或收尾状态待核实的任务，保留原资源责任，当前不能再次运行。</p>}
    {active && <p className="imported-run-muted">已有测试活动或停止请求尚在处理中，请等待本次状态与收尾记录。</p>}
    {staleUnconfirmed && <p className="work-message">原测试请求尚未确认，且当前输入已变化。请先核对原任务，不发起不同输入的新请求。</p>}
    <p className="imported-run-scope">当前只开放已批准的 tutorial 导入快照；本次结果独立保存，不继承旧项目或旧版本成绩。</p>
    <div className="imported-run-jobs"><h4>导入项目测试任务 <span>{ownJobs.length}</span></h4>{loading && !jobs.length ? <p className="imported-run-muted">正在读取本次任务…</p> : ownJobs.length ? <div className="imported-run-job-list">{ownJobs.map(job => <button type="button" className={`imported-run-job ${selectedId === job.id ? 'is-selected' : ''}`} key={job.id} onClick={() => setSelectedId(job.id)}><span><strong>{job.project_name || project.name} · 计划v{job.plan_revision}</strong><small>{time(job.created_at)} · 环境v{job.environment_revision}</small></span><Status value={job.status}/></button>)}</div> : <p className="imported-run-muted">尚无本入口创建的任务。保存计划或核对环境不会自动生成测试结果。</p>}</div>
    {selected && <section className="imported-run-detail" aria-label="导入项目测试任务详情"><header><div><h4>本次测试</h4><p>计划v{selected.plan_revision} · 环境v{selected.environment_revision} · 源码 <code title={selected.source_sha256}>{selected.source_sha256.slice(0,12)}</code></p></div><Status value={selected.status}/></header><dl className="imported-run-times"><dt>当前阶段</dt><dd>{PHASES[selected.phase] || '以本次执行记录为准'}</dd><dt>登记时间</dt><dd>{time(selected.created_at)}</dd><dt>开始时间</dt><dd>{time(selected.started_at)}</dd><dt>结束时间</dt><dd>{time(selected.finished_at)}</dd></dl>{selected.reason && <p className="work-message">{selected.reason}</p>}<Counts summary={selected.summary}/>{selected.supplemental_plan_id && <section className="imported-run-supplemental" aria-label="补充场景结果"><h5>其中补充场景</h5><p className="imported-run-muted">本次记录数包含原有测试与补充场景；下方单列补充场景的实际记录。</p><Counts summary={selected.supplemental_summary} label="补充场景JUnit记录统计"/></section>}<Cleanup value={selected.cleanup}/>
      <div className="imported-run-artifacts">{artifact(selected,'report') && <button type="button" className="button secondary small" disabled={previewLoading} onClick={() => showArtifact(selected,'report')}>查看本次报告</button>}{artifact(selected,'logs') && <button type="button" className="button secondary small" disabled={previewLoading} onClick={() => showArtifact(selected,'logs')}>查看本次日志</button>}{artifact(selected,'junit') && <a className="button secondary small" href={artifact(selected,'junit')} download="imported-project-junit.xml">下载JUnit</a>}{artifact(selected,'package') && <a className="button secondary small" href={artifact(selected,'package')} download="imported-project-test-evidence.zip">下载结果包</a>}{['queued','running'].includes(selected.status) && <button type="button" className="button secondary small imported-run-cancel" disabled={busy} onClick={() => mutate('cancel',selected)}>{pending === 'cancel' ? '正在提交停止请求…' : '请求停止本次测试'}</button>}</div>
      {selected.status === 'cancel_requested' && <p className="imported-run-muted">已收到停止请求不代表资源已结束，等待退出和清理回执。</p>}
      {previewLoading && <p className="imported-run-muted" role="status">正在读取本次资料…</p>}{previewError && <p className="work-message work-message--error" role="alert">{previewError}</p>}{preview?.jobId === selected.id && <section className="imported-run-preview" aria-label={preview.label}><header><h5>{preview.label}</h5><button type="button" className="work-text-link" onClick={() => {++previewSequence.current; setPreview(null);}}>关闭预览</button></header>{preview.truncated && <p>预览仅显示前1MiB，完整资料请从结果包查看。</p>}<pre>{preview.content || '该资料记录为空。'}</pre></section>}
    </section>}
    <p className="imported-run-footnote">任务请求、实际JUnit记录和停止清理各有独立事实；取消请求和服务响应均不能代替资源退出确认。</p>
  </section>;
}
