// 原生依赖任务的登记、状态和证据界面；浏览器等待结束不等于后台停止，组件原值不等于正式Evaluation。
import React, {useEffect, useRef, useState} from 'react';
import './NativeRunsPanel.css';

const CAPABILITY = 'd6-dependencies';
const VALUES = ['命中', '未命中', '无法判定', '未执行'];
const POLL_MS = 2500;
// This only bounds UI refreshes. It never changes the task deadline or releases responsibility.
const POLL_WINDOW_MS = 40 * 60 * 1000;
const EXECUTION = {queued:'已排队',waiting_dependency:'等待依赖',waiting_evidence:'等待证据',waiting_review:'等待审阅',waiting_resource:'等待资源',preparing:'准备中',running:'执行中',collecting:'收集证据',completed:'执行完成',error:'执行出错',blocked:'当前受阻',cancel_requested:'已请求取消',cancel_pending:'等待取消确认',cancelled:'已取消',execution_unknown:'执行状态未知'};
const CLEANUP = {not_required:'无需清理',pending:'收尾待确认',cleaned:'收尾已核清',cleanup_failed:'收尾未核清'};
const PHASE = {queued:'等待启动',preparing:'核对输入与运行条件',running:'依赖检查执行中',positive:'核对本次正例',positive_gate:'核对本次正例',pilot:'固定十包校准',calibrate:'固定十包校准',calibration:'固定十包校准',freeze_limits:'固定本次容量',formal:'分析选定依赖清单',analyze:'分析选定依赖清单',analysis:'分析选定依赖清单',collecting:'提交本次证据',committing:'提交本次证据',cleanup:'核清执行资源',completed:'本次流程结束',cancel_requested:'取消请求已记录',cancel_pending:'等待执行资源停止',cancelled:'取消收尾',error:'本次流程出错',blocked:'运行条件未满足',execution_unknown:'执行状态未知'};
const text = (value, missing = '未提供') => value === null || value === undefined || value === '' ? missing : typeof value === 'object' ? JSON.stringify(value, null, 2) : String(value);
const date = value => !value || Number.isNaN(new Date(value).getTime()) ? '时间未提供' : new Intl.DateTimeFormat('zh-CN', {timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}).format(new Date(value));
const bytes = value => typeof value !== 'number' ? '大小未提供' : value < 1024 ? `${value} B` : value < 1048576 ? `${(value / 1024).toFixed(1)} KiB` : `${(value / 1048576).toFixed(1)} MiB`;
const phaseText = value => PHASE[value] || text(value, '阶段尚未提供');
const stageState = value => ({completed:'阶段完成',failed:'阶段失败',error:'阶段出错',not_executed:'未执行',timed_out:'达到时限',cancelled:'已取消',running:'执行中',blocked:'受阻'})[value] || text(value, '未提供');
const measuredCount = value => Number.isInteger(value) && value >= 0 ? String(value) : '未提供';
const REASONS = {FIXED_ORACLE_NOT_ESTABLISHED:'本次固定正例未成立，正式清单未开放。',CURRENT_PILOT_EXCEEDS_FROZEN_840_SECOND_CAPACITY:'本次校准超出冻结的正式清单容量，不能扩大时限继续执行。',TEN_CURRENT_COMPLETE_MEASUREMENTS_REQUIRED:'本次十包校准未取得完整查询依据，正式清单未开放。',PREREQUISITES_NOT_ESTABLISHED:'本次运行前置尚未成立。',EXECUTION_CANCELLED:'本次已收到取消意图，实际停止与收尾另行核对。',EXECUTION_TIME_LIMIT:'本次达到运行时限，实际停止与收尾另行核对。'};
const fileUrl = (runId, fileId, suffix = '') => `/api/runs/${encodeURIComponent(runId)}/files/${encodeURIComponent(fileId)}${suffix}`;
// 终态仍有pending收尾时继续刷新；unknown停止自动轮询但必须保留责任提示。
const pollable = run => Boolean(run && typeof run.execution_state === 'string' && run.execution_state !== 'execution_unknown' && (!['completed','error','cancelled','blocked'].includes(run.execution_state) || run.cleanup_state === 'pending'));
const statusTone = (value, cleanup) => cleanup ? value === 'cleaned' || value === 'not_required' ? 'done' : 'warning' : value === 'completed' ? 'done' : ['error','blocked','execution_unknown','cancel_requested','cancel_pending','cancelled'].includes(value) ? 'warning' : 'active';

function State({value, cleanup = false}) {
  return <span className={`native-status native-status--${statusTone(value, cleanup)}`} title={text(value)}>{(cleanup ? CLEANUP : EXECUTION)[value] || text(value, '状态未提供')}</span>;
}

function Field({name, value, wide = false}) {
  return <div className={wide ? 'native-provenance-wide' : undefined}><dt>{name}</dt><dd>{text(value)}</dd></div>;
}

// 只展示实际返回的正例／校准字段，缺值不补零；源请求与组件数、正式分布分列。
function PrerequisiteStages({stages, sourceRequests}) {
  const records = Array.isArray(stages) ? stages : [];
  return <section className="native-stages" aria-label="本次前置阶段实际结果">
    <header><h3>正例与十包校准</h3><span>本次源请求：{measuredCount(sourceRequests)} · 与组件数分列</span></header>
    <p>前置阶段单独计数，不纳入正式清单分布；以下仅显示已返回的实际字段。</p>
    <div className="native-stage-head" aria-hidden="true"><span>阶段</span><span>实际状态</span><span>正例成立</span><span>组件数</span><span>已查询组件</span></div>
    {[['positive','固定正例'],['pilot','十包校准']].map(([key,label]) => {
      const record = records.find(item => item.stage === key);
      return <div className="native-stage-record" key={key}><div className="native-stage-row"><strong>{label}</strong><span data-label="实际状态">{record ? stageState(record.state) : '尚无阶段记录'}</span><span data-label="正例成立">{record?.established === true ? '已成立' : record?.established === false ? '未成立' : '未提供'}</span><span data-label="组件数">{measuredCount(record?.component_count)}</span><span data-label="已查询组件">{measuredCount(record?.queried_components)}</span></div>{record?.reason && <p className="native-stage-reason">阶段原因：{REASONS[record.reason] || text(record.reason)}{REASONS[record.reason] && <small>{record.reason}</small>}</p>}</div>;
    })}
  </section>;
}

// 列表、计划、详情、预览分别用序号保护，切换任务不能串入旧响应。
export default function NativeRunsPanel({navigation}) {
  const alive = useRef(false);
  const controller = useRef(null);
  const session = useRef(null);
  const keys = useRef(new Map());
  const busy = useRef(false);
  const drawer = useRef(null);
  const listSequence = useRef(0);
  const planSequence = useRef(0);
  const detailSequence = useRef(0);
  const previewSequence = useRef(0);
  const selected = useRef('');
  const pollDeadline = useRef(Date.now() + POLL_WINDOW_MS);
  const handledNavigation = useRef('');
  const [catalog, setCatalog] = useState(null);
  const [plans, setPlans] = useState([]);
  const [subjects, setSubjects] = useState([]);
  const [runs, setRuns] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [pollNotice, setPollNotice] = useState('');
  const [compose, setCompose] = useState(false);
  const [planId, setPlanId] = useState('');
  const [revision, setRevision] = useState('');
  const [versions, setVersions] = useState([]);
  const [planDetail, setPlanDetail] = useState(null);
  const [planLoading, setPlanLoading] = useState(false);
  const [planError, setPlanError] = useState('');
  const [checkId, setCheckId] = useState('');
  const [targetKey, setTargetKey] = useState('');
  const [saving, setSaving] = useState(false);
  const [createError, setCreateError] = useState('');
  const [selectedId, setSelectedId] = useState('');
  const [detail, setDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState('');
  const [tab, setTab] = useState('result');
  const [componentSearch, setComponentSearch] = useState('');
  const [fileSearch, setFileSearch] = useState('');
  const [preview, setPreview] = useState(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState('');
  const [cancelReason, setCancelReason] = useState('');
  const [cancelError, setCancelError] = useState('');
  const [cancelNotice, setCancelNotice] = useState('');

  // 20秒仅限浏览器请求；相同写正文重试保留幂等键，只有成功回包才清除。
  async function api(path, {method = 'GET', body} = {}) {
    const headers = {Accept:'application/json'};
    const payload = method === 'GET' ? undefined : JSON.stringify(body ?? {});
    let fingerprint;
    if (method !== 'GET') {
      fingerprint = `${method}:${path}:${payload}`;
      if (!keys.current.has(fingerprint)) keys.current.set(fingerprint, crypto.randomUUID());
      headers['Idempotency-Key'] = keys.current.get(fingerprint);
      headers['Content-Type'] = 'application/json';
      headers['X-Console-CSRF'] = session.current?.csrf_token || '';
    }
    const request = new AbortController();
    const parentSignal = controller.current?.signal;
    const onAbort = () => request.abort();
    if (parentSignal?.aborted) request.abort();
    else parentSignal?.addEventListener('abort', onAbort, {once:true});
    let timedOut = false;
    const timeout = setTimeout(() => {timedOut = true; request.abort();}, 20000);
    try {
      const response = await fetch(path, {method,headers,body:payload,credentials:'same-origin',cache:'no-store',signal:request.signal});
      let value;
      try { value = await response.json(); }
      catch (problem) {
        if (request.signal.aborted) throw problem;
        throw new Error(`响应无法读取（HTTP ${response.status}），当前状态尚未确认。`);
      }
      if (!response.ok) {
        const problem = new Error(value.error?.message || value.error?.code || `请求失败（HTTP ${response.status}）。`);
        problem.code = value.error?.code;
        problem.status = response.status;
        throw problem;
      }
      if (fingerprint) keys.current.delete(fingerprint);
      return value;
    } catch (problem) {
      if (timedOut) throw new Error(method === 'GET' ? '读取超时，当前状态尚未刷新。' : '请求超时，任务是否已登记尚未确认。请先刷新任务；原样重试会保留同一幂等键。');
      if (problem.name === 'AbortError') throw problem;
      if (problem instanceof TypeError) throw new Error(method === 'GET' ? '连接未完成，当前状态尚未刷新。' : '请求结果尚未确认。请先刷新任务；原样重试会保留同一幂等键。');
      throw problem;
    } finally {
      clearTimeout(timeout);
      parentSignal?.removeEventListener('abort', onAbort);
    }
  }

  // 会话后并读目录／计划／对象／运行，执行可用状态由服务端目录提供。
  async function loadInitial() {
    const sequence = ++listSequence.current;
    setLoading(true); setError('');
    try {
      session.current = await api('/api/session');
      const [nextCatalog, nextPlans, nextSubjects, nextRuns] = await Promise.all([
        api('/api/execution/catalog'), api('/api/plans?kind=security'), api('/api/subjects'), api('/api/runs'),
      ]);
      if (!alive.current || sequence !== listSequence.current) return;
      setCatalog(nextCatalog); setPlans((nextPlans.items || []).filter(plan => plan.kind === 'security'));
      document.dispatchEvent(new CustomEvent('console:execution-state', {detail:nextCatalog}));
      setSubjects(nextSubjects.items || []); setRuns(nextRuns.items || []);
    } catch (problem) {
      if (alive.current && sequence === listSequence.current && problem.name !== 'AbortError') setError(problem.message);
    } finally { if (alive.current && sequence === listSequence.current) setLoading(false); }
  }

  // 刷新失败保留原任务并说明未刷新，不能当作任务已消失。
  async function refreshRuns(quiet = false) {
    const sequence = ++listSequence.current;
    try {
      const value = await api('/api/runs');
      if (alive.current && sequence === listSequence.current) { setRuns(value.items || []); setPollNotice(''); }
    } catch (problem) {
      if (alive.current && problem.name !== 'AbortError') quiet ? setPollNotice('任务状态暂未刷新；这不表示执行已停止。可手动重新读取。') : setError(problem.message);
    }
  }

  // 重新选择计划先清空旧详情和检查项，避免用旧计划的选择误提交。
  async function loadPlan(id, number) {
    const sequence = ++planSequence.current;
    setPlanLoading(true); setPlanError(''); setPlanDetail(null); setCheckId('');
    try {
      const [value, revisions] = await Promise.all([
        api(`/api/plans/${encodeURIComponent(id)}${number ? `?revision=${encodeURIComponent(number)}` : ''}`),
        api(`/api/plans/${encodeURIComponent(id)}/revisions`),
      ]);
      if (!alive.current || sequence !== planSequence.current) return;
      setPlanDetail(value); setRevision(String(value.revision.number)); setVersions(revisions.items || []);
    } catch (problem) { if (alive.current && sequence === planSequence.current && problem.name !== 'AbortError') setPlanError(problem.message); }
    finally { if (alive.current && sequence === planSequence.current) setPlanLoading(false); }
  }

  // 回包必须同时匹配当前选中任务和读取序号，静默轮询不覆盖新任务。
  async function loadDetail(id, quiet = false) {
    const sequence = ++detailSequence.current;
    if (!quiet) { setDetailLoading(true); setDetailError(''); }
    try {
      const value = await api(`/api/runs/${encodeURIComponent(id)}`);
      if (!alive.current || selected.current !== id || sequence !== detailSequence.current) return;
      setDetail(value); setDetailError('');
    } catch (problem) {
      if (alive.current && selected.current === id && sequence === detailSequence.current && problem.name !== 'AbortError') setDetailError(problem.message);
    } finally { if (alive.current && selected.current === id && sequence === detailSequence.current) setDetailLoading(false); }
  }

  // 切任务重置预览／取消草稿和本地刷新窗，不改变后台任务截止。
  function openRun(id) {
    selected.current = id; setSelectedId(id); setDetail(null); setTab('result'); setPreview(null); setPreviewError('');
    setComponentSearch(''); setFileSearch(''); setCancelReason(''); setCancelError(''); setCancelNotice('');
    ++previewSequence.current; pollDeadline.current = Date.now() + POLL_WINDOW_MS;
    loadDetail(id);
  }

  // 关闭详情仅清本地选择并作废迟到回包，不发送取消。
  function closeRun() {
    selected.current = ''; setSelectedId(''); setDetail(null); setPreview(null); setDetailLoading(false);
    ++detailSequence.current; ++previewSequence.current;
  }

  // 按当前Run和精确文件ID读取服务端预览，原件下载仍独立提供。
  async function previewFile(file) {
    const id = selected.current;
    if (!id || !file?.id) return;
    const sequence = ++previewSequence.current;
    setTab('files'); setPreview({file, text:''}); setPreviewLoading(true); setPreviewError('');
    try {
      const value = await api(fileUrl(id, file.id, '/preview'));
      if (!alive.current || selected.current !== id || sequence !== previewSequence.current) return;
      setPreview({file,...value});
    } catch (problem) {
      if (alive.current && selected.current === id && sequence === previewSequence.current && problem.name !== 'AbortError') setPreviewError(problem.message);
    } finally { if (alive.current && sequence === previewSequence.current) setPreviewLoading(false); }
  }

  // 提交对象CAS版本、计划修订／正文摘要及注册清单键，服务端须再次准入；登记不代表检查通过。
  async function createRun(event) {
    event.preventDefault();
    if (busy.current || !canCreate) return;
    busy.current = true; setSaving(true); setCreateError(''); setNotice('');
    try {
      const value = await api('/api/runs', {method:'POST',body:{
        subject_id:subject.id, expected_subject_version:subject.row_version,
        plan_id:planDetail.plan.id, plan_revision:planDetail.revision.number,
        plan_body_sha256:planDetail.revision.body_sha256, check_id:checkId, target_key:targetKey,
      }});
      if (!alive.current) return;
      setCompose(false); setNotice('本次任务已登记。执行进度与收尾事实将分别显示。');
      if (value.run_id) openRun(value.run_id);
      await refreshRuns();
    } catch (problem) { if (alive.current && problem.name !== 'AbortError') setCreateError(problem.message); }
    finally { busy.current = false; if (alive.current) setSaving(false); }
  }

  // 取消回包只表示意图已记录，随后分别回读执行状态和清理事实。
  async function requestCancel(event) {
    event.preventDefault();
    if (busy.current || !detail || !canCancel) return;
    const id = detail.run_id;
    busy.current = true; setSaving(true); setCancelError('');
    try {
      await api(`/api/runs/${encodeURIComponent(id)}/cancel`, {method:'POST',body:{reason:cancelReason.trim()}});
      if (!alive.current || selected.current !== id) return;
      setNotice('取消请求已记录；请求确认不等于执行进程已经停止。请继续查看执行与收尾状态。');
      setCancelNotice('取消请求已记录。请以下方回读的执行与收尾状态为准，请求确认不等于已经停止。');
      await loadDetail(id, true); await refreshRuns();
    } catch (problem) { if (alive.current && selected.current === id && problem.name !== 'AbortError') setCancelError(problem.message); }
    finally { busy.current = false; if (alive.current) setSaving(false); }
  }

  useEffect(() => {
    alive.current = true; controller.current = new AbortController(); loadInitial();
    return () => {
      alive.current = false; controller.current?.abort();
      ++listSequence.current; ++planSequence.current; ++detailSequence.current; ++previewSequence.current;
    };
  }, []);

  useEffect(() => {
    if (selectedId && drawer.current && !drawer.current.open) drawer.current.showModal();
    if (!selectedId && drawer.current?.open) drawer.current.close();
  }, [selectedId]);

  useEffect(() => {
    if ((!navigation?.runId && !navigation?.planId) || loading) return;
    const token = `${navigation.runId || ''}:${navigation.planId || ''}:${navigation.revision || ''}:${navigation.nonce || ''}`;
    if (handledNavigation.current === token) return;
    handledNavigation.current = token;
    if (navigation.runId) openRun(navigation.runId);
    else if (plans.some(plan => plan.id === navigation.planId && plan.kind === 'security')) {
      closeRun(); setCompose(true); setPlanId(navigation.planId); setCreateError('');
      setRevision(navigation.revision ? String(navigation.revision) : '');
      loadPlan(navigation.planId,navigation.revision);
    } else setError('当前工作区没有可用于依赖任务的指定安全计划。');
  }, [navigation?.runId,navigation?.planId,navigation?.revision,navigation?.nonce,loading]);

  const activeRuns = runs.some(pollable);
  const activeDetail = pollable(detail);
  useEffect(() => {
    if ((!activeRuns && !activeDetail) || loading) return;
    let stopped = false;
    let timer;
    // 隐藏页面跳过读取，刷新窗耗尽只暂停UI观察；不释放后台预算或占用。
    const tick = async () => {
      if (stopped) return;
      if (Date.now() > pollDeadline.current) {
        setPollNotice('自动刷新窗口已结束；任务状态未因此改变。请手动刷新读取当前事实。');
        return;
      }
      if (!document.hidden) await Promise.all([refreshRuns(true), selected.current && activeDetail ? loadDetail(selected.current, true) : Promise.resolve()]);
      if (!stopped) timer = setTimeout(tick, POLL_MS);
    };
    timer = setTimeout(tick, POLL_MS);
    return () => { stopped = true; clearTimeout(timer); };
  }, [activeRuns,activeDetail,selectedId,loading]);

  const targets = catalog?.targets || [];
  const target = targets.find(item => item.target_key === targetKey);
  const subject = subjects.find(item => item.id === planDetail?.plan.subject_id);
  const checks = (planDetail?.revision.body.checks || []).filter(check => check.capability_id === CAPABILITY);
  const available = catalog?.execution_available === true;
  // 按钮条件仅是界面前置，不替代服务端身份、版本、预算和运行现场核对。
  const canCreate = Boolean(available && !loading && !planLoading && !saving && planDetail?.plan.kind === 'security' && subject && Number.isInteger(subject.row_version) && checks.some(check => check.id === checkId) && target);
  const components = detail?.result?.components || detail?.components || [];
  const counts = detail?.result?.conclusion_counts || detail?.conclusion_counts || {};
  const files = detail?.files || [];
  const report = files.find(file => file.id === detail?.report_file_id);
  const shownComponents = components.filter(item => `${item.name || ''} ${item.version || ''} ${item.conclusion || ''}`.toLowerCase().includes(componentSearch.toLowerCase()));
  const shownFiles = files.filter(file => file.path.toLowerCase().includes(fileSearch.toLowerCase()));
  const canCancel = Boolean(detail && ['queued','waiting_dependency','waiting_evidence','waiting_review','waiting_resource','preparing','running','collecting'].includes(detail.execution_state));
  const progress = detail?.progress || {};
  const closingPhase = ['collecting','evidence_pending','committing','cleanup'].includes(detail?.phase);
  const authoritativePhase = closingPhase || ['completed','error','cancelled','execution_unknown','blocked','cancel_requested','cancel_pending'].includes(detail?.phase);
  // 停止／提交／收尾阶段优先采用任务回读，不能被旧组件进度重新显示为运行中。
  const displayedPhase = authoritativePhase ? detail.phase : progress.stage || detail?.phase;
  const hasProgress = !authoritativePhase && Number.isFinite(progress.completed) && Number.isFinite(progress.total) && progress.total > 0;
  const targetLabel = item => item.display_name || item.name || item.target_key;
  const taskTitle = item => item.target_name || item.bindings?.target_name || targetLabel(targets.find(target => target.target_key === (item.target_key || item.bindings?.target_key)) || {}) || '依赖公告检查';

  return <section className="native-panel" aria-label="安全检查任务">
    <header className="native-heading"><div><span className="native-eyebrow">项目安全</span><h1>安全检查</h1><p>核对依赖版本与公开安全公告。当前可重新执行的范围仅为固定 InvenTree 依赖清单，结果单独保存。</p></div><div className="native-actions"><button className="native-button" type="button" disabled={loading} onClick={() => {pollDeadline.current = Date.now() + POLL_WINDOW_MS; loadInitial();}}>刷新</button><button className="native-button native-button--primary" type="button" onClick={() => setCompose(value => !value)} disabled={loading}>{compose ? '收起创建' : '开始安全检查'}</button></div></header>
    <div className="native-scope-card"><strong>依赖公告检查 · InvenTree 固定清单</strong><p>检查已登记的依赖版本是否匹配公开公告；命中不等于已确认可利用性。Flaskr 的依赖与源码安全结果目前只能查看历史报告，尚未提供重新执行入口。</p><button className="native-button native-button--quiet" type="button" onClick={() => document.dispatchEvent(new CustomEvent('console:view-request',{detail:{view:'history'}}))}>查看历史安全报告 →</button></div>
    {error && <div className="native-message native-message--error" role="alert">{error}</div>}
    {notice && <div className="native-message" role="status"><span>{notice}</span><button type="button" aria-label="关闭提示" onClick={() => setNotice('')}>×</button></div>}
    {pollNotice && <div className="native-message native-message--warning" role="status">{pollNotice}</div>}
    {loading && <div className="native-empty">正在读取任务与固定运行目录…</div>}
    {!loading && compose && <form className="native-compose" onSubmit={createRun}>
      <header><h2>创建本次依赖任务</h2><span>固定来源 · 无目标服务访问</span></header>
      {!available && <div className="native-message native-message--warning">{text(catalog?.blocked_reason, '执行前置尚未满足，当前不能创建新任务。')}</div>}
      {!plans.length && <div className="native-message">暂无安全计划。先在计划管理创建包含“依赖公告匹配”检查项的安全计划。<button className="native-button native-button--quiet" type="button" onClick={() => document.dispatchEvent(new CustomEvent('console:view-request',{detail:{view:'plans'}}))}>前往计划</button></div>}
      <div className="native-fields">
        <label className="native-field"><span>安全计划</span><select aria-label="选择安全计划" value={planId} disabled={saving || !plans.length} onChange={event => {const id = event.target.value; setPlanId(id); setRevision(''); setVersions([]); setPlanDetail(null); setPlanError(''); setCheckId(''); setCreateError(''); if (id) loadPlan(id); else {++planSequence.current; setPlanLoading(false);}}}><option value="">请选择已有安全计划</option>{plans.map(plan => <option key={plan.id} value={plan.id}>{plan.title} · {plan.subject_display_name || plan.subject_name}</option>)}</select>{subject && <small>对象：{subject.display_name || subject.name} · 登记v{subject.row_version}</small>}</label>
        <label className="native-field"><span>计划内容版本</span><select aria-label="选择计划内容版本" value={revision} disabled={saving || !planId || planLoading || !versions.length} onChange={event => {setRevision(event.target.value); loadPlan(planId, Number(event.target.value));}}><option value="">{planLoading ? '正在读取版本…' : '请先选择计划'}</option>{versions.map(item => <option key={item.number} value={item.number}>内容v{item.number}{item.number === planDetail?.plan.current_revision ? ' · 当前' : ''}</option>)}</select><small>运行绑定所选版本及其内容摘要。</small></label>
        <label className="native-field"><span>本次检查项</span><select aria-label="选择依赖检查项" value={checkId} disabled={saving || planLoading || !checks.length} onChange={event => setCheckId(event.target.value)}><option value="">{planLoading ? '正在读取检查项…' : '请选择依赖检查项'}</option>{checks.map(check => <option key={check.id} value={check.id}>依赖公告匹配 · 检查{planDetail.revision.body.checks.findIndex(item => item.id === check.id) + 1}{check.target ? ` · ${check.target}` : ''}</option>)}</select>{planDetail && !checks.length && <small>此版本没有依赖公告检查项；其他方法暂未开放。</small>}</label>
        <label className="native-field"><span>固定注册目标／清单版本</span><select aria-label="选择注册目标与版本" value={targetKey} disabled={saving || !targets.length} onChange={event => setTargetKey(event.target.value)}><option value="">请选择注册清单</option>{targets.map(item => <option key={item.target_key} value={item.target_key}>{targetLabel(item)}{item.revision ? ` · ${item.revision.slice(0,12)}` : ''}</option>)}</select>{target && <small>{target.component_count !== undefined ? `${target.component_count} 项清单组件 · ` : ''}版本：{text(target.revision)}<br/>输入SHA256：{text(target.input_sha256)}</small>}</label>
      </div>
      {planError && <div className="native-message native-message--error" role="alert">{planError}</div>}
      {createError && <div className="native-message native-message--error" role="alert">{createError}</div>}
      <footer className="native-compose-footer"><p>本次先核正例、校准与容量，再分析所选清单。不安装被测依赖；命中仅表示公告版本匹配。</p><button className="native-button native-button--primary" type="submit" disabled={!canCreate}>{saving ? '正在登记…' : '创建并开始本次任务'}</button></footer>
    </form>}
    {!loading && <section className="native-ledger"><header><h2>安全检查任务</h2><span>{runs.length} 次任务 · 与历史导入分列</span></header>{runs.length ? runs.map(run => <button key={run.run_id} type="button" className="native-run-row" onClick={() => openRun(run.run_id)}><div><strong>{taskTitle(run)}</strong><small>{phaseText(run.phase)} · {run.run_id?.slice(0,8)}</small></div><State value={run.execution_state}/><div className="native-run-cleanup"><State value={run.cleanup_state} cleanup/></div><time dateTime={run.created_at}>{date(run.created_at)}</time><span className="native-run-arrow" aria-hidden="true">›</span></button>) : <div className="native-empty"><h3>还没有本次执行任务</h3><p>已有历史与计划参考继续保留。创建检查后，这里展示新产生的任务与本次证据。</p></div>}</section>}

    <dialog className="native-drawer" ref={drawer} aria-labelledby="native-detail-title" onCancel={event => {event.preventDefault(); closeRun();}} onClose={() => {if (selected.current) closeRun();}}>
      <header className="native-drawer-heading"><div><span className="native-eyebrow">原生任务 · 本次执行</span><h2 id="native-detail-title">{detail ? taskTitle(detail) : '读取任务'}</h2><p>{detail ? `${date(detail.created_at)} · 北京时间` : '按任务原始标识读取当前状态。'}</p></div><button type="button" className="native-close" aria-label="关闭任务详情" onClick={closeRun}>×</button></header>
      {detailLoading && <div className="native-empty">正在读取本次任务…</div>}
      {detailError && <div className="native-message native-message--error" role="alert"><span>{detailError}</span><button className="native-button" type="button" onClick={() => loadDetail(selectedId)}>重新读取</button></div>}
      {detail && <>
        <dl className="native-states"><div><dt>执行状态</dt><dd><State value={detail.execution_state}/></dd></div><div><dt>资源收尾</dt><dd><State value={detail.cleanup_state} cleanup/></dd></div><div><dt>专业结论</dt><dd>未作正式判定 · 组件保留工具原值</dd></div></dl>
        <section className="native-progress" aria-label="本次进度"><div><span>{displayedPhase === 'evidence_pending' ? '证据提交待核' : phaseText(displayedPhase)}</span><small>{closingPhase ? '执行停止与证据提交以当前回读事实为准' : authoritativePhase ? '当前状态以本次任务回读为准' : hasProgress ? `${progress.completed} / ${progress.total} · ${text(progress.unit,'当前阶段')}` : text(progress.message, '阶段以后台当前事实为准')}</small></div>{hasProgress && <progress value={progress.completed} max={progress.total}/>}</section>
        {['cancel_requested','cancel_pending'].includes(detail.execution_state) && <div className="native-message native-message--warning">取消请求已记录，尚不能据此确认执行资源停止。实际状态与收尾分别回读。</div>}
        {(detail.execution_state === 'execution_unknown' || detail.cleanup_state === 'cleanup_failed') && <div className="native-message native-message--warning">当前仍有未确认责任，不能当作成功或已安全释放占用。请保留本次标识与原件。</div>}
        {cancelNotice && <div className="native-message native-message--warning" role="status">{cancelNotice}</div>}
        <nav className="native-tabs" role="tablist" aria-label="任务详情"><button type="button" role="tab" aria-selected={tab === 'result'} onClick={() => setTab('result')}>组件结果</button><button type="button" role="tab" aria-selected={tab === 'files'} onClick={() => setTab('files')}>报告与证据</button><button type="button" role="tab" aria-selected={tab === 'source'} onClick={() => setTab('source')}>运行来源</button></nav>
        {tab === 'result' && <section aria-label="本次组件结果">
          {detail.blocked_reason && <div className="native-blocked-reason" role="status"><strong>本次前置／执行受阻原因</strong><p>{REASONS[detail.blocked_reason] || text(detail.blocked_reason)}</p>{REASONS[detail.blocked_reason] && <small>原始原因：{detail.blocked_reason}</small>}</div>}
          <PrerequisiteStages stages={detail.stages} sourceRequests={detail.source_requests}/>
          <div className="native-formal-heading"><h3>正式清单组件分布</h3><span>本阶段组件数：{measuredCount(detail.result?.component_count)}</span></div>
          <dl className="native-summary">{VALUES.map(value => <div key={value}><dt>{value}</dt><dd>{Number.isInteger(counts[value]) ? counts[value] : '—'}</dd></div>)}</dl>
          <p className="native-result-note">按本次清单组件计数。命中不等于可利用，未命中不等于安全；源不完整、版本不支持及未执行项保留各自原因。正例、校准与正式清单不混算。</p>
          {components.length ? <><div className="native-component-tools"><input aria-label="搜索本次组件" placeholder="搜索组件、版本或原值" value={componentSearch} onChange={event => setComponentSearch(event.target.value)}/><span>{shownComponents.length} / {components.length} 项组件</span></div>{shownComponents.map((component,index) => <details className="native-component" key={`${component.name}:${component.version}:${index}`}><summary><span className="native-component-name">{text(component.name,'组件名称未提供')}<small>{text(component.version,'版本未提供')}</small></span><span>{text(component.conclusion,'原值未提供')}</span></summary><p className="native-component-reasons">{text(component.reasons,'原因为当前组件原件中记录的字段；请查看下方原始依据。')}</p><pre>{JSON.stringify(component,null,2)}</pre></details>)}</> : <div className="native-empty"><p>当前尚无已返回的正式清单组件结果。前置失败或尚在执行时，不使用历史结果补齐。</p></div>}
        </section>}
        {tab === 'files' && <section aria-label="本次报告与证据">
          <div className="native-actions"><button type="button" className="native-button" disabled={!report} onClick={() => previewFile(report)}>查看本次报告</button><span className="native-result-note">{files.length} 个已登记成员 · 精确文件标识</span></div>
          {!files.length && <div className="native-empty">证据尚未提交，或此状态下没有可提供的已核成员。</div>}
          {files.length > 0 && <><div className="native-component-tools"><input aria-label="搜索本次证据文件" placeholder="搜索本次证据文件" value={fileSearch} onChange={event => setFileSearch(event.target.value)}/><span>{shownFiles.length} / {files.length} 文件</span></div><div className="native-file-list">{shownFiles.map(file => <article key={file.id} className="native-file"><div><strong>{file.path}</strong><small>{bytes(file.size)} · SHA256 {text(file.sha256)}</small></div><div className="native-actions"><button className="native-button" type="button" onClick={() => previewFile(file)}>预览</button><a className="native-button" href={fileUrl(detail.run_id,file.id,'?download=1')}>下载</a></div></article>)}</div></>}
          {preview && <section className="native-preview" aria-label="本次文件预览"><header><span>{preview.file.path}</span><a className="native-button" href={fileUrl(detail.run_id,preview.file.id,'?download=1')}>下载完整原件</a></header>{previewError ? <div className="native-message native-message--error" role="alert">{previewError}</div> : <pre>{previewLoading ? '正在核对并读取原件…' : preview.text ?? '此文件没有文本预览，请下载原件。'}</pre>}{preview.truncated && <p>文本预览已截断，完整内容请下载原件。</p>}{!previewLoading && !previewError && <p>材料状态：{text(preview.integrity,'服务未提供核对状态')}</p>}</section>}
        </section>}
        {tab === 'source' && <section aria-label="原生任务来源"><p className="native-result-note">以下为本次原生标识与固定绑定。产品计划、本次执行和历史参考分别保留；正式 Evaluation／AVR／CAT 未开放。</p><dl className="native-provenance"><Field name="原生 Run" value={detail.run_id}/><Field name="原生 Task" value={detail.task_id}/><Field name="原生 Attempt" value={detail.attempt_id}/><Field name="原始 operation" value={detail.operation_id}/><Field name="产品计划／内容版本" value={detail.bindings?.plan_id ? `${detail.bindings.plan_id} · v${detail.bindings.plan_revision}` : undefined}/><Field name="产品检查项" value={detail.bindings?.check_id}/><Field name="计划内容SHA256" value={detail.bindings?.plan_body_sha256}/><Field name="输入清单SHA256" value={detail.bindings?.input_sha256}/><Field name="正式判定" value={detail.formal_verdict === null ? 'null · 本次没有正式专业判定' : '服务未提供明确的空判定状态'}/><Field name="来源类型" value={detail.observation?.origin_kind || '本次平台执行；Observation以实际提交对象为准'}/></dl><details className="native-source"><summary>查看本次完整固定绑定</summary><pre>{JSON.stringify(detail.bindings || {},null,2)}</pre></details>{detail.observation && <details className="native-source"><summary>查看已提交的原生 Observation</summary><pre>{JSON.stringify(detail.observation,null,2)}</pre></details>}</section>}
        {canCancel && <form className="native-cancel" onSubmit={requestCancel}><label className="native-field"><span>取消理由（可选）</span><textarea rows={2} maxLength={512} value={cancelReason} disabled={saving} onChange={event => setCancelReason(event.target.value)} placeholder="记录为什么停止本次任务"/></label><div className="native-actions"><button className="native-button native-button--cancel" type="submit" disabled={saving}>{saving ? '正在记录…' : '请求取消本次任务'}</button><button className="native-button native-button--quiet" type="button" onClick={() => loadDetail(detail.run_id,true)}>读取当前状态</button></div><p>关闭详情或切换页面不会取消任务。取消请求仅表达停止意图，仍须核清原执行进程与资源。</p>{cancelError && <div className="native-message native-message--error" role="alert">{cancelError}</div>}</form>}
        {!canCancel && <div className="native-actions"><button className="native-button native-button--quiet" type="button" onClick={() => loadDetail(detail.run_id,true)}>读取当前状态</button></div>}
      </>}
    </dialog>
  </section>;
}
