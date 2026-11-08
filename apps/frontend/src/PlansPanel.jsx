// 计划内容、修订和本地审阅管理；保存／审阅不派发执行，历史引用由独立组件维护。
import React, {useEffect, useRef, useState} from 'react';
import {gsap} from 'gsap';
import {useGSAP} from '@gsap/react';
import PlanReferences from './PlanReferences.jsx';
import './plans.css';

gsap.registerPlugin(useGSAP);

const kindLabel = kind => kind === 'security' ? '安全计划' : '质量计划';
const valueText = value => value === null || value === undefined || value === '' ? '未填写' : typeof value === 'object' ? JSON.stringify(value, null, 2) : String(value);
const dateText = value => {
  if (!value) return '未知';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return new Intl.DateTimeFormat('zh-CN', {timeZone: 'Asia/Shanghai', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false}).format(date);
};
const emptyBody = () => ({subject_id: '', kind: 'quality', title: '', purpose: '', scope: '', exclusions: '', constraints: '', checks: []});
const checkName = (id, capabilities) => capabilities.find(item => item.id === id)?.name || id;
const checkCapability = (id, capabilities) => capabilities.find(item => item.id === id) || {};

// 表单字段保持字符串输入与显式长度提示，真正的内容契约仍由服务端核对。
function Field({label, value, onChange, multiline = false, required = false, maximum = 4000, placeholder = '', className = '', disabled = false}) {
  const props = {value: value ?? '', onChange: event => onChange(event.target.value), required, maxLength: maximum, placeholder, disabled};
  return <label className={`plan-field ${className}`.trim()}><span>{label}{required && <b aria-hidden="true"> *</b>}</span>
    {multiline ? <textarea {...props} rows={3}/> : <input {...props}/>}
  </label>;
}

function ReadField({label, value, wide = false}) {
  return <div className={`plan-read-field${wide ? ' plan-read-field--wide' : ''}`}><dt>{label}</dt><dd>{valueText(value)}</dd></div>;
}

function GapList({items = [], title = '待补内容与执行边界', compact = false}) {
  if (!items.length) return null;
  return <section className={`plan-gaps${compact ? ' plan-gaps--compact' : ''}`}><h3>{title}</h3><ul>{items.map((item, index) => <li key={index}>{valueText(item)}</li>)}</ul></section>;
}

// 枚举可保留的草稿缺口，不替用户补造预期或来源，也不将草稿完整度当执行资格。
function editorGaps(body) {
  const gaps = [];
  if (!body.scope.trim()) gaps.push('检查范围尚未填写。');
  if (!body.constraints.trim()) gaps.push('运行限制与停止／清理要求尚未填写。');
  body.checks.forEach((check, index) => {
    const fields = [['selection_reason', '选择理由'], ['target', '检查目标'], ['expected', '预期结果'], ['expected_source', '预期来源']];
    const missing = fields.filter(([key]) => !check[key].trim()).map(([, label]) => label);
    if (!check.evidence_text.trim()) missing.push('证据要求');
    if (missing.length) gaps.push(`检查${index + 1}待补：${missing.join('、')}。`);
  });
  return gaps;
}

// 列表与详情读取分序号，写请求单独锁存；计划内容版本和历史引用版本互不混算。
export default function PlansPanel({navigation}) {
  const root = useRef(null);
  const dialog = useRef(null);
  const session = useRef(null);
  const abort = useRef(null);
  const mounted = useRef(false);
  const listSequence = useRef(0);
  const detailSequence = useRef(0);
  const actionKeys = useRef(new Map());
  const actionBusy = useRef(false);
  const handledNavigation = useRef('');
  const [plans, setPlans] = useState([]);
  const [subjects, setSubjects] = useState([]);
  const [capabilities, setCapabilities] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [filterKind, setFilterKind] = useState('');
  const [filterSubject, setFilterSubject] = useState('');
  const [selectedId, setSelectedId] = useState('');
  const [detail, setDetail] = useState(null);
  const [revisions, setRevisions] = useState([]);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState('');
  const [editor, setEditor] = useState(null);
  const [editorError, setEditorError] = useState('');
  const [addCapability, setAddCapability] = useState('');
  const [saving, setSaving] = useState(false);
  const [reviewOpen, setReviewOpen] = useState(false);
  const [reviewComment, setReviewComment] = useState('');

  useGSAP(() => {
    const media = gsap.matchMedia();
    media.add({all: '(min-width: 0px)', reduced: '(prefers-reduced-motion: reduce)'}, context => {
      if (!context.conditions.reduced) gsap.fromTo('.plan-panel-heading', {y: 7, autoAlpha: .5}, {y: 0, autoAlpha: 1, duration: .38, ease: 'power2.out', clearProps: 'transform,opacity,visibility'});
    }, root);
    return () => media.revert();
  }, {scope: root});

  // 写请求UTF-8合计限512KiB，以方法／地址／正文保留幂等键，未知结果原样重试。
  async function api(path, {method = 'GET', body} = {}) {
    if(method!=='GET' && new TextEncoder().encode(JSON.stringify(body ?? {})).byteLength>524288)
      throw new Error('计划内容合计不能超过512KiB，请精简检查项或文字后保存。');
    const headers = {Accept: 'application/json'};
    let fingerprint;
    if (method !== 'GET') {
      fingerprint = `${method}:${path}:${JSON.stringify(body)}`;
      if (!actionKeys.current.has(fingerprint)) actionKeys.current.set(fingerprint, crypto.randomUUID());
      headers['Idempotency-Key'] = actionKeys.current.get(fingerprint);
      headers['X-Console-CSRF'] = session.current?.csrf_token || '';
      headers['Content-Type'] = 'application/json';
    }
    let response;
    try {
      response = await fetch(path, {method, headers, body: method === 'GET' ? undefined : JSON.stringify(body ?? {}), credentials: 'same-origin', cache: 'no-store', signal: abort.current?.signal});
    } catch (cause) {
      if (cause.name === 'AbortError') throw cause;
      throw new Error('连接未完成，结果尚未确认。可以保持内容不变重试，幂等键会保留。');
    }
    let result;
    try { result = await response.json(); }
    catch { throw new Error(`响应无法读取（HTTP ${response.status}），保存结果尚未确认，可原样重试。`); }
    if (!response.ok) {
      const problem = new Error(result.error?.message || result.error?.code || `请求失败（HTTP ${response.status}）。`);
      problem.status = response.status;
      problem.code = result.error?.code;
      throw problem;
    }
    if (fingerprint) actionKeys.current.delete(fingerprint);
    return result;
  }

  // 会话建立后并读计划、对象和能力目录，只有仍属当前读取的回包更新列表。
  async function loadAll() {
    const sequence = ++listSequence.current;
    setLoading(true);
    setError('');
    try {
      session.current = await api('/api/session');
      const [planData, subjectData, capabilityData] = await Promise.all([api('/api/plans'), api('/api/subjects'), api('/api/capabilities')]);
      if (!mounted.current || sequence !== listSequence.current) return;
      setPlans(planData.items || []);
      setSubjects(subjectData.items || []);
      setCapabilities(capabilityData.items || []);
      document.dispatchEvent(new CustomEvent('console:plans-count', {detail: {count: (planData.items || []).length}}));
    } catch (problem) {
      if (mounted.current && sequence === listSequence.current && problem.name !== 'AbortError') setError(problem.message);
    } finally {
      if (mounted.current && sequence === listSequence.current) setLoading(false);
    }
  }

  // 切版本先清旧详情及审阅编辑态，迟到响应不能显示为当前选择。
  async function loadDetail(id, revision) {
    const sequence = ++detailSequence.current;
    setSelectedId(id);
    setDetail(null);
    setDetailLoading(true);
    setDetailError('');
    setReviewOpen(false);
    try {
      const [next, versions] = await Promise.all([api(`/api/plans/${encodeURIComponent(id)}${revision ? `?revision=${encodeURIComponent(revision)}` : ''}`), api(`/api/plans/${encodeURIComponent(id)}/revisions`)]);
      if (!mounted.current || sequence !== detailSequence.current) return;
      setDetail(next);
      setRevisions(versions.items || []);
    } catch (problem) {
      if (mounted.current && sequence === detailSequence.current && problem.name !== 'AbortError') setDetailError(problem.message);
    } finally {
      if (mounted.current && sequence === detailSequence.current) setDetailLoading(false);
    }
  }

  useEffect(() => {
    mounted.current = true;
    abort.current = new AbortController();
    loadAll();
    const onView = event => { if (event.detail?.view === 'plans') loadAll(); };
    document.addEventListener('console:view', onView);
    return () => {
      mounted.current = false;
      ++listSequence.current;
      ++detailSequence.current;
      abort.current?.abort();
      document.removeEventListener('console:view', onView);
    };
  }, []);

  const editorOpen = Boolean(editor);
  useEffect(() => {
    if (!navigation?.id || loading || !session.current) return;
    const key = `${navigation.id}:${navigation.revision || ''}:${navigation.nonce || ''}`;
    if (handledNavigation.current === key) return;
    handledNavigation.current = key;
    loadDetail(navigation.id, navigation.revision);
  }, [navigation?.id, navigation?.revision, navigation?.nonce, loading]);

  useEffect(() => {
    if (editorOpen && dialog.current && !dialog.current.open) dialog.current.showModal();
    if (!editorOpen && dialog.current?.open) dialog.current.close();
  }, [editorOpen]);

  // 新建只开本地草稿，不登记计划或执行任务。
  function newPlan() {
    setEditor({id: null, expected_version: null, body: emptyBody()});
    setAddCapability('');
    setEditorError('');
    setNotice('');
  }

  // 仅当前修订可编辑；深拷贝正文并保存row_version，旧内容与审阅原样保留。
  function editPlan() {
    if (!detail || detail.revision.number !== detail.plan.current_revision) return;
    const body = structuredClone(detail.revision.body);
    body.checks = body.checks.map(check => ({...check, evidence_text: check.evidence_required.join('\n')}));
    setEditor({id: detail.plan.id, expected_version: detail.plan.row_version, body});
    setAddCapability('');
    setEditorError('');
  }

  // 更新草稿时复制body，不直接修改当前展示的已保存修订。
  function patchBody(patch) {
    setEditor(current => ({...current, body: {...current.body, ...patch}}));
  }

  // 按草稿索引替换一个检查项，其他项保持原字段。
  function patchCheck(index, patch) {
    setEditor(current => ({...current, body: {...current.body, checks: current.body.checks.map((check, offset) => index === offset ? {...check, ...patch} : check)}}));
  }

  // 专业仅新建时可改，切换清掉对象和检查项，避免沿用不同专业的绑定。
  function changeKind(kind) {
    if (editor?.id) return;
    patchBody({kind, subject_id: '', checks: []});
    setAddCapability('');
  }

  // 最多二十项，每项独立ID；默认目标可来自登记，但预期与来源仍留空待用户提供。
  function appendCheck() {
    if (!addCapability || editor.body.checks.length >= 20) return;
    const subject = subjects.find(item => item.id === editor.body.subject_id);
    patchBody({checks: [...editor.body.checks, {id: crypto.randomUUID(), capability_id: addCapability,
      selection_reason: '', target: subject?.target || '', expected: '', expected_source: '', evidence_required: [], evidence_text: '', unknowns: ''}]});
    setAddCapability('');
  }

  // 将证据文本按行转成清单，既有计划以预期版本追加修订；409不自动覆盖或改旧版。
  async function savePlan(event) {
    event.preventDefault();
    if (actionBusy.current || !editor) return;
    if (!editor.body.checks.length) { setEditorError('请先从能力目录选择至少一个检查项。内容细节可以保留为草稿缺口。'); return; }
    actionBusy.current = true;
    setSaving(true);
    setEditorError('');
    const body = {...editor.body, checks: editor.body.checks.map(check => ({
      id: check.id, capability_id: check.capability_id, selection_reason: check.selection_reason,
      target: check.target, expected: check.expected, expected_source: check.expected_source,
      evidence_required: check.evidence_text.split('\n').map(value => value.trim()).filter(Boolean), unknowns: check.unknowns,
    }))};
    try {
      const result = await api(editor.id ? `/api/plans/${encodeURIComponent(editor.id)}` : '/api/plans', {method: editor.id ? 'PUT' : 'POST', body: editor.id ? {...body, expected_version: editor.expected_version} : body});
      if (!mounted.current) return;
      const id = result.plan?.id || result.id;
      setEditor(null);
      setNotice(editor.id ? '新版本已保存。旧版本及其审阅记录保留，当前版本重新处于草稿状态；保存不会触发执行。' : '计划草稿已保存；保存不会触发执行，固定依赖任务需另行创建。');
      await loadAll();
      if (id) await loadDetail(id);
    } catch (problem) {
      if (mounted.current && problem.name !== 'AbortError') setEditorError(problem.status === 409 ? `${problem.message} 请关闭编辑窗口并刷新当前计划后重新编辑；旧版本未被覆盖。` : problem.message);
    } finally {
      actionBusy.current = false;
      if (mounted.current) setSaving(false);
    }
  }

  // 本地内容审阅绑定当前修订和摘要，不代表独立复核、正式能力验收或执行授权。
  async function reviewPlan(event) {
    event.preventDefault();
    if (actionBusy.current || !detail || detail.revision.number !== detail.plan.current_revision) return;
    actionBusy.current = true;
    setSaving(true);
    setDetailError('');
    try {
      const result = await api(`/api/plans/${encodeURIComponent(detail.plan.id)}/reviews`, {method: 'POST', body: {
        expected_version: detail.plan.row_version, revision: detail.revision.number,
        body_sha256: detail.revision.body_sha256, comment: reviewComment,
      }});
      if (!mounted.current) return;
      setDetail(result);
      setReviewOpen(false);
      setReviewComment('');
      setNotice('已记录本地内容审阅，绑定当前版本及摘要；审阅不触发执行，固定依赖任务需另行创建。');
      await loadAll();
    } catch (problem) {
      if (mounted.current && problem.name !== 'AbortError') setDetailError(problem.status === 409 ? `${problem.message} 请重新读取当前版本再审阅。` : problem.message);
    } finally {
      actionBusy.current = false;
      if (mounted.current) setSaving(false);
    }
  }

  const visiblePlans = plans.filter(plan => (!filterKind || plan.kind === filterKind) && (!filterSubject || plan.subject_id === filterSubject));
  const filteredSubjects = subjects.filter(subject => !filterKind || subject.kind === (filterKind === 'quality' ? 'project' : 'asset_group'));
  const isCurrent = Boolean(detail && detail.revision.number === detail.plan.current_revision);
  const body = detail?.revision.body;
  const hasDependencyCheck = body?.kind === 'security' && body.checks.some(check => check.capability_id === 'd6-dependencies');
  const allowedSubjects = editor ? subjects.filter(subject => subject.kind === (editor.body.kind === 'quality' ? 'project' : 'asset_group')) : [];
  // 能力选择限当前专业；保存时的快照与当前实时可执行性仍是不同事实。
  const allowedCapabilities = editor ? capabilities.filter(item => item.domain === editor.body.kind) : [];
  const draftGaps = editor ? editorGaps(editor.body) : [];

  return <div className="plan-panel" ref={root}>
    <div className="plan-panel-heading"><div><h1>计划管理</h1><p>管理检查项、内容版本与审阅记录。</p></div><button className="plan-button plan-button--primary" onClick={newPlan} disabled={loading || !session.current}>＋ 新建计划</button></div>
    <div className="plan-boundary"><span className="plan-status-dot"/>保存与本地审阅不触发执行。固定依赖任务需另行创建，运行状态和本次结果在原生依赖任务中查看；其他方法执行仍关闭。</div>
    {notice && <div className="plan-notice plan-notice--success" role="status">{notice}<button type="button" aria-label="关闭计划提示" onClick={() => setNotice('')}>×</button></div>}
    {error && <div className="plan-notice plan-notice--error" role="alert"><span>{error}</span><button className="plan-button plan-button--small" onClick={loadAll} disabled={loading}>重新读取</button></div>}
    <div className="plan-toolbar"><label>专业<select value={filterKind} onChange={event => {setFilterKind(event.target.value); setFilterSubject('');}}><option value="">全部计划</option><option value="quality">质量计划</option><option value="security">安全计划</option></select></label><label>关联对象<select value={filterSubject} onChange={event => setFilterSubject(event.target.value)}><option value="">全部对象</option>{filteredSubjects.map(subject => <option key={subject.id} value={subject.id}>{subject.display_name || subject.name}</option>)}</select></label><span>{loading ? '正在读取…' : `${visiblePlans.length} 个计划`}</span><button className="plan-button plan-button--small" onClick={loadAll} disabled={loading}>刷新</button></div>
    <div className="plan-workspace">
      <aside className="plan-list" aria-label="计划列表">
        {!loading && !visiblePlans.length && <div className="plan-empty"><span className="plan-empty-mark">＋</span><h2>{plans.length ? '当前筛选没有计划' : '还没有计划'}</h2><p>从实际项目或独立资产开始，选择方法并填写检查依据。</p><button className="plan-button" onClick={newPlan} disabled={!session.current}>新建计划草稿</button></div>}
        {loading && !plans.length && <div className="plan-empty">正在读取计划与关联对象…</div>}
        {visiblePlans.map(plan => <button key={plan.id} type="button" className={`plan-list-item${selectedId === plan.id ? ' plan-list-item--selected' : ''}`} onClick={() => loadDetail(plan.id)}><div><span className={`plan-kind plan-kind--${plan.kind}`}>{kindLabel(plan.kind)}</span><span className="plan-list-revision">v{plan.current_revision}</span></div><h2>{plan.title}</h2><p>{plan.subject_display_name || plan.subject_name}</p><footer><span>{plan.check_count} 个检查项</span><span>{plan.review_state === 'reviewed' ? '本地内容已审阅' : '草稿待审阅'}</span></footer>{plan.subject_changed && <small>登记已变更 · 原快照保留</small>}</button>)}
      </aside>
      <section className="plan-detail" aria-label="计划详情">
        {detailLoading && <div className="plan-detail-loading" role="status">正在读取计划版本…</div>}
        {detailError && <div className="plan-notice plan-notice--error" role="alert"><span>{detailError}</span>{selectedId && <button className="plan-button plan-button--small" onClick={() => loadDetail(selectedId)}>读取当前版本</button>}</div>}
        {!detail && !detailLoading && <div className="plan-detail-placeholder"><h2>选择计划</h2><p>在列表中选择计划以查看检查项、版本和审阅记录。</p></div>}
        {detail && !detailLoading && <>
          <div className="plan-detail-heading"><div><span className={`plan-kind plan-kind--${detail.plan.kind}`}>{kindLabel(detail.plan.kind)}</span><h2>{body.title}</h2><p>{detail.subject_display_name || detail.revision.subject_snapshot.name}</p></div><label className="plan-version-select">内容版本<select aria-label="计划内容版本" value={detail.revision.number} onChange={event => loadDetail(detail.plan.id, Number(event.target.value))}>{revisions.map(revision => <option key={revision.number} value={revision.number}>v{revision.number}{revision.number === detail.plan.current_revision ? ' · 当前' : ' · 历史'}</option>)}</select></label></div>
          <div className="plan-detail-state"><span className={`plan-review-state${detail.reviews.length ? ' plan-review-state--done' : ''}`}>{detail.reviews.length ? '本地内容已审阅' : '草稿待审阅'}</span><span>保存／审阅不触发执行</span><span>{dateText(detail.revision.created_at)} · 北京时间</span></div>
          {!isCurrent && <div className="plan-notice plan-notice--info">正在查看历史版本v{detail.revision.number}。该内容与审阅记录保持原样，编辑和新审阅需切回当前版本v{detail.plan.current_revision}。</div>}
          {detail.subject_changed && <div className="plan-notice plan-notice--warning">当前项目／资产登记已发生变化。这里仍使用本版本保存时的登记快照；新版本保存时才捕获当前登记。</div>}
          <dl className="plan-read-grid"><ReadField label="计划目的" value={body.purpose} wide/><ReadField label="检查范围" value={body.scope}/><ReadField label="排除范围" value={body.exclusions}/><ReadField label="运行限制与停止／清理要求" value={body.constraints} wide/></dl>
          <div className="plan-section-heading"><h3>检查项 <span>{body.checks.length}</span></h3><span>方法能力说明按保存时固定</span></div>
          <p className="plan-editor-note">计划本身不保存运行状态。下面是内容定义与保存时的能力说明，不能据此判断是否已有任务执行。</p>
          <div className="plan-check-list">{body.checks.map((check, index) => {
            const capability = checkCapability(check.capability_id, detail.revision.capability_snapshots);
            return <article key={check.id} className="plan-check-read"><header><span>{String(index + 1).padStart(2, '0')}</span><h4>{checkName(check.capability_id, detail.revision.capability_snapshots)}</h4><span className="plan-check-disabled" title="计划本身不保存运行状态">内容定义</span></header><dl className="plan-read-grid"><ReadField label="选择理由" value={check.selection_reason}/><ReadField label="检查目标" value={check.target}/><ReadField label="预期结果" value={check.expected}/><ReadField label="预期来源／oracle引用" value={check.expected_source}/><ReadField label="证据要求" value={check.evidence_required.length ? check.evidence_required.join('\n') : ''}/><ReadField label="未知项" value={check.unknowns}/><ReadField label="保存时可执行性" value={capability.availability || '未登记'}/><ReadField label="保存时可执行性说明" value={capability.reason || '该能力快照未登记可执行性说明。'}/></dl></article>;
          })}</div>
          <PlanReferences key={`${detail.plan.id}:${detail.revision.number}:${detail.revision.body_sha256}`} planDetail={detail}/>
          <GapList items={detail.gaps}/>
          <div className="plan-detail-actions"><button className="plan-button" onClick={editPlan} disabled={!isCurrent || saving}>编辑并保存新版本</button><button className="plan-button plan-button--primary" onClick={() => {setReviewOpen(value => !value); setReviewComment('');}} disabled={!isCurrent || saving || detail.reviews.length > 0}>{detail.reviews.length ? '本地内容已审阅' : '审阅此版本内容'}</button>{hasDependencyCheck ? <button className="plan-button" type="button" disabled={saving} title="前往原生任务核对固定清单与运行前置；此按钮不直接执行" onClick={() => document.dispatchEvent(new CustomEvent('console:view-request',{detail:{view:'runs',planId:detail.plan.id,revision:detail.revision.number}}))}>创建依赖任务</button> : <button className="plan-button" disabled title="仅含依赖公告检查项的安全计划可另行创建固定清单任务；其他方法执行关闭">此计划无已开放执行方法</button>}</div>
          {reviewOpen && isCurrent && <form className="plan-review-box" onSubmit={reviewPlan}><h3>记录本地内容审阅</h3><p>仅记录当前操作者对v{detail.revision.number}内容的审阅，绑定下面的摘要。它不代表独立复核、能力验收或执行授权。</p><code>{detail.revision.body_sha256}</code><Field label="审阅意见（可选）" value={reviewComment} onChange={setReviewComment} disabled={saving} multiline maximum={3000} placeholder="例如：范围、预期来源或仍需补充的内容"/><div><button type="button" className="plan-button" onClick={() => setReviewOpen(false)} disabled={saving}>取消</button><button className="plan-button plan-button--primary" type="submit" disabled={saving}>{saving ? '正在记录…' : '记录本地内容审阅'}</button></div></form>}
          <details className="plan-snapshot"><summary>固定登记与能力快照、版本摘要</summary><dl className="plan-read-grid"><ReadField label="计划ID" value={detail.plan.id}/><ReadField label="内容摘要SHA256" value={detail.revision.body_sha256}/></dl><h4>保存时的项目／资产登记</h4><pre>{JSON.stringify(detail.revision.subject_snapshot, null, 2)}</pre><h4>保存时的能力说明</h4><pre>{JSON.stringify(detail.revision.capability_snapshots, null, 2)}</pre></details>
          <section className="plan-reviews"><h3>此版本的内容审阅记录</h3>{detail.reviews.length ? detail.reviews.map(review => <article key={review.id}><header><strong>{review.actor}</strong><time title={review.created_at}>{dateText(review.created_at)} · 北京时间</time></header><p>{review.comment || '未填写审阅意见。'}</p><small>本地内容审阅 · v{review.revision} · 不触发执行</small></article>) : <p>此版本尚未记录本地内容审阅。</p>}</section>
        </>}
      </section>
    </div>

    <dialog ref={dialog} className="plan-modal" onCancel={event => {event.preventDefault(); if (!saving) setEditor(null);}} aria-labelledby="plan-editor-title">
      {editor && <form className="plan-editor" onSubmit={savePlan}>
        <header className="plan-modal-heading"><div><span className="plan-eyebrow">PLAN CONTENT</span><h2 id="plan-editor-title">{editor.id ? '编辑并保存新版本' : '新建计划草稿'}</h2><p>先保存内容，再补充缺口；保存不触发执行，固定依赖任务另行创建。</p></div><button type="button" className="plan-close" aria-label="关闭计划编辑" onClick={() => setEditor(null)} disabled={saving}>×</button></header>
        <fieldset className="plan-editor-lock" disabled={saving}>
        <div className="plan-editor-grid"><label className="plan-field"><span>专业 *</span><select value={editor.body.kind} onChange={event => changeKind(event.target.value)} disabled={Boolean(editor.id)}><option value="quality">质量计划</option><option value="security">安全计划</option></select></label><label className="plan-field"><span>关联对象 *</span><select required value={editor.body.subject_id} onChange={event => patchBody({subject_id: event.target.value})} disabled={Boolean(editor.id)}><option value="">{allowedSubjects.length ? '选择项目或独立资产' : '请先在项目与资产中登记对应对象'}</option>{allowedSubjects.map(subject => <option key={subject.id} value={subject.id}>{subject.display_name || subject.name}</option>)}</select></label><Field label="计划名称" value={editor.body.title} onChange={title => patchBody({title})} required maximum={160} className="plan-field--wide" placeholder="以目标与范围命名"/><Field label="计划目的" value={editor.body.purpose} onChange={purpose => patchBody({purpose})} multiline required maximum={3000} className="plan-field--wide" placeholder="希望了解或确认什么"/><Field label="检查范围" value={editor.body.scope} onChange={scope => patchBody({scope})} multiline maximum={4000} placeholder="包含哪些目标、版本、入口或业务范围"/><Field label="排除范围" value={editor.body.exclusions} onChange={exclusions => patchBody({exclusions})} multiline maximum={4000} placeholder="明确本计划不覆盖的内容"/><Field label="运行限制与停止／清理要求" value={editor.body.constraints} onChange={constraints => patchBody({constraints})} multiline maximum={4000} className="plan-field--wide" placeholder="权限、预算、环境和停止条件；保存不会触发执行"/></div>
        {editor.id && <p className="plan-editor-note">已有计划的专业和关联对象保持固定；如需更换，请另建计划。保存将产生新内容版本，旧版本及审阅记录不变。</p>}
        <div className="plan-section-heading"><h3>检查项 <span>{editor.body.checks.length} / 20</span></h3><span>至少选择一个已登记方法</span></div>
        <div className="plan-check-edit-list">{editor.body.checks.map((check, index) => <fieldset key={check.id} className="plan-check-editor"><legend>检查{index + 1}</legend><header><label className="plan-field"><span>检查方法</span><select value={check.capability_id} onChange={event => patchCheck(index, {capability_id: event.target.value})}>{allowedCapabilities.map(capability => <option key={capability.id} value={capability.id}>{capability.name}</option>)}</select></label><button type="button" className="plan-button plan-button--small plan-button--remove" aria-label={`移除检查${index + 1}`} onClick={() => patchBody({checks: editor.body.checks.filter((_, offset) => offset !== index)})}>移除</button></header><p className="plan-check-context">{allowedCapabilities.find(capability => capability.id === check.capability_id)?.scope} · 目录可执行性：{allowedCapabilities.find(capability => capability.id === check.capability_id)?.availability || '未登记'} · {allowedCapabilities.find(capability => capability.id === check.capability_id)?.reason || '可执行性说明未登记'}</p><div className="plan-editor-grid"><Field label={`检查${index + 1}选择理由`} value={check.selection_reason} onChange={selection_reason => patchCheck(index, {selection_reason})} multiline maximum={2000}/><Field label={`检查${index + 1}目标`} value={check.target} onChange={target => patchCheck(index, {target})} multiline maximum={2048}/><Field label={`检查${index + 1}预期结果`} value={check.expected} onChange={expected => patchCheck(index, {expected})} multiline maximum={3000}/><Field label={`检查${index + 1}预期来源`} value={check.expected_source} onChange={expected_source => patchCheck(index, {expected_source})} multiline maximum={2048} placeholder="人工规则、契约、用例或固定文档引用"/><Field label={`检查${index + 1}证据要求`} value={check.evidence_text} onChange={evidence_text => patchCheck(index, {evidence_text})} multiline maximum={10240} placeholder="每行一条，最多20条，每条最多512字"/><Field label={`检查${index + 1}未知项`} value={check.unknowns} onChange={unknowns => patchCheck(index, {unknowns})} multiline maximum={3000}/></div></fieldset>)}</div>
        <div className="plan-add-check"><label className="plan-field"><span>从{kindLabel(editor.body.kind)}的能力目录添加</span><select value={addCapability} onChange={event => setAddCapability(event.target.value)} disabled={editor.body.checks.length >= 20}><option value="">选择检查方法</option>{allowedCapabilities.map(capability => <option key={capability.id} value={capability.id}>{capability.name}</option>)}</select></label><button type="button" className="plan-button" onClick={appendCheck} disabled={!addCapability || editor.body.checks.length >= 20}>＋ 添加检查项</button></div>
        {draftGaps.length > 0 && <GapList items={draftGaps} title="这些内容可作为草稿缺口保留" compact/>}
        </fieldset>
        {editorError && <div className="plan-notice plan-notice--error" role="alert">{editorError}</div>}
        <footer className="plan-modal-actions"><span>保存资料与能力说明快照；不会触发检测。</span><button type="button" className="plan-button" onClick={() => setEditor(null)} disabled={saving}>取消</button><button type="submit" className="plan-button plan-button--primary" disabled={saving || !allowedSubjects.length}>{saving ? '保存中…' : editor.id ? '保存新版本' : '保存计划草稿'}</button></footer>
      </form>}
    </dialog>
  </div>;
}
