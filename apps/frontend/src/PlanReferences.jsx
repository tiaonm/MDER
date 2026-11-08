// 计划历史引用的独立版本界面；引用旧材料不继承旧结论，也不改变计划正文或内容审阅。
import React, {useEffect, useRef, useState} from 'react';
import {gsap} from 'gsap';
import {useGSAP} from '@gsap/react';
// 与产品台账复用同一份分组实现；目录重构后仍从当前包读取，不复制冻结历史逻辑。
import {groupInspections, groupProjects, inspectionSummary} from '../../../src/product_console/static/ledger.js';
import './PlanReferences.css';

gsap.registerPlugin(useGSAP);

const text = value => value === null || value === undefined || value === '' ? '未提供' : typeof value === 'object' ? JSON.stringify(value, null, 2) : String(value);
const title = record => record?.presentation?.title || record?.display_title || record?.title || '历史材料';
const sample = record => record?.presentation?.sample_label || '';
const grade = record => record?.presentation?.evidence_grade || record?.evidence_grade || '证据等级未登记';
// 缩短等级标签但保留完整提示，不把历史观察或公告匹配显示成独立确认。
function EvidenceGrade({record}) {
  const full = text(grade(record));
  const label = full.includes('方法自测') ? '受控实验室 · 未经独立复核' : full.startsWith('依赖公告') ?
    '公告版本匹配 · 未确认可利用性 · 未经独立复核' : full.startsWith('历史原生Run') ?
    '历史运行观察 · 未作正式判定 · 未经独立复核' : full;
  return <span className="pref-grade" title={full}>证据等级：{label}</span>;
}
// 草稿只取可写关联字段并复制文件列表，不把服务端快照和完整性结果回写。
const plainRef = reference => ({check_id: reference.check_id, record_id: reference.record_id, file_ids: [...(reference.file_ids || [])], reason: reference.reason || ''});
const keyOf = reference => `${reference.check_id}:${reference.record_id}`;
const conclusion = record => {
  if (record.domain === 'quality') return '观察记录 · 未作正式判定';
  const raw = record.verdict?.raw;
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) return Object.entries(raw).map(([name, count]) => `${name} ${count}`).join(' / ');
  return `${text(raw)}${record.verdict?.normalized && record.verdict.normalized !== raw ? ` · 展示映射：${text(record.verdict.normalized)}` : ''}`;
};
const date = value => {
  if (!value || Number.isNaN(new Date(value).getTime())) return '时间未知';
  return new Intl.DateTimeFormat('zh-CN', {timeZone: 'Asia/Shanghai', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false}).format(new Date(value));
};

// 通过已有导航事件打开登记记录／原件，不拼任意宿主路径。
function openRecord(id, fileId) {
  document.dispatchEvent(new CustomEvent('console:open-record', {detail: {id, ...(fileId ? {fileId} : {})}}));
}

// 字节完整性和方法结论分列，未知完整性不按verified着色。
function MaterialState({integrity}) {
  const status = typeof integrity === 'object' ? integrity?.status : integrity;
  const labels = {verified: '材料字节核对通过', missing: '材料当前缺失', missing_file: '材料当前缺失', digest_mismatch: '材料摘要不符', unsupported: '材料格式未支持'};
  return <span className={`pref-material-state${status === 'verified' ? '' : ' pref-material-state--warning'}`} title={integrity?.reason || ''}>{labels[status] || '材料状态待核对'}</span>;
}

// 呈现服务端逐维对照；值相同不意味着历史结果适用于当前目标。
function Comparisons({comparisons = {}, plannedMethod, historicalMethod}) {
  const rows = [['method', '方法'], ['target', '目标'], ['target_version', '目标版本'], ['profile', '配置／profile']];
  const labels = {same: '可核对值相同', different: '存在差异', missing: '缺少信息', not_applicable: '不适用', not_comparable: '无法机械比较'};
  return <div className="pref-comparison-table" role="table" aria-label="历史参考逐项对照">
    <div className="pref-comparison-head" role="row"><span role="columnheader">维度</span><span role="columnheader">计划版本中的值</span><span role="columnheader">历史材料中的值</span><span role="columnheader">对照说明</span></div>
    {rows.map(([key, name]) => {
      const comparison = comparisons[key] || {};
      const plannedValue = key === 'method' ? plannedMethod || '方法名称未提供' : text(comparison.planned);
      const historicalValue = comparison.state === 'not_applicable' ? '不适用' : key === 'method' ? historicalMethod || '方法名称未提供' : text(comparison.historical);
      return <div className="pref-comparison-row" role="row" key={key}>
        <span className="pref-comparison-label" role="cell">{name}</span><span className="pref-comparison-value" role="cell" title={key === 'method' ? `原值：${text(comparison.planned)}` : undefined}>{plannedValue}{key === 'target' && comparison.registration_target && comparison.registration_target !== comparison.planned && <small className="pref-registration-target">关联对象登记目标：{text(comparison.registration_target)}</small>}</span><span className="pref-comparison-value" role="cell" title={comparison.state === 'not_applicable' ? comparison.reason : key === 'method' ? `原值：${text(comparison.historical)}` : undefined}>{historicalValue}</span>
        <span className="pref-comparison-explanation" role="cell"><b className={`pref-comparison-state pref-comparison-state--${comparison.state || 'missing'}`}>{labels[comparison.state] || '缺少信息'}</b><small>{comparison.reason || '没有足够信息进行机械比较。'}</small></span>
      </div>;
    })}
  </div>;
}

/** Independent versioned history references. Never reads the plan review state. */
// 引用版本、缓存及写锁独立于计划审阅；卸载放弃浏览器等待，不撤销已提交写入。
export default function PlanReferences({planDetail}) {
  const root = useRef(null);
  const drawer = useRef(null);
  const alive = useRef(false);
  const abort = useRef(null);
  const session = useRef(null);
  const requestSequence = useRef(0);
  const stableKeys = useRef(new Map());
  const busyRef = useRef(false);
  const detailCache = useRef(new Map());
  const detailRequests = useRef(new Map());
  const [data, setData] = useState(null);
  const [versions, setVersions] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [selector, setSelector] = useState(false);
  const [checkId, setCheckId] = useState('');
  const [draftRefs, setDraftRefs] = useState([]);
  const [history, setHistory] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState('');
  const [search, setSearch] = useState('');
  const [activeRecord, setActiveRecord] = useState('');
  const [fileSearch, setFileSearch] = useState('');
  const [cacheVersion, setCacheVersion] = useState(0);
  const [fileErrors, setFileErrors] = useState({});
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');

  const planId = planDetail.plan.id;
  const planRevision = planDetail.revision.number;
  const planHash = planDetail.revision.body_sha256;
  const checks = planDetail.revision.body.checks;
  const basePath = `/api/plans/${encodeURIComponent(planId)}/references`;
  const query = `revision=${encodeURIComponent(planRevision)}`;
  const latestVersion = Math.max(0, ...versions.map(version => version.reference_version));
  const displayedVersion = data?.reference_version ?? 0;
  const isLatest = displayedVersion === latestVersion;

  useGSAP(() => {
    const media = gsap.matchMedia();
    media.add({all: '(min-width: 0px)', reduced: '(prefers-reduced-motion: reduce)'}, context => {
      if (!context.conditions.reduced) gsap.fromTo('.pref-heading', {y: 5, autoAlpha: .6}, {y: 0, autoAlpha: 1, duration: .3, ease: 'power2.out', clearProps: 'transform,opacity,visibility'});
    }, root);
    return () => media.revert();
  }, {scope: root});

  // 同方法／地址／正文复用幂等键，成功回包后才清除；网络失败不能当保存未发生。
  async function api(path, {method = 'GET', body} = {}) {
    const headers = {Accept: 'application/json'};
    let fingerprint;
    if (method !== 'GET') {
      const bytes = JSON.stringify(body ?? {});
      if (new TextEncoder().encode(bytes).byteLength > 524288) throw new Error('引用清单超过512KiB，请减少文件或文字后保存。');
      fingerprint = `${method}:${path}:${bytes}`;
      if (!stableKeys.current.has(fingerprint)) stableKeys.current.set(fingerprint, crypto.randomUUID());
      headers['Content-Type'] = 'application/json';
      headers['X-Console-CSRF'] = session.current?.csrf_token || '';
      headers['Idempotency-Key'] = stableKeys.current.get(fingerprint);
    }
    let response;
    try { response = await fetch(path, {method, headers, body: method === 'GET' ? undefined : JSON.stringify(body), credentials: 'same-origin', cache: 'no-store', signal: abort.current?.signal}); }
    catch (problem) {
      if (problem.name === 'AbortError') throw problem;
      throw new Error('连接未完成，引用保存结果尚未确认。保持内容不变重试时会使用同一幂等键。');
    }
    let result;
    try { result = await response.json(); }
    catch { throw new Error(`响应无法读取（HTTP ${response.status}），请重新读取引用集。`); }
    if (!response.ok) {
      const problem = new Error(result.error?.message || result.error?.code || `读取失败（HTTP ${response.status}）。`);
      problem.status = response.status;
      throw problem;
    }
    if (fingerprint) stableKeys.current.delete(fingerprint);
    return result;
  }

  // 引用集和版本目录并读，以序号丢弃已被新读取取代的结果。
  async function load(referenceVersion) {
    const sequence = ++requestSequence.current;
    setLoading(true);
    setError('');
    try {
      if (!session.current) session.current = await api('/api/session');
      const [references, savedVersions] = await Promise.all([
        api(`${basePath}?${query}${referenceVersion !== undefined ? `&reference_version=${referenceVersion}` : ''}`),
        api(`${basePath}/versions?${query}`),
      ]);
      if (!alive.current || sequence !== requestSequence.current) return;
      setData(references);
      setVersions(savedVersions.items || []);
    } catch (problem) {
      if (alive.current && sequence === requestSequence.current && problem.name !== 'AbortError') setError(problem.message);
    } finally {
      if (alive.current && sequence === requestSequence.current) setLoading(false);
    }
  }

  useEffect(() => {
    alive.current = true;
    abort.current = new AbortController();
    setData(null);
    setVersions([]);
    setSelector(false);
    detailCache.current.clear();
    load();
    return () => {
      alive.current = false;
      ++requestSequence.current;
      abort.current?.abort();
      detailRequests.current.clear();
    };
  }, [planId, planRevision, planHash]);

  useEffect(() => {
    if (selector && drawer.current && !drawer.current.open) drawer.current.showModal();
    if (!selector && drawer.current?.open) drawer.current.close();
  }, [selector]);

  function checkLabel(id) {
    const check = checks.find(item => item.id === id);
    return planDetail.revision.capability_snapshots.find(item => item.id === check?.capability_id)?.name || check?.capability_id || '检查项';
  }

  // 详情缓存与在途请求分别去重；读取失败不能补成没有文件。
  async function loadRecord(id) {
    if (detailCache.current.has(id)) return detailCache.current.get(id);
    if (detailRequests.current.has(id)) return detailRequests.current.get(id);
    setFileErrors(current => ({...current, [id]: ''}));
    const request = api(`/api/history/${encodeURIComponent(id)}`).then(result => {
      if (alive.current) { detailCache.current.set(id, result); setCacheVersion(value => value + 1); }
      return result;
    }).catch(problem => {
      if (alive.current && problem.name !== 'AbortError') setFileErrors(current => ({...current, [id]: problem.message}));
      return null;
    }).finally(() => detailRequests.current.delete(id));
    detailRequests.current.set(id, request);
    return request;
  }

  // 只取同专业既有材料，分组展示不新增检查或执行次数。
  async function loadHistory() {
    setHistoryLoading(true);
    setHistoryError('');
    try {
      const result = await api(`/api/history?domain=${encodeURIComponent(planDetail.plan.kind)}`);
      if (alive.current) setHistory(result.items || []);
    } catch (problem) {
      if (alive.current && problem.name !== 'AbortError') setHistoryError(problem.message);
    } finally { if (alive.current) setHistoryLoading(false); }
  }

  // 只允许基于最新引用集编辑，历史引用版本保持只读。
  async function openSelector(id = checks[0]?.id) {
    if (!data || loading || !isLatest) return;
    setDraftRefs(data.refs.map(plainRef));
    setCheckId(id || '');
    setActiveRecord('');
    setSearch('');
    setFileSearch('');
    setSaveError('');
    setNotice('');
    setSelector(true);
    await loadHistory();
  }

  // 关联键含检查项与历史记录，不同检查项对同一来源的引用互不覆盖。
  function toggleRecord(record, selected) {
    if (selected && draftRefs.length >= 40) { setSaveError('一个引用集最多保存40条历史参考。'); return; }
    setSaveError('');
    const pair = {check_id: checkId, record_id: record.id};
    setDraftRefs(current => selected ? [...current.filter(reference => keyOf(reference) !== keyOf(pair)), {...pair, file_ids: [], reason: ''}] : current.filter(reference => keyOf(reference) !== keyOf(pair)));
    if (selected) {
      setActiveRecord(record.id);
      setFileSearch('');
      loadRecord(record.id);
    } else if (activeRecord === record.id) setActiveRecord('');
  }

  // 只修改当前检查项下的理由或文件选择。
  function patchReference(recordId, patch) {
    setDraftRefs(current => current.map(reference => reference.check_id === checkId && reference.record_id === recordId ? {...reference, ...patch} : reference));
  }

  // 每条最多十个文件并去重存ID；不选文件时显式保留证据缺口。
  function toggleFile(recordId, fileId, selected) {
    const reference = draftRefs.find(item => item.check_id === checkId && item.record_id === recordId);
    if (!reference) return;
    if (selected && !reference.file_ids.includes(fileId) && reference.file_ids.length >= 10) { setSaveError('每条历史参考最多选择10个证据文件；可先取消不需要的文件。'); return; }
    setSaveError('');
    patchReference(recordId, {file_ids: selected ? [...new Set([...reference.file_ids, fileId])] : reference.file_ids.filter(id => id !== fileId)});
  }

  // 必填理由，以正文摘要和预期引用版本提交；409要求重新读取，不自动覆盖。
  async function save(event) {
    event.preventDefault();
    if (busyRef.current || !data) return;
    const incomplete = draftRefs.find(reference => !reference.reason.trim());
    if (incomplete) {
      setCheckId(incomplete.check_id);
      setActiveRecord(incomplete.record_id);
      loadRecord(incomplete.record_id);
      setSaveError('每条历史参考都需要填写引用理由。未选择具体文件会保留为证据缺口。');
      return;
    }
    busyRef.current = true;
    setSaving(true);
    setSaveError('');
    try {
      const next = await api(`${basePath}?${query}`, {method: 'PUT', body: {
        plan_body_sha256: planHash, expected_reference_version: data.reference_version,
        refs: draftRefs.map(reference => ({...reference, reason: reference.reason.trim()})),
      }});
      if (!alive.current) return;
      setData(next);
      setVersions(current => [{reference_version: next.reference_version,
        reference_sha256: next.reference_sha256, actor: next.actor, created_at: next.created_at,
        reference_count: next.refs.length}, ...current.filter(version => version.reference_version !== next.reference_version)]);
      setSelector(false);
      setNotice(`历史参考已保存为引用集r${next.reference_version}；计划正文与内容审阅保持不变。`);
      try {
        const savedVersions = await api(`${basePath}/versions?${query}`);
        if (alive.current) setVersions(savedVersions.items || []);
      } catch (problem) {
        if (alive.current && problem.name !== 'AbortError') setError(`引用集r${next.reference_version}已保存，但版本列表未能刷新。请重新核对引用集。`);
      }
    } catch (problem) {
      if (alive.current && problem.name !== 'AbortError') setSaveError(problem.status === 409 ? `${problem.message} 请关闭选择抽屉并读取最新引用集，再重新选择。` : problem.message);
    } finally {
      busyRef.current = false;
      if (alive.current) setSaving(false);
    }
  }

  // 搜索只展示前80条，已选另列；显示截断不丢弃精确文件ID。
  function renderFiles(record, reference) {
    const source = detailCache.current.get(record.id);
    const failure = fileErrors[record.id];
    const files = source?.files || [];
    const needle = fileSearch.trim().toLocaleLowerCase();
    const matching = files.filter(file => !needle || file.path.toLocaleLowerCase().includes(needle));
    const shown = matching.slice(0, 80);
    return <div className="pref-file-picker" key={record.id}>
      <label className="pref-field"><span>引用理由（必填）</span><textarea value={reference.reason} onChange={event => patchReference(record.id, {reason: event.target.value})} rows={3} maxLength={2000} placeholder="这份历史材料与本检查项有什么关系，哪些差异仍需注意"/></label>
      <div className="pref-file-heading"><strong>精确选择证据文件</strong><span>已选 {reference.file_ids.length} 个</span></div>
      {failure ? <div className="pref-notice pref-notice--warning">{failure}<button type="button" className="plan-button plan-button--small" onClick={() => loadRecord(record.id)}>重新读取材料</button></div> : !source ? <p className="pref-loading">正在读取文件目录…</p> : <>
        <div className="pref-file-meta"><MaterialState integrity={source.integrity}/><span>文件选择不改变证据结论等级</span></div>
        <input className="pref-file-search" type="search" value={fileSearch} onChange={event => setFileSearch(event.target.value)} placeholder="按路径搜索证据文件" aria-label="按路径搜索证据文件"/>
        <p className="pref-file-count">{matching.length} 个匹配文件{matching.length > shown.length ? '，显示前80个；请按路径继续筛选' : ''}。每条参考最多10个文件；未选择时仅作记录级参考，保留原件缺口。</p>
        <div className="pref-files">{shown.map(file => <div className="pref-file-row" key={file.id}>
          <label><input type="checkbox" checked={reference.file_ids.includes(file.id)} onChange={event => toggleFile(record.id, file.id, event.target.checked)}/><span>{file.path}<small title={file.sha256}>SHA256 {file.sha256}</small></span></label>
          <button className="plan-button plan-button--small" type="button" onClick={() => openRecord(record.id, file.id)}>查看原件</button>
        </div>)}</div>
        {reference.file_ids.length > 0 && <details className="pref-selected-files"><summary>已选择的{reference.file_ids.length}个文件</summary>{reference.file_ids.map(id => <div key={id}><span>{files.find(file => file.id === id)?.path || id}</span><button type="button" onClick={() => toggleFile(record.id, id, false)} aria-label={`取消引用${files.find(file => file.id === id)?.path || id}`}>取消选择</button></div>)}</details>}
      </>}
    </div>;
  }

  const needle = search.trim().toLocaleLowerCase();
  const inspections = groupInspections(history).filter(inspection => !needle || [inspection.title, inspection.projectName, inspection.target, ...inspection.records.map(record => `${title(record)} ${sample(record)} ${record.original_source_id || ''}`)].join(' ').toLocaleLowerCase().includes(needle));
  const projects = groupProjects(inspections);
  const selectedForCheck = draftRefs.filter(reference => reference.check_id === checkId);

  return <section className="pref-section" ref={root} aria-label="计划版本的历史参考">
    <header className="pref-heading"><div><h3>历史参考与证据对照</h3><p>逐项引用已有材料。它们是历史参考，不是此计划的新执行结果。</p></div><button className="plan-button plan-button--small" onClick={() => load()} disabled={loading}>重新核对</button></header>
    {notice && <div className="pref-notice pref-notice--success" role="status">{notice}</div>}
    {error && <div className="pref-notice pref-notice--warning" role="alert">{error}<button className="plan-button plan-button--small" onClick={() => load()} disabled={loading}>重试读取引用集</button></div>}
    {loading && <p className="pref-loading" role="status">正在读取此计划版本的独立引用集…</p>}
    {data && !loading && <>
      <div className="pref-version-bar"><span className="pref-reference-only">历史参考 · 非本次执行</span><span>计划v{planRevision}</span><label>引用集<select aria-label="历史引用集版本" value={displayedVersion} onChange={event => load(Number(event.target.value))}>{!versions.length && <option value={0}>尚未保存引用集</option>}{versions.map(version => <option value={version.reference_version} key={version.reference_version}>r{version.reference_version}{version.reference_version === latestVersion ? ' · 最新' : ' · 历史'}</option>)}</select></label>{displayedVersion > 0 && <a className="plan-button plan-button--small" href={`${basePath}/export?${query}&reference_version=${displayedVersion}`} download="plan-history-references.json">导出对照清单</a>}</div>
      {!isLatest && <div className="pref-notice">正在查看历史引用集r{displayedVersion}，内容只读。<button className="plan-button plan-button--small" onClick={() => load()}>返回最新引用集</button></div>}
      <div className="pref-checks">{checks.map((check, index) => {
        const references = data.refs.filter(reference => reference.check_id === check.id);
        const checkGaps = data.checks.find(item => item.check_id === check.id)?.gaps || [];
        return <article className="pref-check" key={check.id}>
          <header><div><span className="pref-check-index">检查项 {index + 1}</span><h4>{checkLabel(check.id)}</h4></div><button className="plan-button plan-button--small" onClick={() => openSelector(check.id)} disabled={!isLatest}>选择历史参考</button></header>
          {!references.length && <p className="pref-empty">尚未引用历史材料。计划编辑产生的新版本不会自动继承旧引用。</p>}
          {references.map(reference => {
            const snapshot = reference.record_snapshot;
            return <section className="pref-reference" key={keyOf(reference)}>
              <div className="pref-reference-title"><div><h5>{sample(snapshot) || title(snapshot)}</h5><p>{title(snapshot)} · {date(snapshot.executed_at)} · 北京时间</p></div><EvidenceGrade record={snapshot}/></div>
              <p className="pref-reason"><strong>引用理由</strong>{reference.reason}</p>
              <div className="pref-reference-states"><MaterialState integrity={reference.integrity}/><span>历史参考，不借用计划内容审阅状态</span></div>
              <Comparisons comparisons={reference.comparisons}
                plannedMethod={planDetail.revision.capability_snapshots.find(item => item.id === check.capability_id)?.name}
                historicalMethod={snapshot.presentation?.method}/>
              <div className="pref-reference-files"><button className="plan-button plan-button--small" onClick={() => openRecord(reference.record_id)}>打开原报告</button>{reference.file_snapshots.map(file => <button className="pref-file-link" key={file.id} title={file.path} onClick={() => openRecord(reference.record_id, file.id)}>{file.path}</button>)}</div>
              <details className="pref-source"><summary>引用的来源标识与摘要</summary><dl><dt>历史记录ID</dt><dd>{reference.record_id}</dd><dt>来源登记ID</dt><dd>{snapshot.source_id}</dd><dt>原始材料元数据</dt><dd><pre>{JSON.stringify(snapshot, null, 2)}</pre></dd></dl></details>
            </section>;
          })}
          {checkGaps.length > 0 && <div className="pref-check-gaps"><strong>此检查项的引用缺口</strong><ul>{checkGaps.map((gap, offset) => <li key={offset}>{text(gap)}</li>)}</ul></div>}
        </article>;
      })}</div>
      {data.warnings?.length > 0 && <div className="pref-notice pref-notice--warning"><ul>{data.warnings.map((warning, index) => <li key={index}>{text(warning)}</li>)}</ul></div>}
      <details className="pref-source"><summary>此引用集的版本信息</summary><dl><dt>引用集摘要SHA256</dt><dd>{data.reference_sha256 || '尚未保存引用集'}</dd><dt>记录操作者</dt><dd>{data.actor || '尚未记录'}</dd><dt>记录时间</dt><dd>{data.created_at ? `${date(data.created_at)} · 北京时间` : '尚未记录'}</dd></dl><p>引用集独立追加版本；计划正文摘要、内容版本与内容审阅不会由这里改变。</p></details>
    </>}

    <dialog className="modal pref-drawer" ref={drawer} aria-labelledby="pref-selector-title" onCancel={event => {event.preventDefault(); if (!saving) setSelector(false);}}>
      <form onSubmit={save}>
        <header className="pref-drawer-heading"><div><h2 id="pref-selector-title">选择历史参考与原件</h2><p>计划v{planRevision} · 以最新引用集r{data?.reference_version || 0}为基础，保存独立新版本。</p></div><button className="pref-close" type="button" aria-label="关闭历史参考选择" disabled={saving} onClick={() => setSelector(false)}>×</button></header>
        <fieldset disabled={saving} className="pref-selector-lock">
          <div className="pref-selector-toolbar"><label>对应计划检查项<select aria-label="对应计划检查项" value={checkId} onChange={event => {setCheckId(event.target.value); setActiveRecord(''); setFileSearch('');}}>{checks.map((check, index) => <option key={check.id} value={check.id}>{index + 1}. {checkLabel(check.id)}</option>)}</select></label><input type="search" value={search} onChange={event => setSearch(event.target.value)} placeholder="搜索历史方法、项目或样例" aria-label="搜索可引用历史"/></div>
          <p className="pref-selector-hint">当前检查项选择了{selectedForCheck.length}条来源记录。历史按一次检查分组，受控样例分别选择，不增加检查数或问题数。</p>
          {historyError && <div className="pref-notice pref-notice--warning">{historyError}<button className="plan-button plan-button--small" type="button" onClick={loadHistory}>重新读取历史</button></div>}
          {historyLoading && <p className="pref-loading">正在读取同专业的真实历史材料…</p>}
          {!historyLoading && !projects.length && !historyError && <div className="pref-empty">没有匹配的同专业历史材料。可以调整搜索条件，或先在历史运行中接入材料。</div>}
          <div className="pref-projects">{projects.map(project => <section className="pref-project" key={project.key}><header><h3>{project.name}</h3><span>{project.inspections.length}次历史检查</span></header>{project.inspections.map(inspection => <details className="pref-inspection" key={inspection.id} open={inspection.records.some(record => record.id === activeRecord)}><summary><div><strong>{inspection.title}</strong><span>{inspectionSummary(inspection).text}</span></div><small>{inspectionSummary(inspection).unit}</small></summary><div className="pref-samples">{inspection.records.map(record => {
            const reference = draftRefs.find(item => item.check_id === checkId && item.record_id === record.id);
            return <article key={record.id} className={`pref-candidate${reference ? ' pref-candidate--selected' : ''}`}>
              <div className="pref-candidate-heading"><label><input type="checkbox" checked={Boolean(reference)} disabled={!reference && draftRefs.length >= 40} onChange={event => toggleRecord(record, event.target.checked)}/><span><strong>{sample(record) || title(record)}</strong><small>{conclusion(record)}</small></span></label><button className="plan-button plan-button--small" type="button" onClick={() => openRecord(record.id)}>原报告</button></div>
              <div className="pref-candidate-meta"><EvidenceGrade record={record}/><MaterialState integrity={record.integrity}/></div>
              {reference && <><div className="pref-candidate-actions"><span>已选{reference.file_ids.length}个文件{reference.reason.trim() ? ' · 已填写引用理由' : ' · 待填写引用理由'}</span><button className="plan-button plan-button--small" type="button" onClick={() => {setActiveRecord(activeRecord === record.id ? '' : record.id); setFileSearch(''); loadRecord(record.id);}}>{activeRecord === record.id ? '收起文件选择' : '选择文件与填写理由'}</button></div>{activeRecord === record.id && renderFiles(record, reference)}</>}
            </article>;
          })}</div></details>)}</section>)}</div>
        </fieldset>
        {saveError && <div className="pref-notice pref-notice--warning" role="alert">{saveError}</div>}
        <footer className="pref-drawer-actions"><span>共{draftRefs.length} / 40条历史参考；只改变引用集，不改变计划正文或审阅。</span><button className="plan-button" type="button" disabled={saving} onClick={() => setSelector(false)}>取消</button><button className="plan-button plan-button--primary" disabled={saving || historyLoading} type="submit">{saving ? '正在保存…' : draftRefs.length ? '保存历史引用集' : '保存空引用集'}</button></footer>
      </form>
    </dialog>
  </section>;
}
