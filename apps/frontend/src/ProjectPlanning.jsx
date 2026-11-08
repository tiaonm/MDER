// 画像与候选计划的只读展示／显式生成界面；静态声明数量不冒充实际测试收集数量。
import React, {useCallback, useEffect, useRef, useState} from 'react';
import './ProjectPlanning.css';

const time = value => !value || Number.isNaN(new Date(value).getTime()) ? '时间未提供' : new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}).format(new Date(value));
const list = value => Array.isArray(value) ? value : [];
const unique = values => [...new Set(values.filter(value => typeof value === 'string' && value.trim()))];
const DIMENSIONS = {functional:'功能与业务',quality:'项目质量',contract:'接口与契约',data:'数据正确性',reliability:'可靠性与恢复',compatibility:'兼容与生命周期',interaction:'交互与可访问性',existing_tests:'已有测试回归'};
const CLASSIFICATIONS = {static_fact:'静态事实',material_declaration:'材料声明'};

// 20秒只限制浏览器等待，不证明写请求未提交；超时后保留原幂等键，不自动换新键创建。
async function request(path, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(),20000);
  try {
    const response = await fetch(path,{credentials:'same-origin',cache:'no-store',...options,signal:controller.signal,headers:{Accept:'application/json',...options.headers}});
    let value;
    try {value = await response.json();} catch {throw new Error(`资料响应无法读取（HTTP ${response.status}），请刷新后核对。`);}
    if (!response.ok) throw new Error(value.error?.message || '资料请求未完成，请刷新后核对。');
    return value;
  } catch (problem) {
    if (problem.name === 'AbortError') throw new Error(options.method === 'POST' ? '请求超时，是否已保存尚未确认。请先刷新资料；相同请求会保留原请求标识。' : '读取超时，保留上次读取的资料，请刷新后核对。');
    if (problem instanceof TypeError) throw new Error(options.method === 'POST' ? '连接中断，是否已保存尚未确认。请先刷新资料后核对。' : '暂时无法读取资料，保留上次结果，请刷新后核对。');
    throw problem;
  } finally {clearTimeout(timer);}
}

// 展示导入原件的路径／行号／SHA，不在浏览器执行所引用文件或补造缺失来源。
function Sources({items, label = '查看依据来源'}) {
  const sources = list(items);
  if (!sources.length) return <p className="planning-source-empty">尚无可引用的来源，需补充材料。</p>;
  return <details className="planning-sources"><summary>{label}（{sources.length}）</summary><ul>{sources.map((source,index) => <li key={`${source.path}:${source.line}:${source.sha256}:${index}`}><code>{source.path || '路径未提供'}</code><span>{Number.isInteger(source.line) ? `第 ${source.line}${Number.isInteger(source.end_line) && source.end_line !== source.line ? `—${source.end_line}` : ''} 行` : '行号未提供'}</span><small>SHA256 <code>{source.sha256 || '摘要未提供'}</code></small></li>)}</ul><p>来源绑定本次导入快照；这里只展示引用位置与摘要，不运行文件内容。</p></details>;
}

// 已有断言与待确认规则分列；每个计划项正面标未执行，不因显示优先级就代表已安排运行。
function Scenario({scenario}) {
  const gaps = unique([...list(scenario.conditions),...list(scenario.unknowns)]);
  const hasExistingExpected = scenario.expected_status === 'existing_assertions';
  return <article className="planning-scenario" aria-label={scenario.title || '测试场景'}>
    <header><div><span className="planning-dimension">{DIMENSIONS[scenario.dimension] || scenario.dimension || '适用测试方向'}{Number.isInteger(scenario.priority) ? ` · 优先级 ${scenario.priority}` : ''}</span><h5>{scenario.title || '待完善场景'}</h5></div><span className={`planning-expected-tag ${hasExistingExpected ? 'has-source' : ''}`}>{hasExistingExpected ? '已有断言依据' : '规则待确认'}</span></header>
    <dl className="planning-questions"><dt>测什么</dt><dd>{scenario.what || '尚需补充场景与输入。'}</dd><dt>为什么测</dt><dd>{scenario.selection_reason || '选择理由尚未提供。'}<Sources items={scenario.input_sources} label="查看选择依据"/></dd><dt>预期依据</dt><dd>{scenario.expected || '可靠预期尚未确认；当前保留候选。'}<Sources items={scenario.expected_sources} label="查看预期来源"/>{hasExistingExpected && <p className="planning-assertion-note">已有断言作为回归预期来源，业务规则的完整性和适用性仍需核实。</p>}</dd><dt>缺失条件</dt><dd>{gaps.length ? <ul className="planning-text-list">{gaps.map(value => <li key={value}>{value}</li>)}</ul> : '本材料未列出其他条件；执行前仍须核对当前环境和范围。'}</dd></dl>
    {list(scenario.evidence_required).length > 0 && <details className="planning-evidence"><summary>执行时需保留的证据</summary><ul className="planning-text-list">{scenario.evidence_required.map((value,index) => <li key={`${index}:${value}`}>{value}</li>)}</ul></details>}
    <p className="planning-not-executed">计划项 · 未执行</p>
  </article>;
}

// 定义／断言／参数化均为静态线索，实际用例数未知；解析未覆盖和警告必须继续可见。
function Profile({profile}) {
  const inventory = profile?.test_inventory || {};
  const unknowns = list(profile?.unknowns);
  const entries = list(profile?.entries);
  const counts = [['file_count','测试文件声明'],['definition_count','测试函数声明'],['assertion_count','断言线索'],['parameterized_definition_count','参数化函数声明']];
  const limits = profile?.analysis_limits || {};
  const scope = [['python_files_found','Python 文件'],['python_files_attempted','已尝试读取'],['python_files_parsed','已解析'],['python_files_not_parsed','未解析']].filter(([key]) => Number.isInteger(limits[key]));
  const warnings = list(limits.warnings).filter(value => typeof value === 'string' && value.trim());
  return <section className="planning-profile" aria-label="有来源的项目画像"><h4>项目画像</h4>
    {list(profile?.facts).length > 0 ? <div className="planning-facts">{profile.facts.map((fact,index) => <article key={fact.id || index}><header><strong>{fact.label || '材料观察'}</strong><span>{CLASSIFICATIONS[fact.classification] || '待核材料'}</span></header><p>{typeof fact.value === 'string' || typeof fact.value === 'number' ? fact.value : '内容待核对'}</p><Sources items={fact.sources}/></article>)}</div> : <p className="work-muted">当前材料尚不足以形成已核实的项目特征，请先查看待补材料。</p>}
    <div className="planning-inventory" aria-label="静态测试声明统计">{counts.map(([key,label]) => <div key={key}><strong>{Number.isInteger(inventory[key]) ? inventory[key] : '未提供'}</strong><span>{label}</span></div>)}</div><p className="planning-inventory-note">以上为静态声明和线索，尚未实际收集或执行测试；实际用例数待后续运行确认。</p>
    {entries.length > 0 && <details className="planning-entry-list"><summary>材料中观察到的入口（{entries.length}）</summary><ul>{entries.map((entry,index) => <li key={`${entry.name}:${index}`}><strong>{entry.name || '入口声明'}</strong>{entry.kind && <span>{entry.kind === 'route_declaration' ? '入口声明' : '材料线索'}</span>}<Sources items={entry.sources}/></li>)}</ul></details>}
    {scope.length > 0 && <p className="planning-analysis-scope">本次静态阅读范围：{scope.map(([key,label]) => `${label} ${limits[key]}`).join(' · ')}{Number.isInteger(limits.python_bytes_read) ? ` · 已读取 ${(limits.python_bytes_read / 1024).toFixed(1)} KiB` : ''}。未解析部分保留缺口。</p>}
    {warnings.length > 0 && <div className="planning-analysis-warnings" role="note" aria-label="材料阅读限制与警告"><strong>本次材料阅读限制</strong><ul className="planning-text-list">{warnings.map((value,index) => <li key={`${index}:${value}`}>{value}</li>)}</ul></div>}
    {unknowns.length > 0 && <details className="planning-unknowns"><summary>待确认信息与所需材料（{unknowns.length}）</summary><ul>{unknowns.map((item,index) => <li key={item.id || index}><strong>{item.label || '待确认信息'}</strong><p>{item.reason || '当前证据不足。'}</p><p><span>需要补充：</span>{item.required_material || '具体输入、规则来源和预期结果。'}</p></li>)}</ul></details>}
  </section>;
}

// 回包须同源码快照且保留actual_cases=null／not_run；拒绝把执行结果塞进计划数据结构。
function validEnvelope(value, project) {
  if (!value || !Number.isInteger(value.current_revision) || value.current_revision < 0 || !Number.isInteger(value.project_version) || value.project_version < 1 || !Number.isInteger(value.environment_revision) || value.environment_revision < 0 || value.source_sha256 !== project.source_sha256 || value.execution_ready !== false || !Array.isArray(value.history)) return false;
  if (!value.current) return value.current_revision === 0;
  const current = value.current;
  const inventory = current.analysis?.profile?.test_inventory;
  const scenarios = current.analysis?.plan?.scenarios;
  return Number.isInteger(current.revision) && current.revision > 0 && current.revision <= value.current_revision && current.source_sha256 === project.source_sha256 && inventory?.actual_cases === null && inventory?.collection_status === 'not_run' && Array.isArray(scenarios) && scenarios.every(item => item?.status === 'not_executed' && item.execution_ready === false);
}

// alive与serial共同防止卸载或晚到响应写入旧页面，writing防本组件重复发起保存。
export default function ProjectPlanning({project}) {
  const alive = useRef(false);
  const serial = useRef(0);
  const writing = useRef(false);
  const keys = useRef(new Map());
  const [state,setState] = useState(null);
  const [loading,setLoading] = useState(true);
  const [saving,setSaving] = useState(false);
  const [fresh,setFresh] = useState(false);
  const [error,setError] = useState('');
  const [notice,setNotice] = useState('');
  const path = `/api/project-planning/${encodeURIComponent(project.id)}`;
  // 只有最新请求序号才能更新状态；读取失败保留旧资料但撤销fresh，不能继续用旧绑定写新版本。
  const load = useCallback(async (revision = null) => {
    const sequence = ++serial.current;
    setLoading(true); setFresh(false); setError('');
    try {
      const value = await request(path + (revision === null ? '' : `?revision=${revision}`));
      if (!alive.current || sequence !== serial.current) return false;
      if (!validEnvelope(value,project)) throw new Error('画像与计划资料的版本、来源或记录类型无法确认，请刷新后核对。');
      setState(value); setFresh(true); return true;
    } catch (problem) {
      if (alive.current && sequence === serial.current) setError(problem.message || '资料未能读取，请刷新后核对。');
      return false;
    } finally {if (alive.current && sequence === serial.current) setLoading(false);}
  },[path,project.source_sha256]);
  useEffect(() => {alive.current = true; load(); return () => {alive.current = false; ++serial.current;};},[load]);
  // 请求正文的完整版本绑定映射到稳定幂等键；仅收到明确成功响应后删除该键。
  async function generate() {
    if (writing.current || loading || !fresh || !state) return;
    writing.current = true; ++serial.current; setSaving(true); setError(''); setNotice('');
    // 四类绑定取已读当前状态，不由页面标题或当前选中的历史版本推断。
    const body = JSON.stringify({expected_source_sha256:state.source_sha256,expected_project_version:state.project_version,expected_revision:state.current_revision,expected_environment_revision:state.environment_revision});
    if (!keys.current.has(body)) keys.current.set(body,crypto.randomUUID());
    let confirmed = false;
    try {
      const session = await request('/api/session');
      if (!alive.current) return;
      const value = await request(path,{method:'POST',headers:{'Content-Type':'application/json','X-Console-CSRF':session.csrf_token,'Idempotency-Key':keys.current.get(body)},body});
      // 收到写回执与后续刷新成功是两件事；刷新失败仍须告知已收到响应，避免用户误当未保存。
      confirmed = true; keys.current.delete(body);
      if (!alive.current) return;
      if (!Number.isInteger(value?.revision) || value.revision < 1) throw new Error('保存响应已收到，但新版本尚无法确认，请刷新资料核对。');
      const message = `画像与测试计划已保存为 v${value.revision}；尚未执行测试。`;
      setNotice(message);
      const refreshed = await load();
      if (alive.current && !refreshed) setNotice(`${message}最新资料尚未完整读取，请先刷新。`);
    } catch (problem) {
      if (alive.current) {setError(problem.message || '本次请求未确认，请刷新资料后核对。'); setFresh(false); if (confirmed) setNotice('保存请求已收到响应，最新资料尚需刷新核对。');}
    } finally {writing.current = false; if (alive.current) setSaving(false);}
  }
  const busy = loading || saving;
  const current = state?.current;
  const analysis = current?.analysis;
  const scenarios = list(analysis?.plan?.scenarios);
  // 历史正文只供阅读，生成新版本绑定当前项目／环境，不覆盖或继承历史执行结论。
  const isHistorical = Boolean(current && current.revision !== state.current_revision);
  return <section className="project-planning" aria-label="项目画像与适用测试计划" aria-busy={busy}>
    <header><div><h3>项目画像与适用测试计划</h3><p>根据导入材料，说明测什么、为什么测、预期依据及缺失条件。</p></div><button className="work-text-link" type="button" disabled={busy} onClick={() => {setNotice(''); load();}}>刷新画像与计划</button></header>
    {error && <p className="work-message work-message--error" role="alert">{error}{state && ' 以下保留上次读取的资料，尚未确认当前状态。'}</p>}
    {notice && <p className="work-message work-message--success" role="status">{notice}</p>}
    {state && <p className="planning-input-binding">输入源码 <code title={state.source_sha256}>{state.source_sha256.slice(0,12)}</code> · 项目登记 v{state.project_version} · 当前环境配置 {state.environment_revision ? `v${state.environment_revision}` : '尚未配置'}</p>}
    <div className="planning-actions"><button id="project-planning-generate" className="button primary small" type="button" disabled={busy || !fresh} onClick={generate}>{saving ? '正在形成画像与计划…' : state?.current_revision ? '生成新版本' : '形成画像与测试计划'}</button><span>仅整理材料和保存计划，不启动项目。</span></div>
    {loading && !state ? <p className="work-muted" role="status">正在读取项目画像与计划…</p> : state && <>
      <div className="planning-version-bar"><span>{current ? `当前查看 v${current.revision}${isHistorical ? ' · 历史版本' : ' · 最新版本'}` : '尚未形成画像与测试计划'}</span>{list(state.history).length > 0 && <label>查看版本<select aria-label="画像与计划版本" value={current?.revision || state.selected_revision || state.current_revision} disabled={busy || !fresh} onChange={event => {setNotice(''); load(Number(event.target.value));}}>{[...state.history].sort((a,b) => b.revision - a.revision).map(item => <option key={item.revision} value={item.revision}>v{item.revision}{item.revision === state.current_revision ? ' · 最新' : ''} · {time(item.created_at)}</option>)}</select></label>}</div>
      {current && <div className="planning-binding"><span>保存于 {time(current.created_at)} · 环境配置 {current.environment_revision ? `v${current.environment_revision}` : '尚未配置'}</span><details><summary>查看本版源码摘要</summary><code>{current.source_sha256}</code></details></div>}
      {current && state.binding_current === false && <p className="work-message planning-stale">项目登记、环境或分析规则已变化。本版保留原输入记录，请生成新版本后再用于后续安排。</p>}
      {isHistorical && <p className="planning-history-note">正在查看历史记录。生成新版本将绑定当前项目与环境，不覆盖本版内容。</p>}
      {current ? <>
        <Profile profile={analysis?.profile}/>
        <section className="planning-plan" aria-label="适用测试计划"><header><h4>适用测试计划 <span>{scenarios.length} 个计划项</span></h4><p>{analysis?.plan?.statement || '计划项保留适用理由与来源；实际执行和结果在后续步骤形成。'}</p></header>
          {list(analysis?.plan?.common_gaps).length > 0 && <details className="planning-common-gaps"><summary>本计划的共同缺失条件（{analysis.plan.common_gaps.length}）</summary><ul className="planning-text-list">{analysis.plan.common_gaps.map((value,index) => <li key={`${index}:${value}`}>{value}</li>)}</ul></details>}
          {scenarios.length ? <div className="planning-scenarios">{scenarios.map((scenario,index) => <Scenario key={scenario.id || index} scenario={scenario}/>)}</div> : <p className="work-muted">当前尚无可展开的场景，需补充核心任务、输入和可靠预期来源。</p>}
        </section>
      </> : <p className="planning-empty">点击“形成画像与测试计划”，为当前快照整理有来源的特征、测试方向和待补材料。没有原有测试的项目也会保留候选计划与待确认规则。</p>}
    </>}
    <p className="planning-footnote">画像与计划不构成执行结果。材料中的声明、已有断言、待确认规则及实际运行分别保留；缺少可靠预期时不补写通过标准。</p>
  </section>;
}
