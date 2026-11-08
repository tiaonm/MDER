// 旧工作台的同源API与只读历史呈现控制器；登记／产品关联与原目标、历史判定及证据分别保存。
import {groupInspections, selectInspections, groupProjects, inspectionSummary} from './ledger.js';
const $ = (id) => document.getElementById(id);
const state = {session: null, subjects: [], history: [], sources: [], capabilities: [], view: 'home', domain: '', subject: '', query: '', detail: null};
const VIEW_LABELS = {home:'工作台',tests:'测试',runs:'安全检查',history:'报告与历史',subjects:'项目与资产',plans:'高级计划',capabilities:'能力与范围'};
state.executionCatalog = null;
state.selectedSubject = '';
state.subjectQuery = '';
state.loaded = false;
state.historyLoaded = false;
let toastTimer;
let detailSerial = 0;
let previewSerial = 0;

// 缺值只用展示占位，不在前端推断目标版本、真实运行状态或新的判定。
function text(value, fallback = '未知') {
  if (value === null || value === undefined || value === '') return fallback;
  if (typeof value === 'string') return value;
  if (typeof value === 'object') return JSON.stringify(value, null, 2);
  return String(value);
}

// 动态内容以DOM节点／文本节点建立，不把来源报告或错误消息当HTML执行；事件函数显式注册。
function node(tag, attrs = {}, children = []) {
  const item = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === 'class') item.className = value;
    else if (key.startsWith('on') && typeof value === 'function') item.addEventListener(key.slice(2), value);
    else if (value !== null && value !== undefined && value !== false) item.setAttribute(key, value === true ? '' : String(value));
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child !== null && child !== undefined) item.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return item;
}

function replace(target, ...children) { $(target).replaceChildren(...children.filter(child => child !== null && child !== undefined)); }
function badge(label, kind = 'neutral') { return node('span', {class: `badge ${kind}`}, label); }
function kindName(kind) { return kind === 'asset_group' ? '独立资产组' : '项目'; }
// 历史名称只在展示层映射；保存未编辑名称时保留原登记值，不反写旧事实。
function subjectName(subject) {
  const historicalNames = {'InvenTree · D4质量历史':'InvenTree · 质量检查', 'Paperless-ngx · D4质量历史':'Paperless-ngx · 质量检查',
    'InvenTree组件清单 · D6安全历史':'InvenTree · 依赖组件清单', 'SQLite受控样例资产 · D7历史':'SQLi 受控验证 · 合成靶场',
    '本地会话样例资产 · D8复验历史':'会话失效验证 · 合成靶场'};
  return subject?.display_name || historicalNames[subject?.name] || subject?.name || '未登记对象';
}
function recordTitle(record) { return record.presentation?.title || record.title; }
// 证据等级单独展示实验室／公告匹配／运行观察及未独立复核限制，不用材料完整性徽标替代。
function evidenceGrade(value) {
  const full = value || '证据等级未登记';
  const label = full.includes('方法自测') ? '受控实验室 · 未经独立复核' : full.startsWith('依赖公告') ?
    '公告版本匹配 · 未确认可利用性 · 未经独立复核' : full.startsWith('历史原生Run') ?
    '历史运行观察 · 未作正式判定 · 未经独立复核' : full;
  return node('span', {class:'evidence-grade', title:full}, `证据等级：${label}`);
}
function planNav(count) { if ($('plans-nav-count')) $('plans-nav-count').textContent = count ? `${count} 项` : '可创建'; }
function shortReference(value){const s=text(value,'未填写');return s.length>38?s.slice(0,18)+'…'+s.slice(-8):s;}
function domainName(domain) { return domain === 'quality' ? '质量' : domain === 'security' ? '安全' : '未分类'; }
function stamp(raw) {
  if (!raw) return '未知';
  const value = new Date(raw);
  if (Number.isNaN(value.getTime())) return text(raw);
  return new Intl.DateTimeFormat('zh-CN', {timeZone: 'Asia/Shanghai', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false}).format(value);
}
function integrityValue(value) { return typeof value === 'object' && value !== null ? value.status || value.state || 'unsupported' : value || 'unsupported'; }
function integrityBadge(value) {
  const status = integrityValue(value);
  const labels = {verified: ['字节核对通过', 'good'], missing: ['材料缺失', 'bad'], digest_mismatch: ['摘要不符', 'bad'], unsupported: ['格式未支持', 'warning']};
  const [label, kind] = labels[status] || [text(status), 'warning'];
  return badge(label, kind);
}
function bytes(value) {
  const size = Number(value);
  if (!Number.isFinite(size)) return '大小未知';
  return size >= 1048576 ? `${(size / 1048576).toFixed(1)} MB` : size >= 1024 ? `${(size / 1024).toFixed(1)} KB` : `${size} B`;
}
function subjectIds(record) { return Array.isArray(record.subject_ids) ? record.subject_ids : []; }
function fileUrl(recordId, fileId, suffix = '') { return `/api/history/${encodeURIComponent(recordId)}/files/${encodeURIComponent(fileId)}${suffix}`; }
// 按已保存的报告上下文及原元数据优先取来源说明，供展示使用，不在浏览器补做真实性证明。
function originFacts(record) {
  const details = record.details || {};
  const context = details.report_context || {};
  const target = context.target || {};
  const run = context.run || {};
  const item = details.source_item || {};
  const metadata = details.original_metadata || {};
  return {
    originalId: record.native_run_id || details.source_batch_id || item.source_batch_id || item.analysis_id || metadata.analysis_id || item.sample_id,
    sample: item.sample_id,
    scope: run.scope_id || details.scope_id || item.scope_id || metadata.scope_id,
    snapshot: target.snapshot_id || item.target_snapshot_id || details.target_snapshot_id || metadata.snapshot_ref,
    targetVersion: target.revision_digest || item.target_version || details.target_version || metadata.target_version || item.version,
    profile: target.profile || item.profile_id || details.profile_id || metadata.profile_id,
  };
}
// 质量只称观察；安全保留原值与展示映射分列，组件匹配数不等于已确认可利用问题。
function verdictSummary(record) {
  if (record.domain === 'quality') return {primary: '观察报告', secondary: '未作正式判定'};
  const verdict = record.verdict;
  if (!verdict || typeof verdict !== 'object') return {primary: text(verdict), secondary: ''};
  const raw = verdict.raw;
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    const keys = ['命中', '未命中', '无法判定'];
    const values = keys.filter((key) => Object.hasOwn(raw, key)).map((key) => `${key} ${text(raw[key], '0')}`);
    return {primary: values.length ? values.join(' · ') : Object.entries(raw).slice(0, 3).map(([key, value]) => `${key} ${text(value)}`).join(' · '), secondary: '公告范围匹配'};
  }
  const primary = text(raw, text(verdict.normalized));
  return {primary, secondary: verdict.normalized && text(verdict.normalized) !== primary ? `展示映射：${text(verdict.normalized)}` : ''};
}

// API请求采用同源凭据且禁缓存；非GET带CSRF和幂等键，网络／非JSON／服务错误显式抛出。
async function api(path, options = {}) {
  const method = options.method || 'GET';
  const headers = {Accept: 'application/json', ...options.headers};
  if (method !== 'GET') {
    headers['X-Console-CSRF'] = state.session?.csrf_token || '';
    headers['Idempotency-Key'] = options.idempotencyKey || crypto.randomUUID();
  }
  const request = {method, headers, credentials: 'same-origin', cache: 'no-store'};
  if (method !== 'GET' || options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    request.body = JSON.stringify(options.body ?? {});
  }
  let response;
  try { response = await fetch(path, request); }
  catch { throw new Error('无法连接本地服务。请确认服务已启动，然后刷新页面。'); }
  let body;
  try { body = await response.json(); }
  catch { throw new Error(`服务返回了无法读取的响应（HTTP ${response.status}）。`); }
  if (!response.ok) {
    const error = body.error || {};
    const message = typeof error === 'string' ? error : error.message || error.code || `HTTP ${response.status}`;
    const result = new Error(text(message));
    result.code = error.code;
    result.status = response.status;
    throw result;
  }
  return body;
}

function toast(message, error = false) {
  clearTimeout(toastTimer);
  $('toast').textContent = message;
  $('toast').className = `toast${error ? ' error' : ''}`;
  $('toast').hidden = false;
  toastTimer = setTimeout(() => { $('toast').hidden = true; }, error ? 8000 : 4500);
}
function notice(target, message, kind = 'error') {
  $(target).textContent = message;
  $(target).className = `notice ${kind}`;
  $(target).hidden = !message;
}
// 按钮级防重复点击并在finally恢复；这只是交互互斥，不替代服务端幂等和授权。
async function busy(button, action, label = '处理中…') {
  if (button.disabled) return;
  const oldLabel = button.textContent;
  button.disabled = true;
  button.textContent = label;
  try { return await action(); }
  finally { button.disabled = false; button.textContent = oldLabel; }
}

// 只切换登记的视图，并广播有限导航上下文；显示页面本身不等于派发执行。
function showView(name, navigation = {}) {
  if (!Object.hasOwn(VIEW_LABELS, name)) return;
  state.view = name;
  for (const view of Object.keys(VIEW_LABELS)) $(`${view}-view`).hidden = view !== name;
  document.querySelectorAll('[data-view]').forEach((item) => item.classList.toggle('active', item.dataset.view === name));
  const label = VIEW_LABELS[name];
  $('breadcrumb-current').textContent = label;
  document.title = `质量与安全工作台 · ${label}`;
  if (name === 'history') renderHistory();
  if (['subjects','history'].includes(name) && !state.historyLoaded) loadHistory().then(renderSubjects).catch(error => toast(error.message,true));
  if (name === 'capabilities') renderCapabilities();
  document.dispatchEvent(new CustomEvent('console:view', {detail:{...navigation,view:name}}));
}

// 跨模块导航只接收具名字符串ID和整数修订，不把事件内任意字段透传成执行参数。
document.addEventListener('console:view-request', event => {
  const request = event.detail || {};
  const navigation = {};
  if (typeof request.runId === 'string') navigation.runId = request.runId;
  if (typeof request.planId === 'string') navigation.planId = request.planId;
  if (typeof request.projectId === 'string') navigation.projectId = request.projectId;
  if (typeof request.jobId === 'string') navigation.jobId = request.jobId;
  if (Number.isInteger(request.revision)) navigation.revision = request.revision;
  showView(request.view, navigation);
});
document.addEventListener('console:new-subject', () => openSubject());
document.addEventListener('console:local-projects-changed', async () => {
  try {
    const result = await api('/api/subjects');
    state.subjects = result.items || [];
    renderSubjects();
    publishSummary();
  } catch (error) { toast(error.message, true); }
});
document.addEventListener('console:record-request', event => {
  if (typeof event.detail?.recordId === 'string') openRecord(event.detail.recordId);
});
document.addEventListener('console:history-loaded', event => {
  state.history = event.detail.items || []; state.historyLoaded = true;
  if (state.loaded) {renderHistory(); renderSubjects();}
});

// 当前可执行性来自服务端目录；载入失败按未开放展示，不沿用历史通过当当前就绪。
function applyExecutionCatalog(catalog) {
  state.executionCatalog = catalog;
  const available = catalog?.execution_available === true;
  $('execution-scope-label').textContent = '当前支持范围';
  $('execution-scope-detail').textContent = available
    ? '可导入本地项目文件夹。运行测试：Flaskr 固定提交；安全：InvenTree 固定依赖清单。'
    : '可导入本地项目文件夹。运行测试：Flaskr 固定提交；InvenTree 安全检查前置待核。';
  $('runs-nav-state').textContent = available ? '限定开放' : '前置待核';
  if ($('capabilities-nav-state')) $('capabilities-nav-state').textContent = state.capabilities.length ? '查看范围' : '未开放';
  renderCapabilities();
}
document.addEventListener('console:execution-state', event => applyExecutionCatalog(event.detail));

// 汇总登记对象和当前历史条目供其他界面使用，不新增真实执行或提升判定。
function publishSummary() {
  const selected = state.subjects.find(item=>item.id===state.selectedSubject);
  const summary = {workspace:state.session?.workspace_label || '工作空间', subjects:state.subjects.length, history:state.history.length,
    selected:selected ? {name:selected.name,kind:selected.kind,history:state.history.filter(record=>subjectIds(record).includes(selected.id)).length} : null};
  if ($('overview-subject-count')) $('overview-subject-count').textContent = summary.subjects;
  if ($('overview-history-count')) $('overview-history-count').textContent = summary.history;
  document.dispatchEvent(new CustomEvent('console:summary', {detail:summary}));
}
document.addEventListener('console:summary-request', publishSummary);
document.addEventListener('console:plans-count', event => planNav(event.detail.count));

// 过滤项与关联项共享当前对象列表，已经不存在的选择清空，不能默认关联其他对象。
function renderSubjectOptions() {
  replace('history-subject', node('option', {value: ''}, '全部历史'), ...state.subjects.map((subject) => node('option', {value: subject.id}, `${kindName(subject.kind)} · ${subjectName(subject)}`)));
  if (!state.subjects.some((subject) => subject.id === state.subject)) state.subject = '';
  $('history-subject').value = state.subject;
  const selectedAssociation = $('record-association').value || state.subject;
  replace('record-association', node('option', {value: ''}, state.subjects.length ? '选择要关联的项目／资产' : '请先登记项目或独立资产'), ...state.subjects.map((subject) => node('option', {value: subject.id}, `${kindName(subject.kind)} · ${subjectName(subject)}`)));
  if (state.subjects.some((subject) => subject.id === selectedAssociation)) $('record-association').value = selectedAssociation;
}

// 列表关联数按检查组而非样例数统计；搜索改变可见选择，不修改登记或历史材料。
function renderSubjects() {
  $('subject-count').textContent = state.subjects.length;
  $('subject-nav-count').textContent = state.subjects.length;
  renderSubjectOptions();
  if (!state.subjects.length) {
    replace('subjects-list', node('div', {class: 'empty-state'}, [node('strong', {}, '登记第一个项目或独立资产'), node('p', {}, '保存目标版本与配置引用，再关联已有真实历史。'), node('button', {class: 'button primary', onclick: () => openSubject()}, '登记项目／资产')]));
    state.selectedSubject='';renderSubjectDetail();publishSummary();
    return;
  }
  const query=state.subjectQuery.toLocaleLowerCase();
  const subjects=state.subjects.filter(subject=>[subjectName(subject),subject.target,subject.revision,subject.profile,kindName(subject.kind)].join(' ').toLocaleLowerCase().includes(query));
  if (!subjects.some(subject=>subject.id===state.selectedSubject)) state.selectedSubject=subjects[0]?.id || '';
  replace('subjects-list', ...subjects.map((subject) => {
    const related = state.history.filter((record) => subjectIds(record).includes(subject.id));
    const count = groupInspections(related).length;
    return node('button', {class:'subject-row'+(state.selectedSubject===subject.id?' selected':''), 'aria-label':`选择${subjectName(subject)}`, 'data-subject-id':subject.id,
      'aria-pressed':state.selectedSubject===subject.id, onclick:()=>selectSubject(subject.id)}, [
      node('span',{class:'subject-row-icon','aria-hidden':'true'},subject.kind==='asset_group'?'◇':'▦'),
      node('span',{class:'subject-row-main'},[node('strong',{},subjectName(subject)),node('small',{title:`${text(subject.target)} · ${text(subject.revision)}`},`${text(subject.target)} · ${shortReference(subject.revision)}`)]),
      node('span',{class:'subject-row-kind'},kindName(subject.kind)),node('span',{class:'subject-row-count'},`${count} 次检查`),node('span',{'aria-hidden':'true'},'›')]);
  }));
  if(!subjects.length) replace('subjects-list',node('div',{class:'empty-state'},'没有匹配的项目或资产。'));
  renderSubjectDetail();
  publishSummary();
}

function selectSubject(id){
  state.selectedSubject=id;
  document.querySelectorAll('.subject-row').forEach(row=>{const selected=row.dataset.subjectId===id;row.classList.toggle('selected',selected);row.setAttribute('aria-pressed',String(selected));});
  renderSubjectDetail();publishSummary();
}

// 对象资料、最近历史和配置引用分区显示；仅列最近三组，完整历史仍走独立入口。
function renderSubjectDetail() {
  if(!$('subject-detail-body')) return;
  const subject=state.subjects.find(item=>item.id===state.selectedSubject);
  if(!subject){replace('subject-detail-body',node('p',{class:'muted'},'选择一个对象以查看登记资料。'));return;}
  const related=groupInspections(state.history.filter(record=>subjectIds(record).includes(subject.id)));
  const rows=[['目标／入口',subject.target],['版本／基线',shortReference(subject.revision)]];
  const configs=[['完整版本／基线',subject.revision],['运行配置引用',subject.profile],['身份引用',subject.identity_ref],['备注',subject.notes]];
  replace('subject-detail-body',node('div',{class:'subject-detail-heading'},[badge(kindName(subject.kind),subject.kind==='project'?'quality':'security'),node('h2',{},subjectName(subject))]),
    node('div',{class:'subject-detail-actions'},[node('button',{class:'button primary small',onclick:()=>{state.subject=subject.id;$('history-subject').value=subject.id;showView('history');}},'查看关联历史'),node('button',{class:'button secondary small','aria-label':`编辑${subject.name}`,onclick:()=>openSubject(subject)},'编辑登记')]),
    node('dl',{class:'subject-detail-fields'},rows.flatMap(([label,value])=>[node('dt',{},label),node('dd',{title:label==='版本／基线'?subject.revision:null},text(value,'未填写'))])),
    node('section',{class:'subject-recent-history'},[node('h3',{},`关联检查 · ${related.length}`),
      ...related.slice(0,3).map(inspection=>node('button',{class:'subject-recent-item',onclick:()=>{state.subject=subject.id;$('history-subject').value=subject.id;showView('history');document.querySelector(`[data-inspection-id="${CSS.escape(inspection.id)}"]`)?.setAttribute('open','');}},[
        node('strong',{title:inspection.title},inspection.title),node('small',{},stamp(inspection.time)),
        node('span',{},inspectionSummary(inspection).text)])),related.length?null:node('p',{class:'muted'},'尚未关联历史记录。')]),
    node('details',{class:'subject-config'},[node('summary',{},'配置与来源资料'),node('dl',{class:'subject-detail-fields'},configs.flatMap(([label,value])=>[node('dt',{},label),node('dd',{},text(value,'未填写'))]))]));
  document.dispatchEvent(new CustomEvent('console:selection', {detail:{id:subject.id}}));
}

// 编辑保留原行版本用于后续CAS；名称展示映射与原值一并留存以避免静默改名。
function openSubject(subject = null) {
  $('subject-form').reset();
  $('subject-id').value = subject?.id || '';
  $('subject-version').value = subject?.row_version || '';
  $('subject-dialog-title').textContent = subject ? '编辑登记资料' : '登记项目／资产';
  $('subject-kind').value = subject?.kind || 'project';
  $('subject-kind').disabled = Boolean(subject);
  state.editingSubjectName = subject ? {original:subject.name, initial:subjectName(subject)} : null;
  for (const [id, key] of [['subject-name', 'name'], ['subject-revision', 'revision'], ['subject-target', 'target'], ['subject-profile', 'profile'], ['subject-identity', 'identity_ref'], ['subject-notes', 'notes']]) $(id).value = subject ? (key === 'name' ? subjectName(subject) : subject[key] || '') : '';
  notice('subject-form-error', '');
  $('subject-dialog').showModal();
  $('subject-name').focus();
}

// 更新带expected_version，409明确要求重新读取；保存登记不修改历史目标或原始结果。
async function saveSubject(event) {
  event.preventDefault();
  const id = $('subject-id').value;
  const body = {kind: $('subject-kind').value};
  for (const [element, key] of [['subject-name', 'name'], ['subject-revision', 'revision'], ['subject-target', 'target'], ['subject-profile', 'profile'], ['subject-identity', 'identity_ref'], ['subject-notes', 'notes']]) body[key] = $(element).value.trim();
  if (id && state.editingSubjectName && body.name === state.editingSubjectName.initial) body.name = state.editingSubjectName.original;
  if (id) body.expected_version = Number($('subject-version').value);
  notice('subject-form-error', '');
  await busy($('save-subject'), async () => {
    try {
      await api(id ? `/api/subjects/${encodeURIComponent(id)}` : '/api/subjects', {method: id ? 'PUT' : 'POST', body});
      await loadSubjects();
      $('subject-dialog').close();
      toast(id ? '登记资料已更新，历史原始事实保持原值。' : '已保存登记。可从“查看历史”关联已有材料。');
    } catch (error) {
      const message = error.status === 409 ? `保存冲突：${error.message}。请关闭窗口并刷新登记资料后重新编辑。` : error.message;
      notice('subject-form-error', message);
    }
  }, '保存中…');
}

// 受控样例嵌套在检查组内，局部关联显示当前／原组分母；样例分布不等于问题数。
function inspectionCard(inspection) {
  const summary = inspectionSummary(inspection);
  const items = inspection.records;
  const samples = items.some(record => record.presentation?.sample_label);
  const statuses = items.map(record => integrityValue(record.integrity));
  const material = statuses.every(status => status === 'verified') ? integrityBadge('verified') : integrityBadge(statuses.find(status => status !== 'verified'));
  return node('details', {class:'inspection-group', 'data-inspection-id':inspection.id}, [
    node('summary', {class:'inspection-summary'}, [
      node('div', {class:'inspection-main'}, [node('strong', {class:'inspection-title'}, inspection.title),
        node('div', {class:'inspection-meta'}, `${inspection.target} · ${domainName(inspection.domain)}检查`),
        node('div', {class:'inspection-counts'}, summary.text), evidenceGrade(inspection.evidenceGrade),
        inspection.partial ? node('div', {class:'notice warning'}, `当前关联包含 ${items.length}/${inspection.totalRecords} 条来源记录；以下分布只统计当前关联。`) : null]),
      node('div', {class:'inspection-side'}, [node('time', {}, stamp(inspection.time)), node('span', {}, summary.unit), material,
        node('span', {class:'row-sub'}, samples ? '展开样例与证据 ↓' : '展开记录与证据 ↓')])]),
    node('div', {class:'inspection-samples'}, [
      samples ? node('p', {class:'muted'}, '以下是同一检查组内的受控样例，样例数量不等于问题数量；分布保留各自的方法判定。') : null,
      ...items.map(record => {
        const result = verdictSummary(record);
        return node('article', {class:'sample-row'}, [node('div', {class:'sample-copy'}, [
          node('strong', {class:'sample-name'}, record.presentation?.sample_label || recordTitle(record)),
          node('div', {class:'sample-conclusion'}, [node('span', {}, `原始结果：${result.primary}`), result.secondary ? node('small', {}, result.secondary) : null]),
          node('small', {class:'muted'}, stamp(record.executed_at))]),
          node('button', {class:'button small secondary', onclick:()=>openRecord(record.id), 'aria-label':`查看${record.presentation?.sample_label || recordTitle(record)}报告与证据`}, '报告与证据 →')]);
      })])]);
}

// 按当前中心／对象／搜索分组展示已保存历史，最近结论只代表当时方法范围，不覆盖其他记录。
function renderHistory() {
  if (!state.loaded) {
    $('history-count').textContent = '正在读取检查与证据…';
    $('history-empty').hidden = true;
    replace('history-groups', node('div', {class:'loading-placeholder'}, '正在核对历史来源…'));
    return;
  }
  publishSummary();
  const all = groupInspections(state.history);
  $('history-nav-count').textContent = `${all.length} 次`;
  const inspections = selectInspections(state.history, state);
  const projects = groupProjects(inspections);
  const samples = inspections.flatMap(item=>item.records).filter(record=>record.presentation?.sample_label).length;
  const domainLabel = state.domain ? `${domainName(state.domain)}中心 · ` : '';
  $('history-count').textContent = `${domainLabel}${inspections.length} 次历史检查${samples ? ` · 含 ${samples} 个受控样例` : ''}`;
  const subject = state.subjects.find(item => item.id === state.subject);
  notice('history-context', subject ? `当前查看“${subjectName(subject)}”的关联检查。检查按方法、目标与来源批次归组；原始事实不随登记资料变化。` : '', 'info');
  replace('history-groups', ...projects.map(project => {
    const latest = project.inspections[0];
    return node('section', {class:'history-project'}, [node('header', {class:'history-project-heading'}, [
      node('div', {}, [node('h2', {}, project.name), node('p', {}, `最近历史：${latest.title} · ${stamp(latest.time)}`),
        node('p', {class:'muted'}, `最近记录结论：${inspectionSummary(latest).text}。仅代表该方法当时的范围。`)]),
      badge(`${project.inspections.length} 次检查`)]), ...project.inspections.map(inspectionCard)]);
  }));
  $('history-empty').hidden = Boolean(inspections.length);
  if (!inspections.length) {
    const title = state.history.length ? '当前筛选没有关联检查' : '历史库还没有记录';
    const description = state.subject ? '切换到全部历史后，可打开记录管理产品关联。' : '从已登记的本地来源导入，再查看报告与证据。';
    replace('history-empty', node('strong', {}, title), node('p', {}, description), node('button', {class:'button secondary', onclick:()=>{
      if (state.subject || state.domain || state.query) {state.subject='';state.query='';state.domain='';$('history-subject').value='';$('history-search').value='';renderDomains();renderHistory();}
      else openImport();
    }}, state.subject || state.domain || state.query ? '查看全部历史' : '导入历史来源'));
  }
}

function renderDomains() {
  document.querySelectorAll('[data-domain]').forEach((item) => item.classList.toggle('active', item.dataset.domain === state.domain));
}
// 实现、验证、当前可执行性与限定范围四项分列；只有具名入口可打开，其他禁用不伪装已支持。
function renderCapabilities() {
  const items = state.capabilities.filter((item) => !state.domain || item.domain === state.domain);
  replace('capabilities-list', ...items.map((capability) => {
    const rows = [
      ['实现', capability.implementation], ['验证', capability.validation], ['当前可执行性', capability.availability], ['限定范围', capability.scope],
    ];
    return node('article', {class: 'capability-card'}, [badge(domainName(capability.domain), capability.domain), node('h3', {}, text(capability.name)),
      node('dl', {class: 'capability-state'}, rows.flatMap(([label, value]) => [node('dt', {}, label), node('dd', {}, text(value))])),
      node('p', {class: 'capability-reason'}, text(capability.reason, capability.id === 'd6-dependencies' ? '仅固定依赖清单具备任务入口，需核对当前运行前置。' : '当前方法的执行入口尚未开放。')),
      capability.id === 'd6-dependencies'
        ? node('button', {class:'button secondary',onclick:()=>showView('runs'),title:'查看固定清单、运行前置与本次原生任务'}, state.executionCatalog?.execution_available === true ? '打开依赖任务' : '查看运行前置')
        : node('button', {class:'button secondary',disabled:true,title:text(capability.reason,'当前方法的执行入口尚未开放。')}, '此方法执行关闭'),
    ]);
  }));
  if (!items.length) replace('capabilities-list', node('div', {class: 'empty-state'}, [node('strong', {}, '当前范围没有能力条目'), node('p', {}, '切换专业中心查看已有范围说明。')]));
}

async function openImport() {
  notice('import-status', '');
  renderSources();
  $('import-dialog').showModal();
}
function renderSources() {
  replace('sources-list', ...state.sources.map((source) => {
    const imported = state.history.some((record) => record.source_id === source.id || record.catalog_source_id === source.id);
    const button = node('button', {class: 'button small secondary', disabled: !source.available, onclick: () => importSource(source, button)}, !source.available ? '来源不可用' : imported ? '核对／重复导入' : '导入历史');
    return node('article', {class: 'source-card'}, [node('div', {}, [node('h3', {}, source.display_title || source.title), node('p', {}, [badge(domainName(source.domain), source.domain), text(source.display_description || source.description, '已登记的本地只读材料')]), source.available ? null : node('p', {}, '来源文件当前缺失或不可读取，请恢复原材料后刷新。')]), button]);
  }));
  if (!state.sources.length) replace('sources-list', node('div', {class: 'empty-state'}, '暂无可接入来源。'));
}
// 导入仅请求接入登记来源并回读历史；重复来源显示去重，不把导入计数说成新检测。
async function importSource(source, button) {
  notice('import-status', `正在读取并核对“${source.display_title || source.title}”…`, 'info');
  await busy(button, async () => {
    try {
      const result = await api('/api/imports', {method: 'POST', body: {source_id: source.id}});
      await loadHistory();
      renderSubjects();
      const count = result.imported_count ?? result.record_ids?.length ?? 0;
      notice('import-status', result.duplicate ? '该来源已导入，未增加重复历史。可关闭窗口并选择记录管理产品关联。' : `已接入 ${count} 条历史记录。来源事实保持原值，可打开记录关联项目或资产。`, 'success');
      toast(result.duplicate ? '重复来源已识别，历史计数保持。' : `已接入 ${count} 条真实历史。`);
    } catch (error) { notice('import-status', `导入未完成：${error.message}`); }
  }, '核对材料…');
  renderSources();
}

function field(label, value, title) { return node('dl', {class: 'detail-field', title: title || null}, [node('dt', {}, label), node('dd', {}, text(value, '未登记'))]); }
function presentedField(label, value) {
  const labels = {not_applicable:'不适用', missing:'未登记', unregistered:'未登记', unparsed:'未解析', known:'已解析'};
  const status = value?.state || 'unregistered';
  return field(label, value?.value ?? labels[status] ?? '未登记', value?.reason || '当前来源未登记此字段。');
}
function selectRecordTab(name) {
  for (const tab of ['report', 'evidence', 'source']) $(`${tab}-panel`).hidden = name !== tab;
  document.querySelectorAll('[data-record-tab]').forEach((button) => { const active = button.dataset.recordTab === name; button.classList.toggle('active', active); button.setAttribute('aria-selected', active ? 'true' : 'false'); });
}
// 详情和文件预览序号同时换代；迟到响应不能覆盖后来打开的记录，缺引用文件保留缺口。
async function openRecord(id, fileId = null) {
  const serial = ++detailSerial;
  ++previewSerial;
  state.detail = null;
  $('record-title').textContent = '历史记录';
  $('record-content').hidden = true;
  $('record-loading').hidden = false;
  $('record-loading').textContent = '正在读取报告和证据目录…';
  notice('record-error', '');
  $('evidence-search').value = '';
  selectRecordTab('report');
  if (!$('record-dialog').open) $('record-dialog').showModal();
  try {
    const detail = await api(`/api/history/${encodeURIComponent(id)}`);
    if (serial !== detailSerial) return;
    state.detail = detail;
    $('record-loading').hidden = true;
    $('record-content').hidden = false;
    renderRecord();
    if (fileId && detail.files?.some(file=>file.id === fileId)) await previewFile(fileId, true);
    else if (detail.report_file_id) {
      if(fileId) toast('该历史引用文件不在当前材料目录中，已保留缺口并打开原报告。',true);
      await previewFile(detail.report_file_id, true);
    }
    else { $('report-preview').textContent = '该历史记录未提供可预览报告。请查看证据目录和来源信息中的缺口。'; $('download-preview').hidden = true; }
  } catch (error) {
    if (serial === detailSerial) { $('record-loading').hidden = true; notice('record-error', error.message); }
  }
}

// 保留方法原判定、执行／导入时间及来源ID，并将缺口正面展示；pytest全项目分母未知不补零。
function renderRecord() {
  const {record, source, files = []} = state.detail;
  const origin = originFacts(record);
  const view = record.presentation || {};
  $('record-title').textContent = text(recordTitle(record));
  $('record-domain-label').textContent = `${domainName(record.domain)} · 历史材料`;
  replace('record-badges', evidenceGrade(view.evidence_grade), integrityBadge(state.detail.integrity || record.integrity), badge('历史材料', 'neutral'));
  const verdict = verdictSummary(record);
  replace('record-fields', field('检查方法', view.method || record.method), field('历史目标', record.target),
    view.sample_label ? field('样例类别', view.sample_label) : null,
    field('方法原始结果', verdict.primary + (verdict.secondary ? `\n${verdict.secondary}` : '')),
    presentedField('目标版本', view.fields?.target_version || {value:origin.targetVersion}),
    presentedField('基线引用', view.fields?.baseline || {value:origin.snapshot}),
    presentedField('原始作用域', view.fields?.scope || {value:origin.scope}),
    presentedField('环境配置', view.fields?.profile || {value:origin.profile}),
    field('历史执行时间 · 北京时间', stamp(record.executed_at)),
    field('本次导入时间 · 北京时间', stamp(record.imported_at)));
  let limitations = Array.isArray(record.limitations) ? record.limitations.map((value) => text(value)) : [text(record.limitations, '')];
  const gaps = record.details?.report_context?.gaps;
  if (gaps && typeof gaps === 'object' && !Array.isArray(gaps)) {
    limitations = limitations.filter((value) => !Object.hasOwn(gaps, value));
    for (const [key, value] of Object.entries(gaps)) {
      const label = {not_covered: '未覆盖范围', unexecuted: '未执行说明'}[key] || key;
      const values = Array.isArray(value) ? value : [value];
      limitations.push(...values.map((item) => `${label}：${text(item)}`));
    }
  }
  if (record.domain === 'quality' && record.method === 'd4:pytest') limitations.push('历史展示补充：本次仅指定pytest节点；全项目pytest分母未知，不能据此计算项目覆盖率。');
  notice('record-limitations', limitations.filter(Boolean).join('；'), 'warning');
  replace('source-fields', field('来源名称', source?.title), field('施工轮次', view.source_round), field('原始记录标题', record.title),
    field('原始方法标识', record.method), field('工具／执行平台版本', record.version),
    field(record.source_kind === 'native_run' ? '历史原生运行标识' : '外部分析／样例批次标识', origin.originalId),
    field('原始样例代号', origin.sample), field('检查归组依据', view.batch_source),
    field('来源路径', source?.path), field('来源包 SHA256', source?.sha256), field('来源登记ID', record.source_id), field('产品查询记录ID', record.id), field('材料状态', integrityValue(state.detail.integrity || record.integrity)));
  replace('source-metadata', node('details', {class: 'source-metadata'}, [node('summary', {}, '查看原始来源元数据（原字段，只读）'), node('pre', {class: 'text-preview'}, text(record.details))]));
  $('download-package').href = `/api/history/${encodeURIComponent(record.id)}/package`;
  $('evidence-count').textContent = `(${files.length})`;
  renderSubjectOptions();
  renderRecordLinks();
  renderEvidence();
  renderPlanReferences(record.id);
}
// 只显示引用此历史材料的确切计划版本；异步回包先核当前记录，不把引用关系当计划执行。
async function renderPlanReferences(recordId) {
  let section = $('record-plan-references');
  if (!section) {
    section = node('section',{id:'record-plan-references',class:'record-plan-references'});
    $('source-panel').append(section);
  }
  section.replaceChildren(node('h3',{},'引用此材料的计划版本'),node('p',{class:'muted'},'正在读取历史参考关联…'));
  try {
    const data = await api(`/api/history/${encodeURIComponent(recordId)}/plan-references`);
    if (state.detail?.record.id !== recordId) return;
    section.replaceChildren(node('h3',{},'引用此材料的计划版本'),node('p',{class:'muted'},'以下关联仅表示历史参考，不代表计划已执行或通过。'),
      ...(data.items || []).map(item=>node('article',{class:'source-card'},[
        node('div',{},[node('strong',{},item.plan_title),node('p',{},`计划 v${item.plan_revision} · 引用集 v${item.reference_version} · ${item.refs.length} 个检查项引用`)]),
        node('button',{class:'button small secondary',onclick:()=>{$('record-dialog').close();showView('plans',{planId:item.plan_id,revision:item.plan_revision});}},'查看计划版本 →')])));
    if (!data.items?.length) section.append(node('p',{class:'muted'},'尚无计划版本引用此材料。'));
  } catch(error) {
    if(state.detail?.record.id === recordId) section.replaceChildren(node('h3',{},'引用此材料的计划版本'),node('p',{class:'notice error'},`引用关系未能载入：${error.message}`));
  }
}
document.addEventListener('console:open-record',event=>{if(typeof event.detail?.id==='string') openRecord(event.detail.id,event.detail.fileId);});
function renderRecordLinks() {
  if (!state.detail) return;
  const ids = subjectIds(state.detail.record);
  replace('record-links', ...ids.map((id) => {
    const subject = state.subjects.find((item) => item.id === id);
    return node('span', {class: 'linked-subject'}, [text(subject ? subjectName(subject) : null, id), node('button', {title: '解除产品关联（保留历史记录）', 'aria-label': `解除与${text(subject ? subjectName(subject) : null, id)}的产品关联`, onclick: (event) => unlinkRecord(id, event.currentTarget)}, '×')]);
  }));
  if (!ids.length) replace('record-links', node('span', {class: 'muted'}, '尚未关联项目或资产。'));
  $('link-record').disabled = !state.subjects.length;
}
// 产品关联只改变浏览归属，成功后回读记录与列表，不改历史源目标或事实。
async function linkRecord() {
  const subjectId = $('record-association').value;
  if (!subjectId) { toast('请先选择要关联的项目或资产。', true); return; }
  const recordId = state.detail?.record.id;
  if (!recordId) return;
  await busy($('link-record'), async () => {
    try {
      await api(`/api/subjects/${encodeURIComponent(subjectId)}/history`, {method: 'POST', body: {record_id: recordId}});
      await reloadRecordLinks(recordId);
      toast('已保存产品关联，源目标和原始结果保持。');
    } catch (error) { toast(error.message, true); }
  }, '关联中…');
}
// 删除的是产品关联，不删除原历史或证据；失败沿原状态保留并显示。
async function unlinkRecord(subjectId, button) {
  const recordId = state.detail?.record.id;
  if (!recordId) return;
  await busy(button, async () => {
    try {
      await api(`/api/subjects/${encodeURIComponent(subjectId)}/history/${encodeURIComponent(recordId)}`, {method: 'DELETE'});
      await reloadRecordLinks(recordId);
      toast('已解除产品关联，历史记录与材料保留。');
    } catch (error) { toast(error.message, true); }
  }, '…');
}
async function reloadRecordLinks(id) {
  const [detail] = await Promise.all([api(`/api/history/${encodeURIComponent(id)}`), loadHistory()]);
  if (state.detail?.record.id === id) { state.detail = detail; renderRecordLinks(); }
  renderSubjects();
}

// 路径筛选后最多展示前100个，并明确完整匹配数；下载保留原件，预览只是文本。
function renderEvidence() {
  if (!state.detail) return;
  const query = $('evidence-search').value.toLocaleLowerCase();
  const files = (state.detail.files || []).filter((file) => text(file.path, '').toLocaleLowerCase().includes(query));
  const visible = files.slice(0, 100);
  $('evidence-summary').textContent = `${files.length} 个匹配文件${files.length > visible.length ? `，先显示前 ${visible.length} 个；可继续按路径筛选` : ''} · 文件内容按文本预览，下载保留原字节`;
  replace('evidence-files', ...visible.map((file) => node('div', {class: 'evidence-file'}, [
    node('button', {class: 'evidence-name', title: `SHA256：${text(file.sha256)}`, onclick: () => previewFile(file.id)}, text(file.path)),
    node('span', {class: 'evidence-size'}, bytes(file.size)),
    node('a', {href: fileUrl(state.detail.record.id, file.id, '?download=1'), download: '', title: '下载原文件'}, '下载'),
  ])));
  if (!files.length) replace('evidence-files', node('div', {class: 'loading-placeholder'}, query ? '没有匹配该路径的文件。' : '该记录没有可用文件，材料缺口保留。'));
}
// 预览序号和记录ID共同防迟到覆盖；文本用textContent，截断与摘要未通过始终明示。
async function previewFile(fileId, keepTab = false) {
  if (!state.detail) return;
  const id = state.detail.record.id;
  const serial = ++previewSerial;
  const file = (state.detail.files || []).find((item) => item.id === fileId);
  if (!keepTab) selectRecordTab('report');
  $('preview-label').textContent = `${text(file?.path, '原报告')} · 文本预览`;
  $('report-preview').textContent = '正在读取原件…';
  $('download-preview').href = fileUrl(id, fileId, '?download=1');
  $('download-preview').hidden = false;
  notice('preview-integrity', '');
  try {
    const response = await api(fileUrl(id, fileId, '/preview'));
    if (serial !== previewSerial || state.detail?.record.id !== id) return;
    $('report-preview').textContent = response.text ?? '此文件不支持文本预览，请下载原件查看。';
    const status = integrityValue(response.integrity || state.detail.integrity);
    const parts = [];
    if (status !== 'verified') parts.push(`材料状态：${status}，不能据此声称材料有效。`);
    if (response.truncated) parts.push('当前为截断文本预览，完整内容请下载原件或来源包。');
    notice('preview-integrity', parts.join(' '), 'warning');
  } catch (error) {
    if (serial !== previewSerial) return;
    $('report-preview').textContent = '未能读取此文件。原件不会被补造或改写。';
    notice('preview-integrity', error.message);
  }
}

async function loadSubjects() {
  const result = await api('/api/subjects');
  state.subjects = result.items || [];
  renderSubjects(); renderHistory();
}
async function loadHistory() {
  const result = await api('/api/history');
  state.history = result.items || [];
  state.historyLoaded = true;
  renderHistory();
}
async function refresh(button, action) { await busy(button, async () => { try { await action(); toast('已读取最新保存资料。'); } catch (error) { toast(error.message, true); } }, '读取中…'); }

document.querySelectorAll('[data-view]').forEach((button) => button.addEventListener('click', () => showView(button.dataset.view)));
document.querySelectorAll('[data-domain]').forEach((button) => button.addEventListener('click', () => { state.domain = button.dataset.domain; renderDomains(); if (state.view === 'capabilities') renderCapabilities(); else if (state.view === 'history') renderHistory(); else showView('history'); }));
document.querySelectorAll('[data-open-import]').forEach((button) => button.addEventListener('click', openImport));
document.querySelectorAll('[data-close-dialog]').forEach((button) => button.addEventListener('click', () => button.closest('dialog').close()));
document.querySelectorAll('[data-record-tab]').forEach((button) => button.addEventListener('click', () => selectRecordTab(button.dataset.recordTab)));
// 关闭详情立即使旧详情／预览请求序号失效，不让后台迟到结果重新污染窗口。
$('record-dialog').addEventListener('close', () => { ++detailSerial; ++previewSerial; });
$('new-subject').addEventListener('click', () => openSubject());
$('subject-search')?.addEventListener('input',event=>{state.subjectQuery=event.target.value;renderSubjects();});
$('subject-form').addEventListener('submit', saveSubject);
$('refresh-subjects').addEventListener('click', (event) => refresh(event.currentTarget, loadSubjects));
$('refresh-history').addEventListener('click', (event) => refresh(event.currentTarget, async () => { await loadHistory(); renderSubjects(); }));
$('history-search').addEventListener('input', (event) => { state.query = event.target.value; renderHistory(); });
$('history-subject').addEventListener('change', (event) => { state.subject = event.target.value; renderHistory(); });
$('record-association').addEventListener('change', () => { $('link-record').disabled = !$('record-association').value; });
$('link-record').addEventListener('click', linkRecord);
$('evidence-search').addEventListener('input', renderEvidence);

// 先读会话再并行读登记／来源／能力／计划；运行前置另查，未连接时显示错误而非伪造就绪。
async function start() {
  try {
    state.session = await api('/api/session');
    $('workspace-name').textContent = text(state.session.workspace_label, '本地工作空间');
    $('operator-name').textContent = text(state.session.actor, '本地操作者');
    $('operator-name').title = text(state.session.actor);
    $('sidebar-version').textContent = `工作台 · ${text(state.session.version)}`;
    const [subjects, sources, capabilities, plans] = await Promise.all([api('/api/subjects'), api('/api/sources'), api('/api/capabilities'), api('/api/plans')]);
    state.subjects = subjects.items || []; state.sources = sources.items || []; state.capabilities = capabilities.items || [];
    state.loaded = true;
    planNav((plans.items || []).length);
    if ($('capabilities-nav-state')) $('capabilities-nav-state').textContent = state.capabilities.length ? '查看状态' : '未开放';
    renderSubjects(); renderHistory(); renderCapabilities();
    notice('startup-error', '');
    try { applyExecutionCatalog(await api('/api/execution/catalog')); }
    catch { applyExecutionCatalog({execution_available:false,blocked_reason:'当前未能读取固定依赖任务的运行前置。'}); }
  } catch (error) {
    notice('startup-error', error.message);
    replace('subjects-list', node('div', {class: 'empty-state'}, [node('strong', {}, '本地工作台尚未连接'), node('p', {}, '登记与历史资料尚未载入，请确认服务状态后刷新页面。'), node('button', {class: 'button secondary', onclick: () => location.reload()}, '重新连接')]));
  }
}
start();
