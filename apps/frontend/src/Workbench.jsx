// 质量工作台入口：登记、导入、配置、计划与执行分步展示；历史安全结果不作为本次执行计数。
import React, {useCallback, useEffect, useRef, useState} from 'react';
import './Workbench.css';
import ProjectPlanning from './ProjectPlanning.jsx';
import ImportedTestExecution from './ImportedTestExecution.jsx';
import SupplementalTests from './SupplementalTests.jsx';
import MaterialReview from './MaterialReview.jsx';
import Followups from './Followups.jsx';
import JointDelivery from './JointDelivery.jsx';

const STATUS = {queued:'排队中',running:'测试中',completed:'已完成',failed:'测试未通过',error:'执行出错',execution_unknown:'执行状态未知'};
const ACTIVE = ['queued','running'];
const POLL_WINDOW = 10 * 60 * 1000;
const show = (view, extra = {}) => document.dispatchEvent(new CustomEvent('console:view-request', {detail:{view,...extra}}));
const name = item => item?.display_name || item?.project_name || item?.name || '未命名项目';
const date = value => !value || Number.isNaN(new Date(value).getTime()) ? '时间未提供' : new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}).format(new Date(value));
const fullDate = value => !value || Number.isNaN(new Date(value).getTime()) ? '时间未提供' : new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}).format(new Date(value));
const short = value => value ? String(value).slice(0,12) : '版本未提供';
const sorted = items => [...items].sort((a,b) => String(b.created_at || b.executed_at || '').localeCompare(String(a.created_at || a.executed_at || '')));
const summaryText = summary => summary ? `通过 ${summary.passed} · 失败 ${summary.failed} · 错误 ${summary.errors} · 跳过 ${summary.skipped}` : '尚无测试结果';
const recordTitle = record => record.presentation?.inspection_title || record.presentation?.title || record.title || '历史报告';
const openRecord = record => document.dispatchEvent(new CustomEvent('console:record-request',{detail:{recordId:record.id}}));
const isInvenTree = item => /inventree/i.test([item?.name,item?.display_name,item?.target].join(' '));
const configured = item => Boolean(item?.profile_id && Number.isInteger(item?.expected_tests));
// Prefer the current associated customer projection of one historical inspection.
// The explicit source suffix identifies a frozen customer projection, not a new execution.
const historyRank = record => Number(record.customer_export_blocked !== true && !record.superseded_by) * 8 +
  Number(record.audience === 'customer' || /-customer-v\d+$/.test(record.source_id || '')) * 4 + Number(Boolean(record.subject_ids?.length)) * 2;
// 按inspection身份去重显示，同一次检查的客户投影和旧材料不重复计为新检查。
const uniqueHistory = records => {
  const selected = new Map();
  const ordered = [...records].sort((a,b) => String(b.executed_at || '').localeCompare(String(a.executed_at || '')) || historyRank(b) - historyRank(a) || String(b.imported_at || '').localeCompare(String(a.imported_at || '')));
  for (const record of ordered) {const key = record.presentation?.inspection_id || record.id; if (!selected.has(key)) selected.set(key,record);}
  return [...selected.values()];
};

// 20秒只限浏览器等待，POST超时保留未确认语义，不表示后台没有提交。
async function read(path, options = {}) {
  const abort = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {timedOut = true; abort.abort();}, 20000);
  try {
    const response = await fetch(path,{credentials:'same-origin',cache:'no-store',...options,signal:abort.signal,headers:{Accept:'application/json',...options.headers}});
    let value;
    try { value = await response.json(); } catch { throw new Error(`响应无法读取（HTTP ${response.status}），当前状态尚未确认。`); }
    if (!response.ok) throw new Error(value.error?.message || value.error?.code || `读取失败（HTTP ${response.status}）。`);
    return value;
  } catch (error) {
    if (timedOut) throw new Error(options.method === 'POST' ? '请求超时，测试任务是否已创建尚未确认。请刷新任务；原样重试将使用同一请求标识。' : '读取超时，页面保留上次读取的状态。');
    if (error instanceof TypeError) throw new Error(options.method === 'POST' ? '连接中断，测试任务是否已创建尚未确认。请刷新任务；原样重试将使用同一请求标识。' : '无法连接本地服务，请刷新重试。');
    throw error;
  } finally {clearTimeout(timer);}
}

// 原件预览流限1MiB／20秒，显式标截断；预览不是完整证据下载。
async function readText(path) {
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(),20000);
  const limit = 1024 * 1024;
  try {
    const response = await fetch(path,{credentials:'same-origin',cache:'no-store',headers:{Accept:'text/plain'},signal:abort.signal});
    if (!response.ok) throw new Error(`文件读取失败（HTTP ${response.status}）。请刷新任务后重试。`);
    const reader = response.body?.getReader();
    if (!reader) throw new Error('当前浏览器无法读取文件预览，请下载原文件。');
    const decoder = new TextDecoder('utf-8');
    let size = 0, content = '', truncated = false;
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      const remaining = limit - size;
      if (chunk.value.byteLength > remaining) {
        content += decoder.decode(chunk.value.slice(0,remaining),{stream:true});
        truncated = true; await reader.cancel(); break;
      }
      content += decoder.decode(chunk.value,{stream:true}); size += chunk.value.byteLength;
    }
    content += decoder.decode();
    return {content,truncated};
  } catch (error) {
    if (error.name === 'AbortError') throw new Error('文件读取超过 20 秒，预览未完成。请重试或下载原文件。');
    if (error instanceof TypeError) throw new Error('连接中断，文件预览未完成。请重试或下载原文件。');
    throw error;
  } finally {clearTimeout(timer);}
}

function Status({status}) {
  return <span className={`work-status work-status--${status || 'unknown'}`}>{STATUS[status] || '状态未提供'}</span>;
}

// 各资料独立allSettled读取，只更新成功项，失败项保留上次事实并提示。
function useWorkspace(view) {
  const alive = useRef(true);
  const serial = useRef(0);
  const pollDeadline = useRef(Date.now() + POLL_WINDOW);
  const pollingErrors = useRef(0);
  const [data,setData] = useState({subjects:[],history:[],catalog:[],jobs:[],localProjects:[],importPolicy:null});
  const [loading,setLoading] = useState(true);
  const [errors,setErrors] = useState([]);
  const [pollNotice,setPollNotice] = useState('');
  const reload = useCallback(async (quiet = false) => {
    const sequence = ++serial.current;
    if (!quiet) {setLoading(true); setPollNotice(''); pollingErrors.current = 0; pollDeadline.current = Date.now() + POLL_WINDOW;}
    // 首页取历史汇总，测试页取本地导入与策略；不为打开页面自动执行项目代码。
    const requests = [['subjects','/api/subjects','项目资料'],...(view === 'home' ? [['history','/api/history','历史结果']] : [['localProjects','/api/local-projects','本地项目'],['importPolicy','/api/local-projects/policy','导入限制']]),['catalog','/api/project-tests/catalog','测试配置'],['jobs','/api/project-tests','测试任务']];
    const results = await Promise.allSettled(requests.map(([,path]) => read(path)));
    if (!alive.current || sequence !== serial.current) return;
    const next = {}, problems = [];
    results.forEach((result,index) => {
      const [key,,label] = requests[index];
      if (result.status === 'fulfilled') next[key] = key === 'importPolicy' ? result.value : result.value.items || [];
      else problems.push(`${label}：${result.reason.message}`);
    });
    setData(previous => ({...previous,...next})); setErrors(problems); setLoading(false);
    if (next.history) document.dispatchEvent(new CustomEvent('console:history-loaded',{detail:{items:next.history}}));
    // 连续三次刷新失败停止自动轮询，但不改变后台任务或资源责任。
    if (quiet && problems.length) {
      pollingErrors.current++;
      setPollNotice(pollingErrors.current >= 3 ? '连续三次读取未完成，已暂停自动刷新。当前任务状态未因此改变，请手动刷新。' : '部分状态暂未刷新，保留上次读取的事实。');
    } else if (!problems.length) {pollingErrors.current = 0; setPollNotice('');}
  },[view]);
  useEffect(() => {
    alive.current = true;
    if (!document.getElementById(`${view}-view`)?.hidden) reload();
    const onView = event => {if (event.detail.view === view) reload();};
    const onChanged = () => {if (!document.getElementById(`${view}-view`)?.hidden) reload(true);};
    document.addEventListener('console:view',onView);
    document.addEventListener('console:project-tests-changed',onChanged);
    document.addEventListener('console:local-projects-changed',onChanged);
    return () => {alive.current = false; ++serial.current; document.removeEventListener('console:view',onView); document.removeEventListener('console:project-tests-changed',onChanged); document.removeEventListener('console:local-projects-changed',onChanged);};
  },[view,reload]);
  const active = data.jobs.some(job => ACTIVE.includes(job.status));
  useEffect(() => {
    if (!active || loading) return;
    let stopped = false, timer;
    const tick = async () => {
      if (stopped || pollingErrors.current >= 3) return;
      if (Date.now() > pollDeadline.current) {setPollNotice('自动刷新已达到 10 分钟上限。任务状态未因此改变，请手动刷新。'); return;}
      if (!document.hidden && !document.getElementById(`${view}-view`)?.hidden) await reload(true);
      if (!stopped) timer = setTimeout(tick,2500);
    };
    timer = setTimeout(tick,2500);
    return () => {stopped = true; clearTimeout(timer);};
  },[active,loading,reload,view]);
  return {data,setData,loading,errors,reload,pollNotice};
}

function ReadErrors({errors,pollNotice}) {
  return <>{errors.length > 0 && <div className="work-message work-message--error" role="alert">{errors.map(error => <p key={error}>{error}</p>)}</div>}{pollNotice && <p className="work-message" role="status">{pollNotice}</p>}</>;
}

// 只显示实际整数统计；无summary或缺计数字段不补零，不借配置预期当实测分母。
function TestCounts({summary}) {
  if (!summary) return <p className="work-muted">尚无测试结果。执行结束后显示实际统计。</p>;
  return <dl className="test-counts" aria-label="实际测试结果">{[['passed','通过'],['failed','失败'],['errors','错误'],['skipped','跳过']].map(([key,label]) => <div key={key} className={`test-count--${key}`}><dt>{label}</dt><dd>{Number.isInteger(summary[key]) ? summary[key] : '未提供'}</dd></div>)}<div><dt>实际总数</dt><dd>{Number.isInteger(summary.total) ? summary.total : '未提供'}</dd></div></dl>;
}

const IMPORT_LIMITS = {files:1000,fileBytes:1024 * 1024,totalBytes:10 * 1024 * 1024};
const IMPORT_EXCLUDED_DIRS = ['.git','.hg','.svn','node_modules','env','venv','.venv','__pycache__','.pytest_cache','.mypy_cache','.ruff_cache','.tox','.nox','.next','.nuxt','dist','build','coverage','.coverage','htmlcov','.cache','.ssh','.aws','.azure','.config','.env','.secrets'];
const IMPORT_SECRET_NAMES = ['.env','.envrc','.npmrc','.pypirc','.netrc','.git-credentials','credentials.json','credentials','secrets','secrets.json','service-account.json','service_account.json','id_rsa','id_ed25519','id_dsa','id_ecdsa','authorized_keys','known_hosts','.ds_store','thumbs.db','desktop.ini'];
const IMPORT_SECRET_SUFFIXES = ['.pem','.key','.pfx','.p12','.keystore','.kdbx','.crt','.der'];
const formatBytes = value => value < 1024 ? `${value} B` : value < 1024 * 1024 ? `${(value / 1024).toFixed(1)} KiB` : `${(value / (1024 * 1024)).toFixed(1)} MiB`;

// 浏览器先筛敏感／环境文件和路径冲突，以本地与服务端较严预算限流；服务端仍须完整重核。
function localFolderSelection(fileList, policy = null) {
  const supplied = Array.from(fileList);
  const excludedDirs = new Set([...IMPORT_EXCLUDED_DIRS,...(policy?.excluded_directories || [])].map(value => value.toLowerCase()));
  const excludedNames = new Set([...IMPORT_SECRET_NAMES,...(policy?.excluded_names || [])].map(value => value.toLowerCase()));
  const excludedSuffixes = [...new Set([...IMPORT_SECRET_SUFFIXES,...(policy?.excluded_suffixes || [])].map(value => value.toLowerCase()))];
  const excludedPrefixes = [...new Set(['.env.',...(policy?.excluded_prefixes || [])].map(value => value.toLowerCase()))];
  const fileLimit = Math.min(IMPORT_LIMITS.fileBytes,policy?.limits?.file_bytes || IMPORT_LIMITS.fileBytes);
  const totalLimit = Math.min(IMPORT_LIMITS.totalBytes,policy?.limits?.total_bytes || IMPORT_LIMITS.totalBytes);
  const countLimit = Math.min(IMPORT_LIMITS.files,policy?.limits?.files || IMPORT_LIMITS.files);
  const accepted = [], counts = {environment:0,sensitive:0};
  let folderName = '', totalBytes = 0;
  const paths = new Set();
  for (const file of supplied) {
    const parts = String(file.webkitRelativePath || '').split('/');
    if (parts.length < 2 || parts.some(part => !part || part === '.' || part === '..' || /[\\:\u0000-\u001f]/.test(part))) throw new Error('无法读取安全的文件夹相对路径，请重新选择项目文件夹。');
    if (!folderName) folderName = parts[0];
    if (parts[0] !== folderName) throw new Error('每次只能导入一个项目文件夹。');
    const relative = parts.slice(1), base = relative.at(-1).toLowerCase();
    if (excludedNames.has(base) || excludedPrefixes.some(prefix => base.startsWith(prefix)) || excludedSuffixes.some(suffix => base.endsWith(suffix))) {counts.sensitive++; continue;}
    if (relative.some(part => excludedDirs.has(part.toLowerCase()))) {counts.environment++; continue;}
    if (file.size > fileLimit) throw new Error(`有文件超过单文件 ${formatBytes(fileLimit)} 限制，请缩小项目目录后重新选择。`);
    const path = relative.join('/');
    if (paths.has(path.toLowerCase())) throw new Error('存在仅大小写不同的文件路径，无法可靠导入，请整理后重试。');
    paths.add(path.toLowerCase()); accepted.push({path,file}); totalBytes += file.size;
    if (accepted.length > countLimit || totalBytes > totalLimit) throw new Error(`项目超过 ${countLimit} 文件或 ${formatBytes(totalLimit)} 限制，请选择源代码子目录，排除依赖与构建产物。`);
  }
  if (!accepted.length) throw new Error('没有可导入的源文件，请选择包含项目源码与测试配置的文件夹。');
  accepted.sort((a,b) => a.path.localeCompare(b.path));
  return {folderName,files:accepted,totalBytes,excluded:counts,selectedCount:supplied.length,supplied};
}

// 按32KiB分块转二进制串，避免整文件展开参数超过浏览器调用上限；内容不按文本解码。
function bytesBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 32768) binary += String.fromCharCode(...bytes.subarray(offset,offset + 32768));
  return btoa(binary);
}

// 选择、编码、提交三步分离；请求正文和幂等键缓存供未知回包原样重试。
function LocalProjectImport({policy,onImported}) {
  const picker = useRef(null);
  const request = useRef(null);
  const sequence = useRef(0);
  const importing = useRef(false);
  const [selection,setSelection] = useState(null);
  const [projectName,setProjectName] = useState('');
  const [busy,setBusy] = useState(false);
  const [error,setError] = useState('');
  const [result,setResult] = useState(null);
  const [phase,setPhase] = useState('');
  // 清选择并递增序号，使旧异步导入结果不能写到新选择下。
  function reset() {
    ++sequence.current; request.current = null; setSelection(null); setProjectName(''); setError(''); setResult(null); setPhase('');
    if (picker.current) picker.current.value = '';
  }
  // 更换文件夹作废旧正文／幂等键，只读浏览器提供的相对文件列表。
  function choose(event) {
    if (!event.target.files?.length) return;
    ++sequence.current; request.current = null; setError(''); setResult(null); setPhase('');
    try {const draft = localFolderSelection(event.target.files,policy); setSelection(draft); setProjectName(draft.folderName);}
    catch (error) {setSelection(null); setProjectName(''); setError(error.message);}
  }
  // 提交前重新核选集及Base64后的正文预算；导入成功仅表示材料登记，不自动运行测试。
  async function importProject(event) {
    event.preventDefault();
    if (importing.current || !policy || !selection || !projectName.trim()) return;
    importing.current = true;
    const current = ++sequence.current;
    setBusy(true); setError(''); setPhase('正在读取选中的源文件…');
    try {
      const desiredName = projectName.trim();
      if (!request.current || request.current.name !== desiredName) {
        const checked = localFolderSelection(selection.supplied,policy);
        setSelection(checked);
        const files = [];
        for (const entry of checked.files) files.push({path:entry.path,content_base64:bytesBase64(await entry.file.arrayBuffer())});
        request.current = {name:desiredName,key:crypto.randomUUID(),body:JSON.stringify({name:desiredName,files})};
        if (new TextEncoder().encode(request.current.body).length > Math.min(policy.limits?.body_bytes || 16 * 1024 * 1024,16 * 1024 * 1024)) {request.current = null; throw new Error('编码后的导入请求超过 16 MiB 限制，请选择更小的源代码目录。');}
      }
      setPhase('正在导入项目并检查配置…');
      const session = await read('/api/session');
      const value = await read('/api/local-projects',{method:'POST',headers:{'Content-Type':'application/json','X-Console-CSRF':session.csrf_token,'Idempotency-Key':request.current.key},body:request.current.body});
      if (current !== sequence.current) return;
      setResult(value); request.current = null; setPhase('');
      document.dispatchEvent(new Event('console:local-projects-changed'));
      onImported?.(value);
    } catch (error) {
      if (current === sequence.current) setError(error.message.replaceAll('测试任务','项目导入').replaceAll('测试请求','导入请求').replaceAll('请刷新任务','请刷新项目列表'));
    } finally {importing.current = false; if (current === sequence.current) {setBusy(false); setPhase('');}}
  }
  return <section className="local-project-card" aria-label="选择本地项目文件夹">
    <header><span className="local-project-icon" aria-hidden="true">▱</span><div><h2>选择你的项目</h2><p>从本机选择项目文件夹，导入源码并检查技术栈和测试配置。</p></div></header>
    <input ref={picker} id="local-project-folder" className="local-folder-input" type="file" webkitdirectory="" directory="" multiple disabled={busy} onChange={choose}/>
    <div className="local-project-pick"><button id="local-project-choose" className="button primary" type="button" disabled={busy} onClick={() => picker.current?.click()}>选择本地项目文件夹</button><span>选择含源码和测试配置的项目根目录</span></div>
    <p className="local-project-locality">文件仅导入本机工作台。浏览器提供文件夹名称和相对路径，不会显示你的磁盘绝对路径。</p>
    {error && <p className="work-message work-message--error" role="alert">{error}</p>}
    {selection && <form onSubmit={importProject} className="local-project-selection">
      <div className="local-project-summary"><div><span className="work-label">已选择文件夹</span><strong>{selection.folderName}/</strong></div><div><span className="work-label">将导入源文件</span><strong>{selection.files.length} 个 · {formatBytes(selection.totalBytes)}</strong></div><button type="button" className="work-text-link" disabled={busy} onClick={reset}>取消选择</button></div>
      <label className="local-project-name" htmlFor="local-project-name">项目名称<input id="local-project-name" value={projectName} maxLength={120} disabled={busy || Boolean(result)} onChange={event => {setProjectName(event.target.value); request.current = null;}} required/></label>
      <details className="local-project-files"><summary>查看将导入的相对文件路径（{selection.files.length} 个）</summary><ul>{selection.files.slice(0,40).map(entry => <li key={entry.path}>{entry.path}</li>)}</ul>{selection.files.length > 40 && <p>仅展示前 40 个文件；后台校验全部导入文件。</p>}</details>
      <p className="local-project-exclusions">已排除依赖目录、虚拟环境、缓存及构建文件 {selection.excluded.environment} 个；环境变量与密钥类文件 {selection.excluded.sensitive} 个。限 1000 文件、合计 10 MiB、单文件 1 MiB。</p>
      {!result && <div className="local-project-submit"><button id="local-project-import" className="button primary" type="submit" disabled={busy || !policy || !projectName.trim()}>{busy ? '正在导入…' : !policy ? '等待导入规则就绪' : error && request.current ? '重试同一导入请求' : '导入项目并检查配置'}</button><span role="status">{phase || '导入不会自动运行代码、安装依赖或开始安全检查。'}</span></div>}
    </form>}
    {result && <div className="local-project-result" role="status"><strong>项目已导入：{result.name || projectName}</strong><p>{result.file_count ?? selection?.files.length} 个文件 · {formatBytes(result.total_bytes ?? selection?.totalBytes ?? 0)}</p><dl><dt>技术栈</dt><dd>{Array.isArray(result.technologies) && result.technologies.length ? result.technologies.join('、') : '未识别；请核对项目根目录'}</dd><dt>测试配置</dt><dd>{result.test_configuration?.reason || result.test_configuration?.status || '配置检查结果未提供，以后台记录为准。'}</dd></dl></div>}
  </section>;
}

// 环境配置／条件观察绑定导入源码摘要及项目版本；展示profile约束不等于真实运行已生效。
function EnvironmentConfiguration({project}) {
  const alive = useRef(false);
  const serial = useRef(0);
  const writing = useRef(false);
  const requestKeys = useRef(new Map());
  const [state,setState] = useState(null);
  const [profiles,setProfiles] = useState([]);
  const [loading,setLoading] = useState(true);
  const [fresh,setFresh] = useState(false);
  const [pending,setPending] = useState('');
  const [error,setError] = useState('');
  const [notice,setNotice] = useState('');
  const [profileId,setProfileId] = useState('');
  const [testPath,setTestPath] = useState((project.files || []).some(file => file.path.startsWith('tests/')) ? 'tests' : '');
  const [timeout,setTimeoutValue] = useState('300');
  const path = `/api/project-environments/${encodeURIComponent(project.id)}`;
  const friendlyError = problem => String(problem?.message || '环境资料读取未完成。').replaceAll('测试任务','环境请求').replaceAll('请刷新任务','请刷新环境状态');
  // 环境目录和项目配置分别读取，任一失败都撤销fresh，旧数据可看但不可继续写。
  const load = useCallback(async () => {
    const sequence = ++serial.current;
    setLoading(true); setFresh(false); setError('');
    const results = await Promise.allSettled([read('/api/project-environments/catalog'),read(path)]);
    if (!alive.current || sequence !== serial.current) return false;
    const failures = [];
    const available = results[0].status === 'fulfilled' && Array.isArray(results[0].value.items) ? results[0].value.items : null;
    if (available) setProfiles(available);
    else failures.push(results[0].status === 'rejected' ? friendlyError(results[0].reason) : '已登记环境清单的格式无法确认。');
    if (results[1].status === 'fulfilled') {
      const value = results[1].value;
      if (!Number.isInteger(value.configuration_revision) || !Number.isInteger(value.project_version) || value.source_sha256 !== project.source_sha256) failures.push('环境资料与当前导入版本不一致，请重新核对项目。');
      else {
        setState(value);
        setProfileId(value.config?.profile_id || available?.[0]?.id || '');
        if (value.config) {setTestPath(value.config.test_path); setTimeoutValue(String(value.config.timeout_seconds));}
      }
    } else failures.push(friendlyError(results[1].reason));
    setError(failures.join(' ')); setLoading(false); setFresh(failures.length === 0);
    return failures.length === 0;
  },[path,project.source_sha256]);
  useEffect(() => {
    alive.current = true; load();
    return () => {alive.current = false; ++serial.current;};
  },[load]);
  const profile = profiles.find(item => item.id === profileId);
  const supported = project.test_configuration?.method === 'pytest';
  const busy = loading || Boolean(pending);
  const validTimeout = Number.isInteger(Number(timeout)) && Number(timeout) >= 10 && Number(timeout) <= 300;
  const canSave = fresh && supported && Boolean(profile) && Boolean(testPath.trim()) && validTimeout;
  const changed = Boolean(state?.config) && (profileId !== state.config.profile_id || testPath !== state.config.test_path || Number(timeout) !== state.config.timeout_seconds);
  const checks = Array.isArray(state?.latest_check?.checks) ? state.latest_check.checks : [];
  // 保存使用源码／项目／配置三重预期绑定；条件核对只针对已保存且未改动的配置。
  // 回包确认后即清原幂等键，后续刷新失败仍明确已提交，不把回读故障当请求没发生。
  async function mutate(action,event) {
    event?.preventDefault();
    if (writing.current || !fresh || !state || (action === 'save' && !canSave) || (action === 'check' && (!state.config || state.binding_current === false || changed))) return;
    writing.current = true; ++serial.current; setPending(action); setError(''); setNotice('');
    const body = JSON.stringify(action === 'save' ? {expected_source_sha256:state.source_sha256,expected_project_version:state.project_version,expected_revision:state.configuration_revision,profile_id:profileId,test_path:testPath.trim(),timeout_seconds:Number(timeout)} : {expected_revision:state.configuration_revision});
    const requestId = `${action}:${body}`;
    if (!requestKeys.current.has(requestId)) requestKeys.current.set(requestId,crypto.randomUUID());
    let confirmed = false;
    try {
      const session = await read('/api/session');
      if (!alive.current) return;
      const value = await read(action === 'check' ? `${path}/check` : path,{method:'POST',headers:{'Content-Type':'application/json','X-Console-CSRF':session.csrf_token,'Idempotency-Key':requestKeys.current.get(requestId)},body});
      confirmed = true;
      requestKeys.current.delete(requestId);
      if (!alive.current) return;
      const message = action === 'save' ? `环境配置已保存为 v${value.revision ?? state.configuration_revision + 1}。` : '环境条件核对已留存；具体结果与缺口见下方。';
      setNotice(message);
      const refreshed = await load();
      if (!refreshed && alive.current) setNotice(`${message}最新状态尚未完整读取，请刷新环境状态后继续。`);
    } catch (problem) {
      if (alive.current) {setError(friendlyError(problem)); setFresh(false); if (confirmed) setNotice('请求已确认，最新状态尚未完整读取，请刷新环境状态。');}
    } finally {writing.current = false; if (alive.current) setPending('');}
  }
  return <section className="project-environment" aria-label="导入项目的运行环境" aria-busy={busy}>
    <header><div><h3>运行环境</h3><p>保存项目专属配置，再核对已准备环境和当前缺口。</p></div><button className="work-text-link" type="button" disabled={busy} onClick={() => {setNotice(''); load();}}>刷新环境状态</button></header>
    {error && <p className="work-message work-message--error" role="alert">{error}{state && ' 以下保留上次读取的资料，尚未确认当前状态。'}</p>}
    {notice && <p className="work-message work-message--success" role="status">{notice}</p>}
    {loading && !state ? <p className="work-muted" role="status">正在读取项目环境配置…</p> : <>
      {!supported && <p className="work-message">当前环境配置仅接入已识别的 Python / pytest 项目。此项目仍需补充适用的测试配置或环境适配。</p>}
      <form className="project-environment-form" onSubmit={event => mutate('save',event)}>
        <label className="project-environment-profile">已登记环境<select aria-label="已登记运行环境" value={profileId} disabled={busy || !fresh || !supported} required onChange={event => setProfileId(event.target.value)}><option value="">{profiles.length ? '请选择运行环境' : '尚无可读取的环境'}</option>{profiles.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
        <label>项目内测试目录<input aria-label="项目内测试目录" value={testPath} placeholder="例如 tests" maxLength={240} required disabled={busy || !fresh || !supported} onChange={event => setTestPath(event.target.value)}/><small>使用导入项目内实际存在的相对目录。</small></label>
        <label>测试时限（秒）<input aria-label="测试时限（秒）" type="number" value={timeout} min="10" max="300" step="1" required disabled={busy || !fresh || !supported} onChange={event => setTimeoutValue(event.target.value)}/><small>允许 10 至 300 秒。</small></label>
        {profile && <div className="project-environment-policy"><strong>{profile.name}</strong><p>{profile.description}</p><span>{profile.test_method || 'pytest'} · CPU {profile.limits?.cpu ?? '未提供'} · 内存 {profile.limits?.memory_mib ?? '未提供'} MiB · 进程 {profile.limits?.pids ?? '未提供'}</span><span>网络：{profile.limits?.network === 'none' ? '关闭' : profile.limits?.network || '未提供'} · 根目录：{profile.limits?.read_only === true ? '只读' : '规则未提供'}</span><small>这些是环境配置约束；实际运行时的生效情况仍需对应运行记录核实。</small></div>}
        <div className="project-environment-actions"><button id="project-environment-save" className="button primary small" type="submit" disabled={busy || !canSave}>{pending === 'save' ? '正在保存…' : state?.config ? '保存为新配置版本' : '保存环境配置'}</button><button id="project-environment-check" className="button secondary small" type="button" disabled={busy || !fresh || !state?.config || state?.binding_current === false || changed} onClick={() => mutate('check')}>{pending === 'check' ? '正在核对…' : '核对环境条件'}</button><span>{state?.config ? `已保存配置 v${state.configuration_revision}` : '尚未保存环境配置'}{changed ? ' · 有未保存修改，请先保存' : ''}</span></div>
      </form>
      {state?.config && state.binding_current === false && <p className="work-message">项目登记版本已变化，当前配置需要重新确认并保存为新版本；已有核对记录仍按原版本保留。</p>}
      {state?.config && <div className="project-environment-saved"><span>当前保存：{state.config.test_path} · {state.config.timeout_seconds} 秒</span>{state.config.created_at && <time>{fullDate(state.config.created_at)}</time>}</div>}
      {state?.latest_check ? <section className="project-environment-checks" aria-label="环境条件核对结果"><header><h4>最近一次条件核对</h4><span>配置 v{state.latest_check.configuration_revision} · {fullDate(state.latest_check.checked_at)}</span></header><p className="work-muted project-environment-observation">{state.check_statement || '核对记录仅代表所示时间的观察；执行前须重新核对当前条件。'}</p>{checks.length ? <ul>{checks.map((check,index) => <li className={check.status === 'passed' ? 'is-checked' : 'is-blocked'} key={`${check.id || index}`}><span className="project-environment-check-status">{check.status === 'passed' ? '已核对' : '待补齐'}</span><div><strong>{check.label || check.id || '条件核对'}</strong><p>{check.reason || '说明尚未提供，请核对原记录。'}</p></div></li>)}</ul> : <p className="work-muted">本次核对未提供可展示的检查明细，请保留记录并核查。</p>}</section> : <p className="work-muted project-environment-unchecked">尚无本配置的条件核对回执。</p>}
      {Array.isArray(state?.configuration_history) && state.configuration_history.length > 0 && <details className="project-environment-history"><summary>配置历史（{state.configuration_history.length} 个版本）</summary><ol>{state.configuration_history.map(item => <li key={item.revision}><strong>v{item.revision}</strong><span>{item.test_path} · {item.timeout_seconds} 秒</span>{item.created_at && <time>{fullDate(item.created_at)}</time>}</li>)}</ol></details>}
      <p className="project-environment-next">{state?.execution_reason || '导入项目的执行适配尚待接通，当前不会启动测试。'}保存和核对不会运行项目源码或安装依赖。</p>
    </>}
  </section>;
}

// 导入记录详情按选择ID展示，各子面板以来源ID重建，避免跨项目复用本地草稿。
function ImportedProjectDetails({items,selectedProjectId,onSelect}) {
  if (!items.length) return null;
  const selected = items.find(item => item.project_id === selectedProjectId);
  return <section className="local-project-library" aria-label="已导入的本地项目">
    <header className="work-section-heading"><div><h2>已导入的本地项目 <span>{items.length}</span></h2><p>源文件副本与配置识别结果保留在本机，刷新页面后仍可查看。</p></div></header>
    <div className="local-project-imported-list">{[...items].sort((a,b) => String(b.created_at || '').localeCompare(String(a.created_at || ''))).map(item => <button className={`local-project-imported-row ${selectedProjectId === item.project_id ? 'is-selected' : ''}`} type="button" onClick={() => onSelect(item.project_id)} key={item.id} data-local-project-id={item.id}><span aria-hidden="true">▱</span><span><strong>{item.name}</strong><small>{item.file_count} 个文件 · {formatBytes(item.total_bytes)} · {date(item.created_at)}</small></span><span className="local-project-config-status">{item.test_configuration?.status === 'needs_environment' ? '导入时已识别测试配置' : '导入时未检测到测试配置'}</span><span aria-hidden="true">›</span></button>)}</div>
    {selected && <div className="local-project-inspection" aria-label="导入项目的文件与测试配置"><h3>{selected.name} · 文件与配置</h3><dl><dt>技术栈</dt><dd>{Array.isArray(selected.technologies) && selected.technologies.length ? selected.technologies.join('、') : '未识别；请核对项目根目录'}</dd><dt>测试方法</dt><dd>{selected.test_configuration?.method || '尚未识别'}</dd><dt>导入时识别</dt><dd>{selected.test_configuration?.reason || '当前项目尚未配置可执行测试环境。'}</dd><dt>源码摘要</dt><dd className="local-project-digest">{selected.source_sha256 || '未提供'}</dd></dl><details className="local-project-files"><summary>查看导入的相对文件路径（{selected.file_count} 个）</summary><ul>{(selected.files || []).slice(0,100).map(file => <li key={file.path}>{file.path} <small>{formatBytes(file.bytes)}</small></li>)}</ul>{selected.file_count > 100 && <p>页面仅展示前 100 个文件；导入记录保存完整文件清单。</p>}</details><EnvironmentConfiguration key={selected.id} project={selected}/><ProjectPlanning key={`planning:${selected.id}`} project={selected}/><SupplementalTests key={`supplemental:${selected.id}`} project={selected}/><ImportedTestExecution key={`execution:${selected.id}`} project={selected}/><Followups key={`followups:${selected.id}`} subjectId={selected.project_id}/></div>}
  </section>;
}

// 汇总新质量任务与历史结果，各自保留来源／时间；快捷入口不证明项目具备通用执行能力。
export function HomeWorkbench() {
  const {data,loading,errors,reload,pollNotice} = useWorkspace('home');
  const projects = data.subjects.filter(item => item.kind === 'project').sort((a,b) => Number(/flaskr/i.test(name(b))) - Number(/flaskr/i.test(name(a))));
  const jobs = sorted(data.jobs);
  const historical = uniqueHistory(data.history);
  const firstReady = data.catalog.find(item => item.ready);
  return <div className="workbench">
    <header className="work-heading"><div><span className="work-eyebrow">项目质量与安全</span><h1>工作台</h1><p>运行项目已有测试，检查安全问题，查看每次结果。</p></div><button className="button secondary" disabled={loading} onClick={() => reload()} id="workbench-refresh">{loading ? '读取中…' : '刷新工作台'}</button></header>
    <ReadErrors errors={errors} pollNotice={pollNotice}/>
    <div className="work-actions">
      <button id="workbench-start-test" className="work-action work-action--test" onClick={() => show('tests',{projectId:firstReady?.project_id})}><span className="work-action-icon" aria-hidden="true">▷</span><span><strong>开始测试</strong><small>运行项目已有测试，查看通过与失败项</small><em>{firstReady ? `${firstReady.project_name} · 固定版本已配置` : '选择项目，查看已配置的测试'}</em></span><span aria-hidden="true">→</span></button>
      <button id="workbench-security-check" className="work-action" onClick={() => show('runs')}><span className="work-action-icon" aria-hidden="true">◇</span><span><strong>安全检查</strong><small>检查依赖版本与公开安全公告</small><em>当前支持固定 InvenTree 依赖清单</em></span><span aria-hidden="true">→</span></button>
    </div>
    <MaterialReview subjects={data.subjects} onManageSubjects={() => show('subjects')}/>
    <Followups subjects={data.subjects}/>
    <JointDelivery subjects={data.subjects}/>
    <section className="work-section"><header className="work-section-heading"><div><h2>我的项目 <span>{projects.length}</span></h2><p>测试任务和历史安全结果分别显示。</p></div><button className="button secondary small" onClick={() => document.dispatchEvent(new Event('console:new-subject'))}>＋ 登记项目</button></header>
      {loading && !projects.length ? <div className="work-empty">正在读取已登记项目…</div> : <div className="work-projects">{projects.map(project => {
        const config = data.catalog.find(item => item.project_id === project.id);
        const latestTest = jobs.find(item => item.project_id === project.id);
        const security = uniqueHistory(data.history.filter(item => item.domain === 'security' && item.subject_ids?.includes(project.id)))[0];
        return <article className="work-project" key={project.id} data-project-id={project.id}><div className="work-project-title"><span className="work-project-icon" aria-hidden="true">▦</span><div><h3>{name(project)}</h3><p title={project.revision}>版本 {short(project.revision)}</p></div></div>
          <div className="work-project-result"><span className="work-label">本次测试</span>{latestTest ? <><div className="work-result-line"><Status status={latestTest.status}/><time>{date(latestTest.created_at)}</time></div><p>{summaryText(latestTest.summary)}</p></> : <><strong className="work-plain-status">{config?.ready ? '可以开始测试' : configured(config) ? '测试已配置 · 当前不可启动' : '尚未配置测试'}</strong><p>{config?.ready ? `已配置原项目测试 · 预期 ${config.expected_tests ?? '未提供'} 项` : config?.blocked_reason || '当前项目尚无可执行的测试配置。'}</p></>}</div>
          <div className="work-project-result"><span className="work-label">最新安全结果 <small>历史记录</small></span>{security ? <><button className="work-text-link" onClick={() => openRecord(security)}>{recordTitle(security)} ↗</button><p>{date(security.executed_at)} · 仅覆盖该次方法与版本</p></> : <p>尚无关联的安全检查结果。</p>}</div>
          <footer><button className="button primary small" disabled={!config?.ready && !latestTest && !configured(config)} onClick={() => show('tests',{projectId:project.id,jobId:latestTest?.id})}>{latestTest ? '查看测试' : config?.ready ? '开始测试' : configured(config) ? '查看测试配置' : '尚未配置测试'}</button>{isInvenTree(project) ? <button className="button secondary small" onClick={() => show('runs')}>安全检查</button> : security ? <button className="button secondary small" onClick={() => openRecord(security)}>安全结果</button> : null}</footer>
        </article>;
      })}{!projects.length && !loading && <div className="work-empty">还没有登记项目。登记后可查看测试配置和关联结果。</div>}</div>}
      <button className="work-text-link work-manage" onClick={() => show('subjects')}>管理项目与资产 →</button>
    </section>
    <section className="work-section"><header className="work-section-heading"><div><h2>最近结果</h2><p>新测试与历史材料保留各自的执行时间和来源。</p></div><button className="work-text-link" onClick={() => show('history')}>全部报告与历史 →</button></header><div className="work-recent">
      {jobs.slice(0,3).map(job => <button className="work-recent-row" key={job.id} onClick={() => show('tests',{projectId:job.project_id,jobId:job.id})}><span className="work-kind work-kind--test">测试</span><span><strong>{job.project_name} · 项目已有测试</strong><small>{summaryText(job.summary)}</small></span><Status status={job.status}/><time>{date(job.created_at)}</time><span aria-hidden="true">›</span></button>)}
      {historical.slice(0,jobs.length ? 3 : 5).map(record => <button className="work-recent-row" key={record.id} onClick={() => openRecord(record)}><span className={`work-kind ${record.domain === 'security' ? 'work-kind--security' : ''}`}>{record.domain === 'security' ? '安全' : '质量'}</span><span><strong>{recordTitle(record)}</strong><small>历史执行 · {record.presentation?.project_name || record.target || '范围见原报告'}</small></span><span className="work-historical-label">历史结果</span><time>{date(record.executed_at)}</time><span aria-hidden="true">›</span></button>)}
      {!jobs.length && !historical.length && <div className="work-empty">尚无结果。开始一次已配置测试，或查看项目的历史来源。</div>}
    </div></section>
    <p className="work-footnote">当前测试入口只支持已登记的 Flaskr 固定提交；安全检查只支持固定 InvenTree 依赖清单。历史结果不会作为新检查计数。</p>
  </div>;
}

// 固定项目旧入口与导入项目新面板并存，二者任务与材料不能互相冒充。
export function ProjectTestsPanel() {
  const {data,setData,loading,errors,reload,pollNotice} = useWorkspace('tests');
  const [projectId,setProjectId] = useState('');
  const [selectedId,setSelectedId] = useState('');
  const [submitting,setSubmitting] = useState(false);
  const [createError,setCreateError] = useState('');
  const [notice,setNotice] = useState('');
  const [detailError,setDetailError] = useState('');
  const [preview,setPreview] = useState(null);
  const [previewLoading,setPreviewLoading] = useState(false);
  const [previewError,setPreviewError] = useState('');
  const busy = useRef(false);
  const keys = useRef(new Map());
  const detailSequence = useRef(0);
  const previewSequence = useRef(0);
  const projects = data.subjects.filter(item => item.kind === 'project');
  const config = data.catalog.find(item => item.project_id === projectId);
  const jobs = sorted(data.jobs).filter(item => !projectId || item.project_id === projectId);
  const selected = data.jobs.find(item => item.id === selectedId);
  const currentActive = data.jobs.some(item => item.project_id === projectId && ACTIVE.includes(item.status));
  const testOptionState = id => {
    const item = data.catalog.find(entry => entry.project_id === id);
    const imported = data.localProjects.find(entry => entry.project_id === id);
    if (imported) return imported.test_configuration?.status === 'needs_environment' ? ' · 已导入 · 查看运行条件' : ' · 已导入 · 未检测到测试配置';
    return item?.ready ? ' · 测试已配置' : configured(item) ? data.jobs.some(job => ACTIVE.includes(job.status)) ? ' · 测试已配置 · 忙碌' : ' · 测试已配置 · 当前受阻' : ' · 尚未配置测试';
  };
  const importedProject = data.localProjects.find(item => item.project_id === projectId);
  function selectProject(id) {setProjectId(id); setSelectedId(''); setCreateError(''); setNotice('');}
  useEffect(() => {
    if (!projectId && data.catalog.length) setProjectId(data.catalog.find(item => item.ready)?.project_id || data.catalog[0].project_id);
  },[data.catalog,projectId]);
  useEffect(() => {++previewSequence.current; setPreview(null); setPreviewError(''); setPreviewLoading(false);},[selectedId]);
  useEffect(() => {
    const navigate = event => {
      if (event.detail.view !== 'tests') return;
      if (event.detail.projectId) {setProjectId(event.detail.projectId); setCreateError('');}
      if (event.detail.jobId) setSelectedId(event.detail.jobId);
    };
    document.addEventListener('console:view',navigate);
    return () => {document.removeEventListener('console:view',navigate); ++detailSequence.current; ++previewSequence.current;};
  },[]);
  // 详情按任务独立序号回填，旧读取不能覆盖后选择的任务。
  async function selectJob(id) {
    const sequence = ++detailSequence.current;
    setSelectedId(id); setDetailError('');
    try {
      const value = await read(`/api/project-tests/${encodeURIComponent(id)}`);
      if (sequence === detailSequence.current) setData(previous => ({...previous,jobs:[value,...previous.jobs.filter(item => item.id !== value.id)]}));
    } catch (error) {if (sequence === detailSequence.current) setDetailError(error.message);}
  }
  // 预览用独立序号及jobId关联，下载仍链接完整原文件。
  async function previewArtifact(job,key,label) {
    const sequence = ++previewSequence.current;
    setPreview({jobId:job.id,url:job[key],label,content:'',truncated:false}); setPreviewLoading(true); setPreviewError('');
    try {
      const value = await readText(job[key]);
      if (sequence === previewSequence.current) setPreview({jobId:job.id,url:job[key],label,...value});
    } catch (error) {if (sequence === previewSequence.current) setPreviewError(error.message);}
    finally {if (sequence === previewSequence.current) setPreviewLoading(false);}
  }
  // 仅在配置ready、项目版本明确且当前项目无活动任务时提交；对象版本仍由服务端重新核对。
  async function startTest(event) {
    event.preventDefault();
    if (busy.current || !config?.ready || currentActive || !Number.isInteger(config.project_version)) return;
    busy.current = true; setSubmitting(true); setCreateError(''); setNotice('');
    const body = JSON.stringify({project_id:projectId,expected_project_version:config.project_version});
    if (!keys.current.has(body)) keys.current.set(body,crypto.randomUUID());
    try {
      const session = await read('/api/session');
      const job = await read('/api/project-tests',{method:'POST',headers:{'Content-Type':'application/json','X-Console-CSRF':session.csrf_token,'Idempotency-Key':keys.current.get(body)},body});
      keys.current.delete(body);
      setData(previous => ({...previous,jobs:[job,...previous.jobs.filter(item => item.id !== job.id)]}));
      setSelectedId(job.id); setNotice('测试任务已登记。下方显示本次实际状态，完成后可查看报告和日志。');
      document.dispatchEvent(new Event('console:project-tests-changed'));
    } catch (error) {setCreateError(error.message);}
    finally {busy.current = false; setSubmitting(false);}
  }
  return <div className="workbench test-workspace">
    <header className="work-heading"><div><span className="work-eyebrow">项目已有测试</span><h1>测试</h1><p>选择你的本地项目文件夹，或运行已接入项目的测试。</p></div><button id="project-test-refresh" className="button secondary" disabled={loading || submitting} onClick={() => reload()}>{loading ? '读取中…' : '刷新项目与任务'}</button></header>
    <ReadErrors errors={errors} pollNotice={pollNotice}/>
    <LocalProjectImport policy={data.importPolicy} onImported={value => selectProject(value.project_id)}/>
    <ImportedProjectDetails items={data.localProjects} selectedProjectId={projectId} onSelect={selectProject}/>
    <form className="test-start-card" onSubmit={startTest}><div className="test-start-main"><span className="work-action-icon" aria-hidden="true">▷</span><div><h2>运行已接入项目的测试</h2><p>当前可直接运行固定 Flaskr 原有测试；新导入项目先检查配置并准备执行环境。</p></div></div>
      <div className="test-start-controls"><label htmlFor="project-test-project">已接入项目<select id="project-test-project" value={projectId} disabled={submitting || loading} onChange={event => selectProject(event.target.value)}><option value="">选择已接入项目</option>{projects.map(project => <option key={project.id} value={project.id}>{name(project)}{testOptionState(project.id)}</option>)}</select></label><button id="project-test-start" className="button primary" disabled={loading || submitting || !config?.ready || !Number.isInteger(config?.project_version) || currentActive}>{submitting ? '正在创建测试任务…' : currentActive ? '该项目已有进行中的测试' : config?.ready ? createError ? '重试同一测试请求' : '开始测试' : importedProject ? '使用上方导入项目入口' : configured(config) ? '当前不可启动' : '尚未配置测试'}</button></div>
      {configured(config) ? <div className="test-config-line"><span className="work-config-ready">● 测试已配置</span><span>原项目 pytest · 预期 {config.expected_tests ?? '未提供'} 项</span><span title={config.revision}>提交 {short(config.revision)}</span></div> : <p className="work-message">{importedProject ? '导入项目请使用上方“运行导入项目的测试”，按本次画像、计划和环境单独运行并查看结果。此处保留原已接入项目的固定测试入口。' : config?.blocked_reason || (projectId ? '此项目尚未配置可执行测试，当前不能启动。' : '请选择一个已接入项目。')}</p>}
      {configured(config) && !config.ready && <p className="work-message">{config.blocked_reason || '当前运行条件未满足，请刷新状态后重试。'}</p>}{config && <details className="test-config-details"><summary>查看本次测试范围</summary><dl><dt>固定提交</dt><dd>{config.revision || '未提供'}</dd><dt>执行范围</dt><dd>使用已冻结配置运行该项目原有测试；本次不运行安全检查，也不代表整个应用通过安全验证。</dd><dt>结果来源</dt><dd>独立保存的外部测试任务，与历史导入分列。</dd></dl></details>}
      {createError && <p className="work-message work-message--error" role="alert">{createError}</p>}{notice && <p className="work-message work-message--success" role="status">{notice}</p>}
    </form>
    <div className="test-results-layout"><section className="work-section test-job-list"><header className="work-section-heading"><div><h2>测试任务 <span>{jobs.length}</span></h2><p>仅包含通过此入口创建的测试任务。</p></div></header><div className="work-recent">{jobs.length ? jobs.map(job => <button className={`test-job-row ${selectedId === job.id ? 'is-selected' : ''}`} key={job.id} onClick={() => selectJob(job.id)} data-test-job-id={job.id}><div><strong>{job.project_name}</strong><small>{date(job.created_at)} · 提交 {short(job.revision)}</small></div><Status status={job.status}/><p>{summaryText(job.summary)}</p><span aria-hidden="true">›</span></button>) : <div className="work-empty"><strong>还没有本次测试任务</strong><p>已有的历史测试继续保留在“报告与历史”。</p></div>}</div></section>
      <section className="test-job-detail" aria-label="选中测试任务详情" aria-live="polite">{selected ? <><header><div><span className="work-label">本次测试结果</span><h2>{selected.project_name}</h2></div><Status status={selected.status}/></header><TestCounts summary={selected.summary}/><dl className="test-job-facts"><div><dt>创建时间</dt><dd>{fullDate(selected.created_at)}</dd></div><div><dt>开始时间</dt><dd>{selected.started_at ? fullDate(selected.started_at) : '尚未提供'}</dd></div><div><dt>结束时间</dt><dd>{selected.finished_at ? fullDate(selected.finished_at) : '尚未结束或未确认'}</dd></div><div><dt>项目版本</dt><dd>{selected.revision || '未提供'}</dd></div></dl>{selected.reason && <p className="work-message">{selected.reason}</p>}{ACTIVE.includes(selected.status) && <p className="work-muted">测试正在进行，页面会在有界时间内自动读取状态。关闭页面不会取消测试任务。</p>}{selected.status === 'execution_unknown' && <p className="work-message">当前无法确认实际执行状态，请保留该任务并核对日志；不能视为已经完成或停止。</p>}<div className="test-downloads">{[['report_url','查看报告'],['package_url','下载结果包'],['logs_url','查看日志']].map(([key,label]) => selected[key] ? key === 'package_url' ? <a className="button secondary small" href={selected[key]} key={key}>{label} ↓</a> : <button className="button secondary small" key={key} type="button" disabled={previewLoading} onClick={() => previewArtifact(selected,key,label)}>{label}</button> : null)}{!selected.report_url && !selected.package_url && !selected.logs_url && <p className="work-muted">结果材料尚未就绪，以当前任务状态为准。</p>}</div>{preview?.jobId === selected.id && <section className="test-text-preview" aria-label={preview.label}><header><strong>{preview.label}</strong><a className="work-text-link" href={preview.url}>下载原文件 ↓</a></header>{previewLoading ? <p className="work-muted">正在读取文件…</p> : previewError ? <p className="work-message work-message--error" role="alert">{previewError}</p> : <><pre>{preview.content || '文件为空。'}</pre>{preview.truncated && <p className="work-muted">仅预览前 1 MiB，请下载原文件查看完整内容。</p>}</>}</section>}<details className="test-config-details"><summary>任务来源信息</summary><p>任务标识：{selected.id}</p><p>状态阶段：{selected.phase || '尚未提供'}</p><p>本次外部测试任务不创建旧版原生运行记录。</p></details></> : <div className="test-detail-empty"><span aria-hidden="true">▤</span><h2>选择一次测试任务</h2><p>查看本次状态、实际测试统计、报告和日志。</p></div>}{detailError && <p className="work-message work-message--error" role="alert">{detailError}</p>}</section>
    </div>
  </div>;
}
