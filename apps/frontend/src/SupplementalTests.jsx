// 补充用例的生成、采用确认与运行三步分离；读取页面不会自动生成计划或执行测试。
import React, {useCallback, useEffect, useRef, useState} from 'react';
import './SupplementalTests.css';

const list = value => Array.isArray(value) ? value : [];
const time = value => !value || Number.isNaN(new Date(value).getTime()) ? '时间未提供' : new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}).format(new Date(value));
const hash = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const validBinding = (binding,project) => binding && binding.import_id === project.id && binding.project_id === project.project_id && binding.source_sha256 === project.source_sha256 && Number.isInteger(binding.project_version) && binding.project_version > 0 && Number.isInteger(binding.plan_revision) && binding.plan_revision > 0 && Number.isInteger(binding.environment_revision) && binding.environment_revision > 0 && hash(binding.plan_sha256) && hash(binding.environment_sha256);
const validItem = (item,project) => item && item.plan && typeof item.plan.id === 'string' && hash(item.plan.sha256) && validBinding(item.plan.binding,project) && Array.isArray(item.plan.cases) && item.plan.cases.length === 3 && item.plan.cases.every(testCase => typeof testCase.id === 'string' && typeof testCase.title === 'string' && typeof testCase.reason === 'string' && typeof testCase.expected === 'string' && Array.isArray(testCase.source_refs) && testCase.source_refs.length > 0) && new Set(item.plan.cases.map(testCase => testCase.id)).size === 3 && Array.isArray(item.confirmations) && item.confirmations.every(confirmation => typeof confirmation.id === 'string' && confirmation.plan_id === item.plan.id && confirmation.plan_sha256 === item.plan.sha256);
const sameBinding = (a,b) => Boolean(a && b && ['import_id','project_id','project_version','source_sha256','plan_revision','plan_sha256','environment_revision','environment_sha256'].every(key => a[key] === b[key]));

// 浏览器20秒截止不证明服务器未提交，网络未知时保留同请求标识，先核原任务。
async function request(path, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(),20000);
  try {
    const response = await fetch(path,{credentials:'same-origin',cache:'no-store',...options,signal:controller.signal,headers:{Accept:'application/json',...options.headers}});
    let value;
    try {value = await response.json();} catch {throw new Error(`响应无法读取（HTTP ${response.status}），请刷新后核对。`);}
    if (!response.ok) throw new Error(value.error?.message || '请求未完成，请刷新后核对。');
    return value;
  } catch (problem) {
    if (problem.name === 'AbortError' || problem instanceof TypeError) throw new Error(options.method === 'POST' ? '连接中断或超时，操作是否完成尚未确认；请先刷新核对，原样重试保留请求标识。' : '暂时无法读取资料，请刷新后核对。');
    throw problem;
  } finally {clearTimeout(timer);}
}

// 缺材料时展示明确缺口，不把空列表转换成“条件已满足”。
function TextList({items,empty}) {
  return list(items).length ? <ul>{items.map((item,index) => <li key={index}>{item}</li>)}</ul> : <p>{empty}</p>;
}

// 预期、选择理由、源码引文及适用条件共同显示；固定套件不能证明全业务覆盖。
function TestCase({value,index}) {
  return <article className="supplemental-case"><header><span>场景 {index + 1}</span><h4>{value.title || '补充场景'}</h4></header><dl><dt>为什么补充</dt><dd>{value.reason || '理由待核对。'}</dd><dt>预期与依据</dt><dd>{value.expected || '预期待确认。'}</dd></dl><details><summary>查看预期来源（{list(value.source_refs).length}）</summary>{list(value.source_refs).length ? value.source_refs.map((ref,i) => <div className="supplemental-source" key={i}><p><code>{ref.path || '文件未提供'}</code> · {Number.isInteger(ref.line_start) ? `第 ${ref.line_start}${Number.isInteger(ref.line_end) && ref.line_end !== ref.line_start ? `–${ref.line_end}` : ''} 行` : '行号待确认'}</p><p>SHA256 <code>{ref.sha256 || '摘要未提供'}</code></p>{ref.quote && <blockquote>{ref.quote}</blockquote>}</div>) : <p>缺少来源，请勿将其作为已确认预期。</p>}</details><h5>执行条件</h5><TextList items={value.conditions} empty="条件待确认。"/><h5>范围与缺口</h5><TextList items={value.limitations} empty="本场景不代表全部业务覆盖。"/></article>;
}

// 生成就绪与执行就绪是独立状态，执行还须同快照／项目／计划／环境和明确确认。
export default function SupplementalTests({project}) {
  const [data,setData] = useState(null);
  const [execution,setExecution] = useState({ready:false,reason:'运行条件尚未读取，请刷新后核对。'});
  const [selectedId,setSelectedId] = useState('');
  const [loading,setLoading] = useState(true);
  const [fresh,setFresh] = useState(false);
  const [pending,setPending] = useState('');
  const [error,setError] = useState('');
  const [notice,setNotice] = useState('');
  const alive = useRef(false), serial = useRef(0), writing = useRef(false), keys = useRef(new Map()), unconfirmedRun = useRef(null);
  const path = `/api/supplemental-tests?import_id=${encodeURIComponent(project.id)}`;
  // 计划和运行目录并行读取，各自失败各自保留缺口；序号与alive只接受当前组件最新回包。
  const load = useCallback(async (preferred = null) => {
    const sequence = ++serial.current; setLoading(true); setFresh(false); setError('');
    try {
      const [planning, catalog] = await Promise.allSettled([request(path),request('/api/imported-tests/catalog')]);
      if (!alive.current || sequence !== serial.current) return false;
      if (catalog.status === 'fulfilled' && Array.isArray(catalog.value.items)) {
        const row = catalog.value.items.find(entry => entry && entry.import_id === project.id && entry.project_id === project.project_id && entry.source_sha256 === project.source_sha256);
        setExecution(row && typeof row.ready === 'boolean' ? {ready:row.ready,reason:row.ready ? null : typeof row.blocked_reason === 'string' && row.blocked_reason || '当前运行条件尚未满足，请刷新后核对。',binding:row} : {ready:false,reason:'当前项目的运行条件尚未确认，请刷新后核对。'});
      } else setExecution({ready:false,reason:'无法读取当前运行条件，请刷新后核对。'});
      if (planning.status !== 'fulfilled') throw planning.reason;
      const value = planning.value;
      if (!Array.isArray(value.items) || !value.items.every(item => validItem(item,project)) || typeof value.ready !== 'boolean' || (value.ready && !validBinding(value.current_binding,project))) throw new Error('补充测试计划的来源或版本尚未确认，请刷新核对。');
      setData(value); setSelectedId(previous => value.items.some(item => item.plan.id === preferred) ? preferred : value.items.some(item => item.plan.id === previous) ? previous : value.items[0]?.plan.id || ''); setFresh(true); return true;
    } catch (problem) {if (alive.current && sequence === serial.current) setError(problem.message || '补充测试资料未能读取。'); return false;}
    finally {if (alive.current && sequence === serial.current) setLoading(false);}
  },[path,project.id,project.project_id,project.source_sha256]);
  useEffect(() => {alive.current = true; load(); return () => {alive.current = false; ++serial.current;};},[load]);
  const item = data?.items?.find(value => value.plan.id === selectedId);
  const plan = item?.plan;
  const confirmation = list(item?.confirmations)[0];
  // 完整绑定包含计划与环境SHA；旧版本计划可读，但不能继续用来确认／运行当前目标。
  const current = Boolean(plan && sameBinding(plan.binding,data?.current_binding));
  const executionReady = Boolean(execution.ready && execution.binding && data?.current_binding && ['import_id','project_id','project_version','source_sha256','plan_revision','environment_revision'].every(key => execution.binding[key] === data.current_binding[key]));
  const busy = loading || Boolean(pending);
  const generateBody = data?.current_binding ? JSON.stringify({import_id:project.id,expected_project_version:data.current_binding.project_version,expected_source_sha256:data.current_binding.source_sha256,expected_plan_revision:data.current_binding.plan_revision,expected_environment_revision:data.current_binding.environment_revision}) : null;
  const runBody = current && confirmation ? JSON.stringify({...JSON.parse(generateBody),supplemental_plan_id:plan.id,expected_supplemental_sha256:plan.sha256,confirmation_id:confirmation.id}) : null;
  // 原运行请求未确认时，若绑定已变，不允许以不同正文另起请求来顶替原责任。
  const staleRun = Boolean(unconfirmedRun.current && runBody !== unconfirmedRun.current);
  // 写入口同时核fresh、计划当前性和运行就绪；每个URL加正文固定一个幂等键。
  async function mutate(action) {
    if (writing.current || !fresh || !data?.ready || (action === 'generate' && !generateBody) || (action === 'confirm' && (!plan || !current)) || (action === 'run' && (!runBody || staleRun || !executionReady))) return;
    const body = action === 'generate' ? generateBody : action === 'confirm' ? JSON.stringify({expected_plan_sha256:plan.sha256}) : runBody;
    const url = action === 'generate' ? '/api/supplemental-tests' : action === 'confirm' ? `/api/supplemental-tests/${encodeURIComponent(plan.id)}/confirm` : '/api/imported-tests';
    const keyId = `${url}:${body}`;
    if (!keys.current.has(keyId)) keys.current.set(keyId,crypto.randomUUID());
    writing.current = true; ++serial.current; setPending(action); setError(''); setNotice('');
    // 发送前先留未确认运行正文，异常时不清，避免超时后误把任务当从未创建。
    if (action === 'run') unconfirmedRun.current = body;
    let completed = false;
    try {
      const session = await request('/api/session');
      if (!alive.current) return;
      const value = await request(url,{method:'POST',headers:{'Content-Type':'application/json','X-Console-CSRF':session.csrf_token,'Idempotency-Key':keys.current.get(keyId)},body});
      if (action === 'generate' && (!value.plan || !validItem({plan:value.plan,confirmations:[]},project))) throw new Error('计划响应来源尚未确认，请刷新核对。');
      if (action === 'confirm' && (!value.confirmation?.id || value.confirmation.plan_id !== plan.id || value.confirmation.plan_sha256 !== plan.sha256)) throw new Error('确认响应与计划绑定尚未确认，请刷新核对。');
      if (action === 'run' && (!value.id || value.import_id !== project.id || value.source_sha256 !== project.source_sha256)) throw new Error('运行响应来源尚未确认，请刷新测试任务核对。');
      // 仅在响应身份核对后清键／未确认标记；任务登记成功仍不等于测试完成或已清理。
      completed = true; keys.current.delete(keyId); if (action === 'run') unconfirmedRun.current = null;
      if (!alive.current) return;
      const message = action === 'generate' ? '补充测试计划已保存；尚未执行。' : action === 'confirm' ? '已保存对全部补充场景的采用确认；尚未执行。' : '测试任务已登记，结果与停止清理以任务记录为准。';
      setNotice(message);
      if (action === 'run') document.dispatchEvent(new CustomEvent('console:imported-tests-changed',{detail:{jobId:value.id,importId:project.id}}));
      const ok = await load(action === 'generate' ? value.plan.id : plan?.id);
      if (alive.current && !ok) setNotice(`${message}最新资料尚需刷新核对。`);
    } catch (problem) {if (alive.current) {setError(problem.message || '操作未确认，请刷新核对。'); setFresh(false); if (completed) setNotice('操作响应已确认，最新资料尚需刷新。');}}
    finally {writing.current = false; if (alive.current) setPending('');}
  }
  const button = (action,label) => <button type="button" className={`button ${action === 'run' ? 'primary' : 'secondary'} small`} disabled={busy || !fresh || !data?.ready || (action === 'generate' ? !generateBody : !current || (action === 'run' && (!confirmation || staleRun || !executionReady)))} onClick={() => mutate(action)}>{pending === action ? '正在处理…' : label}</button>;
  return <section className="supplemental-tests" aria-label="有依据的补充测试" aria-busy={busy}><header><div><h3>有依据的补充测试</h3><p>根据当前项目快照和已有依据提出补充场景，确认后可与原有测试一起运行。</p></div><button type="button" className="work-text-link" disabled={busy} onClick={() => {setNotice(''); load();}}>刷新补充测试</button></header>
    <p className="supplemental-boundary">目前仅支持已批准的 tutorial 导入快照。源码声明的一致性不能证明独立业务正确性；缺少可靠依据的方向继续保留缺口。</p>
    {error && <p className="work-message work-message--error" role="alert">{error}</p>}{notice && <p className="work-message work-message--success" role="status">{notice}</p>}{loading && !data && <p role="status">正在读取补充测试条件…</p>}{data && !data.ready && <p className="supplemental-blocked">{data.blocked_reason || '当前项目不满足补充测试条件。'}</p>}
    <div className="supplemental-actions">{button('generate', '生成有依据的补充测试')}<span>生成与确认均不会自动运行测试。</span></div>
    {data?.items?.length > 0 && <label className="supplemental-select">查看已保存计划<select aria-label="查看补充测试计划" value={selectedId} disabled={busy} onChange={event => {setSelectedId(event.target.value); setNotice('');}}>{data.items.map(value => <option key={value.plan.id} value={value.plan.id}>{time(value.plan.created_at)} · {value.plan.id}</option>)}</select></label>}
    {plan && <section className="supplemental-plan" aria-label="补充测试计划"><header><div><h4>补充场景 <span>{plan.cases.length} 项</span></h4><p>项目登记 v{plan.binding.project_version} · 画像计划 v{plan.binding.plan_revision} · 环境 v{plan.binding.environment_revision}</p></div><span className="supplemental-status">{confirmation ? '已确认采用' : '待确认采用'}</span></header>{!current && <p className="supplemental-blocked">项目、画像计划或环境已变化；本计划保留原绑定，请刷新并为当前版本重新生成。</p>}
      {plan.cases.map((value,index) => <TestCase value={value} index={index} key={value.id || index}/>)}<section className="supplemental-limits"><h4>本计划范围与覆盖缺口</h4><TextList items={plan.limitations} empty="其他业务及质量方向的依据仍需确认。"/></section>
      <details className="supplemental-suite"><summary>查看固定的补充测试内容与摘要</summary><p>{plan.suite?.path || '路径未提供'} · SHA256 <code>{plan.suite?.sha256 || '摘要未提供'}</code></p><pre>{plan.suite?.content || '内容未提供。'}</pre></details>
      <div className="supplemental-actions">{button('confirm',confirmation ? '再次确认采用全部场景' : '确认采用全部补充场景')}{confirmation && <span>已于 {time(confirmation.created_at)} 确认；确认采用不代表测试通过。</span>}</div>
      {confirmation && <><div className="supplemental-actions">{button('run','运行原有测试与补充场景')}<span>运行结果、日志和收尾可在下方“导入项目测试任务”查看。</span></div>{!executionReady && <p className="supplemental-blocked">{execution.reason || '运行条件与当前计划绑定不一致，请刷新后核对。'}</p>}</>}{staleRun && <p className="supplemental-blocked">先前运行请求尚未确认，当前绑定已变化；请先核对原测试任务，不发起不同内容的请求。</p>}
    </section>}
  </section>;
}
