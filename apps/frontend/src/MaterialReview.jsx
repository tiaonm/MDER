// 独立资产的纯文本材料录入与候选取舍；正文作为待核数据保存，不执行其中指令。
import React, {useEffect, useRef, useState} from 'react';
import './MaterialReview.css';

// 正文按UTF-8字节计单份／总量，不能用中文字符数代替传输与存储预算。
const MAX_FILE = 128 * 1024;
const MAX_TOTAL = 256 * 1024;
const bytes = text => new TextEncoder().encode(text).length;
const time = value => !value || Number.isNaN(new Date(value).getTime()) ? '时间未提供' : new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}).format(new Date(value));
const list = value => Array.isArray(value) ? value : [];
const validPlan = (p, subjectId) => p && p.record_type === 'material_review_plan.v2' && typeof p.id === 'string' && p.subject?.id === subjectId && Number.isInteger(p.subject?.row_version) && /^[0-9a-f]{64}$/.test(p.integrity_sha256 || '') && p.analysis && Array.isArray(p.analysis.candidates) && Array.isArray(p.materials);

// 超时／断连只说明响应未确认，不自动生成新幂等键重发保存。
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
    if (problem.name === 'AbortError' || problem instanceof TypeError) throw new Error(options.method === 'POST' ? '连接中断或超时，是否保存尚未确认；原样重试会使用同一请求标识，请先刷新核对。' : '暂时无法读取资料，请刷新后核对。');
    throw problem;
  } finally {clearTimeout(timer);}
}

// 材料内容由React文本节点显示，即便是对象也序列化为文本，不注入HTML执行。
function TextList({items, empty}) {
  return list(items).length ? <ul>{items.map((item,index) => <li key={index}>{typeof item === 'string' ? item : JSON.stringify(item)}</li>)}</ul> : <p>{empty}</p>;
}

// 方向、范围和要求引用分别定位到材料ID／行号／原SHA，没引文就明确提示缺依据。
function SourceRefs({label, items}) {
  return <details><summary>{label}（{list(items).length}）</summary>{list(items).length ? items.map((ref,index) => <div className="material-review-source" key={index}><p>{ref.material_id || '材料未提供'} · 第 {ref.line || '未提供'} 行 · SHA256 <code>{ref.sha256 || '未提供'}</code></p><blockquote>{ref.quote || '原文未提供'}</blockquote></div>) : <p>没有定位引用，需补充依据。</p>}</details>;
}

// 旧描述记录只读保留，不把历史陈述自动转换成新候选计划或已核事实。
function LegacyReport({report}) {
  return <article className="material-review-report"><h4>早期材料描述记录 · {time(report.created_at)}</h4><p>登记版本 v{report.subject?.row_version} · 范围：{report.scope || '未提供'}</p>
    <h4>材料来源</h4>{list(report.materials).length ? report.materials.map((item,index) => <div className="material-review-item" key={index}><strong>{item.title || '未命名材料'}</strong><p>来源：{item.source || '未提供'}</p><p>提供者描述：{item.description || '未提供'}</p></div>) : <p>未登记材料。</p>}
    <h4>依据</h4><TextList items={report.basis} empty="未提供"/><h4>待确认项</h4><TextList items={report.pending} empty="未提供"/><h4>覆盖缺口</h4><TextList items={report.gaps} empty="未提供"/><h4>系统缺项</h4><TextList items={report.system_gaps} empty="未提供"/><p>{report.disclaimer}</p>
  </article>;
}

// 纳入／排除／暂缓是规划取舍，不改变材料真实性、条件缺口或目标授权。
function Candidate({candidate, decision, onChange}) {
  return <article className="material-review-candidate"><header><div><span className="material-review-tag">待确认候选</span><h4>{candidate.title || '未命名候选'}</h4></div></header>
    <dl className="material-review-binding"><dt>形成理由</dt><dd>{candidate.reason || '未提供'}</dd><dt>适用范围</dt><dd>{candidate.scope || '待确认'}</dd><dt>预期依据</dt><dd>{candidate.expected || '待确认'}</dd></dl>
    <h5>所需材料</h5><TextList items={candidate.required_evidence} empty="未列出，仍需确认材料适用性。"/><h5>条件</h5><TextList items={candidate.conditions} empty="未列出。"/><h5>候选缺口</h5><TextList items={candidate.gaps} empty="未列出不代表覆盖完整。"/><h5>待确认问题</h5><TextList items={candidate.questions} empty="未列出。"/>
    <SourceRefs label="查看方向材料引用" items={candidate.source_refs}/><SourceRefs label="查看适用范围引用" items={candidate.scope_refs}/><SourceRefs label="查看预期要求引用" items={candidate.requirement_refs}/>
    <div className="material-review-decision"><label>计划取舍<select aria-label={`${candidate.title || candidate.id} 计划取舍`} value={decision.choice} onChange={event => onChange({...decision,choice:event.target.value})}><option value="defer">暂缓确认</option><option value="include">纳入计划</option><option value="exclude">暂不纳入</option></select></label><label>说明（可选）<input aria-label={`${candidate.title || candidate.id} 取舍说明`} maxLength={1000} value={decision.note} onChange={event => onChange({...decision,note:event.target.value})}/></label></div>
  </article>;
}

// 每个候选缺省defer；计划ID换了清本地取舍，确认记录另存，不能通过选择include消除缺口。
function PlanReport({plan, subject, onConfirm, confirmations, saving}) {
  const [decisions,setDecisions] = useState({});
  useEffect(() => {setDecisions({});},[plan.id]);
  const analysis = plan.analysis;
  const selected = candidate => decisions[candidate.id] || {choice:'defer',note:''};
  return <article className="material-review-report" aria-label="材料审查计划与报告"><header><div><span className="material-review-tag">平台解析的候选计划</span><h3>{plan.subject.name || '独立资产'}</h3><p>{time(plan.created_at)} · 登记版本 v{plan.subject.row_version}</p></div></header>
    {subject?.row_version !== plan.subject.row_version && <p className="material-review-warning">资产登记已变化；本计划绑定保存时的登记版本，请重新核对适用范围。</p>}
    <p className="material-review-limit">平台已解析提交的文本并生成候选和缺口；来源真实性和对应的实际状态仍待核实。确认只记录计划取舍。</p>
    <dl className="material-review-binding"><dt>资产版本</dt><dd>{plan.subject.revision || '未提供'}</dd><dt>目标登记</dt><dd>{plan.subject.target || '未提供'}</dd><dt>环境描述</dt><dd>{plan.subject.profile || '未提供'}</dd></dl>
    <section><h4>材料来源与原文</h4>{list(analysis.material_facts).map((fact,index) => <details className="material-review-item" key={fact.id || index}><summary>{fact.name || '未命名材料'} · {fact.source || '来源未提供'}</summary><p>版本：{fact.version || '未提供'} · {fact.line_count ?? '未提供'} 行</p><p>SHA256 <code>{fact.sha256}</code></p><pre>{plan.materials[index]?.content || '正文为空。'}</pre></details>)}{!list(analysis.material_facts).length && <p>未提供材料。</p>}</section>
    <section><h4>候选方向与计划取舍</h4>{analysis.candidates.length ? analysis.candidates.map(candidate => <Candidate key={candidate.id} candidate={candidate} decision={selected(candidate)} onChange={value => setDecisions(previous => ({...previous,[candidate.id]:value}))}/>) : <p>当前材料尚未形成候选方向，缺口仍须处理。</p>}{analysis.candidates.length > 0 && <button className="button primary small" disabled={saving} type="button" onClick={() => onConfirm(plan,analysis.candidates.map(candidate => ({candidate_id:candidate.id,...selected(candidate)})))}>{saving ? '正在保存取舍…' : '确认本次计划取舍'}</button>}<p>未逐项选择时，默认暂缓。每次确认独立保存，不能消除材料缺口。</p></section>
    <section><h4>本轮有限目录的规划情况</h4>{analysis.planning_basis && <p>{analysis.planning_basis}</p>}{list(analysis.coverage).length ? analysis.coverage.map((item,index) => <div className="material-review-item" key={item.id || index}><strong>{item.title || '覆盖方向'} · {({candidate:'候选待确认',not_mentioned:'未匹配到候选'})[item.status] || '待确认'}</strong><p>{item.reason || '依据待确认。'}</p></div>) : <p>尚无覆盖情况，不能据此认为覆盖完整。</p>}</section>
    <section><h4>待确认项</h4><TextList items={analysis.questions} empty="未列出不表示已全部确认。"/></section><section><h4>覆盖缺口</h4><TextList items={analysis.gaps} empty="未列出不表示覆盖完整。"/></section><section><h4>限制</h4><TextList items={analysis.limitations} empty="仍需核对材料与目标的对应关系。"/></section>
    <section><h4>取舍记录</h4>{confirmations.length ? confirmations.map(item => <details key={item.id}><summary>{time(item.created_at)} · {list(item.decisions).length} 项取舍</summary><p>{item.notice}</p><ul>{list(item.decisions).map((decision,index) => <li key={index}>{analysis.candidates.find(candidate => candidate.id === decision.candidate_id)?.title || decision.candidate_id}：{({include:'纳入计划',exclude:'暂不纳入',defer:'暂缓确认'})[decision.choice] || decision.choice}{decision.note ? ` · ${decision.note}` : ''}</li>)}</ul></details>) : <p>尚无已保存取舍。</p>}</section>
    <details><summary>查看解析版本与摘要</summary><p>{analysis.rule_version || '版本未提供'} · SHA256 <code>{analysis.rule_sha256 || '未提供'}</code></p><p>计划 SHA256 <code>{plan.integrity_sha256}</code></p></details>
  </article>;
}

// 只接asset_group；请求序号与文件读取版本分开，防资产切换或异步选文件晚到污染当前材料。
export default function MaterialReview({subjects,onManageSubjects}) {
  const assets = subjects.filter(item => item.kind === 'asset_group');
  const [subjectId,setSubjectId] = useState('');
  const [materials,setMaterials] = useState([]);
  const [plans,setPlans] = useState([]);
  const [plan,setPlan] = useState(null);
  const [confirmations,setConfirmations] = useState([]);
  const [legacy,setLegacy] = useState([]);
  const [loading,setLoading] = useState(false);
  const [saving,setSaving] = useState(false);
  const [error,setError] = useState('');
  const [notice,setNotice] = useState('');
  const seq = useRef(0), alive = useRef(true), writing = useRef(false), keys = useRef(new Map()), fileSeq = useRef(0), fileVersions = useRef(new Map());
  const subject = assets.find(item => item.id === subjectId);
  const total = materials.reduce((sum,item) => sum + bytes(item.content),0);
  const inputValid = materials.length > 0 && materials.length <= 8 && materials.every(item => !item.reading && item.content.trim() && !item.content.includes('\0') && bytes(item.content) <= MAX_FILE) && total <= MAX_TOTAL;
  useEffect(() => {alive.current = true; return () => {alive.current = false; ++seq.current; ++fileSeq.current;};},[]);
  useEffect(() => {if (subjectId && !assets.some(item => item.id === subjectId)) {setSubjectId(''); setPlans([]); setPlan(null);}},[subjects,subjectId]);
  // 同资产读取新计划与旧描述，选定计划后再取其确认；回包必须仍属当前请求序号。
  const fetchSubject = async (id, preferred = null) => {
    const current = ++seq.current; setLoading(true); setError('');
    try {
      const [all,old] = await Promise.all([request(`/api/material-review-plans?subject_id=${encodeURIComponent(id)}`),request(`/api/material-reviews?subject_id=${encodeURIComponent(id)}`)]);
      if (!alive.current || current !== seq.current) return;
      if (!Array.isArray(all.items) || !all.items.every(item => validPlan(item,id)) || !Array.isArray(old.items)) throw new Error('报告列表不完整，请刷新核对。');
      const ordered = [...all.items].sort((a,b) => String(b.created_at || '').localeCompare(String(a.created_at || '')) || String(b.id).localeCompare(String(a.id)));
      setPlans(ordered); setLegacy(old.items); const chosen = ordered.find(item => item.id === preferred) || ordered[0] || null; setPlan(chosen); setConfirmations([]);
      if (chosen) {
        const data = await request(`/api/material-review-plans/${encodeURIComponent(chosen.id)}/confirmations`);
        if (!alive.current || current !== seq.current) return;
        if (!Array.isArray(data.items)) throw new Error('取舍记录不完整，请刷新核对。');
        setConfirmations(data.items);
      }
    } catch (problem) {if (alive.current && current === seq.current) setError(problem.message || '资料读取未完成。');}
    finally {if (alive.current && current === seq.current) setLoading(false);}
  };
  useEffect(() => {if (subjectId) {setPlan(null); setPlans([]); setLegacy([]); setConfirmations([]); setNotice(''); fetchSubject(subjectId);} else {++seq.current; setLoading(false); setPlans([]); setPlan(null); setLegacy([]); setConfirmations([]);}},[subjectId]);
  // 计划详情与确认一起读取，详情还须同资产ID；不以列表标题认定归属。
  const pickPlan = async id => {
    const current = ++seq.current; setLoading(true); setError('');
    try {
      const [item,data] = await Promise.all([request(`/api/material-review-plans/${encodeURIComponent(id)}`),request(`/api/material-review-plans/${encodeURIComponent(id)}/confirmations`)]);
      if (!alive.current || current !== seq.current) return;
      if (!validPlan(item,subjectId) || !Array.isArray(data.items)) throw new Error('计划资料与当前资产不一致，请刷新核对。');
      setPlan(item); setConfirmations(data.items);
    } catch (problem) {if (alive.current && current === seq.current) setError(problem.message || '计划读取未完成。');}
    finally {if (alive.current && current === seq.current) setLoading(false);}
  };
  const update = (uid,key,value) => setMaterials(current => current.map(item => item.uid === uid ? {...item,[key]:value} : item));
  // 只接有界txt／md且严格解码UTF-8；资产切换或同材料新选文件后，旧读取结果直接丢弃。
  const readFile = async (uid,file) => {
    if (!file) return;
    if (!/\.(txt|md)$/i.test(file.name)) {setError('请选择 .txt 或 .md 纯文本材料。'); return;}
    if (file.size > MAX_FILE) {setError('单份材料不能超过 128 KiB。'); return;}
    const token = fileSeq.current, version = (fileVersions.current.get(uid) || 0) + 1;
    fileVersions.current.set(uid,version);
    update(uid,'reading',true);
    try {
      const content = new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(await file.arrayBuffer());
      if (!alive.current || token !== fileSeq.current || fileVersions.current.get(uid) !== version) return;
      setError(''); setMaterials(current => current.map(item => item.uid === uid ? {...item,name:item.name || file.name,content,reading:false} : item));
    } catch {if (alive.current && token === fileSeq.current && fileVersions.current.get(uid) === version) {update(uid,'reading',false); setError('文件不是有效 UTF-8 文本，未导入。');}}
  };
  // 保存前取当前CSRF，同正文保留幂等键；清键由响应身份核验成功的调用方负责。
  const post = async (path,body) => {
    if (!keys.current.has(body)) keys.current.set(body,crypto.randomUUID());
    const session = await request('/api/session');
    const value = await request(path,{method:'POST',headers:{'Content-Type':'application/json','X-Console-CSRF':session.csrf_token,'Idempotency-Key':keys.current.get(body)},body});
    return value;
  };
  // 只提交资产登记版本和材料四字段，不让客户端提交自行编造的分析结论。
  const submit = async event => {
    event.preventDefault(); if (writing.current || !subject || !Number.isInteger(subject.row_version) || !inputValid) return;
    const body = JSON.stringify({subject_id:subject.id,subject_version:subject.row_version,materials:materials.map(({name,source,version,content}) => ({name,source,version,content}))});
    writing.current = true; ++seq.current; setSaving(true); setError(''); setNotice('');
    try {const value = await post('/api/material-review-plans',body); if (!validPlan(value,subject.id)) throw new Error('保存响应已收到，但计划绑定尚未确认，请刷新核对。'); keys.current.delete(body); if (!alive.current) return; setNotice('材料与平台候选计划已保存。请查看引用、缺口并确认计划取舍。'); await fetchSubject(subject.id,value.id);}
    catch (problem) {if (alive.current) setError(problem.message || '保存是否完成尚未确认，请刷新核对。');}
    finally {writing.current = false; if (alive.current) setSaving(false);}
  };
  // 确认必须绑定原计划完整SHA，成功仅说明取舍已保存，不代表目标已检查。
  const confirm = async (selectedPlan, decisions) => {
    if (writing.current) return; const body = JSON.stringify({expected_plan_sha256:selectedPlan.integrity_sha256,decisions});
    writing.current = true; setSaving(true); setError(''); setNotice('');
    try {const value = await post(`/api/material-review-plans/${encodeURIComponent(selectedPlan.id)}/confirm`,body); if (!value?.id || value.plan_id !== selectedPlan.id) throw new Error('确认响应已收到，但取舍记录尚未核对。'); keys.current.delete(body); if (!alive.current) return; setNotice('计划取舍已保存；材料缺口和核实状态保持不变。'); await fetchSubject(subjectId,selectedPlan.id);}
    catch (problem) {if (alive.current) setError(problem.message || '取舍是否保存尚未确认，请刷新核对。');}
    finally {writing.current = false; if (alive.current) setSaving(false);}
  };
  const busy = saving || loading;
  return <section className="material-review" aria-label="独立防御性材料审查"><header><div><h2>独立材料审查与报告</h2><p>提交已有材料，查看平台形成的候选、引用及缺口，再确认计划取舍。</p></div><button type="button" className="button secondary small" onClick={onManageSubjects}>管理项目与资产</button></header>
    <p className="material-review-intro">仅接收用户提供的纯文本材料；实际保存提交的文本。平台基于材料整理候选，不核验材料真实性，不启动主动工作。</p>
    <label className="material-review-select">独立资产<select aria-label="选择独立资产" value={subjectId} disabled={saving} onChange={event => {++fileSeq.current; setSubjectId(event.target.value); setMaterials([]);}}><option value="">选择已登记资产</option>{assets.map(item => <option key={item.id} value={item.id}>{item.display_name || item.name} · 登记 v{item.row_version}</option>)}</select></label>
    {!assets.length && <p className="material-review-empty">尚无已登记独立资产。请先在“项目与资产”中登记资产组。</p>}{error && <p className="work-message work-message--error" role="alert">{error}</p>}{notice && <p className="work-message work-message--success" role="status">{notice}</p>}
    {subject && <><form className="material-review-form" onSubmit={submit}><fieldset disabled={saving}><legend>提交材料并形成候选计划</legend><p>当前绑定：{subject.display_name || subject.name} · 登记 v{subject.row_version}。最多 8 份，单份 128 KiB、合计 256 KiB。请仅提交本次审查需要的材料。</p><div className="material-review-material-head"><h3>已有材料</h3><button type="button" className="button secondary small" disabled={materials.length >= 8} onClick={() => setMaterials(current => [...current,{uid:crypto.randomUUID(),name:'',source:'',version:'',content:''}])}>＋ 添加材料</button></div>
      {materials.map((item,index) => <div className="material-review-fields" key={item.uid}><div><strong>材料 {index+1}</strong><button type="button" className="work-text-link" onClick={() => setMaterials(current => current.filter(value => value.uid !== item.uid))}>移除材料</button></div><label>材料名称<input aria-label={`材料 ${index+1} 名称`} maxLength={160} value={item.name} onChange={event => update(item.uid,'name',event.target.value)}/></label><label>材料来源<input aria-label={`材料 ${index+1} 来源`} maxLength={1000} value={item.source} onChange={event => update(item.uid,'source',event.target.value)}/></label><label>材料版本<input aria-label={`材料 ${index+1} 版本`} maxLength={256} value={item.version} onChange={event => update(item.uid,'version',event.target.value)}/></label><label>选择 UTF-8 文本文件<input aria-label={`材料 ${index+1} 文件`} type="file" accept=".txt,.md,text/plain,text/markdown" onChange={event => readFile(item.uid,event.target.files?.[0])}/></label><label>材料正文（可粘贴）<textarea aria-label={`材料 ${index+1} 正文`} disabled={item.reading} value={item.content} onChange={event => update(item.uid,'content',event.target.value)}/></label><small>{bytes(item.content)} / {MAX_FILE} 字节</small></div>)}
      <p>正文合计 {total} / {MAX_TOTAL} 字节。提交后正文会保存在本地报告中。</p>{materials.length > 0 && !inputValid && <p className="material-review-warning">请等待文件读取完成，并确认每份正文非空、不含空字符且未超过大小限制。</p>}<button id="material-review-save" className="button primary small" type="submit" disabled={busy || !inputValid}>{saving ? '正在整理材料…' : '提交材料并生成候选计划'}</button></fieldset></form>
      <div className="material-review-history"><header><h3>已保存计划 <span>{plans.length}</span></h3><button type="button" className="work-text-link" disabled={busy} onClick={() => fetchSubject(subjectId,plan?.id)}>刷新报告</button></header>{loading && <p role="status">正在读取报告…</p>}{plans.length > 0 ? <label>查看计划<select aria-label="查看材料审查计划" value={plan?.id || ''} disabled={busy} onChange={event => pickPlan(event.target.value)}>{plans.map(item => <option key={item.id} value={item.id}>{time(item.created_at)} · 登记 v{item.subject.row_version}</option>)}</select></label> : !loading && <p>尚无该资产的材料计划。</p>}{plan && <PlanReport key={plan.id} plan={plan} subject={subject} confirmations={confirmations} saving={busy} onConfirm={confirm}/>}</div>
      {legacy.length > 0 && <details className="material-review-history"><summary>早期材料描述记录（{legacy.length}）</summary><p>仅供只读回看，不自动转换为本轮计划。</p>{legacy.map(item => <LegacyReport key={item.id} report={item}/>)}</details>}
    </>}
  </section>;
}
