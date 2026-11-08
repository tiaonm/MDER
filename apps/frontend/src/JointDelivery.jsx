// 联合交付只组合明确选定的质量运行与材料计划快照，不启动目标，也不据并列展示认定同一目标。
import React, {useCallback, useEffect, useRef, useState} from 'react';
import './JointDelivery.css';

const list = value => Array.isArray(value) ? value : [];
const hash = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const deliveryId = value => typeof value === 'string' && /^jd-[0-9a-f]{32}$/.test(value);
const time = value => !value || Number.isNaN(Date.parse(value)) ? '时间未提供' : new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}).format(new Date(value));
const text = value => value == null || value === '' ? '尚未提供' : typeof value === 'string' || typeof value === 'number' ? String(value) : typeof value === 'boolean' ? value ? '是' : '否' : '说明尚需核对';
const newest = values => [...values].sort((a,b)=>String(b.created_at||'').localeCompare(String(a.created_at||'')) || String(b.id).localeCompare(String(a.id)));
const status = value => ({queued:'等待执行',running:'运行中',cancel_requested:'已请求停止',completed:'已完成',failed:'测试未通过',error:'处理出错',cancelled:'已停止',execution_unknown:'执行状态待核实'}[value] || '状态待核对');
const changeKind = value => ({platform:'平台处理',target:'目标修改',environment:'环境调整',documentation:'材料补充'}[value] || '处理类型待核');
const decisionName = value => ({include:'纳入计划',exclude:'暂不纳入',defer:'暂缓确认'}[value] || '未附加取舍记录');
// 按两侧各自的对象／记录／可选关联ID核对选择；某侧为空须双方同为空，不以标题相似代替绑定。
const sameSelection = (a,b) => Boolean(a && b && ['quality','material'].every(side => {
  if(a[side]===null || b[side]===null)return a[side]===b[side];
  const keys=side==='quality'?['subject_id','job_id','comparison_id']:['subject_id','plan_id','confirmation_id'];
  return a[side] && b[side] && keys.every(key=>a[side][key]===b[side][key]);
}));

// 20秒只限浏览器等待；POST断连、超时或响应解析失败标uncertain，不能据此断言保存未发生。
async function request(path,options={}) {
  const controller=new AbortController(), timer=setTimeout(()=>controller.abort(),20000);
  try {
    const response=await fetch(path,{credentials:'same-origin',cache:'no-store',...options,signal:controller.signal,headers:{Accept:'application/json',...options.headers}});
    let value;
    try {value=await response.json();} catch {const error=new Error(`响应无法读取（HTTP ${response.status}），请刷新核对。`);error.uncertain=options.method==='POST';throw error;}
    if(!response.ok)throw new Error(value.error?.message || '操作未完成，请刷新核对来源。');
    return value;
  } catch(error) {
    if(error.name==='AbortError' || error instanceof TypeError) {
      const problem=new Error(options.method==='POST'?'连接中断或超时，提交结果尚未确认；请刷新历史核对，相同内容重试将保留原请求标识。':'暂时无法读取资料，请刷新核对；已读取的记录仍保留。');
      problem.uncertain=options.method==='POST';throw problem;
    }
    throw error;
  } finally {clearTimeout(timer);}
}

// 先核展示结构、摘要形状和精确选择，且必须保留same_target_verified=false；真正原件核验仍由服务端负责。
function validProjection(value,selection=value?.selection) {
  if(value?.schema!=='joint-delivery-projection/v1' || !hash(value.sha256) || !sameSelection(value.selection,selection) || value.relation?.same_target_verified!==false || !['separate_objects','quality_only','material_only'].includes(value.relation.kind) || typeof value.relation.explanation!=='string' || !Array.isArray(value.missing) || !Array.isArray(value.limitations))return false;
  if(!selection?.quality && !selection?.material)return false;
  const quality=value.quality, material=value.material;
  if(selection.quality) {
    if(!quality || quality.subject?.id!==selection.quality.subject_id || quality.run?.id!==selection.quality.job_id || !hash(quality.run.evidence_sha256) || (quality.comparison?.id || null)!==selection.quality.comparison_id || !Array.isArray(quality.gaps) || !Array.isArray(quality.repairs))return false;
  } else if(quality!==null)return false;
  if(selection.material) {
    if(!material || material.subject?.id!==selection.material.subject_id || material.plan?.id!==selection.material.plan_id || !hash(material.plan.integrity_sha256) || (material.confirmation?.id || null)!==selection.material.confirmation_id || !Array.isArray(material.gaps) || !Array.isArray(material.repairs))return false;
  } else if(material!==null)return false;
  return value.relation.kind===(quality && material?'separate_objects':quality?'quality_only':'material_only');
}

const validRecord = value => value?.record_type==='joint_delivery.v1' && deliveryId(value.id) && typeof value.title==='string' && hash(value.sha256) && typeof value.source_current==='boolean' && validProjection(value.projection);
// 可选目录须回到所选对象；未选一侧要求服务端明确返回null，不能挪用上次目录。
function validOptions(value,qualityId,materialId) {
  if(!value || (qualityId ? value.quality?.catalog?.subject?.id!==qualityId || !Array.isArray(value.quality?.catalog?.jobs) || !Array.isArray(value.quality?.comparisons) : value.quality!==null))return false;
  if(materialId ? value.material?.catalog?.subject?.id!==materialId || !Array.isArray(value.material?.plans) || !value.material.plans.every(item=>item.plan?.subject?.id===materialId && hash(item.plan?.integrity_sha256) && Array.isArray(item.confirmations)) : value.material!==null)return false;
  return true;
}

// 空清单显示未提供，不从未列出推断已经完整覆盖。
function TextList({items,empty='当前未列出，不表示已完整覆盖。'}) {
  return list(items).length?<ul className="joint-text-list">{items.map((item,index)=><li key={index}>{text(item)}</li>)}</ul>:<p className="joint-muted">{empty}</p>;
}
// 路径、摘要和引用原文仅作为React文本呈现，不把任意来源path变成宿主文件链接。
function Sources({items,label='查看来源与摘要'}) {
  return <details className="joint-sources"><summary>{label}（{list(items).length}）</summary>{list(items).length?items.map((item,index)=><div key={index}><strong>{item.label || item.material_id || '来源引用'}</strong>{item.path&&<p><code>{item.path}</code></p>}{item.line&&<p>第 {item.line} 行</p>}<p>SHA256 <code>{item.sha256 || '摘要尚未提供'}</code></p>{item.quote&&<blockquote>{item.quote}</blockquote>}</div>):<p>来源仍需补齐，不能据此确认结果。</p>}</details>;
}
// 缺口独立列示并保留来源；本次组合或处理说明不关闭它们。
function Gaps({items,label}) {
  return <section className="joint-gaps" aria-label={label}><h5>{label} · {list(items).length} 项</h5><p>本次交付保留这些条目，处理说明或一次通过不关闭缺口。</p>{list(items).map((item,index)=><details key={item.id || index} data-joint-gap-id={item.id}><summary>{item.title || '待确认事项'}</summary><p>{text(item.explanation)}</p>{item.next_action&&<p>下一动作：{item.next_action}</p>}<Sources items={item.source_refs}/></details>)}</section>;
}
// 处理记录属于操作者声明，与新运行或控制有效性证据分开显示。
function Repairs({items,label}) {
  return <section className="joint-repairs" aria-label={label}><h5>{label} · {list(items).length} 条</h5><p>以下为操作者登记的处理经过，仍需对应原件和新运行支持。</p>{list(items).length?items.map(item=><details key={item.id} data-joint-repair-id={item.id}><summary>{item.issue?.title || '处理记录'} · {changeKind(item.change_kind)}</summary><p>{time(item.created_at)} · {text(item.revision_ref)}</p><p className="joint-preserve">{text(item.description)}</p><p>{text(item.notice)}</p><p>记录 <code>{item.id}</code> · SHA256 <code>{item.sha256}</code></p></details>):<p className="joint-muted">本次来源未附加处理记录。</p>}</section>;
}
// 统计只取选定这一次运行，原计划、可选比较与处理记录分别展示，历史成绩不累加。
function Quality({value}) {
  const run=value.run, planning=value.planning, analysis=planning?.analysis, comparison=value.comparison;
  return <section className="joint-side joint-quality" aria-label="交付中的质量结果"><header><span className="joint-tag">项目质量</span><h4>{value.subject.name}</h4><p>只统计所选这一次运行，历史运行不累加。</p></header>
    <dl className="joint-facts"><dt>项目登记版本</dt><dd>{text(value.subject.revision)} · v{value.subject.row_version}</dd><dt>选定运行</dt><dd><code>{run.id}</code></dd><dt>测试执行版本</dt><dd>{text(run.producer_version)}</dd><dt>执行状态</dt><dd>{status(run.status)} · {time(run.created_at)}</dd><dt>源码摘要</dt><dd><code>{text(run.source_sha256)}</code></dd><dt>原计划与环境</dt><dd>计划 v{run.plan_revision} · 环境 v{run.environment_revision}</dd><dt>报告与原件</dt><dd>{run.report_available===true?'报告可核':'报告尚不能确认可用'}；{run.evidence_ready===true?'运行事实可核':'运行事实仍待核对'}</dd></dl>
    {run.summary?<dl className="joint-counts" aria-label="选定运行的JUnit统计">{[['passed','通过'],['failed','失败'],['errors','错误'],['skipped','跳过'],['total','本次总数']].map(([key,label])=><div key={key}><dt>{label}</dt><dd>{Number.isInteger(run.summary[key])?run.summary[key]:'未提供'}</dd></div>)}</dl>:<p className="joint-warning">当前没有可核的单次统计，不能使用其他运行补齐。</p>}
    <Sources items={run.source_refs} label="查看选定运行的原件引用"/>
    <details className="joint-plan" aria-label="交付中的原画像与计划"><summary>原画像与适用计划 · {planning?`v${planning.revision}`:'尚未附加'}</summary>{planning?<><p>保存时间 {time(planning.created_at)} · 绑定源码 <code>{text(planning.source_sha256)}</code></p>{list(analysis?.profile?.facts).map((item,index)=><article key={item.id || index}><h5>{item.label || '画像观察'}</h5><p>{text(item.value)}</p><Sources items={item.sources}/></article>)}{list(analysis?.plan?.scenarios).map((item,index)=><article key={item.id || index}><h5>{item.title || '原计划场景'}</h5><dl className="joint-facts"><dt>测什么</dt><dd>{text(item.what)}</dd><dt>为什么测</dt><dd>{text(item.selection_reason)}</dd><dt>预期依据</dt><dd>{text(item.expected)}</dd></dl><Sources items={item.input_sources} label="查看选择依据"/><Sources items={item.expected_sources} label="查看预期来源"/><TextList items={[...list(item.conditions),...list(item.unknowns)]}/></article>)}<p>以上为保存时的计划内容；实际执行结果以所选运行及其原件为准。</p></>:<p>原计划尚未附加，不能据此推断计划完整。</p>}</details>
    <section className="joint-comparison" aria-label="交付中的复测比较"><h5>复测比较</h5>{comparison?<><h6>{comparison.analysis?.title || '已保存比较'}</h6><p>{text(comparison.analysis?.explanation)}</p><p>基线 <code>{comparison.baseline.id}</code> → 后续 <code>{comparison.candidate.id}</code></p><p>共同条目 {list(comparison.analysis?.cases?.shared).length} 项 · 新增 {list(comparison.analysis?.cases?.added).length} 项 · 缺少 {list(comparison.analysis?.cases?.removed).length} 项</p><p>比较记录 <code>{comparison.id}</code> · SHA256 <code>{comparison.sha256}</code></p><TextList items={comparison.analysis?.limitations}/></>:<p>本次未附加复测比较，不从其他运行自动补齐。</p>}</section>
    <Repairs items={value.repairs} label="质量处理记录"/><Gaps items={value.gaps} label="质量覆盖缺口"/>
  </section>;
}
// 材料候选、预期引用和计划取舍保持声明层级，不因纳入交付就升级为控制已验证。
function Material({value}) {
  const plan=value.plan, analysis=plan.analysis || {}, confirmation=value.confirmation;
  return <section className="joint-side joint-material" aria-label="交付中的材料审查"><header><span className="joint-tag">独立材料审查</span><h4>{value.subject.name}</h4><p>候选及计划取舍仍需原件与实际状态支持，不能视为控制有效。</p></header>
    <dl className="joint-facts"><dt>资产登记版本</dt><dd>{text(plan.subject?.revision)} · v{plan.subject?.row_version}</dd><dt>材料计划</dt><dd><code>{plan.id}</code> · {time(plan.created_at)}</dd><dt>解析规则版本</dt><dd>{text(analysis.rule_version)}</dd><dt>取舍记录</dt><dd>{confirmation?<><code>{confirmation.id}</code> · {time(confirmation.created_at)}</>:'本次未附加取舍记录'}</dd></dl>
    <section aria-label="交付中的材料来源"><h5>材料来源与版本</h5>{list(analysis.material_facts).map((item,index)=><details key={item.id || index}><summary>{item.name || item.id || '材料'} · {text(item.version)}</summary><p>来源：{text(item.source)}</p><p>SHA256 <code>{text(item.sha256)}</code></p></details>)}</section>
    <section aria-label="交付中的材料候选"><h5>候选范围、依据与取舍 · {list(analysis.candidates).length} 项</h5>{list(analysis.candidates).map(item=>{const decision=list(confirmation?.decisions).find(row=>row.candidate_id===item.id);return <article key={item.id} data-joint-candidate-id={item.id}><h6>{item.title || '待确认候选'}</h6><p>{text(item.reason)}</p><dl className="joint-facts"><dt>适用范围</dt><dd>{text(item.scope)}</dd><dt>预期依据</dt><dd>{text(item.expected)}</dd><dt>本次附加取舍</dt><dd>{decisionName(decision?.choice)}{decision?.note&&` · ${decision.note}`}</dd></dl><Sources items={item.source_refs} label="查看方向材料引用"/><Sources items={item.scope_refs} label="查看范围引用"/><Sources items={item.requirement_refs} label="查看预期要求引用"/><details><summary>所需材料与待确认条件</summary><TextList items={item.required_evidence}/><TextList items={[...list(item.conditions),...list(item.questions),...list(item.gaps)]}/></details></article>;})}</section>
    {confirmation&&<p className="joint-warning">{confirmation.notice || '取舍记录仅说明计划安排，不证明控制已经验证。'}</p>}
    <details className="joint-sources"><summary>查看材料计划与规则摘要</summary><p>计划 SHA256 <code>{plan.integrity_sha256}</code></p><p>规则 SHA256 <code>{text(analysis.rule_sha256)}</code></p>{confirmation&&<p>取舍记录 SHA256 <code>{confirmation.integrity_sha256}</code></p>}</details>
    <Repairs items={value.repairs} label="材料处理记录"/><Gaps items={value.gaps} label="材料待确认项与覆盖缺口"/>
  </section>;
}
// 单侧或双侧按各自范围排版；未包含部分与方法限制正面展示，不合成质量／安全总分。
function Projection({value}) {
  return <div className="joint-projection"><p className="joint-relation" role="note">{value.relation.explanation}</p><div className={`joint-sides${value.quality && value.material?' has-both':''}`}>{value.quality&&<Quality value={value.quality}/>} {value.material&&<Material value={value.material}/>}</div><section className="joint-missing" aria-label="本次交付未包含的部分"><h4>本次交付未包含的部分</h4>{value.missing.length?<ul>{value.missing.map((item,index)=><li key={item.id || index}>{text(item.explanation)}</li>)}</ul>:<p>所选两侧资料已分别列示；范围仍受各自缺口和方法限制。</p>}</section><details className="joint-limitations"><summary>交付适用范围与限制</summary><TextList items={value.limitations}/></details><p className="joint-muted">本次预览与交付不启动目标执行，不合成总分，也不关闭原问题与缺口。</p></div>;
}
// 下载链接必须精确匹配本交付本地API；保存时快照与当前来源状态分列，回读失败仍保留旧内容。
function SavedDelivery({value,fresh}) {
  const report=value.report_url===`/api/joint-deliveries/${value.id}/report` || value.report_url===`/api/joint-deliveries/${value.id}/report.html`;
  const bundle=value.package_url===`/api/joint-deliveries/${value.id}/package` || value.package_url===`/api/joint-deliveries/${value.id}/package.zip`;
  return <section className="joint-saved" aria-label="已保存的联合交付" data-joint-delivery-id={value.id}><header><div><h3>{value.title}</h3><p>{time(value.created_at)} · 交付生成版本 {value.producer_version || '尚未提供'}</p></div><div className="joint-actions">{report&&<a className="button secondary small" href={value.report_url} download>下载交付报告</a>}{bundle&&<a className="button secondary small" href={value.package_url} download>下载交付包</a>}</div></header>{!fresh&&<p className="joint-warning">当前读取未确认，以下保留此前保存的交付内容；请刷新核对。</p>}{fresh && value.source_current===true&&<p className="joint-muted">当前来源状态：本次回读可核；下方仍展示保存时的交付内容。</p>}{value.source_current===false&&<p className="joint-warning" role="note">当前来源无法重新核实。以下为保存时的交付快照，原报告与交付包保留；不能当作当前已核实结论。</p>}<Projection value={value.projection}/><details className="joint-sources"><summary>交付记录与摘要</summary><p>记录 <code>{value.id}</code></p><p>记录 SHA256 <code>{value.sha256}</code></p><p>预览 SHA256 <code>{value.projection.sha256}</code></p></details></section>;
}

// 目录、历史和详情各自持读取序号；写入另有锁和稳定幂等键，组件卸载只丢弃晚到响应。
export default function JointDelivery({subjects=[]}) {
  const projects=list(subjects).filter(item=>item.kind==='project'), assets=list(subjects).filter(item=>item.kind==='asset_group');
  const [qualityId,setQualityId]=useState(''),[materialId,setMaterialId]=useState('');
  const [jobId,setJobId]=useState(''),[comparisonId,setComparisonId]=useState(''),[planId,setPlanId]=useState(''),[confirmationId,setConfirmationId]=useState('');
  const [options,setOptions]=useState(null),[optionsLoading,setOptionsLoading]=useState(false),[optionsFresh,setOptionsFresh]=useState(false),[optionsError,setOptionsError]=useState('');
  const [preview,setPreview]=useState(null),[previewFresh,setPreviewFresh]=useState(false),[reviewed,setReviewed]=useState(false),[title,setTitle]=useState('');
  const [pending,setPending]=useState(''),[error,setError]=useState(''),[notice,setNotice]=useState('');
  const [history,setHistory]=useState([]),[historyLoading,setHistoryLoading]=useState(false),[historyError,setHistoryError]=useState('');
  const [savedId,setSavedId]=useState(''),[saved,setSaved]=useState(null),[savedLoading,setSavedLoading]=useState(false),[savedFresh,setSavedFresh]=useState(false),[savedError,setSavedError]=useState('');
  const alive=useRef(false),optionsSeq=useRef(0),historySeq=useRef(0),savedSeq=useRef(0),writing=useRef(false),keys=useRef(new Map()),uncertainSave=useRef(null);
  // 改变来源撤销预览时效和人工勾选，不删除上一份预览或历史交付。
  const invalidate=()=>{setPreviewFresh(false);setReviewed(false);setNotice('');setError('');};
  // 所选ID、记录形状与读取序号共同核对，失败时不把旧快照当当前已核实。
  const readSaved=useCallback(async id=>{
    const sequence=++savedSeq.current;setSavedLoading(true);setSavedFresh(false);setSavedError('');
    try {const value=await request(`/api/joint-deliveries/${encodeURIComponent(id)}`);if(!alive.current || sequence!==savedSeq.current)return;if(!validRecord(value) || value.id!==id)throw new Error('交付内容与所选记录尚未核对一致，请刷新历史。');setSaved(value);setSavedFresh(true);}
    catch(problem){if(alive.current && sequence===savedSeq.current)setSavedError(problem.message);}
    finally{if(alive.current && sequence===savedSeq.current)setSavedLoading(false);}
  },[]);
  // 保存结果未知时，只在本次旧ID集合之外寻找标题／预览摘要／选择全相同的记录，不重复提交来求确认。
  const loadHistory=useCallback(async preferred=>{
    const sequence=++historySeq.current;setHistoryLoading(true);setHistoryError('');
    try {
      const value=await request('/api/joint-deliveries');if(!alive.current || sequence!==historySeq.current)return false;
      if(!Array.isArray(value.items) || !value.items.every(validRecord))throw new Error('交付历史的内容或来源标识尚未确认，请保留现有记录并刷新。');
      setHistory(newest(value.items));
      let chosen=preferred;
      if(uncertainSave.current) {
        const uncertain=uncertainSave.current,body=JSON.parse(uncertain.body);
        const match=value.items.find(item=>!uncertain.knownIds.includes(item.id) && item.title===body.title && item.projection.sha256===body.expected_preview_sha256 && sameSelection(item.projection.selection,body.selection));
        if(match){chosen=match.id;uncertainSave.current=null;setNotice('已从历史核对到前次保存的交付记录；本次未重复保存。');setPreviewFresh(false);setReviewed(false);}
      }
      if(chosen && value.items.some(item=>item.id===chosen)){setSavedId(chosen);await readSaved(chosen);}
      return true;
    } catch(problem){if(alive.current && sequence===historySeq.current)setHistoryError(problem.message);return false;}
    finally{if(alive.current && sequence===historySeq.current)setHistoryLoading(false);}
  },[readSaved]);
  // 刷新目录先撤销fresh并使预览失效，返回后仅保留仍在当前对象目录中的精确记录ID。
  const loadOptions=useCallback(async()=>{
    const sequence=++optionsSeq.current;setOptionsLoading(true);setOptionsFresh(false);setOptionsError('');setPreviewFresh(false);setReviewed(false);
    if(!qualityId && !materialId){setOptions({quality:null,material:null});setOptionsFresh(true);setOptionsLoading(false);return;}
    const query=new URLSearchParams();if(qualityId)query.set('quality_subject_id',qualityId);if(materialId)query.set('material_subject_id',materialId);
    try {
      const value=await request(`/api/joint-deliveries/options?${query}`);if(!alive.current || sequence!==optionsSeq.current)return;
      if(!validOptions(value,qualityId,materialId))throw new Error('交付来源与所选对象尚未核对一致，请刷新来源。');
      setOptions(value);setJobId(previous=>list(value.quality?.catalog.jobs).some(item=>item.id===previous)?previous:'');
      setComparisonId(previous=>list(value.quality?.comparisons).some(item=>item.id===previous)?previous:'');
      setPlanId(previous=>list(value.material?.plans).some(item=>item.plan.id===previous)?previous:'');
      setConfirmationId(previous=>list(value.material?.plans).some(item=>list(item.confirmations).some(row=>row.id===previous))?previous:'');setOptionsFresh(true);
    } catch(problem){if(alive.current && sequence===optionsSeq.current)setOptionsError(problem.message);}
    finally{if(alive.current && sequence===optionsSeq.current)setOptionsLoading(false);}
  },[qualityId,materialId]);
  useEffect(()=>{alive.current=true;loadHistory();return()=>{alive.current=false;++optionsSeq.current;++historySeq.current;++savedSeq.current;};},[loadHistory]);
  useEffect(()=>{loadOptions();},[loadOptions]);
  useEffect(()=>{if(qualityId && !projects.some(item=>item.id===qualityId)){setQualityId('');setJobId('');setComparisonId('');}if(materialId && !assets.some(item=>item.id===materialId)){setMaterialId('');setPlanId('');setConfirmationId('');}},[subjects,qualityId,materialId]);
  const qualityOptions=options?.quality?.catalog.subject.id===qualityId?options.quality:null,materialOptions=options?.material?.catalog.subject.id===materialId?options.material:null;
  const jobs=newest(list(qualityOptions?.catalog.jobs)),job=jobs.find(item=>item.id===jobId);
  // 可附加比较的candidate必须是所选质量运行，不能把另一新运行的比较借来展示。
  const comparisons=newest(list(qualityOptions?.comparisons).filter(item=>item.candidate?.id===jobId));
  const plans=list(materialOptions?.plans),plan=plans.find(item=>item.plan.id===planId),confirmations=newest(list(plan?.confirmations));
  const selection={quality:qualityId?{subject_id:qualityId,job_id:jobId,comparison_id:comparisonId || null}:null,material:materialId?{subject_id:materialId,plan_id:planId,confirmation_id:confirmationId || null}:null};
  const busy=optionsLoading || Boolean(pending),hasSide=Boolean(qualityId || materialId);
  const selected=hasSide && (!qualityId || job && (!comparisonId || comparisons.some(item=>item.id===comparisonId))) && (!materialId || plan && (!confirmationId || confirmations.some(item=>item.id===confirmationId)));
  // 质量运行及附加比较必须具有本次可核事实；材料侧仍按候选和缺口展示，不冒充执行结果。
  const sourceReady=(!qualityId || job?.evidence_ready===true) && (!comparisonId || comparisons.find(item=>item.id===comparisonId)?.evidence_current===true);
  const canPreview=optionsFresh && selected && sourceReady && !busy;
  const currentPreview=previewFresh && preview && sameSelection(preview.selection,selection);
  const saveBody=preview?JSON.stringify({title:title.trim(),selection,expected_preview_sha256:preview.sha256}):null;
  // 前次保存未知且正文变化时禁止另存；需先核对历史，或恢复原正文并复用原幂等键。
  const changedUncertain=Boolean(uncertainSave.current && uncertainSave.current.body!==saveBody);
  const canSave=currentPreview && reviewed && title.trim() && title.trim().length<=160 && !busy && !changedUncertain;
  // 预览与保存使用不同路径／正文键；保存还绑定预览摘要，合法回包后才清键。
  async function submit(action) {
    if(writing.current || (action==='preview'?!canPreview:!canSave))return;
    const body=action==='preview'?JSON.stringify(selection):saveBody,path=action==='preview'?'/api/joint-deliveries/preview':'/api/joint-deliveries';
    const key=`${path}:${body}`;if(!keys.current.has(key))keys.current.set(key,crypto.randomUUID());
    writing.current=true;setPending(action);setError('');setNotice('');
    let posted=false;
    try {
      const session=await request('/api/session');if(!alive.current)return;if(typeof session.csrf_token!=='string')throw new Error('会话尚未确认，请刷新后重试。');
      posted=true;const value=await request(path,{method:'POST',headers:{'Content-Type':'application/json','X-Console-CSRF':session.csrf_token,'Idempotency-Key':keys.current.get(key)},body});
      if(!alive.current)return;
      if(action==='preview') {
        if(!validProjection(value,selection))throw new Error('预览没有完整绑定当前所选来源，请刷新来源后重新预览。');
        setPreview(value);setPreviewFresh(true);setReviewed(false);setNotice('预览已形成。请核对来源、范围与缺口，再保存本次交付。');
      } else {
        if(!validRecord(value) || value.title!==title.trim() || value.projection.sha256!==preview.sha256 || !sameSelection(value.projection.selection,selection)){const problem=new Error('保存响应尚未与当前预览核对一致，请先刷新交付历史。');problem.uncertain=true;throw problem;}
        uncertainSave.current=null;setSaved(value);setSavedId(value.id);setSavedFresh(true);setPreviewFresh(false);setReviewed(false);setNotice('联合交付已保存；旧结果与缺口均保留，本次没有启动目标执行。');
        // 收到保存回执与历史刷新成功是两件事，刷新失败仍保留已经确认保存的事实。
        const loaded=await loadHistory(value.id);if(alive.current && !loaded)setNotice('联合交付保存响应已确认；历史列表尚需刷新核对。');
      }
      keys.current.delete(key);
    } catch(problem) {
      if(alive.current){setError(problem.message || '操作未确认，请刷新核对。');if(action==='preview'){setPreviewFresh(false);setReviewed(false);}if(action==='save' && posted && problem.uncertain && !uncertainSave.current)uncertainSave.current={body,knownIds:history.map(item=>item.id)};}
    } finally {writing.current=false;if(alive.current)setPending('');}
  }
  return <section className="joint-delivery" aria-label="联合交付" aria-busy={busy}><header><div><h2>联合交付</h2><p>选定质量结果、材料审查或两侧资料，分别保留结论、来源版本和覆盖缺口。</p></div><button type="button" className="work-text-link" disabled={busy || !hasSide} onClick={loadOptions}>刷新交付来源</button></header>
    <p className="joint-relation">两侧可独立选择；并列展示不表示已经确认属于同一目标，也不合成总分。</p>
    <div className="joint-selection-grid"><fieldset disabled={busy}><legend>质量结果来源</legend><label>质量项目<select aria-label="联合交付质量项目" value={qualityId} onChange={event=>{invalidate();setQualityId(event.target.value);setJobId('');setComparisonId('');}}><option value="">本次不附加质量结果</option>{projects.map(item=><option key={item.id} value={item.id}>{item.name || item.display_name || item.id}</option>)}</select></label>{qualityId&&<><label>质量运行<select aria-label="联合交付质量运行" value={jobId} disabled={busy || !optionsFresh} onChange={event=>{invalidate();setJobId(event.target.value);setComparisonId('');}}><option value="">请选择一次已有运行</option>{jobs.map(item=><option key={item.id} value={item.id}>{time(item.created_at)} · {status(item.status)} · {item.producer_version || '版本待核'} · {item.id}</option>)}</select></label><label>关联复测比较<select aria-label="联合交付复测比较" value={comparisonId} disabled={busy || !optionsFresh || !job} onChange={event=>{invalidate();setComparisonId(event.target.value);}}><option value="">本次不附加复测比较</option>{comparisons.map(item=><option key={item.id} value={item.id}>{time(item.created_at)} · {item.analysis?.title || item.id}</option>)}</select></label>{job && job.evidence_ready!==true&&<p className="joint-warning">所选运行的原件尚未核清，不能生成本次交付预览。</p>}{comparisonId && comparisons.find(item=>item.id===comparisonId)?.evidence_current!==true&&<p className="joint-warning">所选比较的当前来源尚未核清，请重新选择或补齐原件。</p>}{optionsFresh && !jobs.length&&<p className="joint-warning">该项目尚无本入口可选运行，不能生成质量结果。</p>}<p className="joint-muted">明确选择已有运行；保存交付不会创建新测试。</p></>}</fieldset>
      <fieldset disabled={busy}><legend>独立材料来源</legend><label>材料资产<select aria-label="联合交付材料资产" value={materialId} onChange={event=>{invalidate();setMaterialId(event.target.value);setPlanId('');setConfirmationId('');}}><option value="">本次不附加材料审查</option>{assets.map(item=><option key={item.id} value={item.id}>{item.name || item.display_name || item.id}</option>)}</select></label>{materialId&&<><label>材料计划<select aria-label="联合交付材料计划" value={planId} disabled={busy || !optionsFresh} onChange={event=>{invalidate();setPlanId(event.target.value);setConfirmationId('');}}><option value="">请选择一份已有材料计划</option>{plans.map(item=><option key={item.plan.id} value={item.plan.id}>{time(item.plan.created_at)} · 登记 v{item.plan.subject?.row_version} · {item.plan.id}</option>)}</select></label><label>计划取舍记录<select aria-label="联合交付取舍记录" value={confirmationId} disabled={busy || !optionsFresh || !plan} onChange={event=>{invalidate();setConfirmationId(event.target.value);}}><option value="">本次不附加取舍记录</option>{confirmations.map(item=><option key={item.id} value={item.id}>{time(item.created_at)} · {item.id}</option>)}</select></label>{optionsFresh && !plans.length&&<p className="joint-warning">该资产尚无可选材料计划，请先在材料审查入口形成候选与缺口。</p>}<p className="joint-muted">取舍记录仅说明计划安排，不证明控制有效。</p></>}</fieldset></div>
    {optionsLoading&&<p role="status">正在核对可选来源…</p>}{optionsError&&<p className="work-message work-message--error" role="alert">{optionsError}</p>}{error&&<p className="work-message work-message--error" role="alert">{error}</p>}{notice&&<p className="work-message" role="status">{notice}</p>}
    <div className="joint-actions"><button type="button" className="button secondary small" disabled={!canPreview} onClick={()=>submit('preview')}>{pending==='preview'?'正在形成预览…':'生成交付预览'}</button>{!hasSide&&<p className="joint-muted">至少选择一侧来源，再明确选择相应记录。</p>}</div>
    {preview&&<section className="joint-preview" aria-label="联合交付预览"><h3>联合交付预览</h3>{!currentPreview&&<p className="joint-warning">以下保留上次预览。来源选择或状态已变化，请重新生成并核对后保存。</p>}<Projection value={preview}/><form onSubmit={event=>{event.preventDefault();submit('save');}}><label>交付标题<input aria-label="联合交付标题" value={title} onChange={event=>setTitle(event.target.value)} disabled={busy} maxLength={160} required placeholder="为这次交付填写便于识别的名称"/></label><label className="joint-review-check"><input type="checkbox" checked={reviewed} disabled={busy || !currentPreview} onChange={event=>setReviewed(event.target.checked)}/>我已核对本次所选来源、适用范围与保留缺口</label>{changedUncertain&&<p className="joint-warning">前次保存结果尚未确认，当前内容已变化；请先刷新历史核对，或恢复原内容后使用同一请求重试。</p>}<button type="submit" className="button primary small" disabled={!canSave}>{pending==='save'?'正在保存…':'保存联合交付'}</button></form></section>}
    <section className="joint-history" aria-label="联合交付历史"><header><div><h3>联合交付历史</h3><p>保存时快照与当前来源状态分别展示，旧交付文件继续保留。</p></div><button type="button" className="work-text-link" disabled={historyLoading || Boolean(pending)} onClick={()=>loadHistory(savedId || null)}>刷新联合交付历史</button></header>{historyError&&<p className="work-message work-message--error" role="alert">{historyError}</p>}{history.length?<label>查看已保存交付<select aria-label="查看已保存联合交付" value={savedId} disabled={historyLoading || Boolean(pending)} onChange={event=>{const id=event.target.value;setSavedId(id);setSavedFresh(false);setSavedError('');if(id)readSaved(id);else{++savedSeq.current;setSavedLoading(false);}}}><option value="">请选择一份已保存交付</option>{history.map(item=><option key={item.id} value={item.id}>{time(item.created_at)} · {item.title}</option>)}</select></label>:<p className="joint-muted">{historyLoading?'正在读取交付历史…':'尚无已保存交付。'}</p>}{savedLoading&&<p role="status">正在回读所选交付…</p>}{savedError&&<p className="work-message work-message--error" role="alert">{savedError}</p>}{saved && saved.id===savedId&&<SavedDelivery value={saved} fresh={savedFresh}/>}</section>
  </section>;
}
