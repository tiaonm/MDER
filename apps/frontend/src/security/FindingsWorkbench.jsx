// 统一候选、原观察与证据导航的只读投影；候选组数、观察数和确认漏洞数不能混用。
import React, {useEffect, useRef, useState} from 'react';
import {request} from './api.js';
import './findings.css';
import FindingAssessment from './FindingAssessment.jsx';
import RepairWorkbench from './RepairWorkbench.jsx';
import {possibleNativeRisk} from './native-selection-state.mjs';

const engineName = id => ({'osv-scanner':'OSV · 依赖公告','semgrep-ce':'Semgrep · 源码候选','native-sast':'原生 · 规则与函数模型候选'}[id] || id);
const severityName = id => ({high:'高（规则提示）',medium:'中（规则提示）',low:'低（规则提示）',not_rated:'未换算等级'}[id] || id);
const statusName = id => ({completed:'已结束',failed:'失败',cancelled:'已取消',timed_out:'超时',queued:'排队',running:'运行中',execution_unknown:'状态待核',unavailable:'材料未核实'}[id] || id || '未记录');
const BASE = '/api/security/v1';
const initialFilters = {engine:'',run:'',severity:'',q:'',page:0};

function Artifact({value, children}) {
  if (!value) return null;
  return <span className="finding-artifact"><a href={value.download_url} download>{children || value.artifact}</a>
    {value.pointer && <code>JSON Pointer：{value.pointer}</code>}<small>SHA256 {value.sha256} · {value.bytes} bytes</small></span>;
}

// 原件未列缺口只说明没有额外说明，不据空数组推断全部覆盖。
function Gaps({items = []}) {
  return items.length ? <ul>{items.map((text,index)=><li key={index}>{typeof text === 'string' ? text : JSON.stringify(text)}</li>)}</ul> : <p>原件未另列此类缺口；不据此推断完整覆盖。</p>;
}

// 可能风险与已绑定接口的候选明确分开；原观察文字、规则身份及旧结果均不改写。
function PossibleRisk({row}) {
  return possibleNativeRisk(row) ? <strong className="sec-error" role="note">可能风险 · 接收者身份未证明</strong> : null;
}

// 每次occurrence独立选择，保留原引擎／规则／源码身份；复核和修复是额外记录而非改原文。
function Evidence({value, issueId, snapshotId}) {
  const [chosen,setChosen] = useState(value.occurrences[0]?.id || '');
  const row = value.occurrences.find(item=>item.id===chosen);
  if (!row) return <p>没有可读取的原观察，请刷新列表。</p>;
  const source = row.source_evidence, basis = row.basis;
  return <div className="finding-evidence">
    <label>选择原观察（每次运行独立保留）<select aria-label="选择原观察" value={chosen} onChange={e=>setChosen(e.target.value)}>
      {value.occurrences.map(item=><option key={item.id} value={item.id}>{item.created_at} · {item.task_id} · {item.platform_version || '平台版本未记录'}</option>)}
    </select></label>
    <p className="sec-notice">原观察保持候选分类，不是已确认漏洞。下方解释与复核意见另行保存，不改原文，也不跨运行继承。</p>
    <h4>原观察说明</h4><PossibleRisk row={row}/><p>{row.summary || '原公告没有摘要；以下以原编号、组件和材料定位为准。'}</p>
    <dl><dt>原编号/规则</dt><dd>{row.code}</dd><dt>来源类型</dt><dd>{engineName(row.engine)} · {row.classification}</dd>
      <dt>组件</dt><dd>{row.component ? `${row.component.ecosystem} / ${row.component.name} @ ${row.component.version}` : '源码规则候选；不推断组件安装情况'}</dd>
      <dt>提示等级</dt><dd>{severityName(row.severity)}<small>{row.severity_basis}</small></dd>
      <dt>原等级字段</dt><dd><code>{JSON.stringify(row.severity_original)}</code></dd>
      <dt>引擎/适配器</dt><dd>{basis.engine_version || '原件未记录'} / {basis.adapter_version || '原件未记录，不套用当前适配器版'}</dd>
      <dt>工具身份</dt><dd><code>{basis.tool_sha256 || basis.image_id || '原件未记录'}</code></dd>
      <dt>规则/知识</dt><dd>{row.knowledge_version}<small>{basis.rule_pack_sha256 || '公告库未冻结；以本次原JSON及查询区间为依据'}</small></dd>
      <dt>执行环境</dt><dd>{row.execution_profile || '非容器方法或旧原件未记录'} · 平台 {row.platform_version || '未记录'}</dd>
      <dt>执行/查询区间</dt><dd>{row.interval?.join(' → ') || '原件未记录'}</dd>
      <dt>分析状态</dt><dd>{row.analysis_state}</dd><dt>计划摘要</dt><dd><code>{row.plan_sha256}</code></dd>
    </dl>
    <details><summary>完整判定版本身份与原观察字段</summary><pre>{JSON.stringify({basis,original:row.original_details},null,2)}</pre></details>
    {row.dataflow_evidence&&<p>实际数据流证据：{row.dataflow_evidence.state==='engine_provided'?<><a href={row.dataflow_evidence.raw_ref.artifact==='dataflow.txt'?`/api/security/v1/tasks/${row.task_id}/artifacts/dataflow.txt`:row.raw_ref.download_url} download>原引擎路径原件</a> · <code>{row.dataflow_evidence.raw_ref.locator || row.dataflow_evidence.raw_ref.pointer}</code></>:'引擎未提供；保留缺口，不补造路径。'}</p>}
    {row.native_evidence&&<section aria-label="原生静态证据路径"><h4>原生静态证据路径</h4>
      <p>{row.reason}</p><p>修复方向：{row.repair}</p><p>函数模型摘要 <code>{basis.model_pack_sha256}</code>；{row.source_model?.id||'结构规则'} → {row.sink_model?.id} <PossibleRisk row={row}/></p>
      <p>以下来自实际抽象证据边，不是运行轨迹；{row.native_evidence.state}。摘要未展开或证据不完整时明确保留缺口。</p>
      {row.input_location&&<p>输入：<code>{row.input_location.path}</code> {row.input_location.start.line}:{row.input_location.start.col} · {row.input_location.sha256}</p>}
      {row.native_evidence.paths.map((path,i)=><ol key={i}>{path.map(step=><li key={step.id}><code>{step.location.path}:{step.location.start.line}:{step.location.start.col}</code> · {step.operation}<small>SHA256 {step.location.sha256}</small></li>)}</ol>)}
      <p>目标调用：<code>{row.sink_location.path}:{row.sink_location.start.line}:{row.sink_location.start.col}</code> · {row.sink_model?.target} <PossibleRisk row={row}/></p>
      <h5>适用条件</h5><Gaps items={row.conditions}/><h5>本条路径缺口</h5><Gaps items={row.native_evidence.gaps}/>
    </section>}
    <h4>源码与依赖文件定位</h4>
    <p><code>{source.path}</code>{row.start ? ` · ${row.start.line}:${row.start.col}—${row.end.line}:${row.end.col}` : ' · 文件级（无原始精确行号）'}</p>
    <p>{source.note}</p><small>SHA256 {source.sha256} · {source.bytes} bytes</small>
    {!source.available && <p className="sec-error">当前来源无法核实（{source.code}）；以下工具原件仍保留，不补造源码片段。</p>}
    {source.context && <div><small>按已核来源重新读取，显示行 {source.context.start_line}—{source.context.end_line}{source.context.truncated ? '；片段受长度限制，完整文件可另存' : ''}</small>
      <pre className="finding-source"><code>{source.context.text}</code></pre></div>}
    {source.available && <p><a href={`${BASE}/projects/${snapshotId}/findings/${issueId}/occurrences/${row.id}/source`} download>下载已核对的来源文件</a>（仅已导入原文件，不读取本机任意路径）</p>}
    <h4>原件导航</h4><p>先看归一结果中的原观察，再按 JSON Pointer 找到原工具记录；下载不表示运行了引擎。</p>
    <div className="finding-ref-grid"><Artifact value={row.request_ref}>原请求与来源绑定</Artifact><Artifact value={row.result_ref}>该次归一结果</Artifact><Artifact value={row.raw_ref}>原工具JSON</Artifact></div>
    <h4>该次观察的覆盖缺口</h4><Gaps items={row.gaps}/>
    <FindingAssessment key={row.id} snapshotId={snapshotId} issueId={issueId} occurrenceId={row.id}/>
    <RepairWorkbench key={'repair-'+row.id} snapshotId={snapshotId} issueId={issueId} occurrence={row}/>
    {Boolean(value.run_material_gaps.length) && <p className="sec-notice">当前快照另有 {value.run_material_gaps.length} 次任务不属于可用正常结果；见下方运行材料状态，未把它们当成零候选。</p>}
  </div>;
}

// 全历史运行不随候选筛选隐藏；无可用结果的观察数保持未知，不补为0。
function RunMaterials({runs}) {
  return <details className="finding-runs"><summary>全部运行、版本与覆盖缺口（{runs.length} 次；不随列表筛选隐藏）</summary>
    {!runs.length && <p>此快照尚无已提交任务；未借用其他快照的结果。</p>}
    {runs.map(run=><article className="sec-task" key={run.id}>
      <h4>{engineName(run.engine)} · {statusName(run.observed_status)}</h4><code>{run.id}</code>
      <p>平台 {run.platform_version || '原件未记录'} · 引擎 {run.engine_version || '原件未记录'} · 适配器 {run.adapter_version || '原件未记录'} · {run.created_at}</p>
      <p>材料状态：{run.projection_state}；{run.usable ? `${run.observation_count} 条原观察（不是独立漏洞数）` : '观察数未判定，不能记0'}。{run.note}</p>
      <p>分析：{run.analysis_state || '未形成分析'}；收尾：{run.cleanup_state || '未核实'}；{run.coverage || '没有可用正常结果范围'}</p>
      {run.execution_profile && <p>容器环境：{run.execution_profile}</p>}
      <details><summary>引擎、规则、公告与查询版本身份</summary><pre>{JSON.stringify({engine:run.engine,version:run.engine_version,adapter:run.adapter_version,tool_sha256:run.tool_sha256,image_id:run.image_id,manifest_digest:run.manifest_digest,config_digest:run.config_digest,rule_pack:run.rule_pack,rule_pack_sha256:run.rule_pack_sha256,knowledge_version:run.knowledge_version,interval:run.interval},null,2)}</pre><p>原件未记录的字段保持未知；不套用当前安装版。新环境不会回写旧运行。</p></details>
      {run.denominators && <p>该次实际分母（各次不可相加当覆盖率）：<code>{JSON.stringify(run.denominators)}</code></p>}
      {run.material_error && <p className="sec-error">材料未闭合：{run.material_error}，不删除历史任务，不用其他运行补齐。</p>}
      {run.error && <p>原任务错误：{run.error}</p>}
      <h4>覆盖缺口</h4><Gaps items={run.gaps}/>
      {Boolean(run.tool_errors?.length) && <details><summary>工具报告的解析事项（{run.tool_errors.length}）</summary><pre>{JSON.stringify(run.tool_errors,null,2)}</pre></details>}
      {Boolean(run.unscanned_files?.length) && <details><summary>未进入实际scanned集合的文件</summary><pre>{run.unscanned_files.join('\n')}</pre></details>}
      <details><summary>该次原件目录（下载时另核字节摘要）</summary><div className="finding-ref-grid">{run.artifacts?.map(ref=><Artifact key={ref.artifact} value={ref}/>)}</div></details>
    </article>)}
  </details>;
}

export default function FindingsWorkbench({snapshotId}) {
  const [data,setData]=useState(null), [draft,setDraft]=useState(initialFilters);
  const [busy,setBusy]=useState(false), [error,setError]=useState('');
  const [detail,setDetail]=useState(null), [detailBusy,setDetailBusy]=useState(false), [detailError,setDetailError]=useState('');
  const listToken=useRef(0), detailToken=useRef(0), detailHeading=useRef(null);
  // 新列表请求先使旧详情失效，token不符的迟到响应丢弃；筛选只影响投影不运行引擎。
  async function load(chosen=initialFilters) {
    const token=++listToken.current;
    ++detailToken.current;setDetail(null);setDetailError('');setDetailBusy(false);setBusy(true);setError('');
    const query=new URLSearchParams(Object.entries(chosen).filter(([,value])=>value!==''));
    try {
      const result=await request(`/projects/${snapshotId}/findings?${query}`);
      if(token!==listToken.current) return;
      setData(result);setDraft(result.filters);
    } catch(exc) {if(token===listToken.current) setError(exc.message);}
    finally {if(token===listToken.current) setBusy(false);}
  }
  // 详情有独立序号门，切换候选后旧证据响应不能覆盖新选择。
  async function openIssue(id) {
    const token=++detailToken.current;
    setDetailBusy(true);setDetailError('');setDetail(null);
    try {
      const result=await request(`/projects/${snapshotId}/findings/${id}`);
      if(token!==detailToken.current) return;
      setDetail(result);
    } catch(exc) {if(token===detailToken.current) setDetailError(exc.message);}
    finally {if(token===detailToken.current) setDetailBusy(false);}
  }
  useEffect(()=>{load();return()=>{++listToken.current;++detailToken.current;};},[snapshotId]);
  useEffect(()=>{if(detail) detailHeading.current?.focus();},[detail]);
  // 只导出当前已核且无错误的分页JSON，包含筛选与历史缺口，不冒称完整项目报告。
  function downloadPage() {
    if (!data || busy || error) return;
    const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));
    const anchor=document.createElement('a');anchor.href=url;anchor.download=`${snapshotId}-findings-page-${data.filters.page+1}.json`;anchor.click();
    setTimeout(()=>URL.revokeObjectURL(url),1000);
  }
  const field=(key,value)=>setDraft(current=>({...current,[key]:value,page:0}));
  return <section className="sec-card finding-workbench" aria-busy={busy}>
    <header><h2>统一问题列表与证据定位</h2><button type="button" className="secondary" disabled={busy} onClick={()=>load(data?.filters || initialFilters)}>只读刷新结果</button></header>
    <p>同一来源下并列阅读 OSV 和 Semgrep 候选；保留旧观察，不自动启动检查、不替你确认问题。</p>
    <small>当前快照 <code>{snapshotId}</code>；只读投影 findings-projection/v1。</small>
    {error && <p className="sec-error" role="alert">{error}{data ? ' 当前显示上次读取内容，不表示本次筛选或材料已核实；证据按钮暂不可用，请刷新。' : ' 未读取到结果，不表示零问题。'}</p>}
    {busy && <p role="status">正在只读核对任务与原件…未运行引擎。</p>}
    {data && <>
      <details><summary>本列表的来源、计数与缺口规则</summary><dl><dt>声明版本</dt><dd>{data.snapshot.version_label || '未声明'}</dd><dt>源摘要</dt><dd><code>{data.snapshot.source_sha256}</code></dd><dt>范围摘要</dt><dd><code>{data.snapshot.selection_sha256}</code></dd><dt>计划摘要</dt><dd><code>{data.plan_sha256}</code></dd></dl><Gaps items={data.notes}/></details>
      <form className="finding-filters" onSubmit={e=>{e.preventDefault();load({...draft,page:0});}}>
        <label>引擎<select aria-label="引擎" disabled={busy} value={draft.engine} onChange={e=>field('engine',e.target.value)}><option value="">全部已接入方法</option>{data.engines.map(engine=><option key={engine.id} value={engine.id}>{engineName(engine.id)}</option>)}</select></label>
        <label>原运行<select aria-label="原运行" disabled={busy} value={draft.run} onChange={e=>field('run',e.target.value)}><option value="">全部历史运行</option>{data.runs.map(run=><option key={run.id} value={run.id}>{run.id} · {engineName(run.engine)} · {statusName(run.observed_status)}</option>)}</select></label>
        <label>提示等级<select aria-label="提示等级" disabled={busy} value={draft.severity} onChange={e=>field('severity',e.target.value)}><option value="">全部等级</option>{['high','medium','low','not_rated'].map(id=><option key={id} value={id}>{severityName(id)}</option>)}</select></label>
        <label>编号、组件、文件或说明<input aria-label="编号、组件、文件或说明" disabled={busy} maxLength={160} value={draft.q} onChange={e=>field('q',e.target.value)} placeholder="例如 CWE-327 / django / settings.py"/></label>
        <div><button type="submit" disabled={busy}>应用筛选</button><button type="button" className="secondary" disabled={busy} onClick={()=>load(initialFilters)}>重置筛选</button></div>
      </form>
      <p>已应用：{engineName(data.filters.engine || '两类方法')} / {data.filters.run || '全部历史'} / {severityName(data.filters.severity || '全部等级')} / {data.filters.q || '无关键字'}。</p>
      <div className="sec-tags">{data.totals_by_engine.map(total=><span key={total.engine} className="sec-badge">{engineName(total.engine)}：{total.candidate_groups} 候选组 / {total.observations} 条观察</span>)}</div>
      <div className="finding-method-status">{data.method_statuses.map(method=><p key={method.engine} className={method.state==='has_historical_results' ? '' : 'sec-notice'}><strong>{engineName(method.engine)}</strong>：{method.submitted_runs} 次已提交 / {method.usable_runs} 次可用正常结果。{method.note}</p>)}</div>
      <p>{data.total} 个候选组、{data.occurrence_total} 条匹配观察；这些不是已确认漏洞总数。条目摘要取该组最近一条可用观察，各次原文在详情保留。</p>
      {data.items.length ? <div className="finding-table-scroll"><table className="finding-table"><thead><tr><th>方法 / 编号</th><th>位置 / 组件</th><th>说明与提示等级</th><th>原观察</th></tr></thead><tbody>{data.items.map(item=><tr key={item.id}>
        <td>{engineName(item.engine)}<strong>{item.code}</strong><small>{item.cwe || '公告别名不跨项合并'}</small></td>
        <td><code>{item.source.path}{item.start ? `:${item.start.line}` : '（文件级）'}</code>{item.component && <small>{item.component.name} @ {item.component.version} · {item.component.ecosystem}</small>}<small>源码SHA {item.source.sha256.slice(0,16)}…</small></td>
        <td><PossibleRisk row={item}/><p>{item.summary || '原公告无摘要；以原编号及正文为准'}</p><small>{severityName(item.severity)} · 候选待复核</small></td>
        <td>{item.occurrence_count} 条 / {item.run_count} 次运行{item.occurrence_count!==item.all_occurrence_count && <small>完整历史 {item.all_occurrence_count} 条</small>}<button type="button" className="secondary" disabled={busy || Boolean(error) || detailBusy} onClick={()=>openIssue(item.id)}>定位证据与历史</button></td>
      </tr>)}</tbody></table></div> : <p className="sec-notice">当前筛选没有可用候选。请查看各次运行是否可用及其覆盖缺口；没有完成结果、失败、取消或零候选都不等于项目安全。</p>}
      <nav className="finding-pagination" aria-label="问题分页"><button type="button" className="secondary" disabled={busy || data.filters.page===0} onClick={()=>load({...data.filters,page:data.filters.page-1})}>上一页</button>
        <span>第 {data.filters.page+1} / {Math.max(1,Math.ceil(data.total/data.page_size))} 页 · 每页 {data.page_size} 项</span>
        <button type="button" className="secondary" disabled={busy || (data.filters.page+1)*data.page_size>=data.total} onClick={()=>load({...data.filters,page:data.filters.page+1})}>下一页</button>
        <button type="button" className="secondary" disabled={busy || Boolean(error)} onClick={downloadPage}>下载本页JSON</button></nav>
      <small>JSON包含本页候选、筛选和全部任务/缺口，不是完整项目报告；分页不截断总数。</small>
      {detailBusy && <p role="status">正在核对候选原件与来源字节…</p>}{detailError && <p className="sec-error" role="alert">{detailError} 未用缓存补齐证据。</p>}
      {detail && <article className="finding-detail"><header><h3 ref={detailHeading} tabIndex={-1}>候选详情 · {detail.item.code}</h3><button type="button" className="secondary" onClick={()=>setDetail(null)}>关闭详情</button></header><small><code>{detail.item.id}</code> · {detail.occurrences.length} 条完整历史观察</small><Evidence key={detail.item.id} value={detail} issueId={detail.item.id} snapshotId={snapshotId}/></article>}
      {Boolean(data.unassigned_tasks.length) && <aside className="sec-error"><h3>另有任务来源未能核实</h3>{data.unassigned_tasks.map(row=><p key={row.task_id}>{row.task_id} · {row.code} · {row.note}</p>)}</aside>}
      <RunMaterials runs={data.runs}/>
      <details><summary>来源排除与导入计划缺口（不因新结果而删除）</summary><Gaps items={data.plan_gaps}/><ul>{data.excluded.map((row,index)=><li key={index}><code>{row.path}</code> · {row.reason}</li>)}</ul></details>
    </>}
  </section>;
}
