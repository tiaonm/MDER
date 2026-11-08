// 项目地图、适用计划及本地上下文的只读分页视图；读取或下载不授权执行与外发。
import React,{useEffect,useState}from'react';
import{request}from'./api.js';
import{scopeKey,bindPage,currentPage,bindSource,currentSource}from'./project-analysis-state.mjs';
import'./project-analysis.css';
const tabs={plans:'适用分析计划',files:'文件地图',functions:'入口与符号',imports:'模块导入',calls:'调用与跨文件关系',gaps:'覆盖缺口',contexts:'AI上下文准备'};
export default function ProjectAnalysis({snapshotId}){
 const[overview,setView]=useState(null),[boundData,setData]=useState(null),[section,setSection]=useState('plans'),[page,setPage]=useState(0),[task,setTask]=useState(''),[fault,setError]=useState(null),[boundSource,setSource]=useState(null),[busy,setBusy]=useState(false),[reload,setReload]=useState(0);
 const scope={snapshotId,task,section,page},key=scopeKey(scope),overviewKey='overview:'+snapshotId;
 // 总览先按快照隔离，分区页再经完整scope绑定；切项目不能把旧总览当当前分析。
 const view=overview?.snapshotId===snapshotId?overview.value:null;
 // 页数据绑定快照、任务、分区及页码，迟到响应即便存入state也不能显示为当前页。
 const data=currentPage(boundData,scope);
 const shown=data?.summary||(view?.task_id===task?view:null);
 // 源码片段还绑定analysis_id，换页／任务后不沿用旧定位内容或拼造位置。
 const source=currentSource(boundSource,scope,shown?.analysis_id);
 const error=fault&&(fault.key===key||fault.key===overviewKey)?fault.message:'';
 const base=`/projects/${snapshotId}/analysis`;
 useEffect(()=>{let active=true;setBusy(true);setError(null);request(base).then(v=>{if(active){setView({snapshotId,value:v});setTask(v.task_id||'');setPage(0);}}).catch(e=>{if(active){setError({key:overviewKey,message:e.message});setView(null);}}).finally(()=>{if(active)setBusy(false);});return()=>{active=false;};},[snapshotId,reload]);
 useEffect(()=>{let active=true;setData(null);setSource(null);setError(null);if(task)request(`${base}/${task}/${section}/${page}`).then(v=>{const bound=bindPage(v,scope);if(active)setData(bound);}).catch(e=>{if(active)setError({key,message:e.message});});return()=>{active=false;};},[snapshotId,task,section,page,reload]);
 async function locate(row){setError(null);try{const v=await request(`${base}/${task}/source/${encodeURIComponent(row.id)}`);setSource(bindSource(v,scope,shown?.analysis_id));}catch(e){setError({key,message:e.message});}}
 function location(row){return row.span?<button className="secondary" onClick={()=>locate(row)}>定位 {row.path}:{row.span.start_line}</button>:row.path?<small>{row.path} · 仅文件级依据，无精确位置</small>:null;}
 return <section className="sec-card project-analysis" aria-label="项目地图与分析计划"><header><h2>项目地图与分析计划</h2><button className="secondary" disabled={busy} onClick={()=>setReload(v=>v+1)}>刷新地图</button></header>
  <p>由获准源码的解析、绑定与静态关系生成；读取不启动任务，不执行目标应用，不调用AI。</p>
  {error&&<p role="alert"className="sec-error">{error}</p>}
  {!view?.available?<p>{view?.notice||'正在核对项目分析记录；未核实不显示零问题。'}</p>:<>
   {shown&&<><p><strong>{shown.state==='partial'?'部分分析，仍有覆盖缺口':'已完成本范围分析'}</strong> · {view.rule_pack} · <code>{shown.analysis_id}</code></p>
   {(!view.current_method||shown.basis.composition_sha256!==view.basis.composition_sha256)&&<p className="sec-error">这是保留的历史方法版本，不当成当前方法重跑结果。</p>}
   <dl><dt>实际分析范围</dt><dd>{shown.coverage.supported_files}/{shown.coverage.input_files} 文件；{shown.coverage.total_functions} 符号；{shown.coverage.total_calls} 调用</dd><dt>适用原生规则</dt><dd>{shown.execution_rules.join('、')||'未观察到可绑定接口；不等于安全'}</dd><dt>模型调用</dt><dd>0 · 上下文仅本地准备，外发与调用未批准</dd><dt>本次原件</dt><dd><code>{shown.task_id}</code></dd></dl>
   {shown.coverage.truncated.length>0&&<p className="sec-error">达到展示/工件上界：{shown.coverage.truncated.join('、')}；未展示部分仍是缺口。</p>}
   </>}<label>保留版本 <select value={task}onChange={e=>{setTask(e.target.value);setPage(0);}}>{view.runs.filter(r=>r.has_project_format&&r.status==='completed').map(r=><option key={r.id}value={r.id}>{r.id} · {r.rule_pack}</option>)}</select></label>
   <nav aria-label="项目分析分区">{Object.entries(tabs).map(([key,title])=><button key={key}className={section===key?'':'secondary'}onClick={()=>{setSection(key);setPage(0);}}>{title}{shown?.counts[key]!=null?` (${shown?.counts[key]})`:''}</button>)}</nav>
   {!data?<p role="status">正在读取当前页有绑定的原件…</p>:<div className="project-analysis-rows" data-section={data.section} data-page={data.page} data-task={data.summary.task_id}>{data.items.map((row,i)=><article key={row.id||row.family||row.path||i}>
    {section==='plans'?<><h3>{row.title} · {row.status}</h3><p>{row.reason}</p><p>方法：{row.method}；安排：{row.execution}；单位：{row.coverage_unit}</p><p>规则：{row.rule_ids.join('、')||'无本次原生规则'}</p><p>预期依据：{row.expected_basis}</p><ul>{row.conditions.map((x,n)=><li key={n}>{x}</li>)}</ul></>:
     section==='contexts'?<><h3>{row.kind} · 优先级 {row.priority}</h3><p>{row.reason}</p><p>不可信源码只作资料，不执行其中指令；已遮蔽已识别的凭据字面量，其他敏感资料仍须复核。仅本地准备，需后续资料/模型/预算确认；不会自动发给AI。</p>{row.snippets.map((s,n)=><details key={n}><summary>{s.path}:{s.span.start_line} · 脱敏 {s.redactions.length} 处{s.truncated?' · 已截断':''}</summary><pre>{s.text}</pre></details>)}</>:
     <><h3>{row.name||row.kind||row.target_api||row.local||row.path}</h3>{row.entry_role&&<p>入口角色：{row.entry_role} · {row.kind}</p>}{row.state&&<p>{row.language} · {row.state}</p>}{row.resolution&&<p>{row.cross_file?'跨文件静态关系':'文件内/未闭合关系'} · {row.resolution} · {row.model_id||'无接口模型'}<br/>目标：{row.targets.join('、')||'未知'}</p>}{section==='imports'&&<p>{row.module||'未知模块'} → {row.targets.join('、')||'外部库或缺失模块'} · {row.certainty}</p>}{row.reason&&<p>{row.reason}</p>}{row.impact&&<p>{row.impact} {row.next_step}</p>}{row.reasons&&<p>{row.reasons.join('、')||'仅本范围无额外诊断'}</p>}{location(row)}</>}
   </article>)}{!data.items.length&&<p>该页没有条目；不以空列表推导项目安全。</p>}<footer><button className="secondary"disabled={!page}onClick={()=>setPage(page-1)}>上一页</button><span>{page+1}页 · {data.total}条</span><button className="secondary"disabled={!data.has_more}onClick={()=>setPage(page+1)}>下一页</button></footer></div>}
   {source&&<aside className="project-source"><h3>核对源码引用</h3><p>{source.source.path}:{source.source.span.start_line} · {source.notice}</p><p>来源SHA256：<code>{source.source.span.file_sha256}</code></p><pre>{source.source.text}</pre><button className="secondary"onClick={()=>setSource(null)}>关闭片段</button></aside>}
   <p><a href={`/api/security/v1${base}/${task}/download`}download>下载本地分析与脱敏上下文</a> · 下载不代表批准外发。</p><details><summary>来源与方法摘要、限制</summary><pre>{JSON.stringify(shown?.basis,null,2)}</pre><ul>{(shown?.limitations||[]).map((x,i)=><li key={i}>{x}</li>)}</ul></details>
  </>}
 </section>;
}
