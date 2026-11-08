// 安全中心主接入与导航；来源预览／分批上传／提交快照及后续检查各有独立操作。
import React, {useEffect, useRef, useState} from 'react';
import {request} from './api.js';
import {prepare, batchBody} from './intake.js';
import OSVTasks from './OSVTasks.jsx';
import SemgrepTasks from './SemgrepTasks.jsx';
import NativeTasks from './NativeTasks.jsx';
import ProjectAnalysis from './ProjectAnalysis.jsx';
import EngineIntegration from './EngineIntegration.jsx';
import AIWorkbench from './AIWorkbench.jsx';
import FindingsWorkbench from './FindingsWorkbench.jsx';
import CalibrationWorkbench from './CalibrationWorkbench.jsx';
import HTTPMaterials from './HTTPMaterials.jsx';

const STORAGE = 'security-intake-v1-pending';
const size = bytes => `${(bytes / 1024 / 1024).toFixed(2)} MiB`;
// 只恢复上传请求标识及声明，不恢复浏览器文件句柄或假定原文件仍可读。
function restore() {
  try {
    const value = JSON.parse(sessionStorage.getItem(STORAGE) || 'null');
    return value && /^[0-9a-f-]{36}$/.test(value.seed) ? value : null;
  } catch {return null;}
}
function savePending(value) {
  try {value ? sessionStorage.setItem(STORAGE,JSON.stringify(value)) : sessionStorage.removeItem(STORAGE);} catch { /* Memory retry remains available. */ }
}

function Refs({items = [], limit = 10}) {
  return <ul className="sec-refs">{items.slice(0,limit).map((ref,index) => <li key={index}><code>{ref.path}</code>{ref.line ? ` · 行 ${ref.line}` : ''}<small>SHA256 {ref.sha256}</small></li>)}</ul>;
}

// 原导入计划作为历史依据显示，当前执行准备与结果走独立面板，不覆盖旧计划。
function Methods({plan}) {
  return <section><h2>导入时固定的适用计划</h2><p>以下保留原计划及当时状态；当前OSV条件和本次结果见上方独立面板，不重写旧计划。</p>
    <div className="sec-methods">{plan.methods.map(method => <article key={method.id} className="sec-card">
      <header><h3>{method.name}</h3><span className="sec-badge">{method.applicable ? '适用候选' : '暂不适用'}</span></header>
      <p>{method.reason}</p><dl><dt>引擎</dt><dd>{method.id} · {method.version}</dd><dt>适配器</dt><dd>{method.adapter_version} · {method.adapter_implemented ? '代码已登记，运行仍待核' : '尚未接入'}</dd><dt>规则包</dt><dd>{method.rule_pack || '组件与公告规则，按实际工具结果留存'}</dd><dt>验收</dt><dd>{method.acceptance}</dd></dl>
      <details><summary>选择依据与来源</summary><Refs items={method.sources}/>{!method.sources.length && <p>没有适用来源。</p>}</details>
      <h4>执行条件</h4><ul>{method.conditions.map((text,i)=><li key={i}>{text}</li>)}</ul>
      <h4>预期依据与限制</h4><p>{method.expected}</p><ul>{[...method.gaps,...method.blocked_reasons].map((text,i)=><li key={i}>{text}</li>)}</ul>
      <button type="button" disabled>历史计划；启动使用当前执行面板</button>
    </article>)}</div>
    <aside className="sec-notice">历史计划不是实际检查结果。当前OSV/Semgrep条件及新任务在独立面板读取，不重写导入时的计划。</aside>
  </section>;
}

// 来源快照、线索与执行入口并列；stale保留上次内容但明确当前来源未重新核实。
function Snapshot({detail, stale}) {
  const snapshot = detail.snapshot, inventory = detail.plan.inventory;
  function download() {
    const url = URL.createObjectURL(new Blob([JSON.stringify(snapshot,null,2)], {type:'application/json'}));
    const anchor = document.createElement('a');anchor.href=url;anchor.download=`${snapshot.id}-source-manifest.json`;anchor.click();
    setTimeout(()=>URL.revokeObjectURL(url),1000);
  }
  return <div className="sec-details">
    {stale && <p className="sec-error" role="alert">以下保留上次读取内容，当前来源尚未重新核实。</p>}
    <section className="sec-card"><header><h2>{snapshot.name}</h2><button type="button" className="secondary" onClick={download}>下载来源清单</button></header>
      <dl><dt>快照</dt><dd>{snapshot.id}</dd><dt>项目身份</dt><dd>{snapshot.project_id}</dd><dt>声明版本</dt><dd>{snapshot.version_label || '未提供；未推断源码提交'}</dd><dt>源文件摘要</dt><dd><code>{snapshot.source_sha256}</code></dd><dt>选择范围摘要</dt><dd><code>{snapshot.selection_sha256}</code></dd><dt>纳入</dt><dd>{snapshot.file_count} 个文件 · {size(snapshot.total_bytes)}</dd><dt>排除</dt><dd>{snapshot.excluded.length} 项</dd><dt>计划摘要</dt><dd><code>{detail.plan.sha256}</code></dd></dl>
      <p>导入策略：{snapshot.intake_policy_version || 'security-intake-policy/v1（历史范围）'}。仅保存浏览器实际送达的文件；新策略不会自动补齐旧快照。</p>
      <details><summary>纳入文件（前100项）</summary><Refs items={snapshot.files} limit={100}/><p>完整文件集合与摘要在下载清单中。</p></details>
      <details><summary>排除项（前100项）</summary><ul>{snapshot.excluded.slice(0,100).map(row=><li key={row.path}><code>{row.path}</code> · {row.reason}</li>)}</ul></details>
    </section>
    <section className="sec-card"><h2>有来源的项目线索</h2>
      <div className="sec-tags">{inventory.languages.map(item=><span className="sec-badge" key={item.id}>{item.id} · {item.file_count} 文件 · {item.detection_scope}</span>)}</div>
      {!inventory.languages.length && <p>当前文件类型未形成首批语言线索，仍保留来源和缺条件。</p>}
      <details><summary>语言识别依据</summary>{inventory.languages.map(item=><div key={item.id}><h3>{item.id}</h3><Refs items={item.sources}/></div>)}</details>
      <h3>框架线索</h3>{inventory.frameworks.length ? inventory.frameworks.map(item=><details key={item.name}><summary>{item.name} · 静态线索</summary><Refs items={item.sources}/></details>) : <p>未取得可解释的框架声明，不据项目名称补充。</p>}
      <h3>读取限制与未知项</h3><ul>{[...inventory.warnings,...inventory.limitations,...detail.plan.gaps].map((text,i)=><li key={i}>{text}</li>)}</ul>
    </section>
    <OSVTasks key={snapshot.id} snapshotId={snapshot.id}/>
    <SemgrepTasks key={'sast-'+snapshot.id} snapshotId={snapshot.id}/>
    <NativeTasks key={'native-'+snapshot.id} snapshotId={snapshot.id}/>
    <div id={`security-map-${snapshot.id}`}><ProjectAnalysis key={'analysis-'+snapshot.id} snapshotId={snapshot.id}/></div>
    <Methods plan={detail.plan}/>
  </div>;
}

export default function SecurityWorkbench() {
  const pendingRef = useRef(restore());
  const filesRef = useRef([]), preparedRef = useRef(null), sequence = useRef(0);
  const [name,setName] = useState(pendingRef.current?.name || '');
  const [version,setVersion] = useState(pendingRef.current?.version || '');
  const [policy,setPolicy] = useState(null), [catalog,setCatalog] = useState(null);
  const [projects,setProjects] = useState([]), [selected,setSelected] = useState('');
  const [detail,setDetail] = useState(null), [stale,setStale] = useState(false);
  const [busy,setBusy] = useState(false), [error,setError] = useState(''), [notice,setNotice] = useState('');
  const [progress,setProgress] = useState(''), [preview,setPreview] = useState(null), [pending,setPending] = useState(pendingRef.current);
  const [selectionCount,setSelectionCount] = useState(0), [completed,setCompleted] = useState(null);

  // 目录、策略、项目各自读取成功／失败分开处理，部分失败不强制把其他已读数据丢掉。
  async function reload() {
    const results = await Promise.allSettled([request('/policy'),request('/catalog'),request('/projects')]);
    if(results[0].status==='fulfilled') setPolicy(results[0].value);
    if(results[1].status==='fulfilled') setCatalog(results[1].value);
    if(results[2].status==='fulfilled') setProjects(results[2].value.items);
    const errors=results.filter(x=>x.status==='rejected').map(x=>x.reason.message);
    if(errors.length) setError(errors.join('；'));
  }
  useEffect(()=>{reload();},[]);
  useEffect(()=>{
    if (!busy) return;
    const warn=event=>{event.preventDefault();event.returnValue='';};
    window.addEventListener('beforeunload',warn);
    return ()=>window.removeEventListener('beforeunload',warn);
  },[busy]);

  // 选择序号过滤迟到详情，读取开始先标stale，不能把旧来源当当前已核原件。
  async function select(id) {
    const token=++sequence.current;setSelected(id);setError('');setStale(true);
    try {const value=await request(`/projects/${id}`);if(token===sequence.current){setDetail(value);setStale(false);}}
    catch(error){if(token===sequence.current)setError(error.message);}
  }
  function invalidate() {preparedRef.current=null;setPreview(null);setCompleted(null);}
  function choose(event) {
    filesRef.current=event.target.files;setSelectionCount(event.target.files.length);invalidate();
    if(!name && event.target.files.length) setName(event.target.files[0].webkitRelativePath.split('/')[0]);
  }
  // 本地只形成来源预览；旧上传策略不符就拒绝恢复，不静默升级旧范围。
  async function previewImport(event) {
    event.preventDefault();if(busy || !policy) return;setBusy(true);setError('');setNotice('');
    try {
      if(pendingRef.current && pendingRef.current.policyVersion!==policy.schema) throw new Error('本页保留旧策略上传。请先结束本页恢复并保留服务器原件，再按新策略新建导入；不会改写原范围。');
      const value=await prepare(filesRef.current,policy,name,version,setProgress);
      preparedRef.current=value;setPreview({...value.payload,environment_roots:value.environmentRoots});setProgress('来源预览已准备，尚未上传或执行项目。');
    } catch(error){setError(error.message);} finally{setBusy(false);}
  }
  // 稳定seed绑定begin／batch／commit，先查已到达集合只补缺批；最终commit仍由服务端逐源核字节。
  async function upload() {
    if(busy || !preparedRef.current) return;
    setBusy(true);setError('');setNotice('');
    const value=preparedRef.current;
    const marker=pendingRef.current || {seed:crypto.randomUUID(),name,version,policyVersion:policy.schema};
    pendingRef.current=marker;savePending(marker);setPending({...marker});
    try {
      const begun=await request('/uploads',{body:value.payload,key:`security-begin-${marker.seed}`});
      marker.uploadId=begun.id;savePending(marker);setPending({...marker});
      const status=await request(`/uploads/${begun.id}`);
      const missing=new Set(status.missing_paths);
      if(!status.snapshot_id) {
        for(let index=0;index<value.batches.length;index++) {
          const entries=value.batches[index];
          if(!entries.some(row=>missing.has(row.path))) continue;
          setProgress(`上传第 ${index+1}/${value.batches.length} 批；${begun.id}`);
          const body=await batchBody(entries,value.handles);
          await request(`/uploads/${begun.id}/files`,{body,key:`security-batch-${marker.seed}-${index}`});
        }
      }
      setProgress('正在核对全部源文件并提交快照和适用计划…');
      const saved=await request(`/uploads/${begun.id}/commit`,{body:{schema:'security-upload-commit/v1',expected_selection_sha256:begun.selection_sha256},key:`security-commit-${marker.seed}`});
      setCompleted(saved);setNotice('服务端已返回快照标识；这里只完成来源与计划，没有执行检查。');
      pendingRef.current=null;savePending(null);setPending(null);preparedRef.current=null;setPreview(null);
      await reload();await select(saved.id);setProgress('导入提交已返回，可查看来源和方法候选。');
    }catch(error){setError(error.message);}finally{setBusy(false);}
  }
  // 仅结束浏览器恢复标识及预览，不删除服务端上传／源文件，也不释放其历史占用。
  function abandon() {
    pendingRef.current=null;savePending(null);setPending(null);invalidate();
    setNotice('已结束本页恢复；服务器原上传和文件保留，没有删除。新导入会占用另一份额度。');
  }
  return <main className="sec-workbench">
    <header className="sec-heading"><div><a href="/">← 返回历史工作台</a><p>依赖、源码风险候选与独立HTTP材料</p><h1>安全项目</h1><p>按来源阅读候选与证据；源码与HTTP材料独立接入，保留旧复核和复测记录。</p></div><button className="secondary" disabled={busy} onClick={async()=>{setError('');await reload();if(selected) await select(selected);}}>刷新来源与目录</button></header>
    <aside className="sec-notice">平台0.26.0rc1新增独立原生规则/函数模型入口；原生包验收状态以当前条件与具名原件为准。OSV、Semgrep、原生分析与HTTP材料各自保留版本、来源和覆盖缺口，不相互冒充确认。读取与导入不自动运行；新检查须显式确认。</aside>
    {error && <div className="sec-error" role="alert">{error}</div>}{notice && <div className="sec-notice" role="status">{notice}</div>}
    <HTTPMaterials/>
    <section className="sec-card"><h2>导入项目目录</h2>
      <form onSubmit={previewImport}><div className="sec-form-grid"><label>项目名称<input value={name} maxLength={160} required disabled={busy || Boolean(pending)} onChange={e=>{setName(e.target.value);invalidate();}}/></label>
        <label>来源版本声明<input value={version} maxLength={160} disabled={busy || Boolean(pending)} placeholder="例如固定提交或版本；不自动推断" onChange={e=>{setVersion(e.target.value);invalidate();}}/></label></div>
        <label>选择源码目录<input type="file" webkitdirectory="" directory="" multiple disabled={busy} onChange={choose}/></label>
        <p>已选择 {selectionCount} 个文件；不安装依赖、不加载项目代码，排除清单会在预览中列出。</p>
        {policy && <p>策略 {policy.schema}：不再仅凭env目录名排除源码；以pyvenv.cfg标记识别环境目录，凭据和缓存过滤保留。</p>}
        {policy && <p>上限：{policy.limits.files} 个纳入文件、单文件 {size(policy.limits.file_bytes)}、总量 {size(policy.limits.total_bytes)}；每批 {size(policy.limits.batch_bytes)}。</p>}
        <button type="submit" disabled={busy || !policy || !selectionCount || !name.trim()}>{busy?'处理中…':'准备导入预览'}</button>
      </form>
      {pending && <div className="sec-notice"><p>保留同一次请求 {pending.uploadId || pending.seed}；重新选择相同目录后继续，名称及版本声明保持原值。</p><button type="button" className="secondary" disabled={busy} onClick={abandon}>结束本页恢复，保留服务器原件</button></div>}
      {preview && <div className="sec-preview"><h3>核对本次来源</h3><p>{preview.files.length} 个纳入文件 · {size(preview.files.reduce((n,row)=>n+row.bytes,0))} · {preview.excluded.length} 项排除</p>
        <p>本次策略 {preview.policy_version}；标记识别环境目录 {preview.environment_roots.length} 个。提交会新建快照，不修改旧范围。</p>
        <details><summary>查看排除项（前100项）</summary><ul>{preview.excluded.slice(0,100).map(row=><li key={row.path}>{row.path} · {row.reason}</li>)}</ul></details>
        <p>只形成来源快照和适用计划，不代表安全检查已通过。</p><button type="button" disabled={busy} onClick={upload}>{pending?'继续同一次导入':'确认来源并分批上传'}</button></div>}
      {progress && <p role="status">{progress}</p>}{completed && <p>已返回快照：<code>{completed.id}</code>；后续读取失败时请刷新该记录，不要重复导入。</p>}
    </section>
    <section className="sec-card"><h2>已登记的扩展位置</h2><p>{catalog?.engines.map(row=>`${row.id} ${row.version}（${row.adapter_implemented?'已登记适配代码':'适配器待接入'}）`).join('；') || '正在读取方法目录。'}</p><p>独立HTTP响应材料使用本页单独入口；完整在线动态方法仍未接入。新增方法保留独立契约和证据范围。</p></section>
    <CalibrationWorkbench blocked={busy} onInspectSource={async id=>{await reload();await select(id);}}/>
    <div className="sec-project-layout"><aside className="sec-card sec-projects"><h2>实际项目来源快照</h2>{projects.filter(row=>!row.calibration).length ? projects.filter(row=>!row.calibration).map(row=><button key={row.id} className={`sec-project ${selected===row.id?'selected':''}`} disabled={busy} onClick={()=>select(row.id)}><strong>{row.name}</strong><small>{row.version_label || '版本未声明'} · {row.file_count} 文件</small><small>{row.intake_policy_version || '策略v1（历史范围）'}</small><code>{row.source_sha256.slice(0,16)}</code></button>) : <p>尚无已读取的实际项目快照；读取失败不当作空项目。</p>}
      <details><summary>独立校准来源（{projects.filter(row=>row.calibration).length}）</summary>{projects.filter(row=>row.calibration).map(row=><button type="button" key={row.id} className="sec-project sec-calibration-project" disabled={busy} onClick={()=>select(row.id)}><strong>{row.name}</strong><small>{row.calibration.dataset_id} · 仅平台对照</small><code>{row.id}</code></button>)}</details></aside>
      <div className="sec-project-content">{selected && <EngineIntegration key={'engine-integration-'+selected} snapshotId={selected}/>}{selected && <div id={`security-ai-${selected}`}><AIWorkbench key={'ai-'+selected} snapshotId={selected}/></div>}{selected && <div id={`security-findings-${selected}`}><FindingsWorkbench key={'findings-'+selected} snapshotId={selected}/></div>}{detail && detail.snapshot.id===selected ? <Snapshot detail={detail} stale={stale}/> : <section className="sec-card"><h2>来源与计划详情</h2><p>{selected ? '正在读取或来源字节尚未核实；上方独立问题入口仍保留已登记历史材料。' : '选择一份来源，查看项目线索、结果、适用方法和未满足条件。'}</p></section>}</div>
    </div>
  </main>;
}
