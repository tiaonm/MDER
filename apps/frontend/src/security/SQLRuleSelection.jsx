// 独立候选规则包的v4选择与提交界面；选择计划、批准候选和真实任务运行分别发生。
import React, {useEffect, useRef, useState} from 'react';
import {request} from './api.js';

const PACK='python-sql-flow/0.1.0-rc1';

export default function SQLRuleSelection({snapshotId, active, known, refresh}) {
  const [catalog,setCatalog]=useState(null),[choice,setChoice]=useState(''),[selected,setSelected]=useState(null);
  const [busy,setBusy]=useState(false),[confirmed,setConfirmed]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
  const [intent,setIntent]=useState(null),alive=useRef(true);
  // 恢复标识按快照隔离，只接受对应schema和快照，不能把别的来源任务当当前选择。
  const storageKey=`security-semgrep-v4-${snapshotId}`;
  useEffect(()=>{
    alive.current=true;
    request('/catalog').then(v=>{if(alive.current)setCatalog(v);}).catch(e=>{if(alive.current)setError(e.message);});
    try {
      const saved=JSON.parse(sessionStorage.getItem(storageKey)||'null');
      if(saved && saved.body?.snapshot_id===snapshotId && saved.body?.schema==='security-run-request/v4' && typeof saved.key==='string')setIntent(saved);
    } catch {setError('未完成请求记录无法读取；请保留原件并核对任务列表，不自动另起。');}
    return ()=>{alive.current=false;};
  },[snapshotId]);
  // 读取新包适用选择前清旧确认；选择只提供固定摘要和条件，不派发任务。
  async function select() {
    setBusy(true);setError('');setSelected(null);setConfirmed(false);
    try {
      const value=await request(`/projects/${snapshotId}/semgrep-selection`,{
        key:'security-select-'+crypto.randomUUID(),body:{schema:'security-semgrep-select-request/v1',rule_pack:choice,expected_binding_sha256:catalog.candidate_binding_sha256}});
      setSelected(value);setNotice('只形成新包适用计划；尚未提交任务。');
    } catch(e) {setError(e.message);} finally {setBusy(false);}
  }
  // 先固定完整body与幂等键，保留未确认提交；刷新不重发，失败不切回旧包或改写请求。
  async function start() {
    if(busy||active||!known||!confirmed||(!intent&&!selected?.ready))return;
    const saved=intent || {key:'security-semgrep-v4-'+crypto.randomUUID(),body:{
      schema:'security-run-request/v4',snapshot_id:snapshotId,
      expected_plan_sha256:selected.expected_plan_sha256,expected_image_id:selected.tool.image_id,
      expected_rule_pack_sha256:selected.rule_pack.sha256,rule_pack:PACK,
      expected_selection_sha256:selected.expected_selection_sha256,
      expected_binding_sha256:selected.binding_sha256,engines:['semgrep-ce'],local_confirmed:true,candidate_confirmed:true}};
    setBusy(true);setError('');
    try {
      // Store the complete immutable body before sending. Refresh never replays it.
      sessionStorage.setItem(storageKey,JSON.stringify(saved));setIntent(saved);
      const result=await request('/tasks',saved);
      sessionStorage.removeItem(storageKey);setIntent(null);setConfirmed(false);setSelected(null);
      setNotice(`已返回候选包任务 ${result.id}；结果、停止与清理见下方任务列表。`);
      await refresh();
    } catch(e) {setError(e.message+' 未自动重试、切包或重写请求；先刷新核对任务。');} finally {setBusy(false);}
  }
  return <section className="sec-card" aria-label="独立Python SQL候选包">
    <h3>独立Python SQL规则包 · 未验收</h3>
    <p>原默认规则不变。新包仅用于冻结模型、四单元及28单元独立回归；选包和读取计划不执行检查。模型/四单元仅启用新两规则，累计回归另加原8规则。</p>
    {error&&<p className="sec-error" role="alert">{error}</p>}{notice&&<p role="status">{notice}</p>}
    <label>显式选择候选包<select value={choice} disabled={busy||!!intent} onChange={e=>{setChoice(e.target.value);setSelected(null);setConfirmed(false);}}>
      <option value="">未选择，不启动</option><option value={PACK}>{PACK}（语法与效果待验证）</option>
    </select></label>
    <button type="button" className="secondary" disabled={busy||!catalog||!choice||!!intent} onClick={select}>形成新包适用计划（不运行）</button>
    {selected&&<><p>{selected.rule_pack.validation}</p><p>选择摘要 <code>{selected.expected_selection_sha256}</code></p>
      <p>实际规则包摘要 <code>{selected.rule_pack.sha256}</code></p><p>制品绑定 <code>{selected.binding_sha256}</code></p>
      <details><summary>本次范围、引擎和覆盖缺口</summary><pre>{JSON.stringify(selected.selection,null,2)}</pre></details></>}
    {intent&&<aside className="sec-notice">存在未完成提交，完整请求已保留。不会因为刷新或重新选择而重发。
      <pre>{JSON.stringify(intent.body,null,2)}</pre>
      <button type="button" className="secondary" disabled={busy||!known||active} onClick={()=>{sessionStorage.removeItem(storageKey);setIntent(null);setConfirmed(false);setSelected(null);setNotice('仅结束本页提交标识；服务器任务及证据不删除，请先核对已有任务。');}}>结束本页提交标识，保留服务器原件</button></aside>}
    <label className="sec-confirm"><input type="checkbox" checked={confirmed} disabled={busy||(!selected&&!intent)} onChange={e=>setConfirmed(e.target.checked)}/>我确认仅对上列冻结资料使用未验收候选包；另行明确提交本次本地运行，不继承旧授权。</label>
    <button type="button" disabled={busy||active||!known||!confirmed||(!intent&&!selected?.ready)} onClick={start}>{intent?'继续原v4提交（不改请求）':'明确提交本次新包检查'}</button>
    <p>本入口不会自动启动应用、请求URL、安装依赖、更新镜像或执行源码。失败不切回原包；取消与重启不自动重跑。</p>
  </section>;
}
