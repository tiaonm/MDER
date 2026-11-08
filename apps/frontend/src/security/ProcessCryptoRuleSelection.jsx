// 独立候选包的显式选择与v5提交界面；不改变默认包，不继承旧执行授权。
import React, {useEffect, useRef, useState} from 'react';
import {request} from './api.js';

const PACK='python-process-crypto/0.1.0-rc1';

export default function ProcessCryptoRuleSelection({snapshotId,active,known,refresh}) {
  const [pack,setPack]=useState(null),[choice,setChoice]=useState(''),[selected,setSelected]=useState(null);
  const [confirmed,setConfirmed]=useState(false),[busy,setBusy]=useState(false),[intent,setIntent]=useState(null);
  const [error,setError]=useState(''),[notice,setNotice]=useState('');
  // 按快照隔离恢复标识，并核恢复请求的schema／规则包；读取记录不会自动重发。
  const generation=useRef(0),storageKey=`security-process-crypto-v5-${snapshotId}`;
  useEffect(()=>{
    const gen=++generation.current;
    setPack(null);setChoice('');setSelected(null);setConfirmed(false);setIntent(null);setError('');setNotice('');setBusy(false);
    request('/catalog').then(v=>{if(gen===generation.current)setPack(v.rule_packs.find(p=>p.id===PACK)||null);})
      .catch(e=>{if(gen===generation.current)setError(e.message);});
    try {
      const saved=JSON.parse(sessionStorage.getItem(storageKey)||'null');
      if(saved && saved.body?.snapshot_id===snapshotId && saved.body?.schema==='security-run-request/v5'
          && saved.body?.rule_pack===PACK && typeof saved.key==='string')setIntent(saved);
    } catch {setError('原提交标识无法读取；不重发，先核对服务器任务及原件。');}
    return ()=>{++generation.current;};
  },[snapshotId]);
  // 每次选择先清旧选择与确认，generation不符的返回不应用到新快照。
  async function select(){
    const gen=generation.current;setBusy(true);setSelected(null);setConfirmed(false);setError('');
    try {
      const value=await request(`/projects/${snapshotId}/semgrep-selection`,{key:'security-process-select-'+crypto.randomUUID(),
        body:{schema:'security-semgrep-select-request/v1',rule_pack:choice,expected_binding_sha256:pack.binding_sha256}});
      if(gen===generation.current){setSelected(value);setNotice('只读取适用计划，未创建任务。新语法和效果尚未验收。');}
    } catch(e){if(gen===generation.current)setError(e.message);}finally{if(gen===generation.current)setBusy(false);}
  }
  // 先保存完整不可变body与请求键，未知提交结果保留原intent，不自动换包或另起运行。
  async function start(){
    if(busy||active||!known||!confirmed||(!intent&&!selected?.ready))return;
    const gen=generation.current;
    const saved=intent||{key:'security-process-crypto-v5-'+crypto.randomUUID(),body:{
      schema:'security-run-request/v5',snapshot_id:snapshotId,expected_plan_sha256:selected.expected_plan_sha256,
      expected_image_id:selected.tool.image_id,expected_rule_pack_sha256:selected.rule_pack.sha256,rule_pack:PACK,
      expected_selection_sha256:selected.expected_selection_sha256,expected_binding_sha256:selected.binding_sha256,
      engines:['semgrep-ce'],local_confirmed:true,candidate_confirmed:true}};
    setBusy(true);setError('');
    try {
      sessionStorage.setItem(storageKey,JSON.stringify(saved));setIntent(saved);
      const result=await request('/tasks',saved);
      sessionStorage.removeItem(storageKey);
      if(gen===generation.current){setIntent(null);setSelected(null);setConfirmed(false);setNotice(`本次v5任务 ${result.id} 已返回，结束与资源回执见任务列表。`);await refresh();}
    } catch(e){if(gen===generation.current)setError(e.message+' 原请求保留；未自动重试、切包或重写。');}
    finally{if(gen===generation.current)setBusy(false);}
  }
  return <section className="sec-card" aria-label="独立进程与摘要候选包">
    <h3>独立进程与摘要包 · 已编写未验收</h3>
    <p>D41限定模型、8单元、SQL16兼容和原28累计资料分别选择；24模型不加载旧规则，累计配置以本次计划为准。默认包和历史入口不替换。</p>
    {error&&<p role="alert" className="sec-error">{error}</p>}{notice&&<p role="status">{notice}</p>}
    <label>显式选择新包<select value={choice} disabled={busy||!!intent} onChange={e=>{setChoice(e.target.value);setSelected(null);setConfirmed(false);}}>
      <option value="">未选择，不启动</option><option value={PACK}>{PACK}（语法/效果未验收）</option>
    </select></label>
    <button type="button" className="secondary" disabled={busy||!pack?.ready||!choice||!!intent} onClick={select}>形成新包计划（不运行）</button>
    {pack&&<p>{pack.validation}</p>}
    {selected&&<><p>规则摘要 <code>{selected.rule_pack.sha256}</code></p><p>实际制品绑定 <code>{selected.binding_sha256}</code></p>
      <details><summary>来源、配置、范围与覆盖缺口</summary><pre>{JSON.stringify(selected.selection,null,2)}</pre></details></>}
    {intent&&<aside className="sec-notice">存在未完成的原v5提交；刷新和选包均不重发。
      <pre>{JSON.stringify(intent.body,null,2)}</pre>
      <button type="button" className="secondary" disabled={busy||active||!known} onClick={()=>{sessionStorage.removeItem(storageKey);setIntent(null);setSelected(null);setConfirmed(false);setNotice('仅结束本页提交标识；服务器任务及原件不删除。');}}>结束本页提交标识，保留服务器原件</button>
    </aside>}
    <label><input type="checkbox" checked={confirmed} disabled={busy||(!selected&&!intent)} onChange={e=>setConfirmed(e.target.checked)}/>我已另行确认本次具名范围及实际摘要；只提交此固定资料，不继承旧执行授权。</label>
    <button type="button" disabled={busy||active||!known||!confirmed||(!intent&&!selected?.ready)} onClick={start}>{intent?'继续原v5提交（不改请求）':'明确提交本次v5任务'}</button>
    <p>新入口源码尚未构建部署。不会自动运行源码、启动应用、安装依赖或扩大范围；本轮只交付代码与摘要。</p>
  </section>;
}
