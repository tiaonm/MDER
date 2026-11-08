// M侧已完成任务对照：仅显式保存评价，不派发源码分析、目标执行或模型调用。
import React,{useEffect,useMemo,useRef,useState} from 'react';
import {request} from './api.js';
import {bindRunEvaluation,currentRunEvaluation,evaluationDatasetToken,evaluationOutcomes,
  runEvaluationBody,runEvaluationRequestKey,runEvaluationScopeKey} from './engine-run-evaluation-state.mjs';

export default function EngineRunEvaluation({snapshotId,view,dataset}){
  const [bound,setBound]=useState(null),[fault,setFault]=useState(null),[busy,setBusy]=useState(false),[confirmation,setConfirmation]=useState(null);
  const token=useMemo(()=>{try{return evaluationDatasetToken(dataset);}catch{return null;}},[dataset]);
  const scope={snapshotId,taskId:view?.task_id,resultSha:view?.selected_run?.result_sha256,datasetToken:token};
  const key=runEvaluationScopeKey(scope),current=useRef(key),epoch=useRef(0),inflight=useRef(null);current.current=key;
  const result=currentRunEvaluation(bound,scope),confirmed=confirmation===key,error=fault?.key===key?fault.message:'';
  const ready=Boolean(token&&view?.available&&view?.selected_run?.result_sha256);
  useEffect(()=>{epoch.current++;inflight.current=null;setBusy(false);setBound(null);setFault(null);setConfirmation(null);
    return()=>{epoch.current++;};},[key]);

  async function evaluate(){
    if(inflight.current)return;
    const at=++epoch.current,oldKey=key,oldScope=scope;inflight.current=at;setBusy(true);setFault(null);setBound(null);
    try{
      const body=runEvaluationBody(view,snapshotId,dataset,confirmed),requestKey=await runEvaluationRequestKey(body);
      // 哈希期间切换来源时取消尚未发出的请求；已经提交也不能覆盖新选择。
      if(at!==epoch.current||current.current!==oldKey)return;
      const value=await request(`/projects/${encodeURIComponent(snapshotId)}/engine-integration/evaluations`,{body,key:requestKey});
      const checked=bindRunEvaluation(value,oldScope);
      if(at===epoch.current&&current.current===oldKey)setBound(checked);
    }catch(e){if(at===epoch.current&&current.current===oldKey)setFault({key:oldKey,message:e.message+' 不自动重试；同一资料和原件保留同一请求身份。'});}
    finally{if(inflight.current===at)inflight.current=null;if(at===epoch.current&&current.current===oldKey){setBusy(false);setConfirmation(null);}}
  }
  const report=result?.report;
  return <section className="engine-integration-subcard" aria-label="已完成任务效果对照" aria-busy={busy}>
    <h3>用真实任务原件对照登记预期</h3>
    <p>先在上方选择评价资料JSON。这里核对当前已完成任务的源码、规则及结果原件，保存逐例对照，不重新运行引擎、不启动目标、不调用AI。</p>
    <p>资料中的机制必须使用本次所选规则准确ID；未选中、未处理完整或依据不足保持未知。候选匹配不是确认漏洞，开发资料也不是独立准确率证明。</p>
    {error&&<p className="sec-error" role="alert">{error}</p>}
    {!ready&&<p>还需要同一快照的可核任务结果及本机评价资料；不借用其他运行的成绩。</p>}
    <label><input type="checkbox" style={{display:'inline-block',width:'auto',marginRight:8}} disabled={!ready||busy} checked={confirmed}
      onChange={e=>setConfirmation(e.target.checked?key:null)}/>仅对照并保存当前资料与这次任务，不执行新检查</label>
    <button type="button" className="secondary" disabled={!ready||busy||!confirmed} onClick={evaluate}>{busy?'正在核对实际原件…':'保存本次真实任务对照'}</button>
    {report&&<article className="engine-integration-evidence" aria-label="当前任务逐例效果结果">
      <h4>对照结果与覆盖缺口</h4><p>任务 <code>{result.task_id}</code> · 原结果SHA256 <code>{result.result_sha256}</code></p>
      <p>资料SHA256 <code>{result.dataset_sha256}</code> · 评价原件SHA256 <code>{result.sha256}</code></p>
      <details><summary>本次准确引擎、规则和函数模型身份</summary><dl>
        <dt>对照方法</dt><dd>{report.method_version}</dd>
        <dt>引擎版本</dt><dd>{report.run_binding.engine_version}</dd>
        <dt>规则包</dt><dd>{report.run_binding.rule_pack}</dd>
        <dt>适配器版本</dt><dd>{report.run_binding.adapter_version}</dd>
        <dt>完整组合SHA256</dt><dd><code>{report.run_binding.composition_sha256}</code></dd>
        <dt>规则包SHA256</dt><dd><code>{report.run_binding.rule_pack_sha256}</code></dd>
        <dt>函数模型包SHA256</dt><dd><code>{report.run_binding.model_pack_sha256}</code></dd>
        <dt>本次输入清单SHA256</dt><dd><code>{report.run_binding.input_sha256}</code></dd>
      </dl></details>
      <p>观察到候选 {report.candidate_observed_count} 条；未纳入预期的候选 {report.unlabelled_candidate_ids.length} 条。</p>
      <ul>{Object.entries(evaluationOutcomes).map(([id,title])=><li key={id}>{title}：{report.counts[id]}</li>)}</ul>
      <p><strong>无独立准确率结论 · 无正式发布资格。</strong>未知不是正常；候选仍需结合接口条件复核，未自动生成获准经验或激活规则。</p>
      <div className="engine-integration-table"><table><thead><tr><th>用例/规则/位置</th><th>对照与处理</th><th>缺口及原件定位</th></tr></thead><tbody>
        {report.cases.map(row=><tr key={row.case_id}><td><strong>{row.case_id}</strong><small>{row.mechanism}</small><code>{row.path}</code></td>
          <td>{evaluationOutcomes[row.outcome]}<small>{row.processing_complete?'本次选定机制处理完整':'处理未闭合，不能视为完整覆盖'}</small><small>关联候选：{row.candidate_ids.length}</small></td>
          <td><ul>{row.reasons.map((reason,index)=><li key={index}>{String(reason)}</li>)}</ul>
            {row.evidence.map((ref,index)=><small key={index}><code>{ref.pointer}</code> · SHA256 {ref.artifact_sha256}</small>)}</td></tr>)}
      </tbody></table></div>
      <details><summary>资料资格与实际处理分母</summary><pre>{JSON.stringify({qualification:report.qualification,coverage_summary:report.coverage_summary},null,2)}</pre></details>
      <a href={result.download_url} download>下载这份准确任务对照原件</a>
    </article>}
  </section>;
}
