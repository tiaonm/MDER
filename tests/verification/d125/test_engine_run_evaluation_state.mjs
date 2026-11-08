// D125前端纯状态控制；不运行源码检测/服务，也不将工程结果当真实安全准确率。
import test from 'node:test';
import assert from 'node:assert/strict';
import {bindRunEvaluation,currentRunEvaluation,evaluationDatasetToken,evaluationOutcomes,
  runEvaluationBody,runEvaluationRequestKey,runEvaluationScopeKey} from '../../../apps/frontend/src/security/engine-run-evaluation-state.mjs';

const sha='a'.repeat(64),other='b'.repeat(64),id='eer-'+'c'.repeat(64);
const dataset={schema:'security-engine-evaluation-dataset/1',workspace:'engineering',id:'data-only',name:'良性工程资料',
  files:[{path:'sample.py',content_base64:'YWxwaGE9MQo='}],cases:[{id:'case-one',path:'sample.py',mechanism:'native.sql',expected:'positive'}],
  separation:{purpose:'regression',used_for_development:true}};
const view={snapshot_id:'ss-source',task_id:'st-task',available:true,dispatch_allowed:false,selected_run:{id:'st-task',result_sha256:sha}};
const scope={snapshotId:view.snapshot_id,taskId:view.task_id,resultSha:sha,datasetToken:evaluationDatasetToken(dataset)};
const report={method_version:'source-run-comparison/0.1.1',run_binding:{workspace:dataset.workspace,task_id:view.task_id,snapshot_id:view.snapshot_id,
  engine_version:'native-source/0.2.0-rc1',result_sha256:sha,input_sha256:other,rule_pack:'e-development-mechanisms/0.1.0-rc1',
  adapter_version:'native-i2-adapter/0.1.0-rc1',composition_sha256:other,rule_pack_sha256:sha,model_pack_sha256:other},
  counts:{tp:0,fp:0,fn:0,tn:0,gap_matched:0,gap_mismatch:0,unknown:1},cases:[{case_id:'case-one',path:'sample.py',mechanism:'native.sql',expected:'positive',
  outcome:'unknown',candidate_ids:['candidate-engineering'],processing_complete:false,reasons:['partial_static'],evidence:[{artifact_sha256:sha,pointer:'/observations/0'}]}],
  candidate_observed_count:1,unlabelled_candidate_ids:[],qualification:{independent_eligible:false},metrics:{eligible:false,precision:null,recall:null},
  coverage_summary:{partial:1},production_admission:false,model_calls:0};
const record={schema:'security-engine-run-evaluation-record/1',version:'source-run-evaluation-records/0.1.1',id,snapshot_id:view.snapshot_id,task_id:view.task_id,dataset_sha256:other,result_sha256:sha,
  report,sha256:other,download_url:`/api/security/v1/projects/${view.snapshot_id}/engine-integration/evaluations/${id}`};
const clone=value=>structuredClone(value);
const body=()=>runEvaluationBody(view,view.snapshot_id,dataset,true);
const badRecord=mutate=>{const value=clone(record);mutate(value);assert.throws(()=>bindRunEvaluation(value,scope));};

test('only exact source request fields are sent',()=>assert.deepEqual(Object.keys(body()).sort(),['dataset','expected_result_sha256','schema','task_id']));
test('request never invents observation coverage or complete flags',()=>{
  const value=body();assert.equal(value.schema,'security-engine-run-evaluation-request/1');
  for(const key of ['observations','coverage','completed','artifacts_verified','review_context'])assert.equal(Object.hasOwn(value,key),false);
});
test('explicit confirmation is required before submission',()=>{for(const confirmation of [false,null,undefined,1,'true'])
  assert.throws(()=>runEvaluationBody(view,view.snapshot_id,dataset,confirmation));});
test('unavailable result is never treated as zero issues',()=>assert.throws(()=>runEvaluationBody({...view,available:false},view.snapshot_id,dataset,true)));
test('foreign snapshot cannot submit current task',()=>assert.throws(()=>runEvaluationBody(view,'ss-other',dataset,true)));
test('selected task must be exact requested task',()=>assert.throws(()=>runEvaluationBody({...view,selected_run:{...view.selected_run,id:'st-other'}},view.snapshot_id,dataset,true)));
test('missing result sha cannot submit',()=>assert.throws(()=>runEvaluationBody({...view,selected_run:{id:view.task_id}},view.snapshot_id,dataset,true)));
test('noncanonical result sha cannot submit',()=>assert.throws(()=>runEvaluationBody({...view,selected_run:{...view.selected_run,result_sha256:'A'.repeat(64)}},view.snapshot_id,dataset,true)));
test('dispatch permission does not substitute comparison-only action',()=>assert.throws(()=>runEvaluationBody({...view,dispatch_allowed:true},view.snapshot_id,dataset,true)));
test('dataset must be nonempty structured manifest',()=>{for(const value of [null,[],{},'not-json'])assert.throws(()=>evaluationDatasetToken(value));});
test('extra dataset result fields are rejected',()=>assert.throws(()=>evaluationDatasetToken({...dataset,observations:[]})));
test('unknown dataset schema is not guessed',()=>assert.throws(()=>evaluationDatasetToken({...dataset,schema:'other'})));
test('empty files cannot produce zero-file success',()=>assert.throws(()=>evaluationDatasetToken({...dataset,files:[]})));
test('empty cases cannot produce empty denominator success',()=>assert.throws(()=>evaluationDatasetToken({...dataset,cases:[]})));
test('oversize dataset is rejected before POST',()=>assert.throws(()=>evaluationDatasetToken({...dataset,name:'x'.repeat(2*1024*1024)})));
test('nonfinite JSON fields are rejected',()=>assert.throws(()=>evaluationDatasetToken({...dataset,separation:{budget:NaN}})));
test('undefined hidden values are rejected',()=>assert.throws(()=>evaluationDatasetToken({...dataset,name:undefined})));
test('stable canonical dataset ignores object insertion order',()=>assert.equal(evaluationDatasetToken({...dataset,name:dataset.name}),evaluationDatasetToken(dataset)));
test('input dataset is not mutated by request construction',()=>{const old=clone(dataset);const value=body();value.dataset.name='changed';assert.deepEqual(dataset,old);});
test('same exact comparison preserves deterministic idempotency identity',async()=>{
  const key=await runEvaluationRequestKey(body());assert.match(key,/^engine-evaluation-v1\.1:[a-f0-9]{64}$/);assert.equal(await runEvaluationRequestKey(clone(body())),key);
});
test('body order cannot cause duplicate comparison request',async()=>{
  const value=body();assert.equal(await runEvaluationRequestKey({dataset:value.dataset,task_id:value.task_id,schema:value.schema,expected_result_sha256:sha}),await runEvaluationRequestKey(value));
});
test('new dataset produces different command identity',async()=>{
  const a=body(),b=body();b.dataset.name+='2';assert.notEqual(await runEvaluationRequestKey(a),await runEvaluationRequestKey(b));
});
test('new result digest produces different command identity',async()=>{
  const a=body(),b={...body(),expected_result_sha256:other};assert.notEqual(await runEvaluationRequestKey(a),await runEvaluationRequestKey(b));
});
test('client cannot add arbitrary review flags to command identity',async()=>assert.rejects(runEvaluationRequestKey({...body(),approved:true})));
test('valid unknown result remains unknown with candidate preserved',()=>{
  const value=bindRunEvaluation(record,scope).value;assert.equal(value.report.counts.unknown,1);assert.equal(value.report.candidate_observed_count,1);
});
test('foreign response snapshot is rejected',()=>badRecord(value=>value.snapshot_id='ss-other'));
test('foreign response task is rejected',()=>badRecord(value=>value.task_id='st-other'));
test('changed source result cannot inherit evaluation',()=>badRecord(value=>value.result_sha256=other));
test('missing dataset digest is rejected',()=>badRecord(value=>delete value.dataset_sha256));
test('missing record digest is rejected',()=>badRecord(value=>delete value.sha256));
test('noncanonical record id is rejected',()=>badRecord(value=>value.id='evaluation-author-label'));
test('cross-origin download is rejected',()=>badRecord(value=>value.download_url='https://example.test'+value.download_url));
test('foreign download path is rejected',()=>badRecord(value=>value.download_url=value.download_url.replace('ss-source','ss-other')));
test('query-added download path is rejected',()=>badRecord(value=>value.download_url+='?ref=other'));
test('production admission cannot arrive through result counts',()=>badRecord(value=>value.report.production_admission=true));
test('model calls must remain zero',()=>badRecord(value=>value.report.model_calls=1));
test('independent metrics cannot be claimed in this unreviewed route',()=>badRecord(value=>value.report.metrics={eligible:true,precision:1,recall:1}));
test('null precision is not guessed as one',()=>badRecord(value=>value.report.metrics.precision=1));
test('missing unknown count is rejected',()=>badRecord(value=>delete value.report.counts.unknown));
test('per-case denominator must match declared counts',()=>badRecord(value=>value.report.counts.unknown=0));
test('negative counters are rejected',()=>badRecord(value=>value.report.counts.tp=-1));
test('empty result cases cannot imply complete',()=>badRecord(value=>value.report.cases=[]));
test('duplicate case ids cannot double denominator',()=>badRecord(value=>value.report.cases.push(clone(value.report.cases[0]))));
test('unrequested case is rejected',()=>badRecord(value=>value.report.cases[0].case_id='another'));
test('wrong rule cannot be displayed for requested case',()=>badRecord(value=>value.report.cases[0].mechanism='native.ssrf'));
test('changed expected value cannot be displayed as original',()=>badRecord(value=>value.report.cases[0].expected='normal'));
test('case source path must match selected manifest',()=>badRecord(value=>value.report.cases[0].path='foreign.py'));
test('unknown outcome is rejected instead of translated as passed',()=>badRecord(value=>value.report.cases[0].outcome='passed'));
test('processing completeness must be boolean',()=>badRecord(value=>value.report.cases[0].processing_complete='true'));
test('evidence digest is required',()=>badRecord(value=>value.report.cases[0].evidence[0].artifact_sha256='bad'));
test('evidence pointer must be original JSON pointer',()=>badRecord(value=>value.report.cases[0].evidence[0].pointer='free-text'));
test('unknown reasons must remain text not hidden object',()=>badRecord(value=>value.report.cases[0].reasons=[{}]));
test('late record is hidden on new task snapshot result or dataset',()=>{
  const bound=bindRunEvaluation(record,scope);assert.equal(currentRunEvaluation(bound,scope),record);
  for(const change of [{snapshotId:'ss-other'},{taskId:'st-other'},{resultSha:other},{datasetToken:evaluationDatasetToken({...dataset,name:'new'})}])
    assert.equal(currentRunEvaluation(bound,{...scope,...change}),null);
});
test('scope tuple does not collide on separators',()=>assert.notEqual(runEvaluationScopeKey({...scope,taskId:'a:b',snapshotId:'c'}),runEvaluationScopeKey({...scope,taskId:'b',snapshotId:'c:a'})));
test('all seven outcome labels separate unknown and exact mechanism normal control',()=>{
  assert.equal(Object.keys(evaluationOutcomes).length,7);assert.match(evaluationOutcomes.unknown,/未知/);assert.match(evaluationOutcomes.tn,/本机制/);
});

// 运行身份新增约束必须由真实回执提供；旧1.0记录仍可下载，但不能充当本次1.1新POST回执。
test('method binding keeps exact engine rule adapter and all digests',()=>{
  const value=bindRunEvaluation(record,scope).value;
  assert.deepEqual(value.report.run_binding,report.run_binding);assert.equal(value.report.method_version,'source-run-comparison/0.1.1');
});
test('missing run binding cannot borrow the selected result digest',()=>badRecord(value=>delete value.report.run_binding));
test('null run binding is not defaulted',()=>badRecord(value=>value.report.run_binding=null));
test('foreign bound workspace is rejected',()=>badRecord(value=>value.report.run_binding.workspace='foreign'));
test('empty workspace cannot match missing source identity',()=>badRecord(value=>value.report.run_binding.workspace=''));
test('foreign bound snapshot is rejected',()=>badRecord(value=>value.report.run_binding.snapshot_id='ss-other'));
test('foreign bound task is rejected',()=>badRecord(value=>value.report.run_binding.task_id='st-other'));
test('bound result digest must match outer original digest',()=>badRecord(value=>value.report.run_binding.result_sha256=other));
test('old record method is not accepted for new strict POST',()=>badRecord(value=>value.report.method_version='source-run-comparison/0.1.0'));
test('old record layer is not accepted for new strict POST',()=>badRecord(value=>value.version='source-run-evaluation-records/0.1.0'));
test('extra current approval flag cannot enter run identity',()=>badRecord(value=>value.report.run_binding.approved=true));
for(const field of ['result_sha256','input_sha256','composition_sha256','rule_pack_sha256','model_pack_sha256']){
  test(`missing exact ${field} is rejected`,()=>badRecord(value=>delete value.report.run_binding[field]));
  test(`noncanonical exact ${field} is rejected`,()=>badRecord(value=>value.report.run_binding[field]='Z'.repeat(64)));
}
for(const field of ['engine_version','rule_pack','adapter_version']){
  test(`empty ${field} cannot be inferred from old installation`,()=>badRecord(value=>value.report.run_binding[field]='   '));
  test(`control character in ${field} is rejected`,()=>badRecord(value=>value.report.run_binding[field]='version\nother'));
}
test('new domain preserves same digest but cannot hit old request key',async()=>{
  const key=await runEvaluationRequestKey(body());assert.notEqual(key,key.replace('engine-evaluation-v1.1:','engine-evaluation:'));
  assert.ok(key.length<=128);
});
