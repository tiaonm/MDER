// D118纯前端状态契约：只证明视图/准备身份与交互隔离，不是引擎效果、真实平台或独立保留集验收。
import test from 'node:test';
import assert from 'node:assert/strict';
import {artifactLinks,bindIntegration,bindPreparation,countLabel,currentIntegration,currentPreparation,
  integrationKey,preparationBody,preparationRequestKey,sectionLinks,candidateEvidencePath,bindCandidateEvidence,currentCandidateEvidence,
  checkEvaluationFile,evaluationPreviewBody,bindEvaluationPreview,currentEvaluationPreview} from '../../../apps/frontend/src/security/engine-integration-state.mjs';

const sha='1'.repeat(64),other='2'.repeat(64);
const scope={snapshotId:'ss-example',run:'st-run'};
const run={id:scope.run,status:'completed',usable:true,rule_pack:'native-source/0.2.0-rc1'};
const view={schema:'security-engine-integration-view/1',snapshot_id:scope.snapshotId,task_id:scope.run,
  available:true,dispatch_allowed:false,view_sha256:sha,runs:[run],selected_run:run,
  basis:{snapshot_id:scope.snapshotId},counts:{gaps:0,candidates:2},gaps:[]};
const preparation={schema:'security-engine-integration-preparation/1',snapshot_id:scope.snapshotId,
  task_id:scope.run,view_sha256:sha,dispatch_allowed:false,prepared:true};
const clone=value=>structuredClone(value);

test('same snapshot and exact run accepted',()=>assert.equal(bindIntegration(view,scope).value,view));
test('automatic run scope remains distinct from explicit scope',()=>assert.notEqual(integrationKey({...scope,run:''}),integrationKey(scope)));
test('scope keys cannot collide through separators',()=>assert.notEqual(integrationKey({snapshotId:'x:y',run:'z'}),integrationKey({snapshotId:'x',run:'y:z'})));
test('cross snapshot response rejected',()=>assert.throws(()=>bindIntegration({...view,snapshot_id:'ss-other'},scope)));
test('old run cannot silently become latest completed result',()=>assert.throws(()=>bindIntegration(view,{...scope,run:'st-old-failure'})));
test('missing schema rejected',()=>assert.throws(()=>bindIntegration({...view,schema:undefined},scope)));
test('unknown response version rejected',()=>assert.throws(()=>bindIntegration({...view,schema:'security-engine-integration-view/2'},scope)));
test('GET dispatch permission cannot be inferred or enabled',()=>{for(const flag of [true,undefined,0])assert.throws(()=>bindIntegration({...view,dispatch_allowed:flag},scope));});
test('missing view digest rejected',()=>assert.throws(()=>bindIntegration({...view,view_sha256:undefined},scope)));
test('noncanonical view digest rejected',()=>assert.throws(()=>bindIntegration({...view,view_sha256:'G'.repeat(64)},scope)));
test('missing run list rejected rather than showing zero',()=>assert.throws(()=>bindIntegration({...view,runs:undefined},scope)));
test('duplicate run ids rejected',()=>assert.throws(()=>bindIntegration({...view,runs:[run,{...run,status:'failed'}]},scope)));
test('run missing usability rejected',()=>assert.throws(()=>bindIntegration({...view,runs:[{...run,usable:undefined}]},scope)));
test('run status cannot be an object',()=>assert.throws(()=>bindIntegration({...view,runs:[{...run,status:{name:'completed'}}]},scope)));
test('empty status is not normal completion',()=>assert.throws(()=>bindIntegration({...view,runs:[{...run,status:''}]},scope)));
test('history and selected status cannot disagree',()=>assert.throws(()=>bindIntegration({...view,selected_run:{...run,status:'failed'}},scope)));
test('history and selected usability cannot disagree',()=>assert.throws(()=>bindIntegration({...view,selected_run:{...run,usable:false}},scope)));
test('rendered version metadata cannot contain object children',()=>assert.throws(()=>bindIntegration({...view,runs:[{...run,rule_pack:{id:'injected'}}]},scope)));
test('rendered method metadata must be inert text',()=>assert.throws(()=>bindIntegration({...view,method:{adapter_version:{name:'bad'}}},scope)));
test('rendered root notice must be text',()=>assert.throws(()=>bindIntegration({...view,notice:{message:'bad'}},scope)));
test('run identity rejects URL injection',()=>assert.throws(()=>bindIntegration({...view,runs:[{...run,id:'st/other'}]},scope)));
test('selected task must be in current source history',()=>assert.throws(()=>bindIntegration({...view,runs:[]},scope)));
test('selected run details must match current task',()=>assert.throws(()=>bindIntegration({...view,selected_run:{...run,id:'st-another'}},scope)));
test('available result must retain exact source basis',()=>assert.throws(()=>bindIntegration({...view,basis:{snapshot_id:'ss-other'}},scope)));
test('available result cannot borrow failed run usability',()=>assert.throws(()=>bindIntegration({...view,selected_run:{...run,usable:false}},scope)));
test('missing selected proof cannot become available',()=>assert.throws(()=>bindIntegration({...view,selected_run:null},scope)));
test('failed run selection remains readable without result projection',()=>{
  const failed={...run,status:'failed',usable:false};
  const value={...view,available:false,runs:[failed],selected_run:failed,basis:null,counts:null};
  assert.equal(bindIntegration(value,scope).value.selected_run.status,'failed');
});
test('no runs is explicitly unavailable rather than successful zero',()=>{
  const value={...view,available:false,task_id:null,runs:[],selected_run:null,basis:null,counts:null};
  assert.equal(bindIntegration(value,{...scope,run:''}).value.available,false);
});
test('negative result count rejected',()=>assert.throws(()=>bindIntegration({...view,counts:{gaps:-1}},scope)));
test('boolean result count rejected',()=>assert.throws(()=>bindIntegration({...view,counts:{gaps:true}},scope)));
test('string result count rejected',()=>assert.throws(()=>bindIntegration({...view,counts:{gaps:'0'}},scope)));
test('nonarray gaps rejected',()=>assert.throws(()=>bindIntegration({...view,gaps:{}},scope)));
test('render rechecks selected scope synchronously',()=>{
  const bound=bindIntegration(view,scope);
  assert.equal(currentIntegration(bound,{...scope,snapshotId:'ss-other'}),null);
  assert.equal(currentIntegration(bound,{...scope,run:'st-another'}),null);
  assert.equal(currentIntegration(bound,scope),view);
});
test('unknown count never becomes zero',()=>{for(const value of [undefined,null,NaN,-1,1.2,'0',true])assert.equal(countLabel(value),'未提供');});
test('genuine zero count stays distinguishable',()=>assert.equal(countLabel(0),'0'));
test('preparation requires explicit click confirmation',()=>{for(const confirmed of [false,null,undefined,1,'true'])assert.throws(()=>preparationBody(view,confirmed));});
test('preparation body binds exact view and run without execution fields',()=>assert.deepEqual(preparationBody(view,true),{
  schema:'security-engine-integration-prepare/1',task_id:scope.run,expected_view_sha256:sha}));
test('preparation key remains stable across copied view objects and remounts',()=>{
  assert.equal(preparationRequestKey(view),'engine-prepare:'+sha);
  assert.equal(preparationRequestKey(clone(view)),preparationRequestKey(view));
});
test('changed view identity gets a different preparation key',()=>assert.notEqual(preparationRequestKey(view),preparationRequestKey({...view,view_sha256:other})));
test('missing or invalid digest does not create a random fallback key',()=>{
  for(const value of [null,{...view,view_sha256:undefined},{...view,view_sha256:''},
    {...view,view_sha256:'BAD'},{...view,schema:'other'}])assert.throws(()=>preparationRequestKey(value));
});
test('preparation never accepts changed GET permissions',()=>assert.throws(()=>preparationBody({...view,dispatch_allowed:true},true)));
test('same scoped preparation is available',()=>assert.equal(currentPreparation(bindPreparation(preparation,scope,view),scope,view),preparation));
test('other task preparation rejected',()=>assert.throws(()=>bindPreparation({...preparation,task_id:'st-other'},scope,view)));
test('other snapshot preparation rejected',()=>assert.throws(()=>bindPreparation({...preparation,snapshot_id:'ss-other'},scope,view)));
test('changed method view invalidates old preparation',()=>assert.equal(currentPreparation(bindPreparation(preparation,scope,view),scope,{...view,view_sha256:other}),null));
test('stale preparation digest rejected',()=>assert.throws(()=>bindPreparation({...preparation,view_sha256:other},scope,view)));
test('prepared flag must be explicit boolean',()=>assert.throws(()=>bindPreparation({...preparation,prepared:'true'},scope,view)));
test('preparation response cannot allow dispatch',()=>assert.throws(()=>bindPreparation({...preparation,dispatch_allowed:true},scope,view)));
test('blocked preparation still displayed as not executed',()=>assert.equal(bindPreparation({...preparation,prepared:false},scope,view).value.prepared,false));
test('preparation follows explicit request-digest echo variant',()=>{
  const value={...preparation,view_sha256:undefined,expected_view_sha256:sha};
  assert.equal(bindPreparation(value,scope,view).value,value);
});
test('only registered same-origin exact-task artifacts are links',()=>{
  const valid={artifact:'result.json',sha256:sha,download_url:'/api/security/v1/tasks/st-run/artifacts/result.json'};
  assert.deepEqual(artifactLinks({...run,artifacts:[valid,
    {...valid,download_url:'https://outside.example/file'},
    {...valid,download_url:'javascript:alert(1)'},
    {...valid,download_url:'/api/security/v1/tasks/st-other/artifacts/result.json'},
    {...valid,download_url:valid.download_url+'?redirect=1'},
    {...valid,download_url:valid.download_url+'/../request.json'},
    {...valid,sha256:'bad'}]}),[valid]);
});
test('unknown artifact collection produces no fabricated links',()=>assert.deepEqual(artifactLinks(run),[]));
test('navigation goes to existing scoped components',()=>assert.deepEqual(sectionLinks(scope.snapshotId),{
  findings:'#security-findings-ss-example',map:'#security-map-ss-example',experience:'#security-ai-ss-example'}));
test('binding does not mutate input evidence',()=>{const before=clone(view);bindIntegration(view,scope);preparationBody(view,true);assert.deepEqual(view,before);});

const candidate={id:'obs-1',rule_id:'native.path',summary:'源码候选',result_sha256:other,
  evidence_url:'/api/security/v1/projects/ss-example/engine-integration/runs/st-run/candidates/obs-1'};
const evidence={schema:'security-engine-candidate-evidence/1',snapshot_id:scope.snapshotId,task_id:scope.run,
  candidate_id:candidate.id,basis:{snapshot_id:scope.snapshotId},candidate,result_sha256:other,sources:[
    {role:'sink',source:{path:'normal.py',untrusted_source:true,text:'def echo(value):\n    return value\n',
      span:{snapshot_id:scope.snapshotId,file_sha256:sha,start_line:1}}}]};
test('same candidate URL strips existing API base once',()=>assert.equal(candidateEvidencePath(candidate,scope,view),'/projects/ss-example/engine-integration/runs/st-run/candidates/obs-1'));
test('candidate URL cannot target another snapshot or task',()=>{
  for(const url of [candidate.evidence_url.replace('ss-example','ss-other'),candidate.evidence_url.replace('st-run','st-other'),
    candidate.evidence_url.replace('obs-1','obs-other'),'https://example.test'+candidate.evidence_url,
    candidate.evidence_url+'?other=1'])assert.throws(()=>candidateEvidencePath({...candidate,evidence_url:url},scope,view));
});
test('candidate list has explicit 25 row preview bound',()=>assert.throws(()=>bindIntegration({...view,candidates:Array(26).fill(candidate)},scope)));
test('candidate list cannot be object',()=>assert.throws(()=>bindIntegration({...view,candidates:{}},scope)));
test('candidate summary cannot be executable or structured markup child',()=>assert.throws(()=>bindIntegration({...view,candidates:[{...candidate,summary:{html:'untrusted'}}]},scope)));
test('matching candidate evidence accepted',()=>assert.equal(bindCandidateEvidence(evidence,scope,view,candidate).value,evidence));
test('candidate evidence schema is versioned',()=>assert.throws(()=>bindCandidateEvidence({...evidence,schema:'other'},scope,view,candidate)));
test('candidate evidence cannot cross snapshot',()=>assert.throws(()=>bindCandidateEvidence({...evidence,snapshot_id:'ss-other'},scope,view,candidate)));
test('candidate evidence cannot cross task',()=>assert.throws(()=>bindCandidateEvidence({...evidence,task_id:'st-other'},scope,view,candidate)));
test('candidate evidence cannot cross candidate',()=>assert.throws(()=>bindCandidateEvidence({...evidence,candidate_id:'obs-other'},scope,view,candidate)));
test('candidate evidence must bind original result bytes',()=>assert.throws(()=>bindCandidateEvidence({...evidence,result_sha256:sha},scope,view,candidate)));
test('unprovided expected result bytes do not become compatible',()=>assert.throws(()=>bindCandidateEvidence(evidence,scope,view,{...candidate,result_sha256:undefined})));
test('candidate object itself must have matching id',()=>assert.throws(()=>bindCandidateEvidence({...evidence,candidate:{...candidate,id:'other'}},scope,view,candidate)));
test('composition cannot change during evidence reading',()=>assert.throws(()=>bindCandidateEvidence({...evidence,basis:{snapshot_id:scope.snapshotId,composition_sha256:other}},scope,{...view,basis:{...view.basis,composition_sha256:sha}},candidate)));
test('function model cannot change during evidence reading',()=>assert.throws(()=>bindCandidateEvidence({...evidence,basis:{snapshot_id:scope.snapshotId,model_pack_sha256:other}},scope,{...view,basis:{...view.basis,model_pack_sha256:sha}},candidate)));
test('source snippet must be identified as untrusted data',()=>{
  const changed=clone(evidence);changed.sources[0].source.untrusted_source=false;
  assert.throws(()=>bindCandidateEvidence(changed,scope,view,candidate));
});
test('source snippet must retain exact snapshot identity',()=>{
  const changed=clone(evidence);changed.sources[0].source.span.snapshot_id='ss-other';
  assert.throws(()=>bindCandidateEvidence(changed,scope,view,candidate));
});
test('source snippet must retain file digest',()=>{
  const changed=clone(evidence);changed.sources[0].source.span.file_sha256='bad';
  assert.throws(()=>bindCandidateEvidence(changed,scope,view,candidate));
});
test('display text variant remains inert source',()=>{
  const changed=clone(evidence);changed.sources[0].source.display_text=changed.sources[0].source.text;delete changed.sources[0].source.text;
  assert.equal(bindCandidateEvidence(changed,scope,view,candidate).value,changed);
});
test('later evidence cannot replace new candidate or new method view',()=>{
  const bound=bindCandidateEvidence(evidence,scope,view,candidate);
  assert.equal(currentCandidateEvidence(bound,scope,view,candidate.id),evidence);
  assert.equal(currentCandidateEvidence(bound,scope,view,'obs-other'),null);
  assert.equal(currentCandidateEvidence(bound,scope,{...view,view_sha256:other},candidate.id),null);
  assert.equal(currentCandidateEvidence(bound,{...scope,run:'st-other'},view,candidate.id),null);
});
test('missing precise source does not invent a snippet',()=>assert.deepEqual(bindCandidateEvidence({...evidence,sources:[]},scope,view,candidate).value.sources,[]));
test('evaluation file is checked locally before upload',()=>{
  const file={name:'source-expectations.json',size:128};assert.equal(checkEvaluationFile(file),file);
});
test('non-JSON file, empty file, and above 2MiB rejected',()=>{
  for(const file of [{name:'a.txt',size:1},{name:'a.json',size:0},{name:'a.json',size:2*1024*1024+1},
    {name:'a.json',size:'1024'},null])assert.throws(()=>checkEvaluationFile(file));
});
test('JSON file exactly 2MiB remains within client bound',()=>assert.equal(checkEvaluationFile({name:'a.JSON',size:2*1024*1024}).size,2*1024*1024));
test('preview request contains only frozen dataset object',()=>{
  const dataset={schema:'example',files:[],cases:[]};assert.deepEqual(evaluationPreviewBody(dataset),{dataset});
});
test('preview does not accept URL, array or null as dataset',()=>{for(const value of ['https://example.test/data',[],null])assert.throws(()=>evaluationPreviewBody(value));});
const preview={schema:'security-engine-evaluation-preview/1',snapshot_id:scope.snapshotId,production_eligible:false,
  file_count:2,case_count:4,manifest_sha256:sha};
test('preview receipt is file and snapshot scoped',()=>assert.equal(bindEvaluationPreview(preview,scope,'file-1').value,preview));
test('preview is not official admission even when all structures valid',()=>assert.equal(bindEvaluationPreview(preview,scope,'file-1').value.production_eligible,false));
test('server cannot promote a file precheck to production eligible',()=>assert.throws(()=>bindEvaluationPreview({...preview,production_eligible:true},scope,'file-1')));
test('preview cannot use another project',()=>assert.throws(()=>bindEvaluationPreview({...preview,snapshot_id:'ss-other'},scope,'file-1')));
test('preview requires exact manifest digest',()=>assert.throws(()=>bindEvaluationPreview({...preview,manifest_sha256:'bad'},scope,'file-1')));
test('preview missing or negative counts do not become zeros',()=>{
  for(const changed of [{file_count:undefined},{case_count:-1},{case_count:'4'}])assert.throws(()=>bindEvaluationPreview({...preview,...changed},scope,'file-1'));
});
test('changed local file hides previous preview immediately',()=>{
  const bound=bindEvaluationPreview(preview,scope,'file-1');assert.equal(currentEvaluationPreview(bound,scope,'file-1'),preview);
  assert.equal(currentEvaluationPreview(bound,scope,'file-2'),null);
  assert.equal(currentEvaluationPreview(bound,{...scope,run:'st-other'},'file-1'),null);
});
