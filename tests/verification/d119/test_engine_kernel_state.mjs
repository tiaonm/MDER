// D119 M前端纯状态/幂等契约，不执行E纯核、不运行引擎，也不冒充真实源码经验已获得机制映射。
import test from 'node:test';
import assert from 'node:assert/strict';
import {bindKernelDraft,currentKernelDraft,kernelDecisions,kernelDraftBody,kernelDraftRequestKey,kernelExperiences,
  kernelLanguages,kernelMechanisms,kernelReason,kernelScopeKey} from '../../../apps/frontend/src/security/kernel-draft-state.mjs';

const sha='1'.repeat(64),other='2'.repeat(64),id='ekd-'+'3'.repeat(64);
const experience={id:'aix-source:2',title:'有条件源码意见',scope:{languages:['python','javascript']}};
const view={snapshot_id:'ss-project',available:true,task_id:'st-source',view_sha256:sha,dispatch_allowed:false,
  experience:{languages:['python','javascript'],items:[experience]}};
const intent={mechanism:'request-code-write',language:'python',exception_codes:[],targets:[]};
const scope={snapshotId:view.snapshot_id,viewSha:sha,taskId:view.task_id,experienceVersion:experience.id,
  mechanism:intent.mechanism,language:intent.language};
const record={schema:'security-engine-kernel-draft/1',snapshot_id:view.snapshot_id,task_id:view.task_id,
  experience_version:experience.id,view_sha256:sha,id,sha256:other,executable:false,production_admission:false,model_calls:0,
  result:{draft:{identity:'E-private-draft',decision:'manual_implementation',reason:'source_mechanism_mapping_not_approved',
    executable:false,production_admission:false,kernel:{version:'pure-kernel/1',implementation_sha256:sha}}},
  download_url:`/api/security/v1/projects/${view.snapshot_id}/engine-integration/kernel-drafts/${id}`};
const clone=value=>structuredClone(value);

test('only four explicit mechanisms offered',()=>assert.deepEqual(Object.keys(kernelMechanisms),[
  'request-code-write','sql-query-structure','outbound-destination','shell-command-text']));
test('three exact E decision categories are retained',()=>assert.deepEqual(Object.keys(kernelDecisions),[
  'existing_recipe','new_model','manual_implementation']));
test('valid server-approved items do not need a client-only eligible flag',()=>assert.equal(kernelExperiences(view,view.snapshot_id)[0],experience));
test('missing view offers no inherited experience',()=>assert.deepEqual(kernelExperiences(null,view.snapshot_id),[]));
test('undefined view is safe even when requested identity is missing',()=>assert.deepEqual(kernelExperiences(undefined,undefined),[]));
test('other snapshot offers no inherited experience',()=>assert.deepEqual(kernelExperiences(view,'ss-other'),[]));
test('unavailable analysis offers no experience drafting',()=>assert.deepEqual(kernelExperiences({...view,available:false},view.snapshot_id),[]));
test('missing digest cannot grant drafting',()=>assert.deepEqual(kernelExperiences({...view,view_sha256:undefined},view.snapshot_id),[]));
test('missing task cannot grant drafting',()=>assert.deepEqual(kernelExperiences({...view,task_id:null},view.snapshot_id),[]));
test('languages are intersection of approved scope and target context',()=>assert.deepEqual(kernelLanguages({
  ...view,experience:{...view.experience,languages:['javascript','java']}},experience.id),['javascript']));
test('unsupported languages are never invented',()=>assert.deepEqual(kernelLanguages({...view,experience:{languages:['java'],
  items:[{...experience,scope:{languages:['java']}}]}},experience.id),[]));
test('missing language source is not inferred from title',()=>assert.deepEqual(kernelLanguages({...view,experience:{languages:['python'],
  items:[{...experience,scope:{}}]}},experience.id),[]));
test('missing target languages do not default to all',()=>assert.deepEqual(kernelLanguages({...view,experience:{items:[experience]}},experience.id),[]));
test('unknown experience cannot acquire languages',()=>assert.deepEqual(kernelLanguages(view,'aix-other:2'),[]));
test('exact scoped request has only the closed fields',()=>assert.deepEqual(kernelDraftBody(view,view.snapshot_id,experience.id,intent,true),{
  schema:'security-engine-kernel-draft-request/1',task_id:view.task_id,experience_version:experience.id,
  expected_view_sha256:sha,intent}));
test('confirmation must be explicit true',()=>{for(const value of [false,undefined,1,'true'])
  assert.throws(()=>kernelDraftBody(view,view.snapshot_id,experience.id,intent,value));});
test('cross snapshot request is blocked before POST',()=>assert.throws(()=>kernelDraftBody(view,'ss-other',experience.id,intent,true)));
test('unknown experience cannot be submitted',()=>assert.throws(()=>kernelDraftBody(view,view.snapshot_id,'other:1',intent,true)));
test('same item old revision cannot be submitted',()=>assert.throws(()=>kernelDraftBody(view,view.snapshot_id,'aix-source:1',intent,true)));
test('unknown mechanism is not silently mapped',()=>assert.throws(()=>kernelDraftBody(view,view.snapshot_id,experience.id,{...intent,mechanism:'arbitrary-code'},true)));
test('unshared language is rejected',()=>assert.throws(()=>kernelDraftBody({...view,experience:{...view.experience,languages:['javascript']}},view.snapshot_id,experience.id,intent,true)));
test('client cannot submit permit or mapping fields',()=>{for(const added of [{permit:true},{approved_mapping:true},{module_path:'outside'}])
  assert.throws(()=>kernelDraftBody(view,view.snapshot_id,experience.id,{...intent,...added},true));});
test('client cannot invent exception codes',()=>assert.throws(()=>kernelDraftBody(view,view.snapshot_id,experience.id,{...intent,exception_codes:['skip']},true)));
test('client cannot add targets',()=>assert.throws(()=>kernelDraftBody(view,view.snapshot_id,experience.id,{...intent,targets:['other']},true)));
test('client cannot replace empty lists with null',()=>assert.throws(()=>kernelDraftBody(view,view.snapshot_id,experience.id,{...intent,targets:null},true)));
test('GET with dispatch permission does not grant draft action',()=>assert.throws(()=>kernelDraftBody({...view,dispatch_allowed:true},view.snapshot_id,experience.id,intent,true)));
test('same request reuses bounded deterministic key',async()=>{
  const body=kernelDraftBody(view,view.snapshot_id,experience.id,intent,true),a=await kernelDraftRequestKey(body);
  assert.match(a,/^engine-kernel:[0-9a-f]{64}$/);assert.ok(a.length<=128);assert.equal(await kernelDraftRequestKey(clone(body)),a);
});
test('object insertion order does not change same intent key',async()=>{
  const body=kernelDraftBody(view,view.snapshot_id,experience.id,intent,true);
  assert.equal(await kernelDraftRequestKey({...body,intent:{targets:[],exception_codes:[],language:'python',mechanism:'request-code-write'}}),await kernelDraftRequestKey(body));
});
test('changed view gets different request identity',async()=>{
  const body=kernelDraftBody(view,view.snapshot_id,experience.id,intent,true);
  assert.notEqual(await kernelDraftRequestKey({...body,expected_view_sha256:other}),await kernelDraftRequestKey(body));
});
test('changed mechanism gets different request identity',async()=>{
  const body=kernelDraftBody(view,view.snapshot_id,experience.id,intent,true);
  assert.notEqual(await kernelDraftRequestKey({...body,intent:{...intent,mechanism:'sql-query-structure'}}),await kernelDraftRequestKey(body));
});
test('changed language gets different request identity',async()=>{
  const body=kernelDraftBody(view,view.snapshot_id,experience.id,intent,true);
  assert.notEqual(await kernelDraftRequestKey({...body,intent:{...intent,language:'javascript'}}),await kernelDraftRequestKey(body));
});
test('changed experience version gets different request identity',async()=>{
  const body=kernelDraftBody(view,view.snapshot_id,experience.id,intent,true);
  assert.notEqual(await kernelDraftRequestKey({...body,experience_version:'aix-source:3'}),await kernelDraftRequestKey(body));
});
test('invalid digest cannot cause random fallback identity',async()=>{
  const body=kernelDraftBody(view,view.snapshot_id,experience.id,intent,true);
  await assert.rejects(kernelDraftRequestKey({...body,expected_view_sha256:'bad'}));
});
test('extra body permit cannot enter hashed submission',async()=>{
  const body=kernelDraftBody(view,view.snapshot_id,experience.id,intent,true);
  await assert.rejects(kernelDraftRequestKey({...body,permit:true}));
});
test('manual classification is accepted as a valid non-executable result',()=>assert.equal(bindKernelDraft(record,scope).value,record));
test('each exact category remains a draft rather than admitted detector',()=>{for(const decision of Object.keys(kernelDecisions)){
  const value=clone(record);value.result.draft.decision=decision;assert.equal(bindKernelDraft(value,scope).value.production_admission,false);
}});
test('unknown decision is not guessed',()=>{
  const value=clone(record);value.result.draft.decision='approved';assert.throws(()=>bindKernelDraft(value,scope));
});
test('missing reason is not silently marked success',()=>{
  const value=clone(record);value.result.draft.reason='';assert.throws(()=>bindKernelDraft(value,scope));
});
test('other snapshot response rejected',()=>assert.throws(()=>bindKernelDraft({...record,snapshot_id:'ss-other'},scope)));
test('other task response rejected',()=>assert.throws(()=>bindKernelDraft({...record,task_id:'st-other'},scope)));
test('other experience response rejected',()=>assert.throws(()=>bindKernelDraft({...record,experience_version:'other:2'},scope)));
test('other view response rejected',()=>assert.throws(()=>bindKernelDraft({...record,view_sha256:other},scope)));
test('outer record identity differs from E-private identity',()=>assert.notEqual(bindKernelDraft(record,scope).value.id,record.result.draft.identity));
test('noncanonical outer record id rejected',()=>assert.throws(()=>bindKernelDraft({...record,id:'E-private-draft'},scope)));
test('missing raw artifact digest rejected',()=>assert.throws(()=>bindKernelDraft({...record,sha256:undefined},scope)));
test('outer executable result rejected',()=>assert.throws(()=>bindKernelDraft({...record,executable:true},scope)));
test('outer production permission rejected',()=>assert.throws(()=>bindKernelDraft({...record,production_admission:true},scope)));
test('model calls must remain zero',()=>assert.throws(()=>bindKernelDraft({...record,model_calls:1},scope)));
test('nested executable draft rejected',()=>{const value=clone(record);value.result.draft.executable=true;assert.throws(()=>bindKernelDraft(value,scope));});
test('nested production permission rejected',()=>{const value=clone(record);value.result.draft.production_admission=true;assert.throws(()=>bindKernelDraft(value,scope));});
test('download must remain bound to exact local record',()=>{for(const download_url of [
  record.download_url.replace('ss-project','ss-other'),record.download_url+'?other=1','https://example.test'+record.download_url])
  assert.throws(()=>bindKernelDraft({...record,download_url},scope));});
test('new view or selection immediately hides old result',()=>{
  const bound=bindKernelDraft(record,scope);assert.equal(currentKernelDraft(bound,scope),record);
  for(const changed of [{snapshotId:'ss-other'},{viewSha:other},{taskId:'st-other'},{experienceVersion:'other:1'},
    {mechanism:'sql-query-structure'},{language:'javascript'}])assert.equal(currentKernelDraft(bound,{...scope,...changed}),null);
});
test('scope separator characters cannot create identical tuples',()=>assert.notEqual(kernelScopeKey({...scope,mechanism:'a:b',language:'c'}),kernelScopeKey({...scope,mechanism:'a',language:'b:c'})));
test('unapproved source mapping is explained without claiming failed test',()=>{
  assert.match(kernelReason('source_mechanism_mapping_not_approved'),/需要映射审核或人工实现/);
  assert.match(kernelReason('source_mechanism_mapping_not_approved'),/不是测试失败/);
});
test('unknown reason code remains visible rather than erased',()=>assert.equal(kernelReason('needs_specific_model'),'needs_specific_model'));
test('view and source records are not mutated by request construction',()=>{
  const before=clone(view),beforeIntent=clone(intent);kernelDraftBody(view,view.snapshot_id,experience.id,intent,true);
  assert.deepEqual(view,before);assert.deepEqual(intent,beforeIntent);
});
