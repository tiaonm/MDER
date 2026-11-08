// 显式新包的前端纯状态验证：不发HTTP、不启动或构建任何应用。
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  I3_QUERY_REVISION, I3_QUERY_PACK, I3_PIPELINE_REVISION, I3_PIPELINE_PACK,
  nativeRevision, nativeCandidateChoices, nativeSelectionBody, bindNativeReadiness,
  nativeRunBody, restoreNativePending, nativePendingMatches, nativeRunKey,
} from '../../../apps/frontend/src/security/native-selection-state.mjs';

const revision=I3_QUERY_REVISION,snapshot='ss-d141',sha='a'.repeat(64),other='b'.repeat(64);
const rules=['native.command','native.path','native.sql','native.ssrf'];
const spec={engine_revision:revision,rule_pack:I3_QUERY_PACK,
  adapter_version:'native-i3-adapter/0.1.0-rc1',composition_sha256:sha,
  rule_pack_sha256:sha,model_pack_sha256:sha,selected_rules:rules};
const ready={snapshot_id:snapshot,ready:true,expected_plan_sha256:sha,expected_selection_sha256:other,
  selection:{specification:spec},tool:{...spec}};
const run=()=>nativeRunBody(ready,snapshot,revision,true);
const pending=()=>({key:'native:d141-pending',body:run()});

test('new exact revision and pack remain distinct from E0013',()=>{
  assert.equal(revision,'e0014-i3');assert.equal(I3_QUERY_PACK,'e-development-mechanisms/0.2.2-rc1');
  assert.notEqual(I3_QUERY_PACK,I3_PIPELINE_PACK);assert.equal(nativeRevision(revision),revision);
});
test('new directory label is local and cannot assert production approval',()=>{
  const [choice]=nativeCandidateChoices([{revision,label:'production',ready:true,pack:I3_PIPELINE_PACK}]);
  assert.equal(choice.label,'I3 查询与命令链路修订（工程候选）');assert.equal(choice.pack,I3_QUERY_PACK);
});
test('all previous public revisions stay separate without implicit latest',()=>{
  const old=['e0007-i2','e0008-i3','e0010-i3','e0011-i3','e0012-i3','e0013-i3'];
  assert.deepEqual(old.map(nativeRevision),old);assert.equal(nativeRevision(''),'');
  assert.throws(()=>nativeRevision('latest'));assert.throws(()=>nativeRevision('e0015-i3'));
});
test('missing selected catalogue entry stays unavailable rather than borrowing old ready',()=>{
  const values=nativeCandidateChoices([{revision:I3_PIPELINE_REVISION,ready:true}],revision);
  assert.equal(values.find(x=>x.revision===revision).ready,false);
});
test('directory false and absent readiness are not promoted',()=>{
  assert.equal(nativeCandidateChoices([{revision,ready:false}])[0].ready,false);
  assert.equal(Object.hasOwn(nativeCandidateChoices([{revision}])[0],'ready'),false);
});
test('duplicate entries and internal compatibility identities are rejected',()=>{
  assert.throws(()=>nativeCandidateChoices([{revision},{revision}]));
  assert.deepEqual(nativeCandidateChoices([{revision:'e0014-i3-compat',ready:true}]),[]);
});
test('new selection is explicit and empty or duplicate rules are not widened',()=>{
  assert.deepEqual(nativeSelectionBody(revision,null),{schema:'security-native-select-request/v2',
    engine_revision:revision,selected_rules:null});
  assert.throws(()=>nativeSelectionBody(revision,[]));
  assert.throws(()=>nativeSelectionBody(revision,['native.sql','native.sql']));
});
test('exact ready selection can run only its snapshot and revision',()=>{
  assert.equal(bindNativeReadiness(ready,snapshot,revision).value,ready);
  assert.throws(()=>bindNativeReadiness(ready,'ss-other',revision));
  assert.throws(()=>bindNativeReadiness(ready,snapshot,I3_PIPELINE_REVISION));
});
test('new revision cannot carry old pack even if hashes are equal',()=>{
  const value=structuredClone(ready);value.selection.specification.rule_pack=I3_PIPELINE_PACK;
  assert.throws(()=>bindNativeReadiness(value,snapshot,revision));
});
test('missing or contradictory composition identity is rejected',()=>{
  for(const key of ['composition_sha256','rule_pack_sha256','model_pack_sha256']){
    const value=structuredClone(ready);delete value.selection.specification[key];
    assert.throws(()=>bindNativeReadiness(value,snapshot,revision));
    const conflict=structuredClone(ready);conflict.tool[key]='c'.repeat(64);
    assert.throws(()=>bindNativeReadiness(conflict,snapshot,revision));
  }
});
test('new pending cannot migrate into old version or another snapshot',()=>{
  const value=pending();assert.equal(restoreNativePending(value,'ss-other'),null);
  assert.equal(nativePendingMatches(value,ready,snapshot,I3_PIPELINE_REVISION),false);
  const old=structuredClone(value);old.body.engine_revision=I3_PIPELINE_REVISION;
  assert.equal(nativePendingMatches(old,ready,snapshot,revision),false);
});
test('pending restores its exact version without mutating the saved request',()=>{
  const original=pending(),restored=restoreNativePending(original,snapshot);
  assert.equal(nativePendingMatches(restored,ready,snapshot,revision),true);
  restored.body.selected_rules.pop();assert.equal(original.body.selected_rules.length,4);
});
test('confirmation and ready flags cannot be forged through truthy strings',()=>{
  for(const value of [false,undefined,'true',1])assert.throws(()=>nativeRunBody(ready,snapshot,revision,value));
  const value=structuredClone(ready);value.ready=false;
  assert.throws(()=>nativeRunBody(value,snapshot,revision,true));
});
test('stable run keys distinguish new and old selected revisions',async()=>{
  const attempt='12345678-1234-4123-a123-123456789012',a=run(),b=structuredClone(a);
  b.engine_revision=I3_PIPELINE_REVISION;
  assert.equal(await nativeRunKey(a,attempt),await nativeRunKey(a,attempt));
  assert.notEqual(await nativeRunKey(a,attempt),await nativeRunKey(b,attempt));
});
