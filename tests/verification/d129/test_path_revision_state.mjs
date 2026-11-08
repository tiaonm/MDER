// 只验证路径修订的显式版本与待确认身份，不发HTTP、不执行目标或模型。
import test from 'node:test';
import assert from 'node:assert/strict';
import {I2_REVISION,I3_REVISION,I3_REPAIR_REVISION,I3_PROJECT_REVISION,I3_PATH_REVISION,I3_PACK,
  nativeRevision,nativeCandidateChoices,nativeSelectionBody,bindNativeReadiness,nativeRunBody,
  nativeScopeKey,restoreNativePending,pendingRevision,nativePendingMatches,nativeRunKey}
  from '../../../apps/frontend/src/security/native-selection-state.mjs';

const revision=I3_PATH_REVISION,snapshot='ss-path-repair',sha='c'.repeat(64);
const prior=[I2_REVISION,I3_REVISION,I3_REPAIR_REVISION,I3_PROJECT_REVISION];
const rules=['native.command','native.path','native.sql','native.ssrf'];
const copy=value=>structuredClone(value);
const ready={snapshot_id:snapshot,ready:true,expected_plan_sha256:sha,expected_selection_sha256:sha,
  tool:{rules:rules.map(id=>({id}))},selection:{specification:{engine_revision:revision,rule_pack:I3_PACK,
    adapter_version:'native-i3-adapter/0.1.0-rc1',composition_sha256:sha,
    rule_pack_sha256:sha,model_pack_sha256:sha,selected_rules:rules}}};
const run=()=>nativeRunBody(ready,snapshot,revision,true);
const pending=()=>({key:'native:path-pending',body:run()});

test('path repair uses exact registered revision',()=>assert.equal(nativeRevision(revision),'e0012-i3'));
test('all original public revisions remain distinct',()=>assert.deepEqual(prior.map(nativeRevision),
  ['e0007-i2','e0008-i3','e0010-i3','e0011-i3']));
test('compatibility revisions never become visible user choices',()=>assert.deepEqual(
  nativeCandidateChoices(['e0008','e0010','e0011','e0012'].map(id=>({revision:id+'-i3-compat'}))),[]));
test('compatibility pending cannot be restored',()=>{
  const p=pending();p.body.engine_revision='e0012-i3-compat';
  assert.equal(restoreNativePending(p,snapshot),null);
});
test('unregistered future revisions cannot be selected',()=>assert.throws(()=>nativeRevision('e0013-i3')));
test('path repair choice still requires backend registration',()=>assert.deepEqual(nativeCandidateChoices([]),[]));
test('path choice retains I3 package and local candidate label',()=>{
  const [choice]=nativeCandidateChoices([{revision,ready:true,label:'automatic production approval'}]);
  assert.equal(choice.pack,I3_PACK);assert.equal(choice.shortLabel,'I3');
  assert.equal(choice.label,'I3 路径传播修订（工程候选）');
});
test('new public choice coexists without silently replacing older choice',()=>assert.equal(
  nativeCandidateChoices([...prior,revision].map(value=>({revision:value}))).length,5));
test('default selection remains unchanged',()=>assert.equal(nativeRevision(''),''));
test('explicit full-package selection retains exact path revision',()=>assert.deepEqual(
  nativeSelectionBody(revision,null),{schema:'security-native-select-request/v2',engine_revision:revision,selected_rules:null}));
test('four original I3 rule identities remain selected',()=>assert.deepEqual(
  nativeSelectionBody(revision,rules).selected_rules,rules));
test('exact bound readiness is accepted',()=>assert.equal(bindNativeReadiness(ready,snapshot,revision).value,ready));
test('old readiness cannot fill new revision even with equal hashes',()=>{
  for(const old of prior){const value=copy(ready);value.selection.specification.engine_revision=old;
    assert.throws(()=>bindNativeReadiness(value,snapshot,revision));}
});
test('new readiness cannot fill any older revision',()=>{
  for(const old of prior)assert.throws(()=>bindNativeReadiness(ready,snapshot,old));
});
test('wrong rule package is rejected',()=>{
  const value=copy(ready);value.selection.specification.rule_pack='e-development-mechanisms/0.1.0-rc1';
  assert.throws(()=>bindNativeReadiness(value,snapshot,revision));
});
test('tool identity cannot contradict path revision plan',()=>{
  const value=copy(ready);value.tool.composition_sha256='d'.repeat(64);
  assert.throws(()=>bindNativeReadiness(value,snapshot,revision));
});
test('new revision still requires explicit user confirmation',()=>assert.throws(
  ()=>nativeRunBody(ready,snapshot,revision,false)));
test('new request keeps schema, four rules and revision together',()=>{
  const body=run();assert.equal(body.schema,'security-native-run-request/v2');
  assert.equal(body.engine_revision,revision);assert.deepEqual(body.selected_rules,rules);
});
test('pending restores only exact snapshot and returns isolated bytes',()=>{
  const saved=pending(),restored=restoreNativePending(saved,snapshot);
  assert.equal(pendingRevision(restored),revision);assert.equal(nativePendingMatches(restored,ready,snapshot,revision),true);
  restored.body.selected_rules.pop();assert.equal(saved.body.selected_rules.length,4);
  assert.equal(restoreNativePending(saved,'ss-other'),null);
});
test('old pending never inherits new execution identity',()=>{
  for(const old of prior){const saved=pending();saved.body.engine_revision=old;
    assert.equal(nativePendingMatches(saved,ready,snapshot,revision),false);}
});
test('unavailable path revision retains pending but not ready status',()=>{
  const [choice]=nativeCandidateChoices([],revision);
  assert.equal(choice.revision,revision);assert.equal(choice.ready,false);
});
test('scope and idempotency keys isolate every original revision',async()=>{
  const body=run(),attempt='12345678-1234-4123-a123-123456789012';
  const key=await nativeRunKey(body,attempt);
  for(const old of prior){assert.notEqual(nativeScopeKey(snapshot,revision),nativeScopeKey(snapshot,old));
    assert.notEqual(key,await nativeRunKey({...body,engine_revision:old},attempt));}
});
