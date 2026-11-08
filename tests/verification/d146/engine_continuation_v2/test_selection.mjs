// E21新增准确目录项；旧E20“未来E21不存在”只属于当时目录，不改历史断言求新目录通过。
import assert from 'node:assert/strict';
import test from 'node:test';
import {I3_METADATA_REVISION as revision,I3_METADATA_PACK as pack,I3_IDENTITY_REVISION,
  nativeRevision,nativeSelectionBody,nativeCandidateChoices,nativeScopeKey,bindNativeReadiness,
  nativeRunBody,restoreNativePending,pendingRevision,nativePendingMatches}
  from '../../../../apps/frontend/src/security/native-selection-state.mjs';

const readiness=(selected=revision,snapshot='source',ready=true)=>({snapshot_id:snapshot,ready,
  expected_plan_sha256:'4'.repeat(64),expected_selection_sha256:'5'.repeat(64),
  selection:{specification:{engine_revision:selected,rule_pack:pack,adapter_version:'native-i3-adapter/0.1.0-rc1',
    composition_sha256:'1'.repeat(64),rule_pack_sha256:'2'.repeat(64),model_pack_sha256:'3'.repeat(64),selected_rules:['native.sql']}},
  tool:{rule_pack:pack,adapter_version:'native-i3-adapter/0.1.0-rc1',composition_sha256:'1'.repeat(64),
    rule_pack_sha256:'2'.repeat(64),model_pack_sha256:'3'.repeat(64)}});

test('E21 is distinct and E20/default identities remain unchanged',()=>{
  assert.equal(revision,'e0021-i3');assert.equal(I3_IDENTITY_REVISION,'e0020-i3');
  assert.equal(pack,'e-development-mechanisms/0.2.4-rc1');assert.equal(nativeRevision(''),'');
  assert.equal(nativeSelectionBody(revision,null).engine_revision,revision);
});
test('missing backend registration remains not ready',()=>{
  const [row]=nativeCandidateChoices([],revision);assert.equal(row.revision,revision);assert.equal(row.ready,false);
  assert.throws(()=>nativeRunBody(readiness(revision,'source',false),'source',revision,true),/未就绪|尚未准入/);
});
test('E20 pending is neither rewritten nor matched to E21',()=>{
  const old={key:'old-request',body:nativeRunBody(readiness(I3_IDENTITY_REVISION),'source',I3_IDENTITY_REVISION,true)};
  const restored=restoreNativePending(old,'source');assert.equal(pendingRevision(restored),I3_IDENTITY_REVISION);
  assert.notEqual(nativeScopeKey('source',I3_IDENTITY_REVISION),nativeScopeKey('source',revision));
  assert.equal(nativePendingMatches(restored,readiness(),'source',revision),false);
  assert.equal(old.body.engine_revision,'e0020-i3');
});
test('revision and snapshot cannot borrow an old readiness',()=>{
  assert.throws(()=>bindNativeReadiness(readiness(I3_IDENTITY_REVISION),'source',revision),/版本发生变化/);
  assert.throws(()=>bindNativeReadiness(readiness(),'other',revision),/快照/);
});
test('all three exact artifact hashes are still required',()=>{
  for(const key of ['composition_sha256','rule_pack_sha256','model_pack_sha256']){
    const value=readiness();delete value.selection.specification[key];
    assert.throws(()=>bindNativeReadiness(value,'source',revision),/摘要/);
  }
});
test('internal compatibility roles and aliases are not user choices',()=>{
  for(const bad of ['e0021-i3-compat15','e0021-i3-compat14','e0021-i3-compat13','latest','e0022-i3']){
    assert.throws(()=>nativeRevision(bad),/未登记/);
    const rows=nativeCandidateChoices([{revision:bad,ready:true}],revision);assert.equal(rows[0].ready,false);
  }
});
test('new selection still requires explicit user confirmation',()=>{
  assert.throws(()=>nativeRunBody(readiness(),'source',revision,false),/确认/);
  const body=nativeRunBody(readiness(),'source',revision,true);assert.equal(body.engine_revision,revision);
  const pending={key:'new-request',body};assert.equal(pendingRevision(restoreNativePending(pending,'source')),revision);
  assert.equal(restoreNativePending(pending,'foreign'),null);
});
test('duplicate catalogue and backend ready false keep old protections',()=>{
  assert.throws(()=>nativeCandidateChoices([{revision},{revision}],revision),/重复/);
  assert.equal(nativeCandidateChoices([{revision,ready:false}],revision)[0].ready,false);
});
