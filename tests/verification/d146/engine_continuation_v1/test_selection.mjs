// 仅核E20显式选择与请求身份；合成readiness不代表后端制品已登记或实际准入。
import assert from 'node:assert/strict';
import test from 'node:test';
import {I3_IDENTITY_REVISION as revision,I3_IDENTITY_PACK as pack,I3_PARAMETER_REVISION,
  I3_PARAMETER_PACK,nativeRevision,nativeSelectionBody,nativeCandidateChoices,nativeScopeKey,
  bindNativeReadiness,nativeRunBody,restoreNativePending,pendingRevision,nativePendingMatches}
  from '../../../../apps/frontend/src/security/native-selection-state.mjs';

const readiness=(selected=revision,snapshot='source',ready=true)=>({snapshot_id:snapshot,ready,
  expected_plan_sha256:'4'.repeat(64),expected_selection_sha256:'5'.repeat(64),
  selection:{specification:{engine_revision:selected,rule_pack:pack,adapter_version:'native-i3-adapter/0.1.0-rc1',
    composition_sha256:'1'.repeat(64),rule_pack_sha256:'2'.repeat(64),model_pack_sha256:'3'.repeat(64),selected_rules:['native.sql']}},
  tool:{rule_pack:pack,adapter_version:'native-i3-adapter/0.1.0-rc1',composition_sha256:'1'.repeat(64),
    rule_pack_sha256:'2'.repeat(64),model_pack_sha256:'3'.repeat(64)}});

test('E20 is explicit while E19 constants and default stay unchanged',()=>{
  assert.equal(revision,'e0020-i3');assert.equal(pack,'e-development-mechanisms/0.2.4-rc1');
  assert.equal(I3_PARAMETER_REVISION,'e0019-i3');assert.equal(I3_PARAMETER_PACK,pack);
  assert.equal(nativeRevision(''),'');
  assert.equal(nativeSelectionBody(revision,null).engine_revision,revision);
  assert.equal(nativeSelectionBody(I3_PARAMETER_REVISION,null).engine_revision,I3_PARAMETER_REVISION);
});

test('missing registration and backend ready false never become ready true',()=>{
  for(const rows of [[],[{revision,ready:false}]]){
    const [row]=nativeCandidateChoices(rows,revision);
    assert.equal(row.revision,revision);assert.equal(row.pack,pack);assert.equal(row.ready,false);
  }
  assert.throws(()=>nativeRunBody(readiness(revision,'source',false),'source',revision,true),/尚未准入|未就绪/);
});

test('E19 pending is retained but never migrated or matched to E20',()=>{
  const old={key:'old-request',body:nativeRunBody(readiness(I3_PARAMETER_REVISION),'source',I3_PARAMETER_REVISION,true)};
  const restored=restoreNativePending(old,'source');
  assert.equal(pendingRevision(restored),I3_PARAMETER_REVISION);
  assert.notEqual(nativeScopeKey('source',I3_PARAMETER_REVISION),nativeScopeKey('source',revision));
  assert.equal(nativePendingMatches(restored,readiness(),'source',revision),false);
  assert.equal(old.body.engine_revision,I3_PARAMETER_REVISION);
});

test('same pack cannot bypass hashes or snapshot and revision boundaries',()=>{
  for(const key of ['composition_sha256','rule_pack_sha256','model_pack_sha256']){
    const value=readiness();delete value.selection.specification[key];
    assert.throws(()=>bindNativeReadiness(value,'source',revision),/摘要/);
  }
  assert.throws(()=>bindNativeReadiness(readiness(),'other-source',revision),/快照/);
  assert.throws(()=>bindNativeReadiness(readiness(I3_PARAMETER_REVISION),'source',revision),/版本发生变化/);
});

test('compatibility roles and unknown aliases are not public choices or fallbacks',()=>{
  for(const bad of ['e0020-i3-compat15','e0020-i3-compat14','e0020-i3-compat13','e0021-i3','latest']){
    assert.throws(()=>nativeRevision(bad),/未登记/);
    const rows=nativeCandidateChoices([{revision:bad,ready:true}],revision);
    assert.equal(rows.length,1);assert.equal(rows[0].revision,revision);assert.equal(rows[0].ready,false);
  }
});

test('new pending remains snapshot bound and requires explicit confirmation',()=>{
  const value=readiness();
  assert.throws(()=>nativeRunBody(value,'source',revision,false),/确认/);
  const pending={key:'new-request',body:nativeRunBody(value,'source',revision,true)};
  assert.equal(pendingRevision(restoreNativePending(pending,'source')),revision);
  assert.equal(restoreNativePending(pending,'other-source'),null);
  assert.equal(nativePendingMatches(pending,value,'source',revision),true);
  assert.throws(()=>nativeCandidateChoices([{revision},{revision}],revision),/重复/);
});
