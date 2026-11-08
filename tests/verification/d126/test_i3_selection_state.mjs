// D126候选选择与恢复控制：只运行纯状态，不派发原生分析、目标、模型或平台请求。
import test from 'node:test';
import assert from 'node:assert/strict';
import {I2_PACK,I2_REVISION,I3_PACK,I3_REVISION,bindNativeReadiness,currentNativeReadiness,
  nativeCandidateChoices,nativePendingMatches,nativeResponseCurrent,nativeRevision,nativeRunBody,
  nativeRunKey,nativeScopeKey,nativeSelectionBody,pendingRevision,restoreNativePending}
  from '../../../apps/frontend/src/security/native-selection-state.mjs';

const snapshot='ss-d126',sha='a'.repeat(64),other='b'.repeat(64);
const attempt='12345678-1234-4123-a123-123456789012';
const copy=value=>structuredClone(value);
const ready={snapshot_id:snapshot,ready:true,expected_plan_sha256:sha,expected_selection_sha256:other,
  tool:{rules:[{id:'native.path'}]},gaps:[],selection:{specification:{engine_revision:I3_REVISION,
    rule_pack:I3_PACK,adapter_version:'native-i3-adapter/0.1.0-rc1',composition_sha256:sha,
    rule_pack_sha256:sha,model_pack_sha256:other,selected_rules:['native.path','native.sql']}}};
const body=nativeRunBody(ready,snapshot,I3_REVISION,true),pending={key:'original-i3-key',body};

test('I3 requires explicit revision while empty remains D112',()=>{
  assert.equal(nativeRevision(undefined),'');assert.equal(nativeRevision(''),'');assert.equal(nativeRevision(I3_REVISION),I3_REVISION);
});
test('prototype names are not candidates',()=>{for(const value of ['toString','constructor','__proto__'])assert.throws(()=>nativeRevision(value));});
test('compatibility-only revision is not a UI execution choice',()=>assert.throws(()=>nativeRevision('e0008-i3-compat')));
test('arbitrary future revision cannot fall back to I3',()=>assert.throws(()=>nativeRevision('e0008-i3-r2')));
test('object or numeric revision rejected',()=>{for(const value of [{},[],3])assert.throws(()=>nativeRevision(value));});
test('server catalogue keeps I2 and I3 in the announced order',()=>{
  assert.deepEqual(nativeCandidateChoices([{revision:I2_REVISION},{revision:I3_REVISION}]).map(r=>r.revision),[I2_REVISION,I3_REVISION]);
});
test('internal compatibility and unknown catalogue rows never become options',()=>{
  assert.deepEqual(nativeCandidateChoices([{revision:'e0008-i3-compat'},{revision:'latest'},null,{}]),[]);
});
test('nonarray catalogue does not invent ready candidates',()=>assert.deepEqual(nativeCandidateChoices({}),[]));
test('duplicate known catalogue revision is not silently selected',()=>assert.throws(()=>nativeCandidateChoices([{revision:I3_REVISION},{revision:I3_REVISION}])));
test('catalogue cannot label author scores as native admission',()=>{
  const value=nativeCandidateChoices([{revision:I3_REVISION,label:'281 native passed',ready:false}])[0];
  assert.equal(value.label,'I3 四机制开发包（工程候选）');assert.equal(value.ready,false);
});
test('catalogue does not mutate returned server rows',()=>{
  const row={revision:I3_REVISION,label:'server'},before=copy(row);nativeCandidateChoices([row]);assert.deepEqual(row,before);
});
test('missing selected pending candidate retained unavailable not replaced',()=>{
  const values=nativeCandidateChoices([{revision:I2_REVISION}],I3_REVISION);
  assert.equal(values[1].revision,I3_REVISION);assert.equal(values[1].ready,false);
});
test('default selection does not invent an I3 option',()=>assert.deepEqual(nativeCandidateChoices([],''),[]));
test('I3 rule selection uses existing v2 with exact revision',()=>assert.deepEqual(nativeSelectionBody(I3_REVISION,['native.path']),{
  schema:'security-native-select-request/v2',engine_revision:I3_REVISION,selected_rules:['native.path']}));
test('I3 null requests only this explicit package rule set',()=>assert.equal(nativeSelectionBody(I3_REVISION,null).selected_rules,null));
test('I3 empty rule list does not become all rules',()=>assert.throws(()=>nativeSelectionBody(I3_REVISION,[])));
test('I3 readiness accepts accurate new rule and adapter pair',()=>assert.equal(bindNativeReadiness(ready,snapshot,I3_REVISION).value,ready));
test('I3 rejects former I2 rule package even with new revision',()=>{
  const value=copy(ready);value.selection.specification.rule_pack=I2_PACK;assert.throws(()=>bindNativeReadiness(value,snapshot,I3_REVISION));
});
test('I3 rejects former I2 adapter even with new revision',()=>{
  const value=copy(ready);value.selection.specification.adapter_version='native-i2-adapter/0.1.0-rc1';
  assert.throws(()=>bindNativeReadiness(value,snapshot,I3_REVISION));
});
test('I3 selected response cannot enter I2 scope',()=>assert.throws(()=>bindNativeReadiness(ready,snapshot,I2_REVISION)));
test('I3 selected response cannot enter D112 default scope',()=>assert.throws(()=>bindNativeReadiness(ready,snapshot,'')));
test('I3 readiness rejects compatibility revision in specification',()=>{
  const value=copy(ready);value.selection.specification.engine_revision='e0008-i3-compat';
  assert.throws(()=>bindNativeReadiness(value,snapshot,I3_REVISION));
});
for(const key of ['rule_pack','adapter_version','composition_sha256','rule_pack_sha256','model_pack_sha256']){
  test(`tool ${key} cannot disagree with the selected I3 specification`,()=>{
    const value=copy(ready);value.tool[key]=key.endsWith('sha256')?'c'.repeat(64):'old-version';
    assert.throws(()=>bindNativeReadiness(value,snapshot,I3_REVISION));
  });
}
test('matching tool and I3 specification identities remain readable',()=>{
  const value=copy(ready);for(const key of ['rule_pack','adapter_version','composition_sha256','rule_pack_sha256','model_pack_sha256']){
    value.tool[key]=value.selection.specification[key];
  }assert.equal(bindNativeReadiness(value,snapshot,I3_REVISION).value,value);
});
test('ready I3 without readable tool metadata is rejected before UI execution',()=>{
  const value=copy(ready);delete value.tool;assert.throws(()=>bindNativeReadiness(value,snapshot,I3_REVISION));
});
for(const key of ['composition_sha256','rule_pack_sha256','model_pack_sha256']){
  test(`I3 plan cannot omit ${key}`,()=>{const value=copy(ready);delete value.selection.specification[key];assert.throws(()=>bindNativeReadiness(value,snapshot,I3_REVISION));});
}
test('unavailable I3 stays unavailable and cannot produce run body',()=>{
  const value={snapshot_id:snapshot,ready:false,selection:null,gaps:['strict_entry_identity_missing']};
  assert.equal(bindNativeReadiness(value,snapshot,I3_REVISION).value.ready,false);
  assert.throws(()=>nativeRunBody(value,snapshot,I3_REVISION,true));
});
test('I3 still requires exact confirmation',()=>assert.throws(()=>nativeRunBody(ready,snapshot,I3_REVISION,'true')));
test('I3 v2 run body binds exact composition and selection',()=>{
  assert.equal(body.schema,'security-native-run-request/v2');assert.equal(body.engine_revision,I3_REVISION);
  assert.equal(body.expected_selection_sha256,other);assert.equal(body.expected_composition_sha256,sha);
});
test('restoring I3 pending preserves its complete request',()=>assert.deepEqual(restoreNativePending(pending,snapshot),pending));
test('restored I3 is not relabelled I2 or default',()=>assert.equal(pendingRevision(pending),I3_REVISION));
test('saved compatibility request is not restored in normal UI',()=>assert.equal(restoreNativePending({key:'internal',body:{...body,engine_revision:'e0008-i3-compat'}},snapshot),null));
test('saved I3 request cannot restore another source',()=>assert.equal(restoreNativePending(pending,'ss-other'),null));
test('same I3 request resumes only exact current plan',()=>assert.equal(nativePendingMatches(pending,ready,snapshot,I3_REVISION),true));
test('changed model selection digest cannot resume I3 pending',()=>assert.equal(nativePendingMatches(pending,{...ready,expected_selection_sha256:sha},snapshot,I3_REVISION),false));
test('changed I3 full composition cannot resume pending',()=>{
  const value=copy(ready);value.selection.specification.composition_sha256=other;
  assert.equal(nativePendingMatches(pending,value,snapshot,I3_REVISION),false);
});
test('I2 plan cannot resume an I3 request',()=>{
  const value=copy(ready);Object.assign(value.selection.specification,{engine_revision:I2_REVISION,rule_pack:I2_PACK,adapter_version:'native-i2-adapter/0.1.0-rc1'});
  assert.equal(nativePendingMatches(pending,value,snapshot,I2_REVISION),false);
});
test('source or revision switch hides old readiness immediately',()=>{
  const value=bindNativeReadiness(ready,snapshot,I3_REVISION);
  assert.equal(currentNativeReadiness(value,snapshot,I2_REVISION),null);assert.equal(currentNativeReadiness(value,'ss-other',I3_REVISION),null);
});
test('late I2 response cannot release I3 busy ticket',()=>assert.equal(nativeResponseCurrent({scope:nativeScopeKey(snapshot,I2_REVISION),generation:4},nativeScopeKey(snapshot,I3_REVISION),4),false));
test('I3 deterministic key remains bound to explicit attempt and exact revision',async()=>{
  const key=await nativeRunKey(body,attempt);assert.match(key,/^native:[0-9a-f]{64}$/);assert.equal(await nativeRunKey(copy(body),attempt),key);
  assert.notEqual(await nativeRunKey({...body,engine_revision:I2_REVISION},attempt),key);
});
test('same I3 rule order cannot manufacture another retry',async()=>assert.equal(await nativeRunKey(body,attempt),await nativeRunKey({...body,selected_rules:[...body.selected_rules].reverse()},attempt)));
test('compatibility-only body cannot receive a UI request key',async()=>assert.rejects(nativeRunKey({...body,engine_revision:'e0008-i3-compat'},attempt)));
test('client approval or source execution additions cannot enter a restored I3 request',()=>{
  for(const key of ['permit','source_execution','approved'])assert.equal(restoreNativePending({key:'x',body:{...body,[key]:true}},snapshot),null);
});
