// D120前端纯状态契约：不启动平台/引擎、不执行项目源码，不把状态检查冒充原生效果成绩。
import test from 'node:test';
import assert from 'node:assert/strict';
import {I2_PACK,I2_REVISION,bindNativeReadiness,currentNativeReadiness,nativePendingMatches,nativeResponseCurrent,
  nativeRevision,nativeRunBody,nativeRunKey,nativeScopeKey,nativeSelectionBody,pendingRevision,
  restoreNativePending} from '../../../apps/frontend/src/security/native-selection-state.mjs';

const sha='1'.repeat(64),other='2'.repeat(64),snapshot='ss-d120';
const attempt='12345678-1234-4123-a123-123456789012',attempt2='12345678-1234-4123-a123-123456789013';
const ready={snapshot_id:snapshot,ready:true,expected_plan_sha256:sha,expected_selection_sha256:other,
  tool:{rules:[{id:'native.sql'}]},gaps:[],selection:{specification:{engine_revision:I2_REVISION,
    rule_pack:I2_PACK,adapter_version:'native-i2-adapter/0.1.0-rc1',composition_sha256:sha,
    rule_pack_sha256:sha,model_pack_sha256:sha,selected_rules:['native.sql','native.ssrf']}}};
const legacy=structuredClone(ready);
delete legacy.selection.specification.engine_revision;
legacy.selection.specification.rule_pack='native-source/0.2.0-rc1';
legacy.selection.specification.adapter_version='native-source-adapter/0.2.0-rc1';
const clone=value=>structuredClone(value);
const body=nativeRunBody(ready,snapshot,I2_REVISION,true);
const oldBody=nativeRunBody(legacy,snapshot,'',true);
const pending={key:'legacy-existing-key',body};

test('default revision remains old installation',()=>assert.equal(nativeRevision(undefined),''));
test('empty revision remains old installation',()=>assert.equal(nativeRevision(''),''));
test('I2 revision is explicit',()=>assert.equal(nativeRevision(I2_REVISION),I2_REVISION));
test('unknown revision does not fall back',()=>assert.throws(()=>nativeRevision('e0007-latest')));
test('legacy selection retains closed v1 shape',()=>assert.deepEqual(nativeSelectionBody('',['native.sql']),{
  schema:'security-native-select-request/v1',selected_rules:['native.sql']}));
test('I2 selection uses v2 and exact revision',()=>assert.deepEqual(nativeSelectionBody(I2_REVISION,['native.sql']),{
  schema:'security-native-select-request/v2',engine_revision:I2_REVISION,selected_rules:['native.sql']}));
test('I2 all rules is explicit null not empty list',()=>assert.equal(nativeSelectionBody(I2_REVISION,null).selected_rules,null));
test('legacy null is not sent as all-rule permission',()=>assert.throws(()=>nativeSelectionBody('',null)));
test('empty rule selection does not mean all',()=>assert.throws(()=>nativeSelectionBody(I2_REVISION,[])));
test('duplicate rules rejected before POST',()=>assert.throws(()=>nativeSelectionBody(I2_REVISION,['native.sql','native.sql'])));
test('unknown rule spelling rejected before POST',()=>assert.throws(()=>nativeSelectionBody(I2_REVISION,['other.sql'])));
test('rule selection copies caller array',()=>{
  const ids=['native.sql'],value=nativeSelectionBody(I2_REVISION,ids);ids.push('native.ssrf');assert.deepEqual(value.selected_rules,['native.sql']);
});
test('readiness binds exact snapshot and revision',()=>assert.equal(bindNativeReadiness(ready,snapshot,I2_REVISION).value,ready));
test('default readiness is still accepted without engine_revision',()=>assert.equal(bindNativeReadiness(legacy,snapshot,'').value,legacy));
test('other snapshot response rejected',()=>assert.throws(()=>bindNativeReadiness(ready,'ss-other',I2_REVISION)));
test('old package response cannot populate I2 choice',()=>assert.throws(()=>bindNativeReadiness(legacy,snapshot,I2_REVISION)));
test('I2 response cannot populate default choice',()=>assert.throws(()=>bindNativeReadiness(ready,snapshot,'')));
test('wrong I2 adapter is not inferred compatible',()=>{
  const value=clone(ready);value.selection.specification.adapter_version='native-source-adapter/0.2.0-rc1';
  assert.throws(()=>bindNativeReadiness(value,snapshot,I2_REVISION));
});
test('wrong I2 package is not inferred compatible',()=>{
  const value=clone(ready);value.selection.specification.rule_pack='native-source/0.2.0-rc1';
  assert.throws(()=>bindNativeReadiness(value,snapshot,I2_REVISION));
});
test('missing composition digest is rejected',()=>{
  const value=clone(ready);delete value.selection.specification.composition_sha256;
  assert.throws(()=>bindNativeReadiness(value,snapshot,I2_REVISION));
});
test('missing selection digest is rejected',()=>assert.throws(()=>bindNativeReadiness({...ready,expected_selection_sha256:null},snapshot,I2_REVISION)));
test('ready without plan is not executable',()=>assert.throws(()=>bindNativeReadiness({...ready,selection:null},snapshot,I2_REVISION)));
test('unavailable plan retains gap not a ready success',()=>{
  const value={snapshot_id:snapshot,ready:false,selection:null,gaps:['not_admitted']};
  assert.equal(bindNativeReadiness(value,snapshot,I2_REVISION).value.ready,false);
});
test('bound plan invisible after revision switch',()=>assert.equal(currentNativeReadiness(bindNativeReadiness(ready,snapshot,I2_REVISION),snapshot,''),null));
test('bound plan invisible after snapshot switch',()=>assert.equal(currentNativeReadiness(bindNativeReadiness(ready,snapshot,I2_REVISION),'ss-other',I2_REVISION),null));
test('current bound plan remains visible',()=>assert.equal(currentNativeReadiness(bindNativeReadiness(ready,snapshot,I2_REVISION),snapshot,I2_REVISION),ready));
test('I2 run uses v2 with exact revision',()=>{
  assert.equal(body.schema,'security-native-run-request/v2');assert.equal(body.engine_revision,I2_REVISION);
});
test('legacy run keeps v1 without a new optional field',()=>{
  assert.equal(oldBody.schema,'security-native-run-request/v1');assert.equal(Object.hasOwn(oldBody,'engine_revision'),false);
});
test('confirmation must be exact true',()=>{for(const value of [false,undefined,'true',1])assert.throws(()=>nativeRunBody(ready,snapshot,I2_REVISION,value));});
test('unadmitted workspace never creates run body',()=>assert.throws(()=>nativeRunBody({...ready,ready:false},snapshot,I2_REVISION,true)));
test('run body never contains Permit or source execution',()=>{
  assert.equal(Object.hasOwn(body,'permit'),false);assert.equal(Object.hasOwn(body,'source_execution'),false);
  assert.deepEqual(body.engines,['native-sast']);assert.equal(body.local_confirmed,true);
});
test('saved I2 pending restores exact request',()=>assert.deepEqual(restoreNativePending(pending,snapshot),pending));
test('saved legacy random key remains valid',()=>assert.equal(restoreNativePending({key:'original-random-key',body:oldBody},snapshot).key,'original-random-key'));
test('cross snapshot pending cannot restore',()=>assert.equal(restoreNativePending(pending,'ss-other'),null));
test('pending from unknown schema cannot restore',()=>assert.equal(restoreNativePending({...pending,body:{...body,schema:'latest'}},snapshot),null));
test('client-added Permit invalidates pending request',()=>assert.equal(restoreNativePending({...pending,body:{...body,permit:true}},snapshot),null));
test('v1 cannot smuggle new revision field',()=>assert.equal(restoreNativePending({...pending,body:{...oldBody,engine_revision:I2_REVISION}},snapshot),null));
test('saved pending takes a defensive copy',()=>{
  const copy=restoreNativePending(pending,snapshot);copy.body.selected_rules.push('native.command');assert.equal(pending.body.selected_rules.length,2);
});
test('restored I2 choice is explicit',()=>assert.equal(pendingRevision(pending),I2_REVISION));
test('restored v1 stays default',()=>assert.equal(pendingRevision({body:oldBody}),''));
test('same exact plan allows continuation of saved request',()=>assert.equal(nativePendingMatches(pending,ready,snapshot,I2_REVISION),true));
test('changed selection blocks reusing saved request with fresh plan',()=>assert.equal(nativePendingMatches(pending,{...ready,expected_selection_sha256:sha},snapshot,I2_REVISION),false));
test('changed composition blocks continuation',()=>{
  const changed=clone(ready);changed.selection.specification.composition_sha256=other;
  assert.equal(nativePendingMatches(pending,changed,snapshot,I2_REVISION),false);
});
test('changed plan digest blocks continuation',()=>assert.equal(nativePendingMatches(pending,{...ready,expected_plan_sha256:other},snapshot,I2_REVISION),false));
test('different revision never resumes I2 pending',()=>assert.equal(nativePendingMatches(pending,legacy,snapshot,''),false));
test('invalid saved request cannot appear matched',()=>assert.equal(nativePendingMatches({key:'k',body:{}},ready,snapshot,I2_REVISION),false));
test('same explicit attempt and request gets stable bounded key',async()=>{
  const key=await nativeRunKey(body,attempt);assert.match(key,/^native:[0-9a-f]{64}$/);
  assert.equal(await nativeRunKey(clone(body),attempt),key);assert.ok(key.length<=128);
});
test('new explicit attempt allows same-version retest instead of returning old task',async()=>assert.notEqual(await nativeRunKey(body,attempt),await nativeRunKey(body,attempt2)));
test('same fields different JS insertion order keep request identity',async()=>{
  const swapped=Object.fromEntries(Object.entries(body).reverse());assert.equal(await nativeRunKey(body,attempt),await nativeRunKey(swapped,attempt));
});
test('rule order cannot manufacture a new request',async()=>assert.equal(await nativeRunKey(body,attempt),await nativeRunKey({...body,selected_rules:[...body.selected_rules].reverse()},attempt)));
test('changed scope changes deterministic request key',async()=>assert.notEqual(await nativeRunKey(body,attempt),await nativeRunKey({...body,snapshot_id:'ss-other'},attempt)));
test('changed model selection changes request key',async()=>assert.notEqual(await nativeRunKey(body,attempt),await nativeRunKey({...body,expected_selection_sha256:sha},attempt)));
test('missing attempt does not collapse future retests',async()=>assert.rejects(nativeRunKey(body)));
test('invalid body cannot trigger random-key fallback',async()=>assert.rejects(nativeRunKey({...body,expected_composition_sha256:'bad'},attempt)));
test('response ticket accepts only current scope and generation',()=>{
  const scope=nativeScopeKey(snapshot,I2_REVISION);assert.equal(nativeResponseCurrent({scope,generation:3},scope,3),true);
});
test('old generation cannot release new request busy state',()=>{
  const scope=nativeScopeKey(snapshot,I2_REVISION);assert.equal(nativeResponseCurrent({scope,generation:2},scope,3),false);
});
test('late old revision response is ignored',()=>assert.equal(nativeResponseCurrent({scope:nativeScopeKey(snapshot,''),generation:3},nativeScopeKey(snapshot,I2_REVISION),3),false));
test('late old snapshot response is ignored',()=>assert.equal(nativeResponseCurrent({scope:nativeScopeKey('ss-old',I2_REVISION),generation:3},nativeScopeKey(snapshot,I2_REVISION),3),false));
test('missing response ticket cannot write view',()=>assert.equal(nativeResponseCurrent(null,nativeScopeKey(snapshot,''),0),false));
