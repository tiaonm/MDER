// I3绑定链路修订的纯状态验收；不发HTTP、不构建或启动服务、目标、Docker或模型。
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  I2_REVISION, I3_REVISION, I3_REPAIR_REVISION, I3_PROJECT_REVISION, I3_PATH_REVISION,
  I3_PACK, I3_PIPELINE_REVISION, I3_PIPELINE_PACK,
  nativeRevision, nativeCandidateChoices, nativeSelectionBody, nativeScopeKey,
  bindNativeReadiness, currentNativeReadiness, nativeRunBody, restoreNativePending,
  pendingRevision, nativePendingMatches, nativeRunKey, nativeResponseCurrent,
} from '../../../apps/frontend/src/security/native-selection-state.mjs';

const revision=I3_PIPELINE_REVISION, snapshot='ss-d140-pipeline', sha='a'.repeat(64), other='b'.repeat(64);
const attempt='12345678-1234-4123-a123-123456789012';
const rules=['native.command','native.path','native.sql','native.ssrf'];
const prior=[I2_REVISION,I3_REVISION,I3_REPAIR_REVISION,I3_PROJECT_REVISION,I3_PATH_REVISION];
const copy=value=>structuredClone(value);
const specification={engine_revision:revision,rule_pack:I3_PIPELINE_PACK,
  adapter_version:'native-i3-adapter/0.1.0-rc1',composition_sha256:sha,
  rule_pack_sha256:sha,model_pack_sha256:sha,selected_rules:rules};
const ready={snapshot_id:snapshot,ready:true,expected_plan_sha256:sha,expected_selection_sha256:other,
  selection:{specification},tool:{...specification,rules:rules.map(id=>({id}))}};
const run=()=>nativeRunBody(ready,snapshot,revision,true);
const pending=()=>({key:'native:pipeline-pending',body:run()});

test('pipeline revision and package have exact new identities',()=>{
  assert.equal(revision,'e0013-i3');assert.equal(I3_PIPELINE_PACK,'e-development-mechanisms/0.2.1-rc1');
  assert.equal(nativeRevision(revision),revision);assert.notEqual(I3_PIPELINE_PACK,I3_PACK);
});
test('all older public revisions remain separate choices',()=>{
  assert.deepEqual(prior.map(nativeRevision),['e0007-i2','e0008-i3','e0010-i3','e0011-i3','e0012-i3']);
  assert.equal(nativeCandidateChoices([...prior,revision].map(value=>({revision:value}))).length,6);
});
test('new local label cannot become backend claimed production approval',()=>{
  const [choice]=nativeCandidateChoices([{revision,ready:true,label:'production approved',pack:I3_PACK}]);
  assert.equal(choice.pack,I3_PIPELINE_PACK);assert.equal(choice.adapter,'native-i3-adapter/0.1.0-rc1');
  assert.equal(choice.label,'I3 绑定与候选链路修订（工程候选）');
});
test('unavailable backend candidate remains unavailable',()=>{
  const [choice]=nativeCandidateChoices([{revision,ready:false}],revision);
  assert.equal(choice.ready,false);
});
test('missing backend ready does not get synthesized as true',()=>{
  const [choice]=nativeCandidateChoices([{revision}],revision);
  assert.equal(Object.hasOwn(choice,'ready'),false);
});
test('selected candidate missing from directory is retained only as unavailable',()=>{
  const values=nativeCandidateChoices([{revision:I3_PATH_REVISION,ready:true}],revision);
  const selected=values.find(row=>row.revision===revision);
  assert.equal(selected.ready,false);assert.equal(selected.pack,I3_PIPELINE_PACK);
});
test('unknown directory entries and internal compatibility variants are not promoted',()=>{
  assert.deepEqual(nativeCandidateChoices([{revision:'e0014-i3',ready:true},{revision:'e0013-i3-compat',ready:true}]),[]);
  assert.throws(()=>nativeRevision('e0014-i3'));
  assert.throws(()=>nativeCandidateChoices([], 'e0013-i3-compat'));
});
test('duplicate new candidate entries are rejected instead of guessed',()=>{
  assert.throws(()=>nativeCandidateChoices([{revision,ready:true},{revision,ready:false}],revision));
});
test('full package request stays explicit and does not inherit old rules',()=>{
  assert.deepEqual(nativeSelectionBody(revision,null),{
    schema:'security-native-select-request/v2',engine_revision:revision,selected_rules:null});
});
test('selected rule identities are cloned without broadening empty selection',()=>{
  const selected=nativeSelectionBody(revision,rules);
  assert.deepEqual(selected.selected_rules,rules);selected.selected_rules.pop();
  assert.equal(rules.length,4);assert.throws(()=>nativeSelectionBody(revision,[]));
});
test('default old selection remains separate and cannot accept implicit all rules',()=>{
  assert.equal(nativeRevision(''),'');assert.throws(()=>nativeSelectionBody('',null));
});
test('new readiness binds only the exact snapshot and revision',()=>{
  const bound=bindNativeReadiness(ready,snapshot,revision);
  assert.equal(bound.value,ready);assert.equal(bound.key,nativeScopeKey(snapshot,revision));
});
test('previous I3 package cannot fill new revision even with equal hashes',()=>{
  const value=copy(ready);value.selection.specification.rule_pack=I3_PACK;
  assert.throws(()=>bindNativeReadiness(value,snapshot,revision));
});
test('wrong adapter cannot fill new package',()=>{
  const value=copy(ready);value.selection.specification.adapter_version='native-i2-adapter/0.1.0-rc1';
  assert.throws(()=>bindNativeReadiness(value,snapshot,revision));
});
for(const key of ['composition_sha256','rule_pack_sha256','model_pack_sha256']){
  test(`new readiness cannot omit ${key}`,()=>{
    const value=copy(ready);delete value.selection.specification[key];
    assert.throws(()=>bindNativeReadiness(value,snapshot,revision));
  });
}
for(const key of ['expected_plan_sha256','expected_selection_sha256']){
  test(`new readiness cannot omit ${key}`,()=>{
    const value=copy(ready);delete value[key];assert.throws(()=>bindNativeReadiness(value,snapshot,revision));
  });
}
for(const key of ['rule_pack','adapter_version','composition_sha256','rule_pack_sha256','model_pack_sha256']){
  test(`backend tool ${key} must agree with this new selection`,()=>{
    const value=copy(ready);value.tool[key]=key.endsWith('sha256')?'c'.repeat(64):'old-value';
    assert.throws(()=>bindNativeReadiness(value,snapshot,revision));
  });
}
test('cross snapshot response is rejected',()=>{
  assert.throws(()=>bindNativeReadiness(ready,'ss-another-project',revision));
});
test('new and all older revision responses cannot migrate across each other',()=>{
  for(const old of prior){
    assert.throws(()=>bindNativeReadiness(ready,snapshot,old));
    const value=copy(ready);value.selection.specification.engine_revision=old;
    assert.throws(()=>bindNativeReadiness(value,snapshot,revision));
  }
});
test('backend ready true without plan or tool cannot be used to run',()=>{
  const withoutTool=copy(ready);delete withoutTool.tool;
  assert.throws(()=>bindNativeReadiness(withoutTool,snapshot,revision));
  assert.throws(()=>bindNativeReadiness({...ready,selection:null},snapshot,revision));
});
test('backend unready state and original gaps are retained without execution',()=>{
  const value={snapshot_id:snapshot,ready:false,selection:null,gaps:['framework_entry_identity_unproven']};
  const bound=bindNativeReadiness(value,snapshot,revision);
  assert.equal(bound.value.ready,false);assert.deepEqual(bound.value.gaps,value.gaps);
  assert.throws(()=>nativeRunBody(value,snapshot,revision,true));
});
test('valid selection cannot override backend unready false',()=>{
  const value={...copy(ready),ready:false};assert.equal(bindNativeReadiness(value,snapshot,revision).value.ready,false);
  assert.throws(()=>nativeRunBody(value,snapshot,revision,true));
});
test('new run requires true boolean user confirmation',()=>{
  for(const confirmed of [false,undefined,null,'true',1])assert.throws(()=>nativeRunBody(ready,snapshot,revision,confirmed));
});
test('new run preserves request version snapshot selection composition and rules',()=>{
  const body=run();assert.equal(body.schema,'security-native-run-request/v2');
  assert.equal(body.engine_revision,revision);assert.equal(body.snapshot_id,snapshot);
  assert.equal(body.expected_composition_sha256,sha);assert.equal(body.expected_selection_sha256,other);
  assert.deepEqual(body.selected_rules,rules);assert.deepEqual(body.engines,['native-sast']);
});
test('new pending restores as a deep clone and does not mutate original request',()=>{
  const saved=pending(),restored=restoreNativePending(saved,snapshot);
  assert.equal(pendingRevision(restored),revision);assert.equal(nativePendingMatches(restored,ready,snapshot,revision),true);
  restored.body.selected_rules.pop();assert.equal(saved.body.selected_rules.length,4);
});
test('old pending never resumes using the new selected revision',()=>{
  for(const old of prior){const value=pending();value.body.engine_revision=old;
    assert.equal(nativePendingMatches(value,ready,snapshot,revision),false);}
});
test('new pending never resumes using any older readiness scope',()=>{
  for(const old of prior)assert.equal(nativePendingMatches(pending(),ready,snapshot,old),false);
});
test('pending cannot restore another snapshot or unknown revision',()=>{
  assert.equal(restoreNativePending(pending(),'ss-another-project'),null);
  const value=pending();value.body.engine_revision='e0014-i3';assert.equal(restoreNativePending(value,snapshot),null);
});
test('pending with missing hashes or extra authority fields cannot be restored',()=>{
  for(const key of ['expected_plan_sha256','expected_selection_sha256','expected_composition_sha256']){
    const value=pending();delete value.body[key];assert.equal(restoreNativePending(value,snapshot),null);
  }
  for(const key of ['permit','source_execution','approved']){
    const value=pending();value.body[key]=true;assert.equal(restoreNativePending(value,snapshot),null);
  }
});
test('selection or composition changes do not repurpose saved pending',()=>{
  assert.equal(nativePendingMatches(pending(),{...ready,expected_selection_sha256:sha},snapshot,revision),false);
  const changed=copy(ready);changed.selection.specification.composition_sha256=other;changed.tool.composition_sha256=other;
  assert.equal(nativePendingMatches(pending(),changed,snapshot,revision),false);
});
test('bound readiness disappears immediately on scope switch',()=>{
  const bound=bindNativeReadiness(ready,snapshot,revision);
  assert.equal(currentNativeReadiness(bound,'ss-another-project',revision),null);
  for(const old of prior)assert.equal(currentNativeReadiness(bound,snapshot,old),null);
});
test('late old revision or generation response cannot release new ticket',()=>{
  const scope=nativeScopeKey(snapshot,revision);
  assert.equal(nativeResponseCurrent({scope:nativeScopeKey(snapshot,I3_PATH_REVISION),generation:3},scope,3),false);
  assert.equal(nativeResponseCurrent({scope,generation:2},scope,3),false);
  assert.equal(nativeResponseCurrent({scope,generation:3},scope,3),true);
});
test('stable request key isolates old revisions and explicit attempts',async()=>{
  const body=run(),key=await nativeRunKey(body,attempt);
  assert.match(key,/^native:[0-9a-f]{64}$/);assert.equal(await nativeRunKey(copy(body),attempt),key);
  for(const old of prior)assert.notEqual(await nativeRunKey({...body,engine_revision:old},attempt),key);
  assert.notEqual(await nativeRunKey(body,'87654321-1234-4123-a123-123456789012'),key);
});
test('rule order cannot manufacture another retry identity',async()=>{
  const body=run();assert.equal(await nativeRunKey(body,attempt),await nativeRunKey({...body,selected_rules:[...rules].reverse()},attempt));
});
test('unknown request revision cannot obtain fallback idempotency key',async()=>{
  await assert.rejects(nativeRunKey({...run(),engine_revision:'e0014-i3'},attempt));
});
