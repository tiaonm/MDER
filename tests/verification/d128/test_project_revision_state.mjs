// 新项目入口修订保持独立身份；只测本地状态，不发HTTP、运行任务或调用AI。
import test from 'node:test';
import assert from 'node:assert/strict';
import {I3_PROJECT_REVISION,I3_REPAIR_REVISION,I3_PACK,nativeRevision,nativeCandidateChoices,
 nativeSelectionBody,bindNativeReadiness,nativeRunBody,nativeRunKey,nativeScopeKey,nativePendingMatches}
 from '../../../apps/frontend/src/security/native-selection-state.mjs';
const sha='b'.repeat(64),snapshot='ss-project-repair',revision=I3_PROJECT_REVISION;
const ready={snapshot_id:snapshot,ready:true,expected_plan_sha256:sha,expected_selection_sha256:sha,
 tool:{rules:[{id:'native.path'}]},selection:{specification:{engine_revision:revision,rule_pack:I3_PACK,
 adapter_version:'native-i3-adapter/0.1.0-rc1',composition_sha256:sha,rule_pack_sha256:sha,
 model_pack_sha256:sha,selected_rules:['native.path']}}};
test('project repair revision exact',()=>assert.equal(nativeRevision(revision),'e0011-i3'));
test('shape repair remains separately readable',()=>assert.equal(nativeRevision(I3_REPAIR_REVISION),'e0010-i3'));
test('all internal compatibility entries hidden',()=>assert.deepEqual(nativeCandidateChoices([
 {revision:'e0008-i3-compat'},{revision:'e0010-i3-compat'},{revision:'e0011-i3-compat'}]),[]));
test('project choice requires backend registration',()=>assert.deepEqual(nativeCandidateChoices([]),[]));
test('project and shape revision coexist',()=>assert.equal(nativeCandidateChoices([{revision},{revision:I3_REPAIR_REVISION}]).length,2));
test('no default upgrade',()=>assert.equal(nativeRevision(''),''));
test('new selection preserves revision',()=>assert.equal(nativeSelectionBody(revision,null).engine_revision,revision));
test('exact project readiness accepted',()=>assert.equal(bindNativeReadiness(ready,snapshot,revision).value,ready));
test('older readiness not reused',()=>assert.throws(()=>bindNativeReadiness(ready,snapshot,I3_REPAIR_REVISION)));
test('confirmation remains required',()=>assert.throws(()=>nativeRunBody(ready,snapshot,revision,false)));
test('old pending cannot become new body',()=>{
 const body={...nativeRunBody(ready,snapshot,revision,true),engine_revision:I3_REPAIR_REVISION};
 assert.equal(nativePendingMatches({key:'old-key',body},ready,snapshot,revision),false);
});
test('scope and idempotency isolate changed revision',async()=>{
 const body=nativeRunBody(ready,snapshot,revision,true),old={...body,engine_revision:I3_REPAIR_REVISION};
 assert.notEqual(nativeScopeKey(snapshot,revision),nativeScopeKey(snapshot,I3_REPAIR_REVISION));
 assert.notEqual(await nativeRunKey(body,'12345678-1234-4123-a123-123456789012'),
  await nativeRunKey(old,'12345678-1234-4123-a123-123456789012'));
});
