// 精确修订选择的纯状态回归：不发HTTP、不派发引擎或AI。
import test from 'node:test';
import assert from 'node:assert/strict';
import {I3_REVISION,I3_REPAIR_REVISION,I3_PACK,nativeRevision,nativeCandidateChoices,
  nativeSelectionBody,nativeRunBody,nativeScopeKey,bindNativeReadiness,nativeRunKey,
  nativePendingMatches,restoreNativePending} from '../../../apps/frontend/src/security/native-selection-state.mjs';
const sha='a'.repeat(64),snapshot='ss-repair',copy=x=>structuredClone(x);
const ready={snapshot_id:snapshot,ready:true,expected_plan_sha256:sha,expected_selection_sha256:sha,
  tool:{rules:[{id:'native.path'}]},selection:{specification:{engine_revision:I3_REPAIR_REVISION,
    rule_pack:I3_PACK,adapter_version:'native-i3-adapter/0.1.0-rc1',composition_sha256:sha,
    rule_pack_sha256:sha,model_pack_sha256:sha,selected_rules:['native.path']}}};
test('repair exact revision accepted',()=>assert.equal(nativeRevision(I3_REPAIR_REVISION),'e0010-i3'));
test('old and repair remain distinct',()=>assert.notEqual(nativeRevision(I3_REVISION),nativeRevision(I3_REPAIR_REVISION)));
test('internal compatibility hidden',()=>assert.deepEqual(nativeCandidateChoices([{revision:'e0010-i3-compat'}]),[]));
test('old and new explicit choices coexist',()=>assert.equal(nativeCandidateChoices([{revision:I3_REVISION},{revision:I3_REPAIR_REVISION}]).length,2));
test('exact repair selection body',()=>assert.equal(nativeSelectionBody(I3_REPAIR_REVISION,null).engine_revision,I3_REPAIR_REVISION));
test('default not silently changed',()=>assert.equal(nativeRevision(''),''));
test('scope keys do not collide',()=>assert.notEqual(nativeScopeKey(snapshot,I3_REVISION),nativeScopeKey(snapshot,I3_REPAIR_REVISION)));
test('repair plan accepted',()=>assert.equal(bindNativeReadiness(ready,snapshot,I3_REPAIR_REVISION).value,ready));
test('old plan cannot fill new revision',()=>assert.throws(()=>bindNativeReadiness(ready,snapshot,I3_REVISION)));
test('wrong pack rejected',()=>{const r=copy(ready);r.selection.specification.rule_pack='native-source/0.1.0';assert.throws(()=>bindNativeReadiness(r,snapshot,I3_REPAIR_REVISION));});
test('confirmation still mandatory',()=>assert.throws(()=>nativeRunBody(ready,snapshot,I3_REPAIR_REVISION,false)));
test('new body has exact identity',()=>assert.equal(nativeRunBody(ready,snapshot,I3_REPAIR_REVISION,true).engine_revision,I3_REPAIR_REVISION));
test('old pending not applied to repair',()=>{const b=nativeRunBody(ready,snapshot,I3_REPAIR_REVISION,true);b.engine_revision=I3_REVISION;assert.equal(nativePendingMatches({key:'old',body:b},ready,snapshot,I3_REPAIR_REVISION),false);});
test('new idempotency differs from old revision',async()=>{const body=nativeRunBody(ready,snapshot,I3_REPAIR_REVISION,true),old={...body,engine_revision:I3_REVISION};assert.notEqual(await nativeRunKey(body,'12345678-1234-4123-a123-123456789012'),await nativeRunKey(old,'12345678-1234-4123-a123-123456789012'));});
