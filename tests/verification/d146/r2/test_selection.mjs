// 只核显式选择/旧请求隔离；未登记制品不补ready，不启动任何检查。
import assert from 'node:assert/strict';
import test from 'node:test';
import {I3_NAMESPACE_REVISION as revision,I3_NAMESPACE_PACK as pack,
  nativeRevision,nativeCandidateChoices,nativeScopeKey,nativeSelectionBody,bindNativeReadiness}
  from '../../../../apps/frontend/src/security/native-selection-state.mjs';

test('new method is explicit while old rule bytes keep their original identity',()=>{
  assert.equal(revision,'e0018-i3');
  assert.equal(pack,'e-development-mechanisms/0.2.4-rc1');
  assert.equal(nativeSelectionBody(revision,null).engine_revision,revision);
});
test('E17 pending identity is never migrated into E18',()=>{
  assert.notEqual(nativeScopeKey('same-source','e0017-i3'),nativeScopeKey('same-source',revision));
  assert.equal(nativeSelectionBody('e0017-i3',null).engine_revision,'e0017-i3');
});
test('missing backend registration remains not ready',()=>{
  const [row]=nativeCandidateChoices([],revision);
  assert.equal(row.revision,revision);
  assert.equal(row.ready,false);
});
test('same pack does not allow an old readiness object',()=>{
  assert.throws(()=>bindNativeReadiness({snapshot_id:'source',ready:false,
    selection:{specification:{engine_revision:'e0017-i3',rule_pack:pack}}},'source',revision),/版本发生变化/);
});
test('internal compatibility revisions and latest are not UI aliases',()=>{
  for(const bad of ['latest','e0018-i3-compat15','e0018-i3-compat14','e0018-i3-compat13']){
    assert.throws(()=>nativeRevision(bad));
  }
});
test('default and duplicate catalogue semantics stay unchanged',()=>{
  assert.equal(nativeRevision(''),'');
  assert.throws(()=>nativeCandidateChoices([{revision},{revision}],revision),/重复/);
});
