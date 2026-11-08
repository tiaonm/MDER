// 同规则包的两次算法修订仍须分开请求、快照和就绪身份；此处不启动任务。
import assert from 'node:assert/strict';
import test from 'node:test';
import {I3_PYTHON_REVISION as revision,I3_PYTHON_PACK as pack,
  nativeRevision,nativeCandidateChoices,nativeScopeKey,nativeSelectionBody,bindNativeReadiness}
  from '../../../apps/frontend/src/security/native-selection-state.mjs';

test('algorithm revision is explicit while catalogue bytes stay on the original pack',()=>{
  assert.equal(revision,'e0017-i3');
  assert.equal(pack,'e-development-mechanisms/0.2.4-rc1');
  assert.equal(nativeSelectionBody(revision,null).engine_revision,revision);
});
test('same pack does not merge old and new pending identities',()=>{
  assert.notEqual(nativeScopeKey('same-source','e0016-i3'),nativeScopeKey('same-source',revision));
  assert.equal(nativeSelectionBody('e0016-i3',null).engine_revision,'e0016-i3');
});
test('no material or backend readiness is never invented',()=>{
  const [row]=nativeCandidateChoices([],revision);
  assert.equal(row.revision,revision);assert.equal(row.ready,false);
});
test('old readiness cannot be borrowed even when the pack matches',()=>{
  assert.throws(()=>bindNativeReadiness({snapshot_id:'source',ready:false,
    selection:{specification:{engine_revision:'e0016-i3',rule_pack:pack}}},'source',revision),/版本发生变化/);
});
test('compatibility and latest aliases remain internal',()=>{
  for(const bad of ['latest','e0017-i3-compat15','e0017-i3-compat14','e0017-i3-compat13']){
    assert.throws(()=>nativeRevision(bad));
  }
});
test('default and duplicate catalogue semantics do not change',()=>{
  assert.equal(nativeRevision(''),'');
  assert.throws(()=>nativeCandidateChoices([{revision},{revision}],revision),/重复/);
});
