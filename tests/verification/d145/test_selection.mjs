// 仅验证版本选择与pending隔离，不启动页面、网络请求或分析任务。
import assert from 'node:assert/strict';
import test from 'node:test';
import {I3_DATAFLOW_REVISION as revision,I3_DATAFLOW_PACK as pack,nativeRevision,
  nativeScopeKey,nativeSelectionBody,nativeCandidateChoices,possibleNativeRisk}
  from '../../../apps/frontend/src/security/native-selection-state.mjs';

test('new revision has explicit pack and request identity',()=>{
  assert.equal(revision,'e0016-i3');assert.equal(pack,'e-development-mechanisms/0.2.4-rc1');
  assert.equal(nativeRevision(revision),revision);
  assert.equal(nativeSelectionBody(revision,null).engine_revision,revision);
});
test('old pending scope does not become new revision',()=>{
  assert.notEqual(nativeScopeKey('snapshot','e0015-i3'),nativeScopeKey('snapshot',revision));
  assert.equal(nativeSelectionBody('e0015-i3',null).engine_revision,'e0015-i3');
});
test('missing registered material remains not ready',()=>{
  const [row]=nativeCandidateChoices([],revision);
  assert.equal(row.revision,revision);assert.equal(row.ready,false);
});
test('internal compatibility and latest aliases are not public choices',()=>{
  for(const bad of ['e0016-i3-compat15','e0016-i3-compat14','latest']){
    assert.throws(()=>nativeRevision(bad));
  }
});
test('new selection does not silently choose a different pack',()=>{
  const [row]=nativeCandidateChoices([{revision,ready:false}],revision);
  assert.equal(row.pack,pack);assert.equal(row.ready,false);
});
test('ordinary unknown query is not a possible-risk badge',()=>{
  assert.equal(possibleNativeRisk({engine:'native-sast',sink_model:{id:'unknown.query'}}),false);
  assert.equal(possibleNativeRisk({engine:'native-sast',sink_model:{id:'e-i3.possible-sequelize-query'}}),true);
});
