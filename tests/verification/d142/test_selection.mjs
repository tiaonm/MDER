// D142显式选择和可能风险展示的纯状态用例；不发HTTP，不构建/启动任何服务。
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {
  I3_QUERY_REVISION, I3_QUERY_PACK, I3_PIPELINE_REVISION, I3_PIPELINE_PACK,
  I3_EVALUATION_REVISION, I3_EVALUATION_PACK, POSSIBLE_NATIVE_SINK_MODEL, possibleNativeRisk,
  nativeRevision, nativeCandidateChoices, nativeSelectionBody, bindNativeReadiness,
  nativeRunBody, restoreNativePending, nativePendingMatches, nativeScopeKey,
} from '../../../apps/frontend/src/security/native-selection-state.mjs';

const revision=I3_EVALUATION_REVISION, snapshot='ss-d142-pure', sha='a'.repeat(64);
const spec={engine_revision:revision,rule_pack:I3_EVALUATION_PACK,
  adapter_version:'native-i3-adapter/0.1.0-rc1',composition_sha256:sha,
  rule_pack_sha256:sha,model_pack_sha256:sha,selected_rules:['native.sql']};
const ready={snapshot_id:snapshot,ready:true,expected_plan_sha256:sha,expected_selection_sha256:sha,
  selection:{specification:spec},tool:{...spec}};
const copy=value=>structuredClone(value);

test('new explicit revision/package does not change old packages',()=>{
  assert.equal(revision,'e0015-i3');assert.equal(I3_EVALUATION_PACK,'e-development-mechanisms/0.2.3-rc1');
  assert.equal(I3_QUERY_REVISION,'e0014-i3');assert.equal(I3_QUERY_PACK,'e-development-mechanisms/0.2.2-rc1');
  assert.equal(I3_PIPELINE_PACK,'e-development-mechanisms/0.2.1-rc1');
});
test('internal compatibility revisions are never public run choices',()=>{
  for(const rev of ['e0015-i3-compat14','e0015-i3-compat13'])assert.throws(()=>nativeRevision(rev));
});
test('catalogue metadata cannot silently switch the new selected package',()=>{
  const [row]=nativeCandidateChoices([{revision,pack:I3_QUERY_PACK,label:'已验生产版本'}]);
  assert.equal(row.pack,I3_EVALUATION_PACK);assert.match(row.label,/工程候选/);assert.equal(row.ready,undefined);
});
test('missing backend artifacts never synthesize readiness',()=>{
  const [row]=nativeCandidateChoices([],revision);assert.equal(row.ready,false);
});
test('new package selection is explicit rather than changing default',()=>{
  assert.deepEqual(nativeSelectionBody(revision,null),{schema:'security-native-select-request/v2',engine_revision:revision,selected_rules:null});
  assert.deepEqual(nativeSelectionBody('',['native.sql']),{schema:'security-native-select-request/v1',selected_rules:['native.sql']});
});
test('new ready state binds exact package and snapshot',()=>{
  assert.equal(bindNativeReadiness(ready,snapshot,revision).key,nativeScopeKey(snapshot,revision));
  assert.throws(()=>bindNativeReadiness(ready,'another-snapshot',revision));
});
test('old package cannot fill new readiness even with equal hashes',()=>{
  const value=copy(ready);value.selection.specification.rule_pack=I3_QUERY_PACK;
  assert.throws(()=>bindNativeReadiness(value,snapshot,revision));
});
test('not-ready new materials cannot run',()=>{
  const value=copy(ready);value.ready=false;assert.throws(()=>nativeRunBody(value,snapshot,revision,true));
});
test('new run identity remains exact and locally confirmed',()=>{
  assert.equal(nativeRunBody(ready,snapshot,revision,true).engine_revision,revision);
  assert.throws(()=>nativeRunBody(ready,snapshot,revision,false));
});
test('old pending request is not migrated into new package',()=>{
  const old=copy(ready);old.selection.specification.engine_revision=I3_QUERY_REVISION;
  old.selection.specification.rule_pack=I3_QUERY_PACK;old.tool={...old.selection.specification};
  const pending={key:'native:old-pure',body:nativeRunBody(old,snapshot,I3_QUERY_REVISION,true)};
  assert.ok(restoreNativePending(pending,snapshot));assert.equal(nativePendingMatches(pending,ready,snapshot,revision),false);
});
test('previous explicit public requests remain available',()=>{
  assert.equal(nativeRevision(I3_QUERY_REVISION),I3_QUERY_REVISION);
  assert.equal(nativeRevision(I3_PIPELINE_REVISION),I3_PIPELINE_REVISION);
});
test('possible risk is identified only by exact native sink model',()=>{
  assert.equal(POSSIBLE_NATIVE_SINK_MODEL,'e-i3.possible-sequelize-query');
  assert.equal(possibleNativeRisk({engine:'native-sast',sink_model:{id:POSSIBLE_NATIVE_SINK_MODEL}}),true);
});
test('ordinary unknown query is not generalized as a possible Sequelize risk',()=>{
  for(const row of [{engine:'native-sast',sink_model:{id:'unknown.query'}},
    {engine:'native-sast',sink_model:{id:'e-i3.sequelize-query'}},
    {engine:'semgrep-ce',sink_model:{id:POSSIBLE_NATIVE_SINK_MODEL}},{engine:'osv-scanner'},null]){
    assert.equal(possibleNativeRisk(row),false);
  }
});
test('list and evidence summaries have a visible identity warning',()=>{
  const ui=readFileSync(new URL('../../../apps/frontend/src/security/FindingsWorkbench.jsx',import.meta.url),'utf8');
  assert.match(ui,/可能风险 · 接收者身份未证明/);
  assert.match(ui,/<td><PossibleRisk row=\{item\}\/[^]*?item\.summary/);
  assert.match(ui,/<h4>原观察说明<\/h4><PossibleRisk row=\{row\}\//);
});
test('model and target positions both keep the identity warning',()=>{
  const ui=readFileSync(new URL('../../../apps/frontend/src/security/FindingsWorkbench.jsx',import.meta.url),'utf8');
  assert.match(ui,/row\.sink_model\?\.id\} <PossibleRisk row=\{row\}\//);
  assert.match(ui,/row\.sink_model\?\.target\} <PossibleRisk row=\{row\}\//);
});
