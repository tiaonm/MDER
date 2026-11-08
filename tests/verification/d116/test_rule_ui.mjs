import test from 'node:test';
import assert from 'node:assert/strict';
// 只迁移模块路径；工作区隔离、发布确认及历史断言不因重构放宽。
import {scopedRuleView,checkRuleView,latestEvaluation,snapshotRuns,canPublishExperiment,publishExperimentBody,channelChangeBody} from '../../../apps/frontend/src/security/rule-state.mjs';
// 只验前端作用域和请求边界，不把这些内存控制资料当作真实规则效果或发布成绩。
const draft={id:'d1',sha256:'1'.repeat(64)},evaluation={id:'ev1',draft_id:'d1',passed:true};
const view={schema:'experience-rule-workbench/1',schema_ready:true,experiences:[],drafts:[],evaluations:[],releases:[],runs:[],channels:{}};
test('matching project view shown',()=>assert.equal(scopedRuleView({snapshot:'s1',value:view},'s1'),view));
test('old project hidden immediately',()=>assert.equal(scopedRuleView({snapshot:'s1',value:view},'s2'),null));
test('missing envelope not fake data',()=>assert.equal(scopedRuleView(null,'s1'),null));
test('invalid schema not empty history',()=>assert.throws(()=>checkRuleView({...view,schema:'old'})));
test('missing history not silently accepted',()=>assert.throws(()=>checkRuleView({...view,runs:undefined})));
test('valid workbench accepted',()=>assert.equal(checkRuleView(view),view));
test('latest evaluation belongs to draft',()=>assert.equal(latestEvaluation([{id:'a',draft_id:'d1'},{id:'b',draft_id:'d2'},{id:'c',draft_id:'d1'}],'d1').id,'c'));
test('other project run excluded',()=>assert.deepEqual(snapshotRuns([{snapshot_id:'s1',id:'a'},{snapshot_id:'s2',id:'b'}],'s1').map(x=>x.id),['a']));
test('unconfirmed experiment never publishable',()=>assert.equal(canPublishExperiment(draft,evaluation,false),false));
test('failed evaluation never publishable',()=>assert.equal(canPublishExperiment(draft,{...evaluation,passed:false},true),false));
test('wrong draft evaluation never publishable',()=>assert.equal(canPublishExperiment(draft,{...evaluation,draft_id:'d2'},true),false));
test('experimental request binds exact hashes and pointer',()=>assert.deepEqual(publishExperimentBody(draft,evaluation,{id:'ch1'},true),{evaluation_id:'ev1',expected_draft_sha256:draft.sha256,channel:'experimental',expected_channel_id:'ch1',confirm_publication:true}));
test('first publish uses null expected pointer',()=>assert.equal(publishExperimentBody(draft,evaluation,null,true).expected_channel_id,null));
test('request helper rejects absent confirmation',()=>assert.throws(()=>publishExperimentBody(draft,evaluation,null,false)));
test('disable requires explicit confirmation',()=>assert.throws(()=>channelChangeBody(null,{id:'ch1'},false)));
test('disable keeps exact pointer expectation',()=>assert.deepEqual(channelChangeBody(null,{id:'ch1'},true),{release_id:null,expected_channel_id:'ch1',confirm_change:true}));
test('rollback names preserved target release',()=>assert.deepEqual(channelChangeBody('r0',{id:'ch2'},true),{release_id:'r0',expected_channel_id:'ch2',confirm_change:true}));
