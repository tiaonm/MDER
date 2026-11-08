// 仅验资料选择/确认/版本绑定等交互契约；不是外部评估效果或正式发布成绩。
import test from 'node:test';
import assert from 'node:assert/strict';
import {checkDatasetImport,approvedDatasets,evaluationForDataset,datasetReviewBody,productionEligible,productionPublishBody,sourceText} from '../../../apps/frontend/src/security/external-state.mjs';

const sha='1'.repeat(64),other='2'.repeat(64);
const imported={name:'external reference',recipe_sha256:sha,files:[{id:'f',path:'ref.py'}],cases:[{id:'c'}]};
const dataset={id:'ds:2',dataset_id:'ds',sha256:other,status:'approved'};
const draft={id:'draft',sha256:sha,engine_sha256:'3'.repeat(64)};
const evaluation={id:'evaluation',draft_id:draft.id,draft_sha256:draft.sha256,engine_sha256:draft.engine_sha256,
  dataset_version:dataset.id,dataset_sha256:dataset.sha256,passed:true,independent_external:true,promotion_eligible:true};
const note='已经逐项核对原文件的固定版本、字节摘要、预期依据及开发资料隔离，未知部分继续保留。';
const checks={origin:true,oracle:true,separation:true};

test('exact import shape accepted without rewriting',()=>assert.equal(checkDatasetImport(imported,sha),imported));
test('independence self label is not import authority',()=>assert.throws(()=>checkDatasetImport({...imported,independent_external:true},sha)));
test('unknown top level source fields rejected',()=>assert.throws(()=>checkDatasetImport({...imported,approved:true},sha)));
test('stale recipe digest not silently rebound',()=>assert.throws(()=>checkDatasetImport(imported,other)));
test('empty files do not become evaluated set',()=>assert.throws(()=>checkDatasetImport({...imported,files:[]},sha)));
test('empty oracle list not accepted',()=>assert.throws(()=>checkDatasetImport({...imported,cases:[]},sha)));
test('too many source files rejected at preview',()=>assert.throws(()=>checkDatasetImport({...imported,files:Array(33).fill({})},sha)));
test('only latest approved dataset offered',()=>assert.deepEqual(approvedDatasets({items:[dataset,{...dataset,id:'ds:1',status:'pending'},{...dataset,id:'x:3',status:'withdrawn'}]}).map(x=>x.id),[dataset.id]));
test('missing datasets not invented as approved',()=>assert.deepEqual(approvedDatasets(undefined),[]));
test('external evaluation uses exact selected dataset version',()=>assert.equal(evaluationForDataset([evaluation,{...evaluation,id:'wrong',dataset_version:'ds:1'}],draft.id,dataset.id).id,evaluation.id));
test('internal selection does not display external score',()=>assert.equal(evaluationForDataset([evaluation],draft.id),null));
test('old internal evaluation remains readable',()=>assert.equal(evaluationForDataset([{id:'old',draft_id:draft.id}],draft.id).id,'old'));
test('other draft evaluation never reused',()=>assert.equal(evaluationForDataset([evaluation],'other-draft',dataset.id),null));
test('review requires concrete note',()=>assert.throws(()=>datasetReviewBody(dataset,'approved','已看',checks)));
test('approval requires each individual attestation',()=>{for(const key of Object.keys(checks))assert.throws(()=>datasetReviewBody(dataset,'approved',note,{...checks,[key]:false}));});
test('numeric truth is not explicit approval',()=>assert.throws(()=>datasetReviewBody(dataset,'approved',note,{...checks,oracle:1})));
test('review binds exact previous id without supplied origin',()=>assert.deepEqual(datasetReviewBody(dataset,'approved',note,checks),{expected_previous_id:dataset.id,status:'approved',note,confirm_origin:true,confirm_oracle:true,confirm_separation:true}));
test('withdrawal does not reassert source approval',()=>assert.equal(datasetReviewBody(dataset,'withdrawn',note).confirm_origin,false));
test('closed review actions reject publish shortcut',()=>assert.throws(()=>datasetReviewBody(dataset,'published',note,checks)));
test('matching external score is only preconfirmation eligibility',()=>assert.equal(productionEligible(draft,evaluation,dataset),true));
test('passed string does not enable formal release',()=>assert.equal(productionEligible(draft,{...evaluation,passed:'true'},dataset),false));
test('pending or withdrawn dataset blocks formal release',()=>{for(const status of ['pending','rejected','withdrawn'])assert.equal(productionEligible(draft,evaluation,{...dataset,status}),false);});
test('changed dataset bytes block old score',()=>assert.equal(productionEligible(draft,evaluation,{...dataset,sha256:sha}),false));
test('changed dataset version blocks old score',()=>assert.equal(productionEligible(draft,evaluation,{...dataset,id:'ds:3'}),false));
test('changed draft bytes block old score',()=>assert.equal(productionEligible({...draft,sha256:other},evaluation,dataset),false));
test('changed algorithm blocks old score',()=>assert.equal(productionEligible({...draft,engine_sha256:other},evaluation,dataset),false));
test('external declaration without admission cannot publish',()=>assert.equal(productionEligible(draft,{...evaluation,promotion_eligible:false},dataset),false));
test('internal passing score cannot publish formally',()=>assert.equal(productionEligible(draft,{...evaluation,independent_external:false},dataset),false));
test('formal release needs independent explicit click',()=>assert.throws(()=>productionPublishBody(draft,evaluation,dataset,{id:'production-pointer'},false)));
test('formal request uses production pointer and exact draft hash',()=>assert.deepEqual(productionPublishBody(draft,evaluation,dataset,{id:'production-pointer'},true),{evaluation_id:evaluation.id,expected_draft_sha256:sha,channel:'production',expected_channel_id:'production-pointer',confirm_publication:true}));
test('first production publication expects null pointer',()=>assert.equal(productionPublishBody(draft,evaluation,dataset,null,true).expected_channel_id,null));
test('source is decoded as inert text only',()=>assert.equal(sourceText({content_base64:Buffer.from('def echo(value):\n    return value\n').toString('base64')}),'def echo(value):\n    return value\n'));
test('invalid source display does not silently become empty',()=>assert.match(sourceText({content_base64:'not-base64!'}),/无法按UTF-8显示/));
