// D150新版材料的浏览器纯守卫；不启动浏览器或服务，不调用检测与模型。
import assert from 'node:assert/strict';
import {checkDatasetImport} from '../../../apps/frontend/src/security/external-state.mjs';
const sha='a'.repeat(64), base={name:'fixed source',recipe_sha256:sha,files:[{}],cases:[{}]};
const dependency={...base,dependency_files:[{}]};
const checks=[];
function check(name,fn){fn();checks.push({name,passed:true});}
check('legacy_payload_stays_identical',()=>assert.equal(checkDatasetImport(base,sha),base));
check('legacy_does_not_accept_new_field',()=>assert.throws(()=>checkDatasetImport(dependency,sha)));
check('explicit_new_method_accepts_dependency',()=>assert.equal(checkDatasetImport(dependency,sha,{allowDependencies:true}),dependency));
check('new_method_does_not_require_dependency',()=>assert.equal(checkDatasetImport(base,sha,{allowDependencies:true}),base));
check('new_method_still_rejects_unknown_truth',()=>assert.throws(()=>checkDatasetImport({...dependency,approved:true},sha,{allowDependencies:true})));
check('new_method_rejects_cross_digest',()=>assert.throws(()=>checkDatasetImport(dependency,'b'.repeat(64),{allowDependencies:true})));
check('empty_dependency_not_missing',()=>assert.throws(()=>checkDatasetImport({...base,dependency_files:[]},sha,{allowDependencies:true})));
check('dependency_not_scalar',()=>assert.throws(()=>checkDatasetImport({...base,dependency_files:'requirements.txt'},sha,{allowDependencies:true})));
check('dependency_not_null',()=>assert.throws(()=>checkDatasetImport({...base,dependency_files:null},sha,{allowDependencies:true})));
check('dependency_budget_16',()=>assert.equal(checkDatasetImport({...base,dependency_files:Array(16).fill({})},sha,{allowDependencies:true}).dependency_files.length,16));
check('dependency_over_16_rejected',()=>assert.throws(()=>checkDatasetImport({...base,dependency_files:Array(17).fill({})},sha,{allowDependencies:true})));
check('source_denominator_cannot_be_zero',()=>assert.throws(()=>checkDatasetImport({...dependency,files:[]},sha,{allowDependencies:true})));
console.log(JSON.stringify({passed:true,total:checks.length,checks}));
