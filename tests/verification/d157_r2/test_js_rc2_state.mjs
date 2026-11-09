// D157 rc2仅验证版本选择/证据状态，不连接平台、不解析源码、不启动目标或调用AI。
import test from 'node:test';
import assert from 'node:assert/strict';
import {JS_FLOW_ID,JS_FLOW_V2_ID,JS_FLOW_V3_ID,JS_FLOW_V3_R2_ID,isJavaScriptFlow,
  recipePresentation,canAnalyzeFixedRecipe,fixedAnalysisBody,feedbackRecipeMatch,
  routeCallbackView,routeCallbackBodyView} from '../../../apps/frontend/src/security/js-flow-state.mjs';

const older=[JS_FLOW_ID,JS_FLOW_V2_ID,JS_FLOW_V3_ID];
const row={id:JS_FLOW_V3_R2_ID,ready:true,recipe_sha256:'a'.repeat(64),recipe:{language:'javascript'}};

test('four exact versions coexist without relabelling earlier IDs',()=>{
  assert.equal(JS_FLOW_V3_R2_ID,'javascript-request-flow/0.3.0-rc2');
  assert.equal(JS_FLOW_V3_ID,'javascript-request-flow/0.3.0-rc1');
  for(const id of [...older,JS_FLOW_V3_R2_ID])assert.equal(isJavaScriptFlow(id),true);
});

test('exact rc2 selection keeps snapshot recipe SHA and confirmation',()=>{
  assert.deepEqual(fixedAnalysisBody('s-rc2',row,true),{snapshot_id:'s-rc2',
    recipe_id:JS_FLOW_V3_R2_ID,expected_recipe_sha256:row.recipe_sha256,confirm_static_analysis:true});
  assert.equal(canAnalyzeFixedRecipe('s-rc2',row,1),false);
});

test('older feedback sources do not upgrade to rc2 automatically',()=>{
  for(const recipe_id of older)assert.equal(feedbackRecipeMatch({recipe_id},row),false);
});

test('same exact rc2 feedback remains selectable',()=>assert.equal(feedbackRecipeMatch({recipe_id:JS_FLOW_V3_R2_ID},row),true));

test('unknown future rc cannot borrow rc2 registration or readiness',()=>{
  const unknown={...row,id:'javascript-request-flow/0.3.0-rc3'};
  assert.equal(isJavaScriptFlow(unknown.id),false);
  assert.equal(canAnalyzeFixedRecipe('s',unknown,true),false);
});

test('missing current artifact readiness never borrows old success',()=>assert.equal(canAnalyzeFixedRecipe('s',{...row,ready:false},true),false));

test('rc2 cannot expose Python dependency and runtime material intake',()=>{
  assert.deepEqual(recipePresentation(row),{language:'JavaScript',isJavaScript:true,
    externalDatasets:false,dependencyMaterials:false,runtimeMaterials:false});
});

test('registered and entered counters remain distinct and never become coverage',()=>{
  const scope={route_callback_count:9,route_callback_body_count:0};
  assert.equal(routeCallbackView(scope).count,9);
  assert.equal(routeCallbackBodyView(scope).count,0);
  assert.match(routeCallbackBodyView(scope).label,/不代表完整分析覆盖率/);
  assert.equal(routeCallbackBodyView({route_callback_count:9}).count,null);
});
