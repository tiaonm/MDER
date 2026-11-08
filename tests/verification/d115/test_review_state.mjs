import test from 'node:test';
import assert from 'node:assert/strict';
// 来源标签判据保持原样，仅修正前端模块的物理位置。
import {reviewOriginLabel} from '../../../apps/frontend/src/security/ai-state.mjs';
test('pending is not operator review',()=>assert.equal(reviewOriginLabel(null),'尚未审核'));
test('legacy missing origin not invented',()=>assert.equal(reviewOriginLabel(undefined),'尚未审核'));
test('operator opinion stays distinct',()=>assert.equal(reviewOriginLabel('operator'),'操作员复核（非独立结论）'));
test('delegation explicitly not independent human',()=>assert.equal(reviewOriginLabel('delegated_source_review'),'委托源码复核（非独立人工结论）'));
test('unknown future origin not treated as human',()=>assert.equal(reviewOriginLabel('future'),'未识别审核来源（不推定人工）'));
