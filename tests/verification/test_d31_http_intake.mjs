// Authored only. These cases never contact a target or invoke an engine.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
// 校准原件仍在根calibration，只迁移测试与前端源码，不复制或改写夹具。
import {prepareHTTP} from '../../apps/frontend/src/security/http-intake.js';
const fixture = new URL('../../calibration/http-headers-v1/positive.har',import.meta.url);
async function input() {return JSON.parse(await readFile(fixture,'utf8'));}
const file = value => new File([JSON.stringify(value)],'messages.har',{type:'application/json'});

test('projection keeps scope and does not transmit private headers or body',async()=>{
  const value=await input();
  value.log.entries[0].request.headers=[{name:'x-private-example',value:'example-value'}];
  value.log.entries[0].response.content.text='example-original-body';
  const result=await prepareHTTP(file(value));
  const projected=JSON.parse(result.text).log.entries[0];
  assert.deepEqual(projected.request.headers,[]);
  assert.equal(projected.response.content.text,'');
  assert.ok(!result.text.includes('example-value'));
  assert.ok(!result.text.includes('example-original-body'));
});
test('cookie aliases omit original name and value',async()=>{
  const result=await prepareHTTP(file(await input()));
  assert.ok(result.text.includes('cookie_0=redacted'));
  assert.ok(!result.text.includes('sample_cookie=example'));
});
test('out of scope entries are explicitly counted, not included',async()=>{
  const value=await input();
  const extra=structuredClone(value.log.entries[0]);
  extra.request.url='http://127.0.0.1:18769/';
  value.log.entries.push(extra);
  const result=await prepareHTTP(file(value));
  assert.equal(result.original_entry_count,2);
  assert.equal(result.excluded_entry_count,1);
  assert.equal(result.entry_count,1);
  assert.ok(!result.text.includes(':18769'));
});
test('no matching message does not cause network capture',async()=>{
  const value=await input();
  value.log.entries[0].request.url='http://127.0.0.1:18769/';
  await assert.rejects(()=>prepareHTTP(file(value)),/没有固定origin/);
});
test('CSP is presence-only and policy is not retained',async()=>{
  const value=await input();
  value.log.entries[0].response.headers.push({name:'Content-Security-Policy',value:"default-src 'none'"});
  const result=await prepareHTTP(file(value));
  assert.ok(result.text.includes('[redacted-present]'));
  assert.ok(!result.text.includes('default-src'));
});
test('missing capture timezone is rejected instead of invented',async()=>{
  const value=await input();
  value.log.entries[0].startedDateTime='2026-10-30T00:00:00';
  await assert.rejects(()=>prepareHTTP(file(value)),/时区/);
});

