import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
// 读取迁入src的同一工作器；这里的内存对照不会访问目标。
import {projectHeaders,runFixedGet} from '../../src/product_console/security/capture_worker.mjs';
function fake({status=200,body=Buffer.from('example'),complete=true,headers={}}={}) {
  const calls=[];
  const transport={request(options,callback){
    calls.push(options);const req=new EventEmitter();req.setTimeout=()=>{};
    req.destroy=e=>req.emit('error',e);req.end=()=>queueMicrotask(()=>{
      const res=new EventEmitter();res.statusCode=status;res.complete=complete;res.httpVersion='1.1';
      res.headers=headers;res.rawHeaders=['Content-Type','text/html','X-Content-Type-Options','nosniff',
        'Set-Cookie','private_name=private_value; HttpOnly','Content-Security-Policy','private_policy'];
      callback(res);res.emit('data',body);res.emit('end');
    });return req;
  }};
  return {transport,calls};
}
test('managed worker issues exactly one fixed ordinary GET with no credentials',async()=>{
  const {transport,calls}=fake();const v=await runFixedGet(transport);
  assert.equal(calls.length,1);assert.equal(calls[0].method,'GET');assert.equal(calls[0].path,'/');
  assert.equal(calls[0].hostname,'127.0.0.1');assert.equal(calls[0].port,13080);
  assert.deepEqual(Object.keys(calls[0].headers),['Accept','Accept-Encoding','Connection']);
  assert.equal(v.collection.body_bytes_observed,7);assert.equal(v.collection.network_namespace,'owned_target_container');
  assert.equal(v.collection.host_port_published,false);assert.equal(v.collection.body_persisted,false);
});
test('original policy, cookie names and values do not escape worker',async()=>{
  const v=await runFixedGet(fake().transport);assert.ok(!JSON.stringify(v).includes('private_'));
  assert.equal(v.collection.body_sha256.length,64);assert.ok(!JSON.stringify(v).includes('example'));
});
test('redirect response does not cause a second request',async()=>{
  const {transport,calls}=fake({status:302});const v=await runFixedGet(transport);
  assert.equal(calls.length,1);assert.equal(v.collection.status,302);assert.equal(v.collection.followed_redirects,false);
});
test('incomplete response does not become completed evidence',async()=>{
  await assert.rejects(runFixedGet(fake({complete:false}).transport),/INCOMPLETE/);
});
test('wrong Content-Length does not become completed evidence',async()=>{
  await assert.rejects(runFixedGet(fake({headers:{'content-length':'999'}}).transport),/LENGTH/);
});
test('bounded body rejects over budget rather than truncating into a success',async()=>{
  await assert.rejects(runFixedGet(fake({body:Buffer.alloc(8388609)}).transport),/REQUEST_FAILED/);
});
test('projection allows only four header categories',()=>{
  const value=projectHeaders(['Authorization','private','Location','http://elsewhere/','X-Unrelated','private',
    'Set-Cookie','n=v; SameSite=None; Secure; HttpOnly; Path=/','Content-Type','text/html; charset=utf-8']);
  assert.equal(value.length,2);assert.equal(value[0].value,'cookie_0=redacted; HttpOnly; Secure; SameSite=None; Path=/');
  assert.equal(value[1].value,'text/html');
});
