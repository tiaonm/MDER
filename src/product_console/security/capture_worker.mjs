// 容器内固定普通GET生产者，原头值和正文不离开此进程，输出仅投影与摘要。
// Fixed in-container ordinary GET. Original values never leave this process.
import http from 'node:http';
import {createHash} from 'node:crypto';
// 白名单头按既定形态投影，Cookie用顺序别名；不把CSP存在性当策略有效性。
export function projectHeaders(rows) {
  const out=[];let cookie=0;
  for(let i=0;i<rows.length;i+=2) {
    const name=rows[i].toLowerCase(),value=rows[i+1].trim();
    if(name==='content-type') {const mime=value.split(';')[0].toLowerCase();out.push({name,value:['text/html','application/json','text/plain','application/octet-stream'].includes(mime)?mime:'application/octet-stream'});}
    else if(name==='x-content-type-options')out.push({name,value:value.toLowerCase()==='nosniff'?'nosniff':'[redacted-present]'});
    else if(name==='content-security-policy')out.push({name,value:value?'[redacted-present]':''});
    else if(name==='set-cookie') {
      const attrs=value.split(';').slice(1).map(x=>x.trim());let v='cookie_'+cookie+++'=redacted';
      for(const a of ['HttpOnly','Secure'])if(attrs.some(x=>x.toLowerCase()===a.toLowerCase()))v+='; '+a;
      const same=attrs.find(x=>/^samesite=(strict|lax|none)$/i.test(x));if(same){const s=same.split('=')[1].toLowerCase();v+='; SameSite='+s[0].toUpperCase()+s.slice(1);}
      if(attrs.some(x=>x.toLowerCase()==='path=/'))v+='; Path=/';out.push({name,value:v});
    }
  }
  return out;
}
// 只发送既定环回GET，不跟重定向或加载资源；响应总期限、空闲超时与字节上限各自生效。
export function runFixedGet(transport=http) {
  return new Promise((resolve,reject)=>{
    const start=new Date().toISOString();let finished=false;
    const finish=(error,value)=>{if(finished)return;finished=true;clearTimeout(deadline);error?reject(error):resolve(value);};
    const req=transport.request({hostname:'127.0.0.1',port:13080,path:'/',method:'GET',agent:false,maxHeaderSize:65536,
      headers:{Accept:'text/html','Accept-Encoding':'identity',Connection:'close'}},res=>{
      const original=[];for(let i=0;i<res.rawHeaders.length;i+=2)original.push([res.rawHeaders[i],res.rawHeaders[i+1]]);
      if(Buffer.byteLength(JSON.stringify(original))>65536){req.destroy(new Error('CAPTURE_HEADERS_LIMIT'));return;}
      let bytes=0;const hash=createHash('sha256');
      res.on('data',chunk=>{bytes+=chunk.length;if(bytes>8388608)req.destroy(new Error('CAPTURE_BODY_LIMIT'));else hash.update(chunk);});
      res.on('error',()=>finish(new Error('CAPTURE_RESPONSE_ERROR')));
      res.on('aborted',()=>finish(new Error('CAPTURE_RESPONSE_ABORTED')));
      // 实际完整响应及Content-Length闭合后才发布集合；摘要来自已读字节而不是省略正文占位。
      res.on('end',()=>{
        if(!res.complete){finish(new Error('CAPTURE_RESPONSE_INCOMPLETE'));return;}
        const length=res.headers['content-length'];
        if(length!==undefined&&(!/^\d+$/.test(length)||Number(length)!==bytes)){finish(new Error('CAPTURE_RESPONSE_LENGTH'));return;}
        finish(null,{headers:projectHeaders(res.rawHeaders),collection:{schema:'security-http-collection/v1',collector_version:'2.0.0',
          captured_at:start,completed_at:new Date().toISOString(),request:{method:'GET',url:'http://127.0.0.1:13080/',credentials:false,query:false,body:false},
          transport:'docker-exec-static-collector',network_namespace:'owned_target_container',host_port_published:false,
          http_get_attempts:1,response_completed:true,followed_redirects:false,assets_loaded:false,status:res.statusCode,
          http_version_observed:res.httpVersion,projection_http_version:'HTTP/1.1',response_header_count:original.length,
          projected_header_count:projectHeaders(res.rawHeaders).length,
          parsed_header_block_sha256:createHash('sha256').update(JSON.stringify(original)).digest('hex'),
          body_bytes_observed:bytes,body_sha256:hash.digest('hex'),original_values_persisted:false,body_persisted:false,
          scope:'One GET / inside the owned local container; only redacted headers and original digests retained; not a Windows listener'}});
      });
    });
    const deadline=setTimeout(()=>req.destroy(new Error('CAPTURE_RESPONSE_DEADLINE')),15000);
    req.on('error',()=>finish(new Error('CAPTURE_REQUEST_FAILED')));req.setTimeout(2000,()=>req.destroy(new Error('CAPTURE_RESPONSE_TIMEOUT')));req.end();
  });
}
// 仅具名执行参数启动采集；错误输出固定诊断，不把原Cookie或响应正文拼进日志。
if(process.argv.includes('security-capture-fixed-get')) {
  runFixedGet().then(value=>process.stdout.write(JSON.stringify(value))).catch(()=>{process.stderr.write('CAPTURE_FIXED_GET_FAILED');process.exitCode=1;});
}
