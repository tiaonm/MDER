// HAR只在浏览器内裁成固定origin／GET根路径的响应头投影；本函数不会向目标补请求。
// Construct the explicit header-only projection in browser memory, before upload.
// Original request headers, bodies, URLs outside scope and cookie values never leave here.
const ORIGIN = 'http://127.0.0.1:13080';
const mimeTypes = new Set(['text/html','application/json','text/plain','application/octet-stream']);
const bytes = text => new TextEncoder().encode(text);
// 原HAR和投影各自做摘要，两个值含义不同，不把投影摘要称为原始报文摘要。
async function sha(raw) {
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',raw)))
    .map(v=>v.toString(16).padStart(2,'0')).join('');
}
// 原文件最多20MiB，严格UTF-8与HAR1.2；超过消息数拒绝，不静默截断。
export async function prepareHTTP(file) {
  if (!file || file.size<1 || file.size>20*1024*1024) throw new Error('请选择1字节至20MiB的HAR文件。');
  const original = await file.arrayBuffer();
  let input;
  try {input=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(original));}
  catch {throw new Error('原文件不是可读取的UTF-8 HAR JSON。');}
  if (input?.log?.version!=='1.2' || !Array.isArray(input.log.entries) || input.log.entries.length>100000)
    throw new Error('需要HAR 1.2及有界消息集合。');
  // 只保留批准的固定入口，其他消息计入排除；不上传原请求头、原Cookie值或正文。
  const entries=[]; let excluded=0;
  for (const entry of input.log.entries) {
    if (entry?.request?.method!=='GET' || entry.request.url!==ORIGIN+'/') {excluded++;continue;}
    if (entries.length>=200) throw new Error('范围内消息超过200条；没有自动截断。');
    if (!entry.response || !Array.isArray(entry.response.headers)) throw new Error('响应头缺失，无法形成材料投影。');
    const headers=[]; let cookie=0;
    for (const row of entry.response.headers) {
      if (typeof row.name!=='string' || typeof row.value!=='string') throw new Error('响应头字段不合法。');
      const name=row.name.toLowerCase(), value=row.value.trim();
      if (name==='content-type') {
        const mime=value.split(';')[0].toLowerCase();
        headers.push({name,value:mimeTypes.has(mime)?mime:'application/octet-stream'});
      } else if (name==='content-security-policy') {
        headers.push({name,value:value?'[redacted-present]':''});
      } else if (name==='x-content-type-options') {
        headers.push({name,value:value.toLowerCase()==='nosniff'?'nosniff':'[redacted-present]'});
      // 仅保留HttpOnly／Secure／SameSite及根Path等属性形状，原Cookie名称和值替换，不保留秘密。
      } else if (name==='set-cookie') {
        let projected='cookie_'+cookie+++'=redacted';
        const attributes=value.split(';').slice(1).map(v=>v.trim());
        if (attributes.some(v=>v.toLowerCase()==='httponly')) projected+='; HttpOnly';
        if (attributes.some(v=>v.toLowerCase()==='secure')) projected+='; Secure';
        const same=attributes.find(v=>/^samesite=(strict|lax|none)$/i.test(v));
        if (same) projected+='; SameSite='+({strict:'Strict',lax:'Lax',none:'None'})[same.split('=')[1].toLowerCase()];
        if (attributes.some(v=>v.toLowerCase()==='path=/')) projected+='; Path=/';
        headers.push({name,value:projected});
      }
    }
    const mime=headers.find(v=>v.name==='content-type')?.value || 'application/octet-stream';
    const date=new Date(entry.startedDateTime);
    if (!Number.isFinite(date.getTime()) || typeof entry.startedDateTime!=='string' || !/(Z|[+-][0-9]{2}:[0-9]{2})$/.test(entry.startedDateTime)) throw new Error('范围内消息缺少带时区的采集时间，请先补齐来源事实。');
    // 时间取有时区的原采集事实；投影里的零耗时／空正文是移除内容的占位，不是实际性能测量。
    entries.push({startedDateTime:date.toISOString(),time:0,cache:{},timings:{send:0,wait:0,receive:0},
      request:{method:'GET',url:ORIGIN+'/',httpVersion:'HTTP/1.1',headers:[],queryString:[],cookies:[],headersSize:-1,bodySize:0},
      response:{status:entry.response.status,statusText:'',httpVersion:'HTTP/1.1',headers,cookies:[],
        content:{size:0,mimeType:mime,text:''},redirectURL:'',headersSize:-1,bodySize:0}});
  }
  if (!entries.length) throw new Error('没有固定origin的GET /消息；本页不会访问目标补采。');
  const har={log:{version:'1.2',creator:{name:'platform-header-projection',version:'1'},entries}};
  const text=JSON.stringify(har), projected=bytes(text);
  if (projected.length>20*1024*1024) throw new Error('投影超出20MiB预算。');
  const parts=[];
  for(let index=0;index<projected.length;index+=32768)
    parts.push(String.fromCharCode(...projected.subarray(index,index+32768)));
  // 上传的是受限投影及原文件指纹；本地原始HAR不是已上传、可供服务端独立回读的证据。
  return {text,har_base64:btoa(parts.join('')),local_original_sha256:await sha(original),
    projection_sha256:await sha(projected),original_entry_count:input.log.entries.length,
    excluded_entry_count:excluded,entry_count:entries.length,captured_at:entries[0].startedDateTime};
}

