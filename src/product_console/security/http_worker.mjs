// 材料分析容器内部协调：只调用本地ZAP管理API，不向目标导航、重放或爬取。
// Fixed local ZAP API orchestration only. No target navigation, replay or crawling.
import http from 'node:http';
import {spawn} from 'node:child_process';
import {writeFile} from 'node:fs/promises';

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const plugins = ['10021','10038','10010'];
const addonsExpected = {commonlib:'1.44.0',network:'0.32.0',pscan:'0.6.0',pscanrules:'77.0.0',exim:'0.22.0',callhome:'0.20.0'};
let child, stopped = false, childEnded = false, logBytes = 0;
const started = Date.now();
// 全批期限、取消和Java早退都使下一操作拒绝；不是无限就绪重试。
function guard() {
  if (stopped || Date.now()-started > 290000) throw new Error('WORKER_STOP_OR_DEADLINE');
  if (childEnded) throw new Error('ZAP_ENDED_EARLY');
}
process.on('SIGTERM', () => {
  stopped = true;
  process.stdin.destroy();
  if (child && !childEnded) child.kill('SIGTERM');
});
// 管理API固定环回地址，返回字节与单次超时有界；HTTP200仍须解析业务错误码。
function api(component, type, name, params = {}) {
  guard();
  const data = new URLSearchParams(params).toString();
  return new Promise((resolve,reject) => {
    const req = http.request({host:'127.0.0.1',port:8099,
      path:'/JSON/'+component+'/'+type+'/'+name+'/',method:'POST',
      headers:{'Content-Type':'application/x-www-form-urlencoded','Content-Length':Buffer.byteLength(data)}}, res => {
      const chunks = []; let bytes = 0;
      res.on('data', part => {
        bytes += part.length;
        if (bytes > 24*1024*1024) res.destroy(new Error('ZAP_API_OUTPUT_LIMIT'));
        else chunks.push(part);
      });
      res.on('error', reject);
      res.on('end', () => {
        try {
          const value = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          if (res.statusCode !== 200 || value.code) throw new Error('ZAP_API_REJECTED_'+component+'_'+name+'_'+String(value.code||res.statusCode));
          resolve(value);
        } catch (error) {reject(error);}
      });
    });
    req.setTimeout(5000, () => req.destroy(new Error('ZAP_API_TIMEOUT')));
    req.on('error', reject); req.end(data);
  });
}
// 只请求TERM并有界等子进程exit事件，不强杀后宣称优雅退出。
async function shutdown() {
  if (!child || childEnded) return true;
  child.kill('SIGTERM'); // ordinary signal, never SIGKILL
  const limit = Date.now()+25000;
  while (!childEnded && Date.now()<limit) await sleep(100);
  return childEnded;
}
// stdin按字节限量读取并核固定材料范围，先固定Node／ZAP版本及实际启用扩展和规则。
async function main() {
  if (process.version !== 'v22.23.4') throw new Error('NODE_VERSION_MISMATCH');
  const chunks = []; let length = 0;
  for await (const part of process.stdin) {
    length += part.length;
    if (length > 32*1024*1024 || stopped) throw new Error('INPUT_LIMIT_OR_STOP');
    chunks.push(part);
  }
  const input = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if (Object.keys(input).sort().join(',') !== 'har,schema' || input.schema !== 'security-zap-input/v1')
    throw new Error('INPUT_SCHEMA');
  const har = input.har;
  if (!Array.isArray(har?.log?.entries) || !har.log.entries.length || har.log.entries.length>200)
    throw new Error('INPUT_ENTRIES');
  // Defence in depth independent of the platform validator.
  for (const entry of har.log.entries)
    if (entry.request.method !== 'GET' || entry.request.url !== 'http://127.0.0.1:13080/' ||
        entry.request.headers.length || entry.request.cookies.length || entry.request.queryString.length)
      throw new Error('INPUT_SCOPE');
  guard();
  await writeFile('/tmp/worker-input-received.json',JSON.stringify({entries:har.log.entries.length}));
  guard();
  child = spawn('/opt/jre/bin/java',['-Xmx768m','-Djava.awt.headless=true','-jar','/opt/zap/zap-2.17.0.jar',
    '-daemon','-host','127.0.0.1','-port','8099','-dir','/tmp/zaphome','-silent',
    '-config','api.disablekey=true','-config','api.addrs.addr.name=127.0.0.1',
    '-config','api.addrs.addr.regex=false','-config','autoupdate.checkOnStart=false',
    '-config','autoupdate.checkAddonUpdates=false','-config','autoupdate.downloadNewRelease=false',
    '-config','autoupdate.installAddonUpdates=false','-config','callhome.tel.enabled=false'],
    {cwd:'/tmp',env:{...process.env,HOME:'/tmp',JAVA_HOME:'/opt/jre'},stdio:['ignore','pipe','pipe']});
  child.on('exit', () => {childEnded = true;});
  child.on('error', () => {childEnded = true;});
  for (const stream of [child.stdout, child.stderr]) stream.on('data', data => {
    logBytes += data.length;
    if (logBytes <= 4*1024*1024) process.stderr.write(data);
    else {stopped = true; child.kill('SIGTERM');}
  });
  let version;
  const readyUntil = Date.now()+90000;
  while (Date.now()<readyUntil) {
    guard();
    try {version = (await api('core','view','version')).version; break;}
    catch (error) {await sleep(500);}
  }
  if (version !== '2.17.0') throw new Error('ZAP_VERSION_OR_STARTUP');
  await api('core','action','setMode',{mode:'safe'});
  if ((await api('core','view','mode')).mode !== 'safe') throw new Error('ZAP_MODE');
  const installed = (await api('autoupdate','view','installedAddons')).installedAddons;
  if (!Array.isArray(installed)) throw new Error('ADDON_RESPONSE');
  const actualAddons = Object.fromEntries(installed.map(row => [row.id,String(row.version)]));
  if (Object.keys(actualAddons).length !== Object.keys(addonsExpected).length ||
      Object.entries(addonsExpected).some(([id,version]) => actualAddons[id] !== version))
    throw new Error('ADDON_SET_MISMATCH');
  await api('pscan','action','disableAllScanners');
  await api('pscan','action','disableAllTags');
  await api('pscan','action','enableScanners',{ids:plugins.join(',')});
  for (const id of plugins)
    await api('pscan','action','setScannerAlertThreshold',{id,alertThreshold:'MEDIUM'});
  await api('pscan','action','setEnabled',{enabled:'true'});
  const scanners = (await api('pscan','view','scanners')).scanners;
  const enabled = scanners.filter(row => String(row.enabled).toLowerCase()==='true');
  if (enabled.length!==3 || enabled.some(row => !plugins.includes(String(row.id)) ||
      String(row.alertThreshold).toUpperCase()!=='MEDIUM')) throw new Error('SCANNER_CONFIG');
  // 历史消息仅允许既定种类和数量，逐次导入用实际新增message ID闭合，不按URL猜关联。
  async function history() {
    const rows=(await api('core','view','messages',{start:'0',count:'1001'})).messages;
    if (!Array.isArray(rows) || rows.length>1000 || rows.some(row=>!['0','15'].includes(String(row.type))))
      throw new Error('HISTORY_TYPE_OR_LIMIT');
    return rows;
  }
  if ((await history()).length !== 0) throw new Error('NONEMPTY_INITIAL_HISTORY');
  let count = 0;
  const imports = [], messages = [];
  for (let index=0; index<har.log.entries.length; index++) {
    guard();
    const one = {log:{...har.log,entries:[har.log.entries[index]]}};
    const ack = await api('exim','action','importHar',{data:JSON.stringify(one),sendRequests:'false',maxMessages:'1'});
    let rawHistory=await history();
    let primary=rawHistory.filter(row=>String(row.type)==='15'); // ZAP 2.17 TYPE_ZAP_USER
    const importUntil = Math.min(started+270000,Date.now()+10000);
    while (primary.length!==count+1 && Date.now()<importUntil) {
      await sleep(100); rawHistory=await history(); primary=rawHistory.filter(row=>String(row.type)==='15');
    }
    if (primary.length !== count+1) {
      process.stderr.write('\nHTTP_IMPORT_DIAGNOSTIC '+JSON.stringify({before:count,after:primary.length,ack,
        rows:rawHistory.map(row=>({id:row.id,type:row.type}))})+'\n');
      throw new Error('IMPORT_COUNT_NOT_CLOSED');
    }
    const known=new Set(messages.map(row=>String(row.id)));
    if (messages.some(row=>!primary.some(now=>String(now.id)===String(row.id)))) throw new Error('IMPORT_HISTORY_LOST');
    const rows=primary.filter(row=>!known.has(String(row.id)));
    if (rows.length!==1) throw new Error('MESSAGE_ID_NOT_CLOSED');
    imports.push({entry_index:index,message_id:String(rows[0].id),sendRequests:false});
    messages.push(rows[0]); count = primary.length;
    process.stderr.write('\nHTTP_IMPORT_HISTORY '+JSON.stringify({entry_index:index,primary_id:String(rows[0].id),
      primary_type:'15',temporary_rows:rawHistory.filter(row=>String(row.type)==='0').length})+'\n');
  }
  // 队列两次观察均为空才读取候选；导入ACK不算扫描排空，退出前还要等Java停止。
  const drainUntil = Math.min(started+290000,Date.now()+120000);
  let stable = 0;
  while (Date.now()<drainUntil && stable<2) {
    const remaining = Number((await api('pscan','view','recordsToScan')).recordsToScan);
    const active = (await api('pscan','view','currentTasks')).currentTasks;
    if (!Array.isArray(active)) throw new Error('QUEUE_TASKS_SHAPE');
    stable = remaining===0 && active.length===0 ? stable+1 : 0;
    if (stable<2) await sleep(500);
  }
  if (stable!==2) throw new Error('QUEUE_NOT_DRAINED');
  const alerts = (await api('core','view','alerts',{start:'0',count:'5001'})).alerts;
  if (!Array.isArray(alerts) || alerts.length>5000) throw new Error('ALERT_LIMIT');
  const result = {schema:'security-zap-worker/v1',engine:version,node:process.version.slice(1),
    addons:actualAddons,effective:{mode:'safe',sendRequests:false,scanners},
    imports,messages,alerts,queue_drained:true,target_requests_allowed:0};
  if (!await shutdown()) throw new Error('JAVA_EXIT_NOT_CONFIRMED');
  const out = JSON.stringify(result);
  if (Buffer.byteLength(out)>40*1024*1024) throw new Error('OUTPUT_LIMIT');
  process.stdout.write(out);
}
// 失败保留有界诊断并请求关闭；仍活子进程保留责任，不由退出码伪造清理完成。
main().catch(async error => {
  process.stderr.write('\nHTTP_WORKER_FAILURE '+String(error.message).slice(0,180)+'\n');
  await shutdown();
  process.exitCode = 1; // a still-live child keeps responsibility instead of forced cleanup
});

