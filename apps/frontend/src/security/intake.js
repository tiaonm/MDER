// 浏览器侧导入预处理：文件摘要、排除清单及分批；服务端仍须独立核输入与原字节。
const encoder = new TextEncoder();
// WebCrypto摘要统一编码为补零的小写hex，和后端SHA256表示保持一致。
export const hex = buffer => [...new Uint8Array(buffer)].map(x => x.toString(16).padStart(2, '0')).join('');

// 用服务端给出的策略排除目录、秘密文件及已识别虚拟环境后代；不靠项目名决定支持。
function excluded(path, policy, environmentRoots) {
  const parts = path.toLowerCase().split('/');
  const name = parts.at(-1);
  return parts.some(x => policy.excluded_directories.includes(x)) ||
    policy.excluded_names.includes(name) || policy.excluded_prefixes.some(x => name.startsWith(x)) ||
    policy.excluded_suffixes.some(x => name.endsWith(x)) ||
    environmentRoots.some(root => path.toLowerCase().startsWith(root + '/'));
}

// 只在内存整理选择，要求明确v2策略；旧上传范围不能静默套用新版排除规则。
export async function prepare(fileList, policy, name, versionLabel, progress) {
  if(policy.schema !== 'security-intake-policy/v2') throw new Error('当前页面需要导入策略v2，请刷新；不会静默升级旧上传范围。');
  const files = [], omitted = [], handles = new Map();
  const limits = policy.limits;
  const selected = [...fileList];
  if (!selected.length || selected.length > limits.files + limits.exclusions) throw new Error('选择为空或文件数量超过本轮预算。');
  const paths=selected.map(file=>{
    const raw=file.webkitRelativePath;
    if(!raw || !raw.includes('/')) throw new Error('请选择项目目录。');
    return raw.slice(raw.indexOf('/')+1).normalize('NFC');
  });
  // 先遍历全部所选路径收集环境标记，后面的文件顺序不影响排除结果。
  const roots=new Set();
  for(const path of paths){
    const parts=path.toLowerCase().split('/');
    if(parts.at(-1)!==policy.environment_detection.marker_name)continue;
    if(parts.length===1)throw new Error('所选根目录含pyvenv.cfg，请选择项目源码而不是虚拟环境根。');
    roots.add(parts.slice(0,-1).join('/'));
    if(roots.size>limits.environment_roots)throw new Error('虚拟环境标记数量超限，未截断导入。');
  }
  const environmentRoots=[...roots].sort();
  let total = 0;
  const seen = new Set();
  for (let index = 0; index < selected.length; index++) {
    const file = selected[index];
    const raw = file.webkitRelativePath;
    if (!raw || !raw.includes('/')) throw new Error('请选择项目目录，文件需要相对于选中目录的路径。');
    const path = raw.slice(raw.indexOf('/') + 1).normalize('NFC');
    // 路径先做NFC再忽略大小写判冲突；排除文件也计入冲突检查，不能掩盖重复身份。
    if (seen.has(path.toLowerCase())) throw new Error('目录包含大小写或Unicode规范化后冲突的文件。');
    seen.add(path.toLowerCase());
    if (excluded(path, policy, environmentRoots)) {
      omitted.push({path, reason:'导入策略排除目录、凭据或不纳入的文件类型'});
      if (omitted.length > limits.exclusions) throw new Error('排除清单超限，请选择更小的项目目录。');
      continue;
    }
    if (file.size > limits.file_bytes) throw new Error(`${path} 超过单文件上限，请保留原目录并选择明确的源码子目录。`);
    total += file.size;
    if (total > limits.total_bytes || files.length >= limits.files) throw new Error('项目超过快照容量或文件数量预算。');
    // 摘要来自当前所选File原字节，不来自名称、大小或服务banner。
    const sha256 = hex(await crypto.subtle.digest('SHA-256', await file.arrayBuffer()));
    files.push({path, bytes:file.size, sha256}); handles.set(path, file);
    progress(`准备文件摘要 ${index + 1}/${selected.length}`);
  }
  if (!files.length) throw new Error('策略排除后没有可导入的文件。');
  files.sort((a,b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  omitted.sort((a,b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  const payload = {schema:'security-upload-request/v2',policy_version:policy.schema, name:name.trim(), version_label:versionLabel.trim(), files, excluded:omitted};
  if (encoder.encode(JSON.stringify(payload)).length > limits.manifest_bytes) throw new Error('文件清单超过接口大小预算。');
  // 排序固定清单，再同时按100文件及批字节预算切分；handles仅保留本页File引用，不进JSON。
  const batches = []; let current = [], size = 0;
  for (const entry of files) {
    if (current.length && (current.length >= 100 || size + entry.bytes > limits.batch_bytes)) {batches.push(current);current=[];size=0;}
    current.push(entry);size += entry.bytes;
  }
  if (current.length) batches.push(current);
  return {payload, handles, batches, environmentRoots};
}

// 发批前再读File并转base64，32KiB分片避免展开大数组耗尽调用栈；服务端还须核与清单SHA一致。
export async function batchBody(entries, handles) {
  const files = [];
  for (const entry of entries) {
    const bytes = new Uint8Array(await handles.get(entry.path).arrayBuffer());
    let binary = '';
    for (let offset = 0; offset < bytes.length; offset += 32768) binary += String.fromCharCode(...bytes.subarray(offset,offset+32768));
    files.push({path:entry.path, content_base64:btoa(binary)});
  }
  return {schema:'security-upload-batch/v1', files};
}
