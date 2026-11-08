// 同源安全API包装：读写分开，写请求先取当前CSRF并沿用调用方幂等键。
const BASE = '/api/security/v1';

// 超时只终止浏览器等待，不证明服务端未提交或已停止；失败提示要求核原请求，不自动重发。
export async function request(path, {body, key, timeout = 60000} = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const headers = {Accept:'application/json'};
    // 只有写操作请求会话令牌；body为空对象仍是POST，只有undefined才是GET。
    if (body !== undefined) {
      const sessionResponse = await fetch('/api/session', {credentials:'same-origin', cache:'no-store', signal:controller.signal});
      const session = await sessionResponse.json();
      if (!sessionResponse.ok || !session.csrf_token) throw new Error('无法确认本地会话，请刷新页面。');
      Object.assign(headers, {'Content-Type':'application/json', 'X-Console-CSRF':session.csrf_token, 'Idempotency-Key':key});
    }
    // 会话获取与正式请求共享同一个总时限；禁缓存，凭据只发同源。
    const response = await fetch(BASE + path, {method:body === undefined ? 'GET' : 'POST',
      credentials:'same-origin', cache:'no-store', signal:controller.signal, headers,
      ...(body === undefined ? {} : {body:JSON.stringify(body)})});
    let value;
    try {value = await response.json();} catch {throw new Error(`响应未能读取（HTTP ${response.status}），操作是否提交仍需核对。`);}
    if (!response.ok) throw new Error(value.error?.message || `请求未确认（HTTP ${response.status}）。`);
    return value;
  } catch (error) {
    if (error.name === 'AbortError') throw new Error('请求超时；保留原请求标识，继续同一次导入，不要重复创建。');
    if (error instanceof TypeError) throw new Error('本地连接中断；操作是否提交未确认，可继续同一次导入。');
    throw error;
  // 所有成功／失败路径释放计时器，避免已结束请求之后再触发无关abort。
  } finally {clearTimeout(timer);}
}
