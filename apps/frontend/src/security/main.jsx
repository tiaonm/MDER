// 安全中心独立React入口；只在宿主页提供挂载点时渲染，不因缺节点创建另一个页面。
import React from 'react';
import {createRoot} from 'react-dom/client';
import SecurityWorkbench from './SecurityWorkbench.jsx';
import './security.css';

const host = document.getElementById('security-root');
// 保留bfcache恢复的挂载状态；此入口不负责停止服务端任务，离开页面也不等于任务已取消。
if (host) {
  const root = createRoot(host);
  root.render(<SecurityWorkbench/>);
  // Preserve the mounted page when the browser puts it in the back/forward
  // cache. A full document navigation disposes the document itself.
}
