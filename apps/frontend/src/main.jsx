// 主HTML上的多个React island接线：工作台、测试、计划、原生运行和独立材质页分别挂载。
// 是否存在宿主DOM决定是否创建root；材质演示不会自动混入安全工作台。
import React, {useEffect, useState} from 'react';
import {createRoot} from 'react-dom/client';
import ReflectiveCard from './ReflectiveCard.jsx';
import PlansPanel from './PlansPanel.jsx';
import NativeRunsPanel from './NativeRunsPanel.jsx';
import {HomeWorkbench, ProjectTestsPanel} from './Workbench.jsx';
import './demo.css';

// 独立演示只控制组件挂载和静态降级，用于观察WebGL生命周期，不连接检测目标。
function MaterialDemo() {
  const [mounted, setMounted] = useState(true);
  const [forceStatic, setStatic] = useState(false);
  return <main className="material-demo">
    <a href="/">← 返回工作台</a>
    <header><p>材质组件</p><h1>反射由环境产生。</h1><span>蓝色板、暖色球和灯条绘制成平面纹理，模糊后按表面法线采样。</span></header>
    <div className="demo-stage">{mounted && <ReflectiveCard forceStatic={forceStatic}/>}</div>
    <div className="demo-controls"><button onClick={() => setStatic(v=>!v)}>{forceStatic?'开启实时反射':'切换静态材质'}</button><button onClick={() => setMounted(v=>!v)}>{mounted?'卸载组件':'重新挂载'}</button></div>
    <p className="demo-note">320 × 500 px / WebGL2 / 弹簧120 / 阻尼16。无外部图像，无摄像头。</p>
  </main>;
}

// 同一构建入口兼容不同HTML页面；缺对应宿主时保持空，不向body任意创建容器。
const demo = document.getElementById('material-demo-root');
const root = demo ? createRoot(demo) : null;
root?.render(<MaterialDemo/>);
const homeHost = document.getElementById('home-root');
const homeRoot = homeHost ? createRoot(homeHost) : null;
homeRoot?.render(<HomeWorkbench/>);
const testsHost = document.getElementById('tests-root');
const testsRoot = testsHost ? createRoot(testsHost) : null;
testsRoot?.render(<ProjectTestsPanel/>);

// 收到console:view才展示计划组件；nonce允许对同一ID再次导航，清理时移除同一监听函数。
function PlansIsland() {
  const [visible, setVisible] = useState(false);
  const [navigation, setNavigation] = useState(null);
  useEffect(() => {
    const onView = event => {
      setVisible(event.detail.view === 'plans');
      if(event.detail.view === 'plans' && event.detail.planId) setNavigation({id:event.detail.planId,revision:event.detail.revision,nonce:Date.now()});
      else if(event.detail.view === 'plans') setNavigation(null);
    };
    document.addEventListener('console:view', onView);
    return () => document.removeEventListener('console:view', onView);
  }, []);
  return visible ? <PlansPanel navigation={navigation}/> : null;
}
const plansHost = document.getElementById('plans-root');
const plansRoot = plansHost ? createRoot(plansHost) : null;
plansRoot?.render(<PlansIsland/>);

// 运行面板按明确runId/planId导航；隐藏时卸载面板，实际服务端任务不因隐藏自动取消。
function RunsIsland() {
  const [visible, setVisible] = useState(false);
  const [navigation, setNavigation] = useState(null);
  useEffect(() => {
    const onView = event => {
      setVisible(event.detail.view === 'runs');
      if (event.detail.view === 'runs') setNavigation(event.detail.runId || event.detail.planId ? {runId:event.detail.runId,planId:event.detail.planId,revision:event.detail.revision,nonce:Date.now()} : null);
    };
    document.addEventListener('console:view', onView);
    return () => document.removeEventListener('console:view', onView);
  }, []);
  return visible ? <NativeRunsPanel navigation={navigation}/> : null;
}
const runsHost = document.getElementById('runs-root');
const runsRoot = runsHost ? createRoot(runsHost) : null;
runsRoot?.render(<RunsIsland/>);

// 页面离开统一卸载各root，交由组件effect清监听/动画；不是后端进程或数据库停止命令。
window.addEventListener('pagehide', () => {
  root?.unmount();
  homeRoot?.unmount();
  testsRoot?.unmount();
  plansRoot?.unmount();
  runsRoot?.unmount();
}, {once:true});
