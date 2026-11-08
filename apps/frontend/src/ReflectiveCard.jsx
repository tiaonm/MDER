// 反射材质是可降级的装饰层；标题与children仍为普通HTML，GL失败不能遮掉业务内容。
import React, {useEffect, useRef, useState} from 'react';
import {gsap} from 'gsap';
import {useGSAP} from '@gsap/react';
import {createReflectionEngine} from './reflection-engine.js';
import './reflective.css';

// 只注册动画生命周期插件，不在模块加载时创建WebGL引擎。
gsap.registerPlugin(useGSAP);

const labels = {
  initializing: '正在初始化材质',
  webgl2: '实时平面反射',
  'reduced-motion': '减少动态效果',
  'paused-hidden': '后台暂停',
  'paused-offscreen': '离屏暂停',
  'paused-size': '等待可见尺寸',
  fallback: 'WebGL2不可用 · 静态材质',
  'context-lost': '图形上下文已暂停 · 静态材质',
  static: '静态材质',
};

/** HTML content stays readable when WebGL2 is absent, lost, or intentionally off. */
export default function ReflectiveCard({
  title = '反射通行证',
  number = '0001 2345 6789',
  subtitle = 'PLANAR METAL / MATERIAL STUDY',
  children,
  className = '',
  mode = 'card',
  width = 320,
  height = 500,
  radius = 24,
  forceStatic = false,
}) {
  const root = useRef(null);
  const surface = useRef(null);
  const canvas = useRef(null);
  const [renderState, setRenderState] = useState(forceStatic ? 'static' : 'initializing');

  // 减少动态偏好走直接显示；卸载时revert清理媒体查询及GSAP上下文，不残留入场动画。
  useGSAP(() => {
    const media = gsap.matchMedia();
    media.add({all: '(min-width: 0px)', reduced: '(prefers-reduced-motion: reduce)'}, context => {
      if (context.conditions.reduced) gsap.set(root.current, {autoAlpha: 1, y: 0});
      else gsap.timeline({defaults: {ease: 'power3.out'}})
        .fromTo(root.current, {autoAlpha: 0, y: 14}, {autoAlpha: 1, y: 0, duration: 0.65});
    }, root);
    return () => media.revert();
  }, {scope: root});

  // forceStatic时不构造渲染器；只有半径或静态模式变化才重建，并在effect清理里dispose旧资源。
  useEffect(() => {
    if (forceStatic) {
      setRenderState('static');
      root.current.dataset.renderState = 'static';
      root.current.dataset.webgl2 = 'false';
      root.current.dataset.frameCount = '0';
      root.current.dataset.resizeCount = '0';
      root.current.dataset.textureUpdates = '0';
      root.current.dataset.renderPasses = 'none';
      root.current.dataset.tiltX = '0';
      root.current.dataset.tiltY = '0';
      canvas.current.dataset.renderState = 'static';
      canvas.current.dataset.webgl2 = 'false';
      return undefined;
    }
    // DOM倾斜表面与纯装饰画布分开传入；实际引擎状态回写仅影响材质状态标签。
    const engine = createReflectionEngine({root: root.current, surface: surface.current,
      canvas: canvas.current, radius, onState: setRenderState});
    return () => engine.dispose();
  }, [forceStatic, radius]);

  // 丢失图形上下文时启用静态底图；后台／离屏暂停不等于GL不可用，因此不统一切成fallback。
  const isStatic = forceStatic || ['fallback', 'context-lost', 'static'].includes(renderState);
  return <section ref={root}
    className={`reflective-card reflective-card--${mode} ${className}`.trim()}
    style={{'--rp-width': typeof width === 'number' ? `${width}px` : width,
      '--rp-height': typeof height === 'number' ? `${height}px` : height,
      '--rp-radius': `${radius}px`}}
    data-render-state={renderState} data-static={isStatic ? 'true' : 'false'}
    aria-label={title}>
    <div className="reflective-card__surface" ref={surface}>
      <canvas key={`${forceStatic ? 'static' : 'webgl2'}:${radius}`} ref={canvas} className="reflective-card__canvas" aria-hidden="true" />
      <div className="reflective-card__static" aria-hidden="true" />
      <div className="reflective-card__content">
        <div className="reflective-card__top"><span className="reflective-card__emblem" aria-hidden="true"><i /><i /><i /></span><span className="reflective-card__edition">MATERIAL / 01</span></div>
        <div className="reflective-card__heading"><p className="reflective-card__subtitle">{subtitle}</p><h2>{title}</h2></div>
        <div className="reflective-card__body">{children}</div>
        <div className="reflective-card__bottom">{number && <p className="reflective-card__number">{number}</p>}<span className="reflective-card__status">{labels[renderState] || '材质准备中'}</span></div>
      </div>
      <div className="reflective-card__edge" aria-hidden="true" />
    </div>
  </section>;
}
