// 每张卡片独占的Canvas／WebGL生命周期：实时绘制环境，再横纵模糊与平面反射；不读取业务或执行接口。
import {VERTEX_SHADER, BLUR_FRAGMENT_SHADER, REFLECTION_FRAGMENT_SHADER} from './shaders/passes.js';

const STIFFNESS = 120;
const DAMPING = 16;
const MAX_TILT = 12;
const RADIANS = Math.PI / 180;

// 编译失败立即删除刚分配的shader；不把失败对象留给后续链接。
function compile(gl, type, source) {
  const shader = gl.createShader(type);
  if (!shader) throw new Error('shader-allocation');
  gl.shaderSource(shader, source);
  gl.compileShader(shader);
  if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
    gl.deleteShader(shader);
    throw new Error('shader-compilation');
  }
  return shader;
}

// 链接后的program归调用方持有；临时顶点／片段shader不论成败都释放。
function program(gl, fragment) {
  const vertex = compile(gl, gl.VERTEX_SHADER, VERTEX_SHADER);
  let pixel = null;
  let linked = null;
  try {
    pixel = compile(gl, gl.FRAGMENT_SHADER, fragment);
    linked = gl.createProgram();
    if (!linked) throw new Error('program-allocation');
    gl.attachShader(linked, vertex);
    gl.attachShader(linked, pixel);
    gl.linkProgram(linked);
    if (!gl.getProgramParameter(linked, gl.LINK_STATUS)) throw new Error('program-link');
    return linked;
  } catch (error) {
    if (linked) gl.deleteProgram(linked);
    throw error;
  } finally {
    gl.deleteShader(vertex);
    if (pixel) gl.deleteShader(pixel);
  }
}

// 使用线性过滤与边缘夹紧，避免非重复的环境纹理在边界循环采样。
function texture(gl) {
  const result = gl.createTexture();
  if (!result) throw new Error('texture-allocation');
  gl.bindTexture(gl.TEXTURE_2D, result);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
  return result;
}

// 只分配纹理存储，实际环境内容由每帧texSubImage2D上传。
function allocateTexture(gl, image, width, height) {
  gl.bindTexture(gl.TEXTURE_2D, image);
  gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, width, height, 0, gl.RGBA, gl.UNSIGNED_BYTE, null);
}

// 为指定纹理建立颜色附件，完整性由分配后的resizeTargets另核。
function target(gl, image) {
  const result = gl.createFramebuffer();
  if (!result) throw new Error('framebuffer-allocation');
  gl.bindFramebuffer(gl.FRAMEBUFFER, result);
  gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, image, 0);
  return result;
}

/** Paint geometry and lighting, never a photograph or a pre-baked reflection. */
// 每帧清变换并绘制同一个平面场景，几何／灯光随时间变化，不直接贴预制反射照片。
export function drawEnvironment(context, width, height, seconds) {
  context.setTransform(1, 0, 0, 1, 0, 0);
  context.fillStyle = '#627486';
  context.fillRect(0, 0, width, height);

  // Blue board: its hard boundaries remain observable after roughness blur.
  context.save();
  context.translate(width * (0.25 + Math.sin(seconds * 0.31) * 0.075), height * 0.53);
  context.rotate(-0.21 + Math.sin(seconds * 0.19) * 0.045);
  context.fillStyle = '#2558d1';
  context.fillRect(-width * 0.25, -height * 0.54, width * 0.54, height * 1.06);
  context.fillStyle = '#346bea';
  context.fillRect(-width * 0.25, -height * 0.54, width * 0.025, height * 1.06);
  context.restore();

  // Warm sphere. The radial fill describes this scene object's lighting.
  const x = width * (0.80 + Math.sin(seconds * 0.37) * 0.095);
  const y = height * (0.34 + Math.cos(seconds * 0.29) * 0.055);
  const radius = width * 0.33;
  const sphere = context.createRadialGradient(x - radius * 0.35, y - radius * 0.43, radius * 0.05, x, y, radius);
  sphere.addColorStop(0, '#fff3d4');
  sphere.addColorStop(0.38, '#e9c795');
  sphere.addColorStop(0.76, '#b38356');
  sphere.addColorStop(1, '#563e32');
  context.beginPath();
  context.arc(x, y, radius, 0, Math.PI * 2);
  context.fillStyle = sphere;
  context.fill();

  // Two white studio light strips move across the same planar scene.
  context.save();
  context.translate(width * (0.50 + Math.sin(seconds * 0.23) * 0.09), height * 0.5);
  context.rotate(-0.35);
  context.fillStyle = '#fcfcf6';
  context.fillRect(-width * 0.055, -height, width * 0.11, height * 2);
  context.fillStyle = '#e6edf1';
  context.fillRect(width * 0.42, -height, width * 0.038, height * 2);
  context.restore();
}

/**
 * One private rendering lifecycle per card. No global controls or execution APIs.
 * The caller must call dispose() on unmount or when switching to forceStatic.
 */
// 资源、事件、弹簧与观察器均属此实例；调用方卸载时必须dispose，不能只把canvas藏起来。
export function createReflectionEngine({root, surface, canvas, radius = 24, onState = () => {}}) {
  let disposed = false;
  let gl = null;
  let resources = null;
  let raf = 0;
  let lost = false;
  let inView = true;
  let renderState = '';
  let frameCount = 0;
  let resizeCount = 0;
  let textureUpdates = 0;
  let previousTime = 0;
  let elapsed = 0;
  let layoutWidth = 0;
  let layoutHeight = 0;
  let sourceWidth = 0;
  let sourceHeight = 0;
  let maxTextureSize = 4096;
  const tilt = {x: 0, y: 0, vx: 0, vy: 0, targetX: 0, targetY: 0};
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)');
  let dprQuery = null;
  const environment = document.createElement('canvas');
  const context = environment.getContext('2d', {alpha: false});

  // DOM诊断属性每次同步，React回调只在状态改变时触发，避免每帧重复渲染组件。
  function state(value, detail = '') {
    if (disposed) return;
    root.dataset.renderState = value;
    canvas.dataset.renderState = value;
    root.dataset.renderDetail = detail;
    if (value !== renderState) {
      renderState = value;
      onState(value);
    }
  }

  // CSS与着色器共享同一弹簧角度，先Rx后Ry；否则卡片倾斜和反射方向会脱节。
  function publishAngles() {
    // Same physical spring state drives CSS and the shader, in Rx * Ry order.
    surface.style.transform = `perspective(900px) rotateX(${tilt.x}deg) rotateY(${tilt.y}deg)`;
    root.dataset.tiltX = tilt.x.toFixed(4);
    root.dataset.tiltY = tilt.y.toFixed(4);
    canvas.dataset.tiltX = root.dataset.tiltX;
    canvas.dataset.tiltY = root.dataset.tiltY;
  }

  // 静态／减少动态／图形失效时同时清目标、速度和当前位置，避免恢复后接着旧惯性跳动。
  function resetTilt() {
    Object.assign(tilt, {x: 0, y: 0, vx: 0, vy: 0, targetX: 0, targetY: 0});
    publishAngles();
  }

  // 只删除本实例登记的GPU对象，部分初始化失败也可按已持有资源收尾。
  function releaseGL() {
    if (!gl || !resources) return;
    for (const item of resources.targets) gl.deleteFramebuffer(item);
    for (const item of resources.textures) gl.deleteTexture(item);
    for (const item of resources.programs) gl.deleteProgram(item);
    if (resources.vao) gl.deleteVertexArray(resources.vao);
    resources = null;
  }

  // 先释放旧资源，再逐项登记新对象；中途失败可回收已成功分配的部分。
  function initializeGL() {
    releaseGL();
    const owned = {targets: [], textures: [], programs: [], vao: null};
    resources = owned;
    const blur = program(gl, BLUR_FRAGMENT_SHADER);
    owned.programs.push(blur);
    const reflection = program(gl, REFLECTION_FRAGMENT_SHADER);
    owned.programs.push(reflection);
    owned.vao = gl.createVertexArray();
    if (!owned.vao) throw new Error('vertex-array-allocation');
    gl.bindVertexArray(owned.vao);
    for (let index = 0; index < 3; index += 1) owned.textures.push(texture(gl));
    // Attach only after storage allocation in resizeTargets().
    Object.assign(owned, {
      blur, reflection,
      blurTexture: gl.getUniformLocation(blur, 'uTexture'),
      blurDirection: gl.getUniformLocation(blur, 'uDirection'),
      reflectionEnvironment: gl.getUniformLocation(reflection, 'uEnvironment'),
      reflectionSize: gl.getUniformLocation(reflection, 'uCssSize'),
      reflectionTilt: gl.getUniformLocation(reflection, 'uTilt'),
      reflectionRadius: gl.getUniformLocation(reflection, 'uRadius'),
    });
    sourceWidth = 0;
    sourceHeight = 0;
    gl.disable(gl.DEPTH_TEST);
    gl.disable(gl.CULL_FACE);
    gl.disable(gl.BLEND);
    gl.activeTexture(gl.TEXTURE0);
    maxTextureSize = gl.getParameter(gl.MAX_TEXTURE_SIZE);
    root.dataset.webgl2 = 'true';
    canvas.dataset.webgl2 = 'true';
    root.dataset.renderPasses = 'horizontal-blur,vertical-blur,planar-reflection';
  }

  // 环境纹理尺寸独立限幅，尺寸未变不重分配；重新分配后两张FBO都需核完整性。
  function resizeTargets(width, height) {
    const aspect = width / height;
    const nextWidth = Math.max(128, Math.min(512, Math.round(width * Math.min(window.devicePixelRatio || 1, 2))));
    const nextHeight = Math.max(128, Math.min(1024, Math.round(nextWidth / aspect)));
    if (sourceWidth === nextWidth && sourceHeight === nextHeight) return;
    sourceWidth = nextWidth;
    sourceHeight = nextHeight;
    environment.width = nextWidth;
    environment.height = nextHeight;
    for (const image of resources.textures) allocateTexture(gl, image, nextWidth, nextHeight);
    for (const framebuffer of resources.targets) gl.deleteFramebuffer(framebuffer);
    resources.targets = [];
    resources.targets.push(target(gl, resources.textures[1]));
    if (gl.checkFramebufferStatus(gl.FRAMEBUFFER) !== gl.FRAMEBUFFER_COMPLETE) throw new Error('framebuffer-incomplete');
    resources.targets.push(target(gl, resources.textures[2]));
    if (gl.checkFramebufferStatus(gl.FRAMEBUFFER) !== gl.FRAMEBUFFER_COMPLETE) throw new Error('framebuffer-incomplete');
    root.dataset.environmentWidth = String(nextWidth);
    root.dataset.environmentHeight = String(nextHeight);
  }

  // 布局尺寸取clientWidth／Height，画布像素取DPR并受GPU上限限制，不用旋转后的包围盒。
  function measure() {
    // clientWidth/Height are untransformed layout dimensions. Using a rotated
    // bounding box here would incorrectly reallocate on every pointer move.
    const width = canvas.clientWidth;
    const height = canvas.clientHeight;
    if (!width || !height) return false;
    const dpr = Math.max(0.5, window.devicePixelRatio || 1);
    const pixelWidth = Math.min(maxTextureSize, Math.max(1, Math.round(width * dpr)));
    const pixelHeight = Math.min(maxTextureSize, Math.max(1, Math.round(height * dpr)));
    if (canvas.width !== pixelWidth || canvas.height !== pixelHeight) {
      canvas.width = pixelWidth;
      canvas.height = pixelHeight;
      resizeCount += 1;
      root.dataset.resizeCount = String(resizeCount);
      canvas.dataset.resizeCount = String(resizeCount);
    }
    layoutWidth = width;
    layoutHeight = height;
    root.dataset.dpr = String(dpr);
    root.dataset.bufferWidth = String(pixelWidth);
    root.dataset.bufferHeight = String(pixelHeight);
    resizeTargets(width, height);
    return true;
  }

  // 把帧间隔分成最多约1/120秒的小步做阻尼弹簧积分，降低低帧率时数值发散。
  function integrate(delta) {
    const steps = Math.max(1, Math.ceil(delta / (1 / 120)));
    const h = delta / steps;
    for (let i = 0; i < steps; i += 1) {
      tilt.vx += (STIFFNESS * (tilt.targetX - tilt.x) - DAMPING * tilt.vx) * h;
      tilt.vy += (STIFFNESS * (tilt.targetY - tilt.y) - DAMPING * tilt.vy) * h;
      tilt.x += tilt.vx * h;
      tilt.y += tilt.vy * h;
    }
    if (Math.abs(tilt.x) < 0.0001 && Math.abs(tilt.vx) < 0.0001 && tilt.targetX === 0) tilt.x = tilt.vx = 0;
    if (Math.abs(tilt.y) < 0.0001 && Math.abs(tilt.vy) < 0.0001 && tilt.targetY === 0) tilt.y = tilt.vy = 0;
    publishAngles();
  }

  // 先测量再上传2D环境，按横模糊→纵模糊→屏幕反射三遍绘制，源纹理与输出附件不混用。
  function draw(delta) {
    if (!measure()) return false;
    if (reduced.matches) resetTilt();
    else integrate(delta);
    drawEnvironment(context, sourceWidth, sourceHeight, elapsed);
    gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, true);
    gl.bindTexture(gl.TEXTURE_2D, resources.textures[0]);
    gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, gl.RGBA, gl.UNSIGNED_BYTE, environment);
    textureUpdates += 1;
    gl.bindVertexArray(resources.vao);
    gl.useProgram(resources.blur);
    gl.uniform1i(resources.blurTexture, 0);
    gl.viewport(0, 0, sourceWidth, sourceHeight);
    gl.bindFramebuffer(gl.FRAMEBUFFER, resources.targets[0]);
    gl.bindTexture(gl.TEXTURE_2D, resources.textures[0]);
    gl.uniform2f(resources.blurDirection, 4.5 / sourceWidth, 0);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    gl.bindFramebuffer(gl.FRAMEBUFFER, resources.targets[1]);
    gl.bindTexture(gl.TEXTURE_2D, resources.textures[1]);
    gl.uniform2f(resources.blurDirection, 0, 4.5 / sourceHeight);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    gl.bindFramebuffer(gl.FRAMEBUFFER, null);
    gl.viewport(0, 0, canvas.width, canvas.height);
    gl.useProgram(resources.reflection);
    gl.bindTexture(gl.TEXTURE_2D, resources.textures[2]);
    gl.uniform1i(resources.reflectionEnvironment, 0);
    gl.uniform2f(resources.reflectionSize, layoutWidth, layoutHeight);
    gl.uniform2f(resources.reflectionTilt, tilt.x * RADIANS, tilt.y * RADIANS);
    gl.uniform1f(resources.reflectionRadius, radius);
    gl.clearColor(0, 0, 0, 0);
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    frameCount += 1;
    root.dataset.frameCount = canvas.dataset.frameCount = String(frameCount);
    root.dataset.textureUpdates = String(textureUpdates);
    return true;
  }

  // 后台与离屏单独标暂停原因，不把节能暂停当作GL故障。
  function pauseReason() {
    if (document.hidden) return 'paused-hidden';
    if (!inView) return 'paused-offscreen';
    return null;
  }

  // 取消唯一待执行RAF并清旧时间戳，恢复时不把后台等待时间计入一帧积分。
  function stopFrame() {
    if (raf) cancelAnimationFrame(raf);
    raf = 0;
    previousTime = 0;
  }

  // 每帧先核实例／图形状态和可见性；delta上限32ms，减少动态时只画静态一帧。
  // 渲染异常走释放及fallback，不抛到业务组件或持续申请失败动画。
  function frame(time) {
    raf = 0;
    if (disposed || lost || !resources) return;
    const reason = pauseReason();
    if (reason) {
      previousTime = 0;
      state(reason);
      return;
    }
    const delta = previousTime ? Math.min(0.032, Math.max(0, (time - previousTime) / 1000)) : 1 / 60;
    previousTime = time;
    if (!reduced.matches) elapsed += delta;
    try {
      if (!draw(delta)) {
        state('paused-size');
        previousTime = 0;
        return;
      }
      state(reduced.matches ? 'reduced-motion' : 'webgl2');
      if (!reduced.matches) raf = requestAnimationFrame(frame);
      else previousTime = 0;
    } catch {
      stopFrame();
      releaseGL();
      root.dataset.webgl2 = canvas.dataset.webgl2 = 'false';
      resetTilt();
      state('fallback', 'render-unavailable');
    }
  }

  // 多种观察事件共用唤醒入口，已有RAF就不再排第二个动画循环。
  function wake() {
    if (disposed || lost || !resources) return;
    const reason = pauseReason();
    if (reason) {
      stopFrame();
      state(reason);
      return;
    }
    if (!raf) raf = requestAnimationFrame(frame);
  }

  // 触摸和减少动态模式不跟随倾斜；只更新有界目标角，实际角度由弹簧平滑推进。
  function pointerMove(event) {
    if (disposed || reduced.matches || lost || event.pointerType === 'touch') return;
    const box = root.getBoundingClientRect();
    if (!box.width || !box.height) return;
    const x = Math.max(-1, Math.min(1, (event.clientX - box.left) / box.width * 2 - 1));
    const y = Math.max(-1, Math.min(1, (event.clientY - box.top) / box.height * 2 - 1));
    tilt.targetX = -y * MAX_TILT;
    tilt.targetY = x * MAX_TILT;
    root.dataset.targetTiltX = tilt.targetX.toFixed(4);
    root.dataset.targetTiltY = tilt.targetY.toFixed(4);
  }

  // 离开／取消指针时目标回零，不直接跳回零角，保留自然回弹。
  function pointerLeave() {
    tilt.targetX = 0;
    tilt.targetY = 0;
    root.dataset.targetTiltX = '0';
    root.dataset.targetTiltY = '0';
  }

  // preventDefault允许浏览器稍后恢复上下文；丢失时GPU句柄已无效，停RAF并丢弃旧句柄。
  function contextLost(event) {
    event.preventDefault();
    lost = true;
    stopFrame();
    // The context loss itself releases GPU allocations. Drop invalid handles.
    resources = null;
    root.dataset.webgl2 = canvas.dataset.webgl2 = 'false';
    resetTilt();
    state('context-lost', 'static-material');
  }

  // 恢复后必须重建program／纹理／FBO，不能复用丢失前的对象。
  function contextRestored() {
    if (disposed) return;
    lost = false;
    try {
      initializeGL();
      wake();
    } catch {
      releaseGL();
      root.dataset.webgl2 = canvas.dataset.webgl2 = 'false';
      state('fallback', 'restore-unavailable');
    }
  }

  // 偏好变化先停旧循环再统一唤醒；开启减少动态会清弹簧并绘制一次静态内容。
  function reducedChanged() {
    if (reduced.matches) resetTilt();
    stopFrame();
    wake();
  }

  // DPR变化后重建对应resolution媒体查询，旧监听先移除，避免跨屏后累积监听。
  function bindDprQuery() {
    if (dprQuery) dprQuery.removeEventListener('change', dprChanged);
    dprQuery = window.matchMedia(`(resolution: ${window.devicePixelRatio || 1}dppx)`);
    dprQuery.addEventListener('change', dprChanged);
  }

  // 唤醒后measure按新DPR调整输出像素，DPR监听本身不直接分配GPU对象。
  function dprChanged() {
    bindDprQuery();
    wake();
  }

  root.dataset.frameCount = canvas.dataset.frameCount = '0';
  root.dataset.resizeCount = canvas.dataset.resizeCount = '0';
  root.dataset.webgl2 = canvas.dataset.webgl2 = 'false';
  root.dataset.spring = '120/16';
  root.dataset.resourcesReleased = 'false';
  resetTilt();
  let resizeObserver = null;
  let intersectionObserver = null;

  try {
    if (!context) throw new Error('canvas2d-unavailable');
    gl = canvas.getContext('webgl2', {alpha: true, antialias: false, depth: false, stencil: false, premultipliedAlpha: false, powerPreference: 'low-power'});
    if (!gl) throw new Error('webgl2-unavailable');
    initializeGL();
    root.addEventListener('pointermove', pointerMove, {passive: true});
    root.addEventListener('pointerleave', pointerLeave, {passive: true});
    root.addEventListener('pointercancel', pointerLeave, {passive: true});
    canvas.addEventListener('webglcontextlost', contextLost);
    canvas.addEventListener('webglcontextrestored', contextRestored);
    document.addEventListener('visibilitychange', wake);
    window.addEventListener('resize', wake, {passive: true});
    reduced.addEventListener('change', reducedChanged);
    bindDprQuery();
    if ('ResizeObserver' in window) {
      resizeObserver = new ResizeObserver(wake);
      resizeObserver.observe(canvas);
    }
    if ('IntersectionObserver' in window) {
      intersectionObserver = new IntersectionObserver(entries => {
        inView = entries.some(entry => entry.isIntersecting);
        wake();
      }, {threshold: 0});
      intersectionObserver.observe(root);
    }
    state('initializing');
    wake();
  } catch {
    releaseGL();
    state('fallback', 'webgl2-unavailable');
  }

  return {
    // 幂等释放RAF、所有事件／观察器及GPU对象；不主动loseContext，兼容React StrictMode清理后再初始化。
    dispose() {
      if (disposed) return;
      disposed = true;
      stopFrame();
      root.removeEventListener('pointermove', pointerMove);
      root.removeEventListener('pointerleave', pointerLeave);
      root.removeEventListener('pointercancel', pointerLeave);
      canvas.removeEventListener('webglcontextlost', contextLost);
      canvas.removeEventListener('webglcontextrestored', contextRestored);
      document.removeEventListener('visibilitychange', wake);
      window.removeEventListener('resize', wake);
      reduced.removeEventListener('change', reducedChanged);
      if (dprQuery) dprQuery.removeEventListener('change', dprChanged);
      resizeObserver?.disconnect();
      intersectionObserver?.disconnect();
      releaseGL();
      // Deleting all owned allocations works with React StrictMode's
      // setup-cleanup-setup cycle; explicitly losing a still-mounted canvas
      // would make the second setup unusable. A detached canvas releases its
      // native context normally; forceStatic also mounts a fresh keyed canvas.
      gl = null;
      environment.width = 0;
      environment.height = 0;
      surface.style.removeProperty('transform');
      root.dataset.renderState = 'disposed';
      root.dataset.webgl2 = 'false';
      root.dataset.resourcesReleased = 'true';
    },
  };
}
