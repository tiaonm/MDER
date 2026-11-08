/**
 * Reflection-engine lifecycle branch checks using a small mock DOM/WebGL.
 * This invokes the real engine module, but does not create a browser, compile
 * GLSL or render pixels. GPU/visual claims belong to the browser observations.
 */
import assert from 'node:assert/strict';
import {createHash, randomUUID} from 'node:crypto';
import {mkdir, readFile, writeFile} from 'node:fs/promises';
import {performance} from 'node:perf_hooks';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
// 只调整当前源码定位；历史材质检查原件不随本文件移动或改写。
import {createReflectionEngine} from '../../apps/frontend/src/reflection-engine.js';

const rootDirectory = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const startedAt = new Date().toISOString();
const wallStarted = performance.now();
const checks = [];

function check(name, operation) {
  operation();
  checks.push({name, passed: true, scope: 'mock DOM/WebGL lifecycle branch'});
}

class Events {
  constructor() { this.listeners = new Map(); }
  addEventListener(type, callback) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type).add(callback);
  }
  removeEventListener(type, callback) { this.listeners.get(type)?.delete(callback); }
  emit(type, value = {}) {
    for (const callback of [...(this.listeners.get(type) || [])]) callback(value);
  }
  count() { return [...this.listeners.values()].reduce((sum, callbacks) => sum + callbacks.size, 0); }
}

function context2d() {
  const gradient = {addColorStop() {}};
  return {
    setTransform() {}, fillRect() {}, save() {}, translate() {}, rotate() {},
    restore() {}, beginPath() {}, arc() {}, fill() {},
    createRadialGradient() { return gradient; },
  };
}

function mockGL({shaderFailure = false, uploadFailure = false} = {}) {
  let next = 1;
  const live = new Map(['shader', 'program', 'texture', 'framebuffer', 'vao'].map(name => [name, new Set()]));
  const observed = {created: {}, deleted: {}, textureAllocations: 0, uploads: 0, draws: 0};
  const allocate = type => {
    const value = {type, id: next++};
    live.get(type).add(value);
    observed.created[type] = (observed.created[type] || 0) + 1;
    return value;
  };
  const release = (type, value) => {
    if (!value) return;
    assert.equal(live.get(type).delete(value), true, `unexpected or duplicate delete: ${type}`);
    observed.deleted[type] = (observed.deleted[type] || 0) + 1;
  };
  const gl = {
    observed, live,
    createShader: () => allocate('shader'), deleteShader: value => release('shader', value),
    shaderSource() {}, compileShader() {}, getShaderParameter: () => !shaderFailure,
    createProgram: () => allocate('program'), deleteProgram: value => release('program', value),
    attachShader() {}, linkProgram() {}, getProgramParameter: () => true,
    createTexture: () => allocate('texture'), deleteTexture: value => release('texture', value),
    bindTexture() {}, texParameteri() {},
    texImage2D() { observed.textureAllocations += 1; },
    texSubImage2D() {
      if (uploadFailure) throw new Error('mock upload failure');
      observed.uploads += 1;
    },
    createFramebuffer: () => allocate('framebuffer'), deleteFramebuffer: value => release('framebuffer', value),
    bindFramebuffer() {}, framebufferTexture2D() {}, checkFramebufferStatus() { return this.FRAMEBUFFER_COMPLETE; },
    createVertexArray: () => allocate('vao'), deleteVertexArray: value => release('vao', value),
    bindVertexArray() {}, getUniformLocation: (_program, name) => ({name}),
    disable() {}, activeTexture() {}, getParameter: () => 4096,
    pixelStorei() {}, useProgram() {}, uniform1i() {}, viewport() {}, uniform2f() {},
    uniform1f() {}, clearColor() {}, clear() {}, drawArrays() { observed.draws += 1; },
  };
  const constants = ['VERTEX_SHADER', 'FRAGMENT_SHADER', 'COMPILE_STATUS', 'LINK_STATUS',
    'TEXTURE_2D', 'TEXTURE_MIN_FILTER', 'TEXTURE_MAG_FILTER', 'LINEAR', 'TEXTURE_WRAP_S',
    'TEXTURE_WRAP_T', 'CLAMP_TO_EDGE', 'RGBA', 'UNSIGNED_BYTE', 'FRAMEBUFFER',
    'COLOR_ATTACHMENT0', 'FRAMEBUFFER_COMPLETE', 'DEPTH_TEST', 'CULL_FACE', 'BLEND',
    'TEXTURE0', 'MAX_TEXTURE_SIZE', 'UNPACK_FLIP_Y_WEBGL', 'TRIANGLES', 'COLOR_BUFFER_BIT'];
  constants.forEach((name, index) => { gl[name] = index + 1; });
  gl.liveCount = () => [...live.values()].reduce((sum, values) => sum + values.size, 0);
  return gl;
}

function fixture({noWebGL = false, noCanvas2d = false, reducedMotion = false, shaderFailure = false, uploadFailure = false} = {}) {
  const saved = new Map(['window', 'document', 'requestAnimationFrame', 'cancelAnimationFrame',
    'ResizeObserver', 'IntersectionObserver'].map(name => [name, Object.getOwnPropertyDescriptor(globalThis, name)]));
  const window = new Events();
  window.devicePixelRatio = 1;
  const document = new Events();
  document.hidden = false;
  const queries = [];
  window.matchMedia = query => {
    const target = new Events();
    target.media = query;
    target.matches = query.includes('prefers-reduced-motion') ? reducedMotion : true;
    target.change = matches => { target.matches = matches; target.emit('change', {matches}); };
    queries.push(target);
    return target;
  };
  const environment = {width: 0, height: 0, getContext: () => noCanvas2d ? null : context2d()};
  document.createElement = tag => { assert.equal(tag, 'canvas'); return environment; };
  const root = new Events();
  root.dataset = {};
  root.getBoundingClientRect = () => ({left: 0, top: 0, width: 320, height: 500});
  const surface = {style: {transform: '', removeProperty(name) { delete this[name]; }}};
  const gl = mockGL({shaderFailure, uploadFailure});
  const canvas = new Events();
  canvas.dataset = {};
  canvas.clientWidth = 320;
  canvas.clientHeight = 500;
  const assignments = {width: 0, height: 0};
  let pixelWidth = 0, pixelHeight = 0;
  Object.defineProperties(canvas, {
    width: {get: () => pixelWidth, set(value) { pixelWidth = value; assignments.width += 1; }},
    height: {get: () => pixelHeight, set(value) { pixelHeight = value; assignments.height += 1; }},
  });
  canvas.getContext = type => { assert.equal(type, 'webgl2'); return noWebGL ? null : gl; };
  const rafs = new Map();
  let nextRaf = 1, milliseconds = 0;
  const observers = [];
  class ResizeObserver {
    constructor(callback) { this.callback = callback; this.connected = false; observers.push(this); }
    observe(target) { this.target = target; this.connected = true; }
    disconnect() { this.connected = false; }
    emit(value) { if (this.connected) this.callback(value); }
  }
  class IntersectionObserver extends ResizeObserver {}
  window.ResizeObserver = ResizeObserver;
  window.IntersectionObserver = IntersectionObserver;
  const installed = {
    window, document, ResizeObserver, IntersectionObserver,
    requestAnimationFrame(callback) { const id = nextRaf++; rafs.set(id, callback); return id; },
    cancelAnimationFrame(id) { rafs.delete(id); },
  };
  for (const [name, value] of Object.entries(installed)) Object.defineProperty(globalThis, name, {configurable: true, writable: true, value});
  const states = [];
  const engine = createReflectionEngine({root, surface, canvas, onState: state => states.push(state)});
  const api = {
    root, surface, canvas, gl, environment, assignments, window, document, queries, observers, rafs, states, engine,
    step(count = 1) {
      for (let index = 0; index < count; index += 1) {
        const entry = rafs.entries().next().value;
        if (!entry) return;
        rafs.delete(entry[0]);
        milliseconds += 1000 / 60;
        entry[1](milliseconds);
      }
    },
    listenerCount() { return [root, canvas, window, document, ...queries].reduce((sum, item) => sum + item.count(), 0); },
    restore() {
      engine.dispose();
      for (const [name, descriptor] of saved) {
        if (descriptor) Object.defineProperty(globalThis, name, descriptor);
        else delete globalThis[name];
      }
    },
  };
  return api;
}

let failure = null;
try {
  for (const options of [{noWebGL: true}, {noCanvas2d: true}]) {
    const env = fixture(options);
    try {
      const name = options.noWebGL ? 'no_webgl2' : 'no_canvas2d';
      check(name + '_enters_explicit_fallback', () => {
        assert.equal(env.root.dataset.renderState, 'fallback');
        assert.equal(env.root.dataset.webgl2, 'false');
        assert.equal(env.rafs.size, 0);
        assert.equal(env.gl.liveCount(), 0);
      });
      env.engine.dispose();
      env.engine.dispose();
      check(name + '_fallback_dispose_is_idempotent', () => {
        assert.equal(env.root.dataset.resourcesReleased, 'true');
        assert.equal(env.root.dataset.renderState, 'disposed');
        assert.equal(env.listenerCount(), 0);
        assert.equal(env.environment.width, 0);
        assert.equal(env.environment.height, 0);
        assert.equal(env.surface.style.transform, undefined);
      });
    } finally { env.restore(); }
  }

  const env = fixture();
  try {
    env.step();
    check('mock_gl_first_frame_uploads_and_draws_three_passes', () => {
      assert.equal(env.root.dataset.frameCount, '1');
      assert.equal(env.gl.observed.uploads, 1);
      assert.equal(env.gl.observed.draws, 3);
      assert.equal(env.root.dataset.renderState, 'webgl2');
    });
    const firstAssignments = {...env.assignments};
    const firstAllocations = env.gl.observed.textureAllocations;
    env.step(5);
    check('unchanged_size_and_dpr_do_not_reassign_or_reallocate', () => {
      assert.deepEqual(env.assignments, firstAssignments);
      assert.equal(env.gl.observed.textureAllocations, firstAllocations);
      assert.equal(env.root.dataset.resizeCount, '1');
      assert.equal(env.root.dataset.frameCount, '6');
      assert.equal(env.gl.observed.uploads, 6);
    });
    env.window.devicePixelRatio = 2;
    const originalDprQuery = env.queries.find(query => query.media.startsWith('(resolution:'));
    originalDprQuery.change(false);
    env.step();
    check('dpr_change_resizes_once_and_rebinds_media_listener', () => {
      assert.equal(env.root.dataset.resizeCount, '2');
      assert.equal(env.canvas.width, 640);
      assert.equal(env.canvas.height, 1000);
      assert.equal(originalDprQuery.count(), 0);
      assert.equal(env.queries.filter(query => query.media.startsWith('(resolution:') && query.count()).length, 1);
    });
    const dprAssignments = {...env.assignments};
    env.step(3);
    check('stable_frames_after_dpr_change_keep_buffer', () => assert.deepEqual(env.assignments, dprAssignments));
    env.canvas.clientWidth = 280;
    env.canvas.clientHeight = 148;
    env.step();
    check('layout_change_replaces_buffers_without_accumulating_targets', () => {
      assert.equal(env.root.dataset.resizeCount, '3');
      assert.equal(env.canvas.width, 560);
      assert.equal(env.canvas.height, 296);
      assert.equal(env.gl.live.get('framebuffer').size, 2);
      assert.equal(env.gl.live.get('texture').size, 3);
    });
    const beforePointerAssignments = {...env.assignments};
    env.root.emit('pointermove', {pointerType: 'mouse', clientX: 320, clientY: 0});
    env.step(20);
    check('pointer_spring_uses_untransformed_dimensions', () => {
      assert.equal(env.root.dataset.targetTiltX, '12.0000');
      assert.equal(env.root.dataset.targetTiltY, '12.0000');
      assert.ok(Number(env.root.dataset.tiltX) > 0);
      assert.deepEqual(env.assignments, beforePointerAssignments);
    });
    env.root.emit('pointerleave');
    env.step(120);
    check('pointer_leave_returns_spring_near_neutral', () => {
      assert.equal(env.root.dataset.targetTiltX, '0');
      assert.equal(env.root.dataset.targetTiltY, '0');
      assert.ok(Math.abs(Number(env.root.dataset.tiltX)) < .01);
      assert.ok(Math.abs(Number(env.root.dataset.tiltY)) < .01);
    });
    const reduced = env.queries.find(query => query.media.includes('prefers-reduced-motion'));
    reduced.change(true);
    const reducedStart = Number(env.root.dataset.frameCount);
    env.step(5);
    check('reduced_motion_draws_once_then_does_not_schedule_loop', () => {
      assert.equal(Number(env.root.dataset.frameCount), reducedStart + 1);
      assert.equal(env.root.dataset.renderState, 'reduced-motion');
      assert.equal(env.root.dataset.tiltX, '0.0000');
      assert.equal(env.rafs.size, 0);
    });
    env.document.hidden = true;
    env.document.emit('visibilitychange');
    check('hidden_document_cancels_scheduling', () => {
      assert.equal(env.root.dataset.renderState, 'paused-hidden');
      assert.equal(env.rafs.size, 0);
    });
    env.document.hidden = false;
    env.document.emit('visibilitychange');
    env.step();
    check('visibility_resume_keeps_reduced_motion_single_frame', () => {
      assert.equal(env.root.dataset.renderState, 'reduced-motion');
      assert.equal(env.rafs.size, 0);
    });
    reduced.change(false);
    env.step();
    const intersection = env.observers.find(observer => observer.constructor.name === 'IntersectionObserver');
    const offscreenStart = Number(env.root.dataset.frameCount);
    intersection.emit([{isIntersecting: false}]);
    env.step(3);
    check('offscreen_observer_pauses_without_extra_frames', () => {
      assert.equal(env.root.dataset.renderState, 'paused-offscreen');
      assert.equal(Number(env.root.dataset.frameCount), offscreenStart);
      assert.equal(env.rafs.size, 0);
    });
    intersection.emit([{isIntersecting: true}]);
    env.step();
    check('onscreen_observer_resumes_scheduling', () => {
      assert.equal(Number(env.root.dataset.frameCount), offscreenStart + 1);
      assert.equal(env.root.dataset.renderState, 'webgl2');
      assert.equal(env.rafs.size, 1);
    });
    env.canvas.clientWidth = 0;
    env.step();
    check('zero_layout_size_pauses_until_observation_wakes_it', () => {
      assert.equal(env.root.dataset.renderState, 'paused-size');
      assert.equal(env.rafs.size, 0);
    });
    env.canvas.clientWidth = 280;
    env.observers.find(observer => observer.constructor.name === 'ResizeObserver').emit();
    env.step();
    check('resize_observer_resumes_visible_sized_card', () => assert.equal(env.root.dataset.renderState, 'webgl2'));
    env.engine.dispose();
    env.engine.dispose();
    check('dispose_releases_owned_handles_observers_listeners_and_raf', () => {
      assert.equal(env.gl.liveCount(), 0);
      assert.equal(env.listenerCount(), 0);
      assert.equal(env.rafs.size, 0);
      assert.equal(env.observers.filter(observer => observer.connected).length, 0);
      assert.equal(env.root.dataset.resourcesReleased, 'true');
      assert.equal(env.environment.width, 0);
      assert.equal(env.environment.height, 0);
    });
  } finally { env.restore(); }

  for (const options of [{shaderFailure: true}, {uploadFailure: true}]) {
    const env = fixture(options);
    try {
      if (options.uploadFailure) env.step();
      check((options.shaderFailure ? 'shader_failure' : 'frame_upload_failure') + '_falls_back_and_releases_handles', () => {
        assert.equal(env.root.dataset.renderState, 'fallback');
        assert.equal(env.gl.liveCount(), 0);
        assert.equal(env.rafs.size, 0);
      });
      env.engine.dispose();
      check((options.shaderFailure ? 'shader_failure' : 'frame_upload_failure') + '_can_dispose_all_listeners', () => assert.equal(env.listenerCount(), 0));
    } finally { env.restore(); }
  }
} catch (error) {
  failure = {name: error.name, message: error.message};
}

const finishedAt = new Date().toISOString();
const batch = finishedAt.replaceAll(/[-:]/g, '').replace(/\.\d+Z$/, 'Z') + '-' + randomUUID().slice(0, 8);
const outputDirectory = path.join(rootDirectory, 'runtime', 'd10', 'material-unit-checks', batch);
await mkdir(outputDirectory, {recursive: true});
const enginePath = path.join(rootDirectory, 'apps', 'frontend', 'src', 'reflection-engine.js');
const result = {
  schema: 'd10-material-lifecycle-unit-checks/v1', started_at: startedAt, finished_at: finishedAt,
  machine_seconds: Number(((performance.now() - wallStarted) / 1000).toFixed(6)),
  passed: failure === null, checks, failure,
  observation_kind: 'Node mock DOM/WebGL lifecycle branches; not a real GPU or browser test',
  renderer_path: 'apps/frontend/src/reflection-engine.js', renderer_sha256: createHash('sha256').update(await readFile(enginePath)).digest('hex'),
  limitations: [
    'No real WebGL2 context, GLSL compilation, texture sampling or pixel output is validated here.',
    'React forceStatic rendering, browser context-loss/recovery and actual device DPR behavior are outside this unit harness.',
    'Mock draw-call counts identify control-flow branches; visual material quality and GPU pass correctness require browser evidence.',
  ],
  new_target_runs: 0, new_security_experiments: 0,
};
const outputPath = path.join(outputDirectory, 'result.json');
await writeFile(outputPath, JSON.stringify(result, null, 2) + '\n');
console.log(JSON.stringify({passed: result.passed, checks: checks.length, result: outputPath, failure}));
process.exitCode = result.passed ? 0 : 1;
