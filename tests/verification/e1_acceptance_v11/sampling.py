# 进程内有限诊断观察器：不使用原生异步栈遍历，不把诊断样本当方法成功回执。
"""Bounded, GIL-owned Python frame observations; never a native async frame walk.

No faulthandler watchdog, signal registration, code evaluation or target I/O.
This observer's samples are diagnostic facts, not a method-success receipt.
"""
import sys
import threading
import traceback


# 只观察明确线程ID，样本／帧数／间隔均有界；不取得线程局部变量内容。
class FrameSampler:
    # 先拒绝非法ID与预算，实例一次使用，不在构造时偷偷启动线程。
    def __init__(self, target_thread, *, interval=0.1, max_samples=32, max_frames=24):
        if type(target_thread) is not int or target_thread <= 0:
            raise ValueError('positive thread identity required')
        if type(interval) not in (int, float) or not .001 <= interval <= 10:
            raise ValueError('bounded sampling interval required')
        if type(max_samples) is not int or not 1 <= max_samples <= 64:
            raise ValueError('bounded sample count required')
        if type(max_frames) is not int or not 1 <= max_frames <= 32:
            raise ValueError('bounded frame count required')
        self.target = target_thread
        self.interval, self.max_samples, self.max_frames = interval, max_samples, max_frames
        self.samples = []
        self.error = None
        self._stop = threading.Event()
        self._thread = None

    # 在Python持有的frame引用上抽取文件／行／函数值，finally释放frame，避免长期保留活动栈。
    def _sample(self):
        frame = sys._current_frames().get(self.target)
        if frame is None:
            return {'thread_present': False, 'frames': []}
        try:
            # _current_frames returns strong frame references under the GIL.
            # extract_stack emits values only; never retain live source locals.
            frames = traceback.extract_stack(frame, limit=self.max_frames)
            return {'thread_present': True,
                    'frames': [{'file': row.filename[:500], 'line': row.lineno,
                                'function': row.name[:200]} for row in frames]}
        finally:
            del frame

    # 等待事件可提前停止，到样本上限结束；观察器异常另存，不伪造目标正常。
    def _run(self):
        try:
            while len(self.samples) < self.max_samples and not self._stop.wait(self.interval):
                self.samples.append(self._sample())
        except BaseException as error:
            self.error = type(error).__name__ + ': ' + str(error)[:500]

    # 单次启动专用daemon线程，重复start拒绝，不产生多个并发观察器。
    def start(self):
        if self._thread is not None:
            raise RuntimeError('sampler is single-use')
        self._thread = threading.Thread(target=self._run, name='bounded-frame-observer', daemon=True)
        self._thread.start()
        return self

    # 设置停止事件并有界join；返回真实线程是否仍活跃，设事件本身不等于退出。
    def stop(self, timeout=1):
        if type(timeout) not in (int, float) or not 0 < timeout <= 2:
            raise ValueError('bounded join timeout required')
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
        return self._thread is None or not self._thread.is_alive()

    # 回执固定diagnostic_only=true和acceptance_pass=false；即使有样本也不能提升验收等级。
    def receipt(self):
        return {'diagnostic_only': True, 'acceptance_pass': False, 'samples': list(self.samples),
                'sampler_error': self.error,
                'observer_exited': self._thread is None or not self._thread.is_alive()}
