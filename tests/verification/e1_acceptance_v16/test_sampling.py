# 八项观察器工程用例与原生80项验收分列，本轮未运行；缺线程／缺样本都不得变成通过。
"""Eight bounded observer positive/negative contracts, separate from original80."""
import faulthandler
import threading
import time
import unittest
from unittest import mock
from .sampling import FrameSampler


# 只验证有限Python栈观察契约，不证明原生解析或目标安全方法成功。
class SamplingTests(unittest.TestCase):
    # 明确选择本测试线程，1ms短间隔只为有界工程观察。
    def sampler(self, **kwargs):
        return FrameSampler(threading.get_ident(), interval=.001, **kwargs)

    # 半秒上限等待首样本或错误，finally核stop真实结束，不遗留观察线程。
    def collect(self, sampler):
        sampler.start()
        try:
            deadline=time.monotonic()+.5
            while not sampler.samples and not sampler.error and time.monotonic()<deadline:
                time.sleep(.002)
        finally:
            self.assertTrue(sampler.stop())
        return sampler.receipt()

    # 样本字段只能file／line／function，不返回frame或locals。
    def test_o01_held_frames_are_value_only(self):
        value=self.collect(self.sampler())
        self.assertTrue(value['samples'][0]['thread_present'])
        self.assertEqual(set(value['samples'][0]['frames'][0]),{'file','line','function'})
        self.assertIsNone(value['sampler_error'])

    # 把faulthandler watchdog改为失败桩，确保观察过程没有调用该原生路径。
    def test_o02_no_native_watchdog(self):
        with mock.patch.object(faulthandler,'dump_traceback_later',side_effect=AssertionError('native watchdog forbidden')) as guard:
            self.collect(self.sampler())
            guard.assert_not_called()

    # 同时守样本数及每样本栈帧数，不只核一个上限。
    def test_o03_sample_and_frame_bounds(self):
        sampler=self.sampler(max_samples=1,max_frames=2)
        value=self.collect(sampler)
        self.assertEqual(len(value['samples']),1)
        self.assertLessEqual(len(value['samples'][0]['frames']),2)

    # 不存在目标线程也不能输出acceptance_pass。
    def test_o04_missing_thread_is_not_success(self):
        value=self.collect(FrameSampler(999999999,interval=.001))
        self.assertFalse(value['samples'][0]['thread_present'])
        self.assertFalse(value['acceptance_pass'])

    # bool、零及超上界参数均须构造失败。
    def test_o05_invalid_limits_rejected(self):
        for kwargs in ({'target_thread':True},{'target_thread':0},{'target_thread':1,'interval':0},
                       {'target_thread':1,'max_samples':True},{'target_thread':1,'max_samples':65},
                       {'target_thread':1,'max_frames':33}):
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):FrameSampler(**kwargs)

    # 实例不可重启，已停状态还须回执真实observer_exited。
    def test_o06_single_use_and_exit(self):
        sampler=self.sampler();self.collect(sampler)
        self.assertTrue(sampler.receipt()['observer_exited'])
        with self.assertRaises(RuntimeError):sampler.start()

    # 观察器异常保留原错误说明，不能吞错后给成功标记。
    def test_o07_observer_error_is_retained(self):
        sampler=self.sampler()
        with mock.patch.object(sampler,'_sample',side_effect=RuntimeError('retained observer error')):
            value=self.collect(sampler)
        self.assertIn('retained observer error',value['sampler_error'])
        self.assertFalse(value['acceptance_pass'])

    # 没启动就停止得到空样本，无样本不计方法成绩。
    def test_o08_no_samples_no_grade(self):
        sampler=self.sampler()
        self.assertTrue(sampler.stop())
        self.assertEqual(sampler.receipt()['samples'],[])
        self.assertFalse(sampler.receipt()['acceptance_pass'])
