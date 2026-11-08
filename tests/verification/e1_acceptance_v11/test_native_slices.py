# 十二项原生切片调用的纯流程模型：使用假Clock／Parser，不是本轮真实Tree-sitter运行。
"""Twelve pure flow models; real pinned native parsing remains original80."""
import unittest
from security_engine.frontends.javascript import parse_with_slices
from security_engine.limits import Budget,Limits,Interrupted

# 测试显式推进单调时间，不用实际长等待来模拟超时。
class Clock:
    value=0.0
    # 把当前模型时刻交给Budget，不读取宿主时钟。
    def __call__(self):return self.value

# 记录被调次数与timeout_micros的解析器替身，不生成语法树真值。
class Parser:
    # 注入本例动作，调用次数从0开始，避免各用例互相残留。
    def __init__(self,action):self.action=action;self.calls=0;self.timeout_micros=None
    # 核实际传入encoding契约，再执行本例受控动作；read参数不读取目标。
    def parse(self,read,**kwargs):
        assert kwargs=={'encoding':'utf8'}
        self.calls+=1
        return self.action(self)

# 分别覆盖可恢复切片超时、不可重试错误、取消及文件期限，不以所有ValueError作重试信号。
class NativeSliceTests(unittest.TestCase):
    # Budget使用模型时钟并显式begin_file，保证文件期限断言有起点。
    def setup_values(self,limits=None,cancelled=None):
        c=Clock();b=Budget(limits,clock=c,cancelled=cancelled);b.begin_file();return c,b
    # 单次成功就返回原树，不额外要求进度回调或重复解析。
    def test_n01_complete_no_progress_callback(self):
        c,b=self.setup_values();tree=object();p=Parser(lambda p:tree)
        self.assertIs(parse_with_slices(p,None,b,[]),tree);self.assertEqual((p.calls,p.timeout_micros),(1,25000))
    # 模型中确实耗过切片且为约定错误才恢复同Parser；名称里的real不代表实际原生超时已跑。
    def test_n02_real_timeout_resumes_same_parser(self):
        c,b=self.setup_values();tree=object()
        # 首调推进26ms后注入约定错误，第二调返回原对象，隔离切片恢复分支。
        def action(p):
            if p.calls==1:c.value+=.026;raise ValueError('Parsing failed')
            return tree
        p=Parser(action);self.assertIs(parse_with_slices(p,None,b,[]),tree);self.assertEqual(p.calls,2)
    # 过早失败即使消息相同也不当切片耗尽，不能重放调用。
    def test_n03_early_failure_not_replayed(self):
        c,b=self.setup_values();p=Parser(lambda p:(_ for _ in ()).throw(ValueError('Parsing failed')))
        with self.assertRaises(ValueError):parse_with_slices(p,None,b,[])
        self.assertEqual(p.calls,1)
    # 时间到但错误类型消息不在契约内，也不能偷偷重试。
    def test_n04_foreign_ValueError_not_replayed(self):
        c,b=self.setup_values()
        # 模型时间跨切片但注入另一错误，专门区分“到时”与“可恢复超时”。
        def action(p):c.value+=.026;raise ValueError('different failure')
        p=Parser(action)
        with self.assertRaises(ValueError):parse_with_slices(p,None,b,[])
        self.assertEqual(p.calls,1)
    # 取消先到时Parser调用数必须0。
    def test_n05_cancel_before_native_call(self):
        c=Clock();b=Budget(clock=c);b.begin_file();b.cancelled=lambda:True;p=Parser(lambda p:object())
        with self.assertRaises(Interrupted) as e:parse_with_slices(p,None,b,[])
        self.assertEqual(e.exception.reason,'cancel');self.assertEqual(p.calls,0)
    # 两片之间取消应保留cancel且不发第二次解析。
    def test_n06_cancel_between_slices(self):
        c,b=self.setup_values()
        # 首片后置取消回调再注入切片错误，验证循环入口重核取消。
        def action(p):c.value+=.026;b.cancelled=lambda:True;raise ValueError('Parsing failed')
        p=Parser(action)
        with self.assertRaises(Interrupted) as e:parse_with_slices(p,None,b,[])
        self.assertEqual(e.exception.reason,'cancel');self.assertEqual(p.calls,1)
    # 切片恢复不能越过更紧的文件期限。
    def test_n07_file_deadline_preserved(self):
        c,b=self.setup_values(Limits(parse_time_ms=1))
        # 模型推进2ms超过本例1ms文件预算，不依靠真实睡眠判时。
        def action(p):c.value+=.002;raise ValueError('Parsing failed')
        p=Parser(action)
        with self.assertRaises(Interrupted) as e:parse_with_slices(p,None,b,[])
        self.assertEqual(e.exception.reason,'file_deadline');self.assertEqual(p.calls,1)
    # 已有读取取消异常应以同一对象抛出，不能被通用解析错误盖掉。
    def test_n08_read_interrupt_preserved(self):
        c,b=self.setup_values();error=Interrupted('cancel');p=Parser(lambda p:(_ for _ in ()).throw(ValueError('Parsing failed')))
        with self.assertRaises(Interrupted) as e:parse_with_slices(p,None,b,[error])
        self.assertIs(e.exception,error)
    # 不断注入可恢复超时也必须受总片数／期限上界限制。
    def test_n09_total_slices_are_bounded(self):
        c,b=self.setup_values()
        # 每调都推进26ms并报约定切片错误，构造不能无限恢复的路径。
        def action(p):c.value+=.026;raise ValueError('Parsing failed')
        p=Parser(action)
        with self.assertRaises(Interrupted):parse_with_slices(p,None,b,[])
        self.assertLessEqual(p.calls,202)
    # 解析器返回None就保留None，不构造假空树当成功。
    def test_n10_no_tree_is_not_invented(self):
        c,b=self.setup_values();p=Parser(lambda p:None)
        self.assertIsNone(parse_with_slices(p,None,b,[]));self.assertEqual(p.calls,1)
    # 更严格的取消轮询间隔应缩小切片，不被默认25ms放宽。
    def test_n11_custom_poll_interval_not_weakened(self):
        c,b=self.setup_values(Limits(cancel_poll_ms=1));p=Parser(lambda p:object())
        parse_with_slices(p,None,b,[]);self.assertEqual(p.timeout_micros,1000)
    # MemoryError直接保留，不能吞成普通无树或可重试超时。
    def test_n12_unexpected_native_error_not_hidden(self):
        c,b=self.setup_values();p=Parser(lambda p:(_ for _ in ()).throw(MemoryError('model native failure')))
        with self.assertRaises(MemoryError):parse_with_slices(p,None,b,[])
        self.assertEqual(p.calls,1)
