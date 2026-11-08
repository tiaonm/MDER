# codec热路径与旧实现的边界差分检查源码；本轮只阅读并注释，不运行随机向量或旧实现。
"""Sixteen exact legacy-boundary guards for the measured hot-path repair."""
import copy,json,random,unittest
from unittest import mock
import engine_protocol as ep
from engine_protocol import canonical as C, schema_registry as S
from .test_fast_codec import FastCodecTests
from .test_validation_runtime import ValidationRuntimeTests


# 比较返回值以及错误码／路径，不只验证正常输入能编码。
class CodecBoundaryTests(unittest.TestCase):
    # 显式取得旧版编码、预检和schema函数作为差分参照，不用新实现自证。
    @classmethod
    def setUpClass(cls):
        FastCodecTests.setUpClass();ValidationRuntimeTests.setUpClass()
        cls.old_encode=staticmethod(FastCodecTests.old_encode)
        cls.old_preflight=staticmethod(FastCodecTests.old_preflight)
        cls.old_schema=staticmethod(ValidationRuntimeTests.legacy)

    # 仅将协议错误归一为码和路径，其他异常直接暴露，不能当预期失败。
    def outcome(self,fn,*args,**kw):
        try:return ('value',fn(*args,**kw))
        except ep.ProtocolError as error:return ('error',error.code.value,error.path)

    # 同输入比较旧／新canonical字节或精确拒绝结果。
    def encode_same(self,value):
        self.assertEqual(self.outcome(self.old_encode,value),self.outcome(C.canonical_bytes,value))

    # schema先编译再对逐值核旧解释器结果，定位路径固定以核错误位置。
    def schema_same(self,node,values,defs=None):
        defs=defs or {};new=S._Compiler(defs).node(node)
        for value in values:
            with self.subTest(value=value):
                self.assertEqual(self.outcome(self.old_schema,node,value,defs,'$.current'),self.outcome(new,value,'$.current'))

    # ASCII快路径仍须保持嵌套标量和控制字符的精确转义字节。
    def test_k01_ascii_closed_domain_exact_bytes(self):
        for value in ('ascii',{'k':'ascii','x':['a','b',None,True,1]},{'\n':'\u0000'}):self.encode_same(value)

    # 长字符串值与长键名分别核长度拒绝及路径。
    def test_k02_overlong_ascii_still_rejected_at_exact_path(self):
        self.encode_same({'k':['x'*16385]});self.encode_same({'x'*16385:'ok'})

    # 非ASCII、多字节预算及孤立代理项不能被ASCII优化放宽。
    def test_k03_unicode_scalar_and_byte_caps_unchanged(self):
        for text in ('字😀','字'*5462,'x\ud800y','\udfff'):self.encode_same({'k':[text]})

    # 深度上界前后各取一档，避免叶子快路径漏算容器深度。
    def test_k04_ascii_leaf_depth_boundary_unchanged(self):
        for n in (31,32,33):
            value='ascii'
            for _ in range(n):value=[value]
            self.encode_same(value)

    # str子类、浮点和超安全整数仍沿原拒绝域，不冒充安全叶子。
    def test_k05_subclass_float_and_unsafe_integer_not_fast_leaves(self):
        class Text(str):pass
        for value in ({'k':Text('a')},{'k':1.5},{'k':9007199254740992}):self.encode_same(value)

    # 核后快照须拥有容器副本，调用者后续修改不能改变已绑定字节。
    def test_k06_snapshot_copies_containers_not_immutable_leaf_aliases(self):
        value={'a':[{'b':'first'}]};owned,raw=C._checked_snapshot_bytes(value,max_bytes=1024)
        value['a'][0]['b']='later';self.assertEqual(owned,{'a':[{'b':'first'}]})
        self.assertEqual(raw,self.old_encode(owned))

    # 将慢预检替换为失败，确认合法带括号／转义的引号内容确实走词元快路径。
    def test_k07_whole_quoted_token_path_is_actually_used(self):
        raw=self.old_encode({'a':'['*4000+'}'*4000+'\\"'*1000})
        with mock.patch.object(C,'_preflight_slow',side_effect=AssertionError('valid quoted token must be handled')):
            self.assertEqual(ep.loads_canonical(raw),json.loads(raw))

    # 未闭合引号回退旧预检语义，不能误把字符串内括号报为深度超限。
    def test_k08_unclosed_quote_falls_back_not_false_depth_error(self):
        raw=b'"'+b'['*1000+b'\\'
        with mock.patch.object(C,'_preflight_slow',wraps=C._preflight_slow) as slow:
            self.assertEqual(self.outcome(C._preflight,raw),self.outcome(self.old_preflight,raw));self.assertEqual(slow.call_count,1)

    # 固定随机种子重现转义密集向量，逐项比较旧／新预检的值或错误。
    def test_k09_escape_lexer_dense_differential(self):
        rnd=random.Random(8801);alphabet=b'"\\[]{}\r\n\x00 abc09'
        values=[bytes(rnd.choice(alphabet) for _ in range(rnd.randrange(1,1200))) for _ in range(256)]
        values += [b'['*33+b'"'+b'}'*100+b'"'+b']'*33,b'"'+b'\\"'*1000+b'"']
        for i,raw in enumerate(values):
            with self.subTest(vector=i):self.assertEqual(self.outcome(self.old_preflight,raw),self.outcome(C._preflight,raw))

    # 同时约束类型、长度和正则，核失败顺序不被编译优化改变。
    def test_k10_string_type_length_pattern_order_differential(self):
        self.schema_same({'type':'string','minLength':2,'maxLength':4,'pattern':'^[a-z]+$'},['ab','abcd','a','abcde','12',1,True,None])

    # const／enum保留严格类型，字符串形式不能替代bool或整数。
    def test_k11_string_const_enum_strict_type_differential(self):
        self.schema_same({'type':'string','const':True},['True',True,1])
        self.schema_same({'type':'string','enum':['a',1,True,None]},['a','1','True',1,True,None])

    # 空enum及非字符串const不能被优化成无约束字符串。
    def test_k12_empty_enum_and_nonstring_constant_not_admitted(self):
        self.schema_same({'type':'string','enum':[]},['',None])
        self.schema_same({'type':'string','const':None},['',None])

    # 引用内部放宽长度不应移除外层默认上限。
    def test_k13_ref_wrapper_default_cap_not_removed(self):
        definitions={'x':{'type':'string','maxLength':20000}}
        self.schema_same({'$ref':'#/$defs/x'},['ok','x'*18000],definitions)

    # 引用旁的maxLength仍须执行，不能只编译被引用定义。
    def test_k14_scalar_sibling_constraint_not_dropped(self):
        definitions={'x':{'type':'string','minLength':1}}
        self.schema_same({'$ref':'#/$defs/x','maxLength':2},['a','ab','abc',''],definitions)

    # 固定种子的合法嵌套域加非有限值、非字符串键、tuple负例，保持旧编码边界。
    def test_k15_nested_domain_random_valid_and_invalid(self):
        rnd=random.Random(8802)
        for _ in range(128):
            value={'k':['ascii'+str(rnd.randrange(1000)),{'b':rnd.choice([None,True,False,0,1,'字'])}]}
            self.encode_same(value)
        for value in ({'a':[],'b':float('inf')},{'a':{1:'bad'}},{'a':('tuple',)}):self.encode_same(value)

    # 快照入口对非法域与过深结构须返回和旧编码器一致的拒绝。
    def test_k16_snapshot_negative_domain_and_depth_differential(self):
        values=[{'a':1.1},{'a':'x'*16385},{'a':'\ud800'}]
        nested='x'
        for _ in range(33):nested={'a':nested}
        values.append(nested)
        for value in values:
            old=self.outcome(self.old_encode,value)
            new=self.outcome(C._checked_snapshot_bytes,value,max_bytes=16777216)
            self.assertEqual(old,new)
