# 坐标、唯一性和引号预检快路径的边界检查源码；本轮不运行测试，夹具不替代真实原件验收。
"""24 guards: no wire/schema/coordinate/domain check may be replaced by a claim."""
import copy,json,random,unittest
from dataclasses import replace
from unittest import mock
import engine_protocol as ep
from engine_protocol import canonical as C,schema_registry as S
from security_engine.ir.syntax import Builder
from security_engine.limits import Budget
from verification.security_engine_v2 import support as H
from verification.engine_protocol_v2 import support as B
from .test_fast_codec import FastCodecTests


class SpanHotpathTests(unittest.TestCase):
    # 每次取具名源夹具，坐标期望来自既定输入。
    def source(self):return H.source('S01')[0]

    # 内部区间与公开字节／行列坐标须完全一致。
    def test_a01_private_interval_matches_wire_positions(self):
        source=self.source();lo,hi,a,b=source._interval(0,1);span=source.span(0,1)
        self.assertEqual((lo,hi,a,b),(span['start_byte'],span['end_byte'],
            (span['start_line'],span['start_column_byte']),(span['end_line'],span['end_column_byte'])))

    # 禁止内部Builder构造随后丢弃的公开span，确认优化确实生效而非只改名称。
    def test_a02_builder_validates_offsets_without_discarded_wire(self):
        source=self.source()
        with mock.patch.object(type(source),'span',side_effect=AssertionError('private IR must not build discarded wire')):
            b=Builder(source,Budget(clock=lambda:0),'fixture','0','fixture')
            self.assertTrue(b.item('Symbol','x',b.root,0,1))

    # 零长、倒序、越界及bool偏移都不得借私有入口通过。
    def test_a03_bad_private_interval_rejected(self):
        source=self.source();b=Builder(source,Budget(clock=lambda:0),'fixture','0','fixture')
        for start,end in ((0,0),(1,0),(-1,1),(True,1),(0,len(source.data)+1)):
            with self.subTest(start=start,end=end),self.assertRaises(ep.ProtocolError):b.item('Symbol','x',b.root,start,end)

    # 公开span实际生成时仍核完整schema，私有优化不放宽身份类型。
    def test_a04_real_wire_still_full_schema_checked(self):
        source=self.source();prepared=replace(source.prepared,binding={**source.prepared.binding,'workspace_id':True})
        with self.assertRaises(ep.ProtocolError) as error:replace(source,prepared=prepared).span(0,1)
        self.assertEqual(error.exception.code,ep.ErrorCode.SCHEMA_INVALID)

    # 公开span既经正式校验器，又与固定literal字节一致。
    def test_a05_wire_bytes_match_full_public_validator(self):
        source=self.source();span=source.span(0,1)
        self.assertEqual(ep.validate_prepared_span(span,source.prepared).as_dict(),span)
        self.assertEqual(ep.canonical_bytes(span),H.literal(span))

    # 返回对象被改不应污染后一次坐标结果。
    def test_a06_returned_span_cannot_rewrite_later_call(self):
        source=self.source();first=source.span(0,1);first['path']='different'
        self.assertEqual(source.span(0,1)['path'],source.path)

    # BOM／CRLF／Unicode坐标沿原期望，非法视图区间仍拒绝。
    def test_a07_BOM_CRLF_Unicode_exact(self):
        source=H.source('S02')[0];span=source.span(0,3)
        self.assertEqual([span['start_byte'],span['end_byte']],H.expectation('S02')['name_raw'])
        source=H.source('S15')[0]
        with self.assertRaises(ep.ProtocolError):source._interval(*H.case('S15')['options']['view_range'])

    # 空源可用anchor，但不能伪造非空interval。
    def test_a08_empty_and_EOF_anchor_not_interval(self):
        source=H.source('S03')[0]
        with self.assertRaises(ep.ProtocolError):source._interval(0,0)
        self.assertEqual(source.anchor(0)['offset'],0)


class SingletonTests(unittest.TestCase):
    # 先取得完整受限JSON快照证明，再启内部closed_domain优化，不接受外部自行声明。
    def run_closed(self,node,value):
        owned,_=C._checked_snapshot_bytes(value,max_bytes=16777216)
        return S._Compiler({},closed_domain=True).node(node)(owned,'$')

    # 单元素唯一性无需重编码，但必须先拥有合法输入域证明。
    def test_q01_singleton_full_owned_domain_then_no_encoding(self):
        node={'type':'array','uniqueItems':True,'items':{'type':'string'}}
        with mock.patch.object(S,'canonical_bytes',side_effect=AssertionError('singleton equality is vacuous')):
            self.run_closed(node,['ascii'])

    # 默认编译器无快照前提时仍核非法浮点域。
    def test_q02_default_kernel_still_checks_domain(self):
        fn=S._Compiler({}).node({'type':'array','uniqueItems':True})
        with self.assertRaises(ep.ProtocolError):fn([1.5],'$')

    # 公开校验不因集合只有一个值而跳过域检查。
    def test_q03_public_encode_singleton_float_rejected(self):
        value=B.golden()['records']['index'][0];value['node_ids']=[1.5]
        with self.assertRaises(ep.ProtocolError):ep.validate('se.index_record/1',value)

    # 公开decode仍核元素类型，不让bool当节点ID。
    def test_q04_public_decode_singleton_bad_type_rejected(self):
        value=B.golden()['records']['index'][0];value['node_ids']=[True]
        with self.assertRaises(ep.ProtocolError):ep.decode('se.index_record/1',H.literal(value))

    # 两元素时仍核深值相等，不能套用单元素捷径。
    def test_q05_two_equal_objects_still_rejected(self):
        with self.assertRaises(ep.ProtocolError):self.run_closed({'uniqueItems':True},[{'a':1},{'a':1}])

    # True与1分别编码比较，保持JSON类型区别。
    def test_q06_bool_int_still_distinct_and_multivalue_encoded(self):
        with mock.patch.object(S,'canonical_bytes',wraps=S.canonical_bytes) as encoded:
            self.run_closed({'uniqueItems':True},[True,1]);self.assertEqual(encoded.call_count,2)

    # 单元素中的超长、非有限数和代理项仍在快照阶段拒绝。
    def test_q07_owned_domain_byte_and_depth_proof_still_required(self):
        for value in (['x'*16385],[float('inf')],[{'a':'\ud800'}]):
            with self.subTest(value=repr(value)),self.assertRaises(ep.ProtocolError):self.run_closed({'uniqueItems':True},value)

    # 优化模式须严格bool且不进入公开wire字段，不能由数据请求放宽检查。
    def test_q08_mode_is_static_private_not_wire_option(self):
        with self.assertRaises(ep.ProtocolError):S._Compiler({},closed_domain='yes')
        value=B.case()['job'];value['closed_domain']=True
        with self.assertRaises(ep.ProtocolError):ep.validate('se.engine_job_index/1',value)


class StringPreflightTests(unittest.TestCase):
    # 载入独立固定旧预检函数作差分参照。
    @classmethod
    def setUpClass(cls):FastCodecTests.setUpClass();cls.old=staticmethod(FastCodecTests.old_preflight)
    # 把旧／新预检归一为继续或精确错误码／路径，其他异常不吞。
    def outcome(self,fn,raw):
        try:fn(raw);return 'continue'
        except ep.ProtocolError as e:return (e.code.value,e.path)
    # 逐字节输入比较两预检结果，不能只看都曾返回成功。
    def same(self,raw):self.assertEqual(self.outcome(self.old,raw),self.outcome(C._preflight,raw))

    # 合法完整引号内括号不计结构深度，且确实走整词元快路径。
    def test_t01_structures_inside_complete_strings_ignored(self):
        raw=H.literal({'a':'['*4000+'}'*4000})
        with mock.patch.object(C,'_preflight_slow',side_effect=AssertionError('must use full-token proof')):self.same(raw)

    # 不完整引号须一次回退慢路径，并保持旧失败语义。
    def test_t02_unclosed_quote_exact_fallback(self):
        raw=b'"'+b'['*1000+b'\\'
        with mock.patch.object(C,'_preflight_slow',wraps=C._preflight_slow) as slow:self.same(raw);self.assertEqual(slow.call_count,1)

    # 反斜线奇偶影响引号闭合，逐长度核旧／新等价。
    def test_t03_odd_even_escaped_quote_runs(self):
        for n in range(1,50):self.same(b'{"k":"'+b'\\'*n+b'"[[["}')

    # 31／32／33层覆盖深度边界，字符串内括号不得额外计层。
    def test_t04_exact_depth_boundary(self):
        for n in (31,32,33):self.same(b'['*n+b'"[{}]"'+b']'*n)

    # 孤立闭括号及未闭引号保持原错误类别。
    def test_t05_unbalanced_close_preserves_code(self):
        for raw in (b']',b'{}]',b'"}"}',b'"unterminated ]'):
            with self.subTest(raw=raw):self.same(raw)

    # 预检一致不等于JSON合法，后续解析器仍须拒绝非法控制字符。
    def test_t06_invalid_control_still_rejected_by_parser(self):
        for raw in (b'{"a":"\x00"}',b'{"a":"line\nbreak"}'):
            self.same(raw)
            with self.assertRaises(ep.ProtocolError):ep.loads_canonical(raw)

    # 固定种子256个密集词法向量保证差分可重现，不是随机性能成绩。
    def test_t07_dense_random_lexer_equivalence(self):
        rnd=random.Random(8803);alphabet=b'"\\{}[] ab09\x00\n'
        for n in range(256):
            raw=bytes(rnd.choice(alphabet) for _ in range(rnd.randrange(1,1500)))
            with self.subTest(vector=n):self.same(raw)

    # 大块未闭词元仍须保持旧行为，不能由快路径误认完成。
    def test_t08_large_single_incomplete_token_is_bounded(self):
        # Disjoint regex branches, one unmatched-token fallback, no nested
        # ambiguous repetition or per-field Python replacement callback.
        self.same(b'"'+b'a'*65536+b'\\')
