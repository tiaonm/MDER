# 投影版本的片段／锚点边界用例；空范围无效不意味着EOF单点诊断也无效，本轮未执行。
"""Eight benign E1 span/anchor regressions in the projected release tree."""
import unittest
import engine_protocol as ep
from verification.security_engine_v2 import support as h


# 原始固定资料只读，位置错误必须具体为POSITION_INVALID，不以任意异常冒充命中。
class SpanBoundaryTests(unittest.TestCase):
    # 统一断言受控位置错误码，避免因夹具或import失败而假通过。
    def position_error(self, source, start, end):
        with self.assertRaises(ep.ProtocolError) as caught: source.span(start,end)
        self.assertEqual(caught.exception.code,ep.ErrorCode.POSITION_INVALID)

    # 空文件不能构造零宽SourceSpan。
    def test_s01_empty_file_interval(self):
        source,_=h.source('S03')
        self.assertEqual(source.raw,b'')
        self.position_error(source,0,0)

    # 非空文件里相同起止同样不是有效证据范围。
    def test_s02_zero_width_in_nonempty_source(self):
        source,_=h.source('S01');self.position_error(source,1,1)

    # 倒序起止不得自动交换后接受。
    def test_s03_reversed_interval(self):
        source,_=h.source('S01');self.position_error(source,3,1)

    # 合法最小非空范围仍须可用，不能因防御性修正过度拒绝。
    def test_s04_nonempty_one_byte_remains_valid(self):
        source,_=h.source('S01');span=source.span(0,1)
        self.assertEqual((span['start_byte'],span['end_byte']),(0,1))

    # 空文件EOF允许诊断锚，offset0对应行1字节列0。
    def test_s05_empty_file_EOF_anchor_remains_valid(self):
        source,_=h.source('S03');anchor=source.anchor(0)
        self.assertEqual((anchor['offset'],anchor['line'],anchor['column_byte']),(0,1,0))

    # BOM／CRLF／中文合用时应映射到固定原字节范围，不用归一视图偏移替代。
    def test_s06_BOM_CRLF_Unicode_mapping_unchanged(self):
        source,_=h.source('S02');span=source.span(0,3)
        self.assertEqual([span['start_byte'],span['end_byte']],h.expectation('S02')['name_raw'])
        self.assertTrue(source.raw.startswith(b'\xef\xbb\xbf'))

    # 不能在UTF-8码点中间切片制造不可解码引用。
    def test_s07_split_UTF8_scalar_remains_rejected(self):
        source,_=h.source('S15');self.position_error(source,*h.case('S15')['options']['view_range'])

    # bool／None／负值／越界／EOF零宽都须拒绝，不宽松转换参数。
    def test_s08_types_and_bounds_remain_rejected(self):
        source,_=h.source('S01')
        for start,end in [(True,2),(0,False),(None,1),(-1,1),(0,len(source.data)+1),(len(source.data),len(source.data))]:
            with self.subTest(start=start,end=end):self.position_error(source,start,end)
