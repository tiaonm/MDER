"""JUnit字节与实际节点的纯工程回读，不运行原生分析、平台或任何模型。"""
from pathlib import Path
import json
import sys
import unittest
import uuid
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'): sys.path.insert(0, str(ROOT / part))
from verification.d127.junit import junit
from verification.d126.platform import write_junit


class JUnitBytes(unittest.TestCase):
    def setUp(self):
        # 每例独占目录；失败原件和本次写出字节也保留，绝不覆盖旧D126 XML。
        self.directory = ROOT / 'runtime/d127/unit-inputs' / ('junit-' + uuid.uuid4().hex)
        self.directory.mkdir(parents=True)
        self.path = self.directory / 'junit.xml'

    def read(self):
        raw = self.path.read_bytes()
        self.assertTrue(raw.startswith(b"<?xml version='1.0' encoding='utf-8'?>"))
        self.assertEqual(raw.decode('utf-8').encode('utf-8'), raw)
        # 不是仅比较声明文字，必须让标准XML解析器读取真正的非ASCII字节与节点。
        return ET.parse(self.path).getroot()

    def test_chinese_success_name_and_formal_UTF8_declaration(self):
        junit(self.path, '原生验收／中文组', [{'name': '路径来源关系已核', 'ok': True}])
        suite = self.read()
        self.assertEqual(suite.get('name'), '原生验收／中文组')
        self.assertEqual(suite[0].get('name'), '路径来源关系已核')
        self.assertEqual(suite.attrib['tests'], '1'); self.assertEqual(len(suite[0]), 0)

    def test_symbols_and_non_BMP_survive_real_parser(self):
        name = '中文 <>&\"\' 与符号 ✅ 𠮷'
        junit(self.path, name, [{'name': name, 'ok': False, 'details': {'原因': name}}])
        suite = self.read()
        self.assertEqual(suite.get('name'), name); self.assertEqual(suite[0].get('name'), name)
        self.assertEqual(json.loads(suite[0].find('failure').text), {'原因': name})

    def test_failed_detail_json_is_lossless_chinese(self):
        detail = {'原因': '漏了关键使用形状，不能补成通过', '实际': ['**参数', '换行\n第二行'], 'count': 1}
        junit(self.path, '失败原件', [{'name': '明确失败', 'state': 'failed', 'ok': False, 'details': detail}])
        suite = self.read()
        self.assertEqual(suite.get('failures'), '1'); self.assertEqual(suite.get('skipped'), '0')
        self.assertEqual(json.loads(suite.find('testcase/failure').text), detail)

    def test_failures_and_three_unrun_states_have_exact_nodes(self):
        rows = [{'name': '通过', 'ok': True}, {'name': '失败', 'ok': False, 'state': 'failed', 'details': '中文'}]
        rows += [{'name': '未执行-' + state, 'ok': False, 'state': state} for state in
                 ('not_run', 'blocked_resource', 'blocked_budget')]
        junit(self.path, '混合节点', rows); suite = self.read()
        self.assertEqual(suite.attrib, {'name': '混合节点', 'tests': '5', 'failures': '1', 'skipped': '3'})
        self.assertEqual(len(suite.findall('testcase/failure')), 1)
        self.assertEqual([r.text for r in suite.findall('testcase/skipped')], ['not_run', 'blocked_resource', 'blocked_budget'])
        self.assertEqual([len(row) for row in suite], [0, 1, 1, 1, 1])

    def test_unrun_state_not_relabelled_success(self):
        # 保留原writer“状态优先决定skip”的语义，不凭不一致的ok标签掩盖尚未执行。
        junit(self.path, '未执行', [{'name': '资源阻断', 'ok': True, 'state': 'blocked_resource'}])
        suite = self.read()
        self.assertEqual(suite.get('skipped'), '1'); self.assertEqual(suite[0][0].tag, 'skipped')

    def test_empty_suite_has_zero_actual_cases(self):
        junit(self.path, '空组', []); suite = self.read()
        self.assertEqual(suite.attrib, {'name': '空组', 'tests': '0', 'failures': '0', 'skipped': '0'})
        self.assertEqual(suite.findall('testcase'), [])

    def test_existing_path_not_overwritten_even_by_another_result(self):
        junit(self.path, '首次原件', [{'name': '首次通过', 'ok': True}]); before = self.path.read_bytes()
        with self.assertRaises(FileExistsError):
            junit(self.path, '后一次失败', [{'name': '不可覆盖', 'ok': False, 'details': '新内容'}])
        self.assertEqual(self.path.read_bytes(), before); self.assertEqual(self.read().get('name'), '首次原件')

    def test_missing_detail_keeps_failure_node_not_success(self):
        junit(self.path, '缺详细说明', [{'name': '仍为失败', 'ok': False}]); suite = self.read()
        self.assertEqual(suite.get('failures'), '1'); self.assertEqual(suite[0][0].tag, 'failure')
        self.assertIsNone(json.loads(suite[0][0].text))

    def test_platform_writer_chinese_failure_and_error_actual_nodes(self):
        checks = [{'name': '平台来源<&>核对', 'ok': False, 'detail': '中文证据未闭合'}]
        errors = [{'phase': '真实来源', 'type': '传输异常', 'message': '材料 <旧> & 新'}]
        write_junit(self.path, checks, errors); suite = self.read()
        self.assertEqual(suite.get('tests'), '2'); self.assertEqual(suite.get('failures'), '1')
        self.assertEqual(suite.get('errors'), '1')
        self.assertEqual(suite[0].find('failure').text, '中文证据未闭合')
        self.assertEqual(suite[1].find('error').text, '材料 <旧> & 新')
        self.assertEqual(suite[1].find('error').get('type'), '传输异常')

    def test_platform_empty_suite_is_parseable(self):
        write_junit(self.path, [], []); suite = self.read()
        self.assertEqual(suite.get('tests'), '0'); self.assertEqual(len(suite), 0)

    def test_platform_writer_existing_path_keeps_original_bytes(self):
        write_junit(self.path, [{'name': '首次', 'ok': True}], []); before = self.path.read_bytes()
        with self.assertRaises(FileExistsError):
            write_junit(self.path, [], [{'phase': '再次', 'type': '错误', 'message': '不得覆盖'}])
        self.assertEqual(self.path.read_bytes(), before)

    def test_platform_duplicate_name_is_rejected_before_write(self):
        with self.assertRaises(ValueError):
            write_junit(self.path, [{'name': '重复', 'ok': True}, {'name': '重复', 'ok': False}], [])
        self.assertFalse(self.path.exists())


if __name__ == '__main__': unittest.main(verbosity=2)
