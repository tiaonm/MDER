# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# 补充测试runtime的离线夹具检查源码；本轮不执行任何单元检查、worker或容器。
"""D20 runtime and worker contracts using offline engineering fixtures only.

Reads the approved source snapshot as data. No project test, container, service,
external command, network request, or target execution is performed here.
"""
import base64
import ast
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import uuid
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import imported_test_runtime as rt
from product_console import local_projects as lp
from product_console import supplemental_suite as suite
from verification.d18_imported_checks import ImportedChecks


# 按真实字节编码夹具，不借文本往返更改内容。
def b64(raw):
    return base64.b64encode(raw).decode('ascii')


# 构造具名计划／确认的绑定形状，不表示真实采用记录已提交。
def supplemental_binding():
    return {'plan_id': 'sp-' + 'a' * 32, 'plan_sha256': 'b' * 64,
            'confirmation_id': 'sc-' + 'c' * 32, 'confirmation_sha256': 'd' * 64,
            'suite_sha256': suite.SUITE_SHA256, 'case_ids': list(suite.CASE_IDS)}


# 使用实际冻结suite字节和摘要，防止测试自己构造另一份同名脚本。
def suite_entry():
    return {'path': suite.SUITE_PATH, 'bytes': len(suite.SUITE_BYTES), 'sha256': suite.SUITE_SHA256,
            'content_base64': b64(suite.SUITE_BYTES)}


# 原有与补充记录分classname构造，支持缺名、重名和总数负例；它不是目标真实执行结果。
def junit(names=None, count=24):
    names = list(suite.CASE_IDS) if names is None else names
    root = ET.Element('testsuites')
    group = ET.SubElement(root, 'testsuite', tests=str(count + len(names)), failures='0', errors='0', skipped='0')
    for index in range(count):
        ET.SubElement(group, 'testcase', classname='tests.test_original', name=f'test_original_{index}')
    for name in names:
        ET.SubElement(group, 'testcase', classname='tests.test_platform_supplement', name=name)
    return ET.tostring(root, encoding='utf-8')


# 适配回包的工程夹具与真实业务运行明确分开，不能增加真实样例数。
class RuntimeChecks(unittest.TestCase):
    # 只复用D18提供的固定源码夹具准备，不把旧检查成绩移给D20。
    @classmethod
    def setUpClass(cls):
        ImportedChecks.setUpClass()

    # 每项深拷贝绑定和文件并登记夹具清理，负例改动互不污染。
    def setUp(self):
        self.fixture = ImportedChecks('runTest')
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.binding = deepcopy(self.fixture.binding)
        self.binding['supplemental'] = supplemental_binding()
        self.files = deepcopy(self.fixture.files)
        self.worker = self.fixture.worker_definitions

    # 替换stdin、选择和时钟调用只核read_input，不能将此路径称为真实秘密／进程通道验证。
    def worker_read(self, extra=None, original=None):
        payload = {'schema': 'd18-import-input/v1', 'source_sha256': rt.SOURCE_SHA,
                   'files': deepcopy(original if original is not None else self.files),
                   'test_path': 'tests', 'timeout_seconds': 180}
        if extra is not None:
            payload['supplemental_suite'] = deepcopy(extra)
        raw = rt.encoded(payload)
        worker = object.__new__(self.worker.Worker)
        worker.started, worker.deadline, worker.stop_reason = 0, 300, None
        worker.budget = lambda: None
        with patch.object(self.worker.time, 'monotonic', return_value=0), \
             patch.object(self.worker.select, 'select', return_value=([0], [], [])), \
             patch.object(self.worker.os, 'read', side_effect=[raw, b'']):
            return worker.read_input()

    # 模拟回包明确添加生成测试前后摘要，源原件仍来自独立files列表。
    def fixture_run(self, xml):
        self.fixture.binding = deepcopy(self.binding)
        receipt = self.fixture.worker_receipt(xml)
        receipt['source_before'][suite.SUITE_PATH] = suite.SUITE_SHA256
        receipt['source_after'][suite.SUITE_PATH] = suite.SUITE_SHA256
        return self.fixture.runtime_result(receipt)

    # 无补充绑定时保持原22文件，不暗中执行平台新增场景。
    def test_old_22_file_mode_remains_valid_and_does_not_add_suite(self):
        self.assertEqual(22, len(rt.validate_input(self.fixture.binding, self.files)))
        contents = self.worker_read()
        self.assertEqual(22, len(contents))
        self.assertNotIn(suite.SUITE_PATH, contents)

    # 静态AST核suite具名测试及双端常量一致，不运行suite。
    def test_fixed_suite_declares_only_the_three_named_checks(self):
        tree = ast.parse(suite.SUITE_BYTES)
        names = tuple(node.name for node in tree.body if isinstance(node, ast.FunctionDef) and node.name.startswith('test_'))
        self.assertEqual(suite.CASE_IDS, names)
        self.assertEqual(suite.SUITE_SHA256, self.worker.SUPPLEMENT_SHA256)
        self.assertEqual(suite.SUITE_PATH, self.worker.SUPPLEMENT_PATH)
        self.assertEqual(len(suite.SUITE_BYTES), self.worker.SUPPLEMENT_BYTES)

    # 管理端与worker端均须保留22原件并只加同一固定suite。
    def test_fixed_suite_is_bound_on_both_sides_to_approved_22_files(self):
        expected = rt.validate_input(self.binding, self.files)
        self.assertEqual(23, len(expected))
        self.assertEqual(suite.SUITE_SHA256, expected[suite.SUITE_PATH])
        contents = self.worker_read(suite_entry())
        self.assertEqual(23, len(contents))
        self.assertEqual(suite.SUITE_BYTES, contents[suite.SUITE_PATH])
        self.assertEqual(suite.SUITE_SHA256, sha256(contents[suite.SUITE_PATH]).hexdigest())

    # 缺确认、错摘要、顺序变化和未知字段必须拒绝，不默认采用补充计划。
    def test_missing_confirmation_or_wrong_suite_binding_is_refused(self):
        variants = [None, {}, dict(supplemental_binding(), confirmation_id=''),
                    dict(supplemental_binding(), confirmation_sha256='0' * 63),
                    dict(supplemental_binding(), suite_sha256='0' * 64),
                    dict(supplemental_binding(), case_ids=list(reversed(suite.CASE_IDS))),
                    dict(supplemental_binding(), unexpected='x')]
        for variant in variants:
            binding = deepcopy(self.binding)
            binding['supplemental'] = variant
            with self.subTest(variant=variant), self.assertRaises(ValueError):
                rt.validate_input(binding, self.files)

    # 路径、真实字节、严格整数及字段集合分别核，不只检查suite名字。
    def test_wrong_suite_bytes_path_or_extra_fields_are_refused(self):
        entry = suite_entry()
        variants = [dict(entry, sha256='0' * 64), dict(entry, path='tests/other.py'),
                    dict(entry, bytes=True), dict(entry, content_base64=b64(b'x' * len(suite.SUITE_BYTES))),
                    dict(entry, unexpected='x')]
        for variant in variants:
            with self.subTest(variant_keys=list(variant)), self.assertRaises(self.worker.WorkerError):
                self.worker_read(variant)

    # 生成文件不能塞进原22文件清单，以免篡改被测物身份。
    def test_original_extra_file_is_rejected_before_worker_execution(self):
        extra = deepcopy(self.files)
        extra.append(suite_entry())
        with self.assertRaises(ValueError):
            rt.validate_input(self.binding, extra)
        with self.assertRaises(self.worker.WorkerError):
            self.worker_read(suite_entry(), extra)

    # 统计必须同时核三个唯一名字和27总分母，不能从testsuite声明补缺。
    def test_supplemental_junit_requires_exact_three_unique_cases_and_27(self):
        self.assertEqual({'passed': 3, 'failed': 0, 'errors': 0, 'skipped': 0, 'total': 3},
                         rt.supplemental_junit(junit()))
        variants = [junit(list(suite.CASE_IDS)[:2]),
                    junit([suite.CASE_IDS[0], suite.CASE_IDS[0], suite.CASE_IDS[2]]),
                    junit([suite.CASE_IDS[0], suite.CASE_IDS[1], 'test_unknown']),
                    junit(count=23), b'<broken']
        for raw in variants:
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                rt.supplemental_junit(raw)

    # failure／skip保留各自数量，一个case同时有两类结果须拒绝。
    def test_supplemental_failures_are_counted_and_ambiguous_outcomes_rejected(self):
        root = ET.fromstring(junit())
        cases = [c for c in root.iter('testcase') if c.get('classname') == 'tests.test_platform_supplement']
        ET.SubElement(cases[0], 'failure')
        ET.SubElement(cases[1], 'skipped')
        self.assertEqual({'passed': 1, 'failed': 1, 'errors': 0, 'skipped': 1, 'total': 3},
                         rt.supplemental_junit(ET.tostring(root)))
        ET.SubElement(cases[0], 'error')
        with self.assertRaises(ValueError):
            rt.supplemental_junit(ET.tostring(root))

    # 核原files未改、补充单独传输及27／3统计分列；这里仍仅是夹具收尾。
    def test_fixture_runtime_preserves_22_source_inputs_and_adds_only_fixed_suite(self):
        result, folder = self.fixture_run(junit())
        self.assertEqual('completed', result['status'])
        self.assertEqual({'passed': 27, 'failed': 0, 'errors': 0, 'skipped': 0, 'total': 27}, result['summary'])
        self.assertEqual({'passed': 3, 'failed': 0, 'errors': 0, 'skipped': 0, 'total': 3}, result['supplemental_summary'])
        payload = lp.read_json(folder / 'original/inputs/worker-input.json')
        self.assertEqual(self.files, payload['files'])
        self.assertEqual(suite_entry(), payload['supplemental_suite'])
        self.assertEqual('cleaned', result['cleanup']['cleanup_state'])

    # 缺失或重复case不能被成功退出码补为completed。
    def test_missing_or_duplicate_cases_cannot_report_completed(self):
        for raw in (junit(list(suite.CASE_IDS)[:2]),
                    junit([suite.CASE_IDS[0], suite.CASE_IDS[0], suite.CASE_IDS[2]])):
            with self.subTest(size=len(raw)):
                result, _ = self.fixture_run(raw)
                self.assertNotEqual('completed', result['status'])


# 若显式运行才生成新检查记录，核产品文件前后摘要；本轮注释修改不调用此入口。
def main():
    started = datetime.now(timezone.utc)
    files = ['product_console/supplemental_suite.py', 'product_console/imported_test_runtime.py',
             'tools/d18_imported_tests/worker.py']
    before = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in files}
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(RuntimeChecks))
    after = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in files}
    finished = datetime.now(timezone.utc)
    folder = ROOT / 'runtime/d20/runtime-checks' / (started.strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    raw_log = stream.getvalue().encode('utf-8')
    (folder / 'unittest.log').write_bytes(raw_log)
    receipt = {'schema': 'd20-offline-runtime-checks/v1', 'passed': result.wasSuccessful() and before == after,
        'started_at': started.isoformat(), 'finished_at': finished.isoformat(),
        'machine_seconds': (finished - started).total_seconds(), 'tests_run': result.testsRun,
        'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped),
        'source_sha256': sha256(Path(__file__).read_bytes()).hexdigest(), 'product_sha256_before': before,
        'product_sha256_after': after, 'log_sha256': sha256(raw_log).hexdigest(),
        'target_executions': 0, 'dependency_installs': 0, 'external_requests': 0,
        'scope': 'Offline disposable engineering fixtures; reads original project bytes only; no target execution.'}
    with (folder / 'result.json').open('x', encoding='utf-8') as output:
        json.dump(receipt, output, ensure_ascii=False, indent=2, sort_keys=True)
        output.write('\n')
    sys.stdout.write(stream.getvalue())
    print(json.dumps({'passed': receipt['passed'], 'tests_run': receipt['tests_run'], 'result': str(folder / 'result.json')}, ensure_ascii=False))
    return 0 if receipt['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
