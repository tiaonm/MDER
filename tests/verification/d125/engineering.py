"""有界M工程组：仅运行纯读者/持久层/路由控制，不启停任何产品服务。"""
from pathlib import Path
import json
import sys
import time
import unittest
import uuid
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[3]
for name in ('src', 'tests'):
    sys.path.insert(0, str(ROOT / name))


class ObservedResult(unittest.TextTestResult):
    """JUnit逐方法来自unittest真实回调，不能只填tests数字而没有实际用例节点。"""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.rows, self.current = [], {}

    def startTest(self, test):
        super().startTest(test)
        self.current[test.id()] = {'name': test.id(), 'status': 'success', 'message': ''}

    def addFailure(self, test, error):
        super().addFailure(test, error)
        self.current[test.id()].update(status='failure', message=self._exc_info_to_string(error, test))

    def addError(self, test, error):
        super().addError(test, error)
        self.current[test.id()].update(status='error', message=self._exc_info_to_string(error, test))

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.current[test.id()].update(status='skipped', message=reason)

    def addSubTest(self, test, subtest, error):
        super().addSubTest(test, subtest, error)
        if error is not None:
            self.current[test.id()].update(status='failure', message=self._exc_info_to_string(error, test))

    def stopTest(self, test):
        self.rows.append(self.current.pop(test.id()))
        super().stopTest(test)


def main():
    out = ROOT / 'runtime/d125/checks' / ('engineering-' + time.strftime('%Y%m%d-%H%M%S-') + uuid.uuid4().hex[:6])
    out.mkdir(parents=True, exist_ok=False)
    # verification是命名空间目录；不要求为了发现测试另加__init__.py或改既有布局。
    suite = unittest.defaultTestLoader.discover(str(ROOT / 'tests/verification/d125'), pattern='test_*.py')
    # 变更触及既有引擎面板与下载路由；保留原工程方法并一并复验，不重复任何原生任务。
    for name in ('verification.d118.test_engine_evaluation', 'verification.d118.test_engine_integration',
                 'verification.d119.test_engine_kernel_records'):
        suite.addTests(unittest.defaultTestLoader.loadTestsFromName(name))
    with (out / 'unittest.log').open('w', encoding='utf8') as log:
        result = unittest.TextTestRunner(stream=log, verbosity=2, resultclass=ObservedResult).run(suite)
    passed = result.wasSuccessful() and result.testsRun > 0 and len(result.rows) == result.testsRun
    value = {'passed': passed, 'tests': result.testsRun, 'testcase_nodes': len(result.rows), 'failures': len(result.failures),
             'errors': len(result.errors), 'skipped': len(result.skipped), 'target_execution': False,
             'model_calls': 0, 'Docker_calls': 0, 'note': '工程控制，不是独立安全效果或原生验收。'}
    (out / 'result.json').write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf8')
    # 保存失败完整回放及退出码，正常缺陷修订另开批，不覆盖失败原件。
    (out / 'exit-code.txt').write_text('0\n' if passed else '1\n', encoding='ascii')
    xml = ET.Element('testsuite', name='D125 M engineering', tests=str(result.testsRun),
                     failures=str(len(result.failures)), errors=str(len(result.errors)), skipped=str(len(result.skipped)))
    for row in result.rows:
        node = ET.SubElement(xml, 'testcase', name=row['name'])
        if row['status'] != 'success': ET.SubElement(node, row['status']).text = row['message']
    (out / 'junit.xml').write_bytes(ET.tostring(xml, encoding='utf-8', xml_declaration=True))
    print(json.dumps({'directory': str(out), **value}, ensure_ascii=False))
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
