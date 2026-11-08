"""D盘接续工程组：原318方法与新边界单列，不调用原生或服务。"""
from pathlib import Path
import json
import sys
import time
import unittest
import uuid
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))
from verification.d125.engineering import ObservedResult


def main():
    out = ROOT / 'runtime/d132/checks' / ('engineering-' + time.strftime('%Y%m%d-%H%M%S-') + uuid.uuid4().hex[:6])
    out.mkdir(parents=True, exist_ok=False)
    suite = unittest.TestSuite()
    for name in ('d126', 'd127', 'd128', 'd129'):
        suite.addTests(unittest.TestLoader().discover(str(ROOT / 'tests/verification' / name), pattern='test_*.py'))
    # 新目录有同名test_acceptance；按完整命名空间加载，不能撞到旧轮次的顶层模块缓存。
    for path in sorted((ROOT / 'tests/verification/d132').glob('test_*.py')):
        suite.addTests(unittest.defaultTestLoader.loadTestsFromName('verification.d132.' + path.stem))
    for name in ('verification.d125.test_engine_evaluation_run', 'verification.d125.test_engine_evaluation_records'):
        suite.addTests(unittest.defaultTestLoader.loadTestsFromName(name))
    with (out / 'unittest.log').open('x', encoding='utf8') as stream:
        result = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=ObservedResult).run(suite)
    okay = result.wasSuccessful() and result.testsRun > 0 and len(result.rows) == result.testsRun
    value = {'schema': 'd132-engineering/1', 'passed': okay, 'tests': result.testsRun,
        'testcase_nodes': len(result.rows), 'failures': len(result.failures), 'errors': len(result.errors),
        'skipped': len(result.skipped), 'Docker_calls': 0, 'target_execution': False, 'model_calls': 0}
    (out / 'result.json').write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf8')
    (out / 'exit-code.txt').write_text('0\n' if okay else '1\n', encoding='ascii')
    xml = ET.Element('testsuite', name='D132 engineering', tests=str(result.testsRun),
        failures=str(len(result.failures)), errors=str(len(result.errors)), skipped=str(len(result.skipped)))
    for row in result.rows:
        item = ET.SubElement(xml, 'testcase', name=row['name'])
        if row['status'] != 'success':
            ET.SubElement(item, row['status']).text = row['message']
    (out / 'junit.xml').write_bytes(ET.tostring(xml, encoding='utf-8', xml_declaration=True))
    print(json.dumps({'directory': str(out), **value}, ensure_ascii=False))
    return 0 if okay else 1


if __name__ == '__main__':
    raise SystemExit(main())
