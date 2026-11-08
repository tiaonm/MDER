"""I3修订工程组：原M工程回归与新证据/XML/接续负例；不执行原生或服务。"""
from pathlib import Path
import json
import sys
import time
import unittest
import uuid
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'): sys.path.insert(0, str(ROOT / part))
from verification.d125.engineering import ObservedResult


def main():
    out = ROOT / 'runtime/d127/checks' / ('engineering-' + time.strftime('%Y%m%d-%H%M%S-') + uuid.uuid4().hex[:6])
    out.mkdir(parents=True, exist_ok=False)
    suite = unittest.TestSuite()
    for directory in ('d126', 'd127'):
        # 轮次目录是既有命名空间，不新增__init__或假装传统package；各自独立发现避免跨根缓存。
        suite.addTests(unittest.TestLoader().discover(str(ROOT / 'tests/verification' / directory),
            pattern='test_*.py'))
    # 保持原D126工程组的历史读者/记录方法覆盖，不在discover中触发实际平台或模型。
    for name in ('verification.d125.test_engine_evaluation_run', 'verification.d125.test_engine_evaluation_records'):
        suite.addTests(unittest.defaultTestLoader.loadTestsFromName(name))
    with (out / 'unittest.log').open('x', encoding='utf8') as stream:
        result = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=ObservedResult).run(suite)
    okay = result.wasSuccessful() and result.testsRun > 0 and len(result.rows) == result.testsRun
    value = {'schema': 'd127-engineering/1', 'passed': okay, 'tests': result.testsRun,
        'testcase_nodes': len(result.rows), 'failures': len(result.failures), 'errors': len(result.errors),
        'skipped': len(result.skipped), 'Docker_calls': 0, 'source_execution': False, 'model_calls': 0}
    (out / 'result.json').write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
    (out / 'exit-code.txt').write_text('0\n' if okay else '1\n',encoding='ascii')
    xml = ET.Element('testsuite',name='D127 engineering',tests=str(result.testsRun),
        failures=str(len(result.failures)),errors=str(len(result.errors)),skipped=str(len(result.skipped)))
    for row in result.rows:
        node = ET.SubElement(xml,'testcase',name=row['name'])
        if row['status'] != 'success': ET.SubElement(node,row['status']).text = row['message']
    (out / 'junit.xml').write_bytes(ET.tostring(xml,encoding='utf-8',xml_declaration=True))
    print(json.dumps({'directory':str(out),**value},ensure_ascii=False))
    return 0 if okay else 1


if __name__ == '__main__': raise SystemExit(main())
