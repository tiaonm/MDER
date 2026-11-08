"""D134仅本轮工程及既有评价判据回归；不派发源码分析、Docker或模型。"""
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
    out = ROOT / 'runtime/d134/checks' / ('engineering-' + time.strftime('%Y%m%d-%H%M%S-') + uuid.uuid4().hex[:6])
    out.mkdir(parents=True, exist_ok=False)
    names = ['verification.d134.' + p.stem for p in sorted((ROOT / 'tests/verification/d134').glob('test_*.py'))]
    names += ['verification.d125.test_engine_evaluation_run', 'verification.d125.test_engine_evaluation_records']
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromName(name) for name in names)
    with (out / 'unittest.log').open('x', encoding='utf-8') as stream:
        result = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=ObservedResult).run(suite)
    passed = result.wasSuccessful() and result.testsRun > 0 and len(result.rows) == result.testsRun
    value = {'schema': 'd134-engineering/1', 'passed': passed, 'tests': result.testsRun,
             'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped),
             'new_source_analysis_runs': 0, 'Docker_calls': 0, 'target_starts': 0, 'model_calls': 0}
    (out / 'result.json').write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    xml = ET.Element('testsuite', name='D134 engineering', tests=str(result.testsRun),
                     failures=str(len(result.failures)), errors=str(len(result.errors)), skipped=str(len(result.skipped)))
    for row in result.rows:
        case = ET.SubElement(xml, 'testcase', name=row['name'])
        if row['status'] != 'success':
            ET.SubElement(case, row['status']).text = row['message']
    (out / 'junit.xml').write_bytes(ET.tostring(xml, encoding='utf-8', xml_declaration=True))
    (out / 'exit-code.txt').write_text('0\n' if passed else '1\n', encoding='ascii')
    print(json.dumps({'directory': str(out), **value}, ensure_ascii=False))
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
