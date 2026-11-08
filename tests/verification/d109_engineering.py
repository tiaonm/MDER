# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Run named low-resource engineering tests, retaining logs/JUnit/exit result."""
import io
import json
from pathlib import Path
import sys
import unittest
import xml.etree.ElementTree as ET
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from verification.d108_engineering import Result


class EvidenceResult(Result):
    def stopTest(self, test):
        super().stopTest(test)
        if hasattr(test, 'server') and hasattr(test.server, 'logs'):
            self.rows[-1]['transport_logs'] = list(test.server.logs)


def run(output):
    out = Path(output); out.mkdir(parents=True, exist_ok=False)
    names = ['verification.test_d108_contracts', 'verification.test_d109_transport', 'verification.test_d109_contracts']
    suite = unittest.defaultTestLoader.loadTestsFromNames(names)
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=EvidenceResult).run(suite)
    (out / 'unittest.log').write_text(stream.getvalue(), encoding='utf8')
    rows = getattr(result, 'rows', [])
    value = {'ok': result.wasSuccessful(), 'tests': result.testsRun, 'failures': len(result.failures),
             'errors': len(result.errors), 'cases': rows, 'exit_code': 0 if result.wasSuccessful() else 1}
    (out / 'result.json').write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf8')
    xml = ET.Element('testsuite', name='D109 engineering and transport', tests=str(result.testsRun),
                     failures=str(len(result.failures)), errors=str(len(result.errors)))
    for row in rows:
        case = ET.SubElement(xml, 'testcase', name=row['id'], time=str(row['seconds']))
        for error in row['errors']: ET.SubElement(case, 'failure').text = error
    ET.ElementTree(xml).write(out / 'junit.xml', encoding='utf8', xml_declaration=True)
    print(json.dumps({k:v for k,v in value.items() if k != 'cases'}))
    return value['exit_code']


if __name__ == '__main__': raise SystemExit(run(sys.argv[1]))
