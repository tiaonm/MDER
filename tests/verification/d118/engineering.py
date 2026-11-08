"""M线既有工程回归和新增专属用例统一执行；保留逐方法JUnit及原始日志。"""
from pathlib import Path
import argparse
import time
import unittest
import xml.etree.ElementTree as ET

MODULES = ['verification.d113.test_ai_review', 'verification.d115.test_reviews',
    'verification.d116.test_rule_engine', 'verification.d116.test_rule_lifecycle',
    'verification.test_workspace_layout', 'verification.d117.test_rule_datasets',
    'verification.d117.test_release_admission', 'verification.d118.test_engine_integration',
    'verification.d118.test_engine_experience', 'verification.d118.test_engine_evaluation',
    'verification.d118.test_engine_handoffs']


class Result(unittest.TextTestResult):
    """只对实际运行的方法记录时间/结果，未运行不补成成功。"""
    def startTest(self, test):
        super().startTest(test); self.started = time.monotonic()

    def stopTest(self, test):
        self.timings[test.id()] = time.monotonic() - self.started
        super().stopTest(test)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs); self.timings = {}


def main():
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('--output', required=True)
    folder = Path(parser.parse_args().output); folder.mkdir(parents=True, exist_ok=True)
    suite = unittest.defaultTestLoader.loadTestsFromNames(MODULES)
    # 工程日志和JUnit不能用覆盖方式替代失败原件；调用方每批必须给新目录。
    with (folder / 'unittest.log').open('x', encoding='utf8') as log:
        result = unittest.TextTestRunner(stream=log, verbosity=2, resultclass=Result).run(suite)
    root = ET.Element('testsuite', name='D118-M-platform-engineering', tests=str(result.testsRun),
                      failures=str(len(result.failures)), errors=str(len(result.errors)), skipped=str(len(result.skipped)))
    failures = {test.id(): text for test, text in result.failures}
    errors = {test.id(): text for test, text in result.errors}
    skipped = {test.id(): text for test, text in result.skipped}
    for identity, seconds in result.timings.items():
        row = ET.SubElement(root, 'testcase', name=identity, time='%.6f' % seconds)
        for kind, mapping in [('failure', failures), ('error', errors), ('skipped', skipped)]:
            if identity in mapping: ET.SubElement(row, kind).text = mapping[identity]
    with (folder / 'junit.xml').open('xb') as output:
        output.write(ET.tostring(root, encoding='utf8', xml_declaration=True))
    print('tests=%s failures=%s errors=%s skipped=%s' % (result.testsRun, len(result.failures), len(result.errors), len(result.skipped)))
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__': raise SystemExit(main())
