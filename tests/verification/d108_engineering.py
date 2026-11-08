# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""JUnit plus unmodified unittest output for the D108 contract methods."""
import io
import json
from pathlib import Path
import sys
import time
import unittest
import xml.etree.ElementTree as ET
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))


class Result(unittest.TextTestResult):
    def startTest(self,test):
        super().startTest(test);self.begin=time.monotonic()
    def stopTest(self,test):
        if not hasattr(self,'rows'):self.rows=[]
        errors=[str(e)for t,e in self.errors+self.failures if t is test]
        self.rows.append({'id':test.id(),'seconds':time.monotonic()-self.begin,'errors':errors})
        super().stopTest(test)


def run(output):
    from verification.test_d108_contracts import Contracts
    out=Path(output);out.mkdir(parents=True,exist_ok=False)
    stream=io.StringIO();runner=unittest.TextTestRunner(stream=stream,verbosity=2,resultclass=Result)
    result=runner.run(unittest.defaultTestLoader.loadTestsFromTestCase(Contracts))
    rows=getattr(result,'rows',[])
    (out/'unittest.log').write_text(stream.getvalue(),encoding='utf8')
    report={'ok':result.wasSuccessful(),'tests':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'cases':rows,'scope':'engineering only, not native case count or vulnerability accuracy'}
    (out/'result.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf8')
    suite=ET.Element('testsuite',name='D108 rule-stage contracts',tests=str(result.testsRun),failures=str(len(result.failures)),errors=str(len(result.errors)))
    for row in rows:
        case=ET.SubElement(suite,'testcase',name=row['id'],time=str(round(row['seconds'],6)))
        for text in row['errors']:ET.SubElement(case,'failure').text=text
    ET.ElementTree(suite).write(out/'junit.xml',encoding='utf-8',xml_declaration=True)
    print(json.dumps({k:v for k,v in report.items()if k!='cases'}));return 0 if report['ok']else 1

if __name__=='__main__':raise SystemExit(run(sys.argv[1]))
