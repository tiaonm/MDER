# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Low-overhead tests and JUnit; no target/native execution here."""
import io
import json
from pathlib import Path
import sys
import unittest
import os
from hashlib import sha256
import xml.etree.ElementTree as ET
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from verification.d109_engineering import EvidenceResult


def run(label,composition):
    os.environ['D111_AUTHOR_COMPOSITION']=composition
    out=ROOT/'runtime/d111/nosql-template-20261103-v1'/label;out.mkdir(exist_ok=False)
    suite=unittest.defaultTestLoader.loadTestsFromNames(['verification.test_d108_contracts','verification.test_d109_transport','verification.test_d109_contracts','verification.test_d110_contracts','verification.test_d111_contracts','verification.test_d111_compare','verification.test_d111_revision2','verification.test_d111_scope','verification.test_d111_trivia'])
    stream=io.StringIO();result=unittest.TextTestRunner(stream=stream,verbosity=2,resultclass=EvidenceResult).run(suite)
    (out/'unittest.log').write_text(stream.getvalue(),encoding='utf8')
    value={'ok':result.wasSuccessful(),'tests':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'cases':result.rows,'exit_code':0 if result.wasSuccessful() else 1,
           'composition':composition,'composition_sha256':sha256((ROOT/'runtime/security/native-engine/v1/compositions'/composition/'composition-manifest.json').read_bytes()).hexdigest()}
    (out/'result.json').write_text(json.dumps(value,ensure_ascii=False,indent=2),encoding='utf8')
    xml=ET.Element('testsuite',name='D111 engineering',tests=str(result.testsRun),failures=str(len(result.failures)),errors=str(len(result.errors)))
    for r in result.rows:
        c=ET.SubElement(xml,'testcase',name=r['id'],time=str(r['seconds']))
        for e in r['errors']:ET.SubElement(c,'failure').text=e
    ET.ElementTree(xml).write(out/'junit.xml',encoding='utf8',xml_declaration=True)
    print(json.dumps({k:v for k,v in value.items()if k!='cases'}));return value['exit_code']


if __name__=='__main__':raise SystemExit(run(sys.argv[1],sys.argv[2]))
