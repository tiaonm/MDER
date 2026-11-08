# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Affected engineering regression and closed project-extension tests."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import io,json,os,sys,unittest
from pathlib import Path
import xml.etree.ElementTree as ET
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from verification.d109_engineering import EvidenceResult
from verification.d112_prepare import HOME,put,ref
def run(label):
    # The old unchanged core tests retain their exact immutable parser context.
    os.environ['D111_AUTHOR_COMPOSITION']='d111-candidate-r10'
    out=HOME/label;out.mkdir(exist_ok=False)
    names=['test_d108_contracts','test_d109_transport','test_d109_contracts','test_d110_contracts','test_d111_contracts','test_d111_compare','test_d111_revision2','test_d111_scope','test_d111_trivia','test_d112_project','test_d112_views']
    suite=unittest.defaultTestLoader.loadTestsFromNames(['verification.'+n for n in names])
    stream=io.StringIO();result=unittest.TextTestRunner(stream=stream,verbosity=2,resultclass=EvidenceResult).run(suite)
    (out/'unittest.log').write_text(stream.getvalue(),encoding='utf8')
    value={'ok':result.wasSuccessful(),'tests':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'cases':result.rows,'exit_code':0 if result.wasSuccessful()else 1,
           'old_core_context':'d111-candidate-r10','new_tests':ref(working_path(ROOT, 'verification/test_d112_project.py'))}
    put(out/'result.json',value)
    xml=ET.Element('testsuite',name='D112 engineering',tests=str(result.testsRun),failures=str(len(result.failures)),errors=str(len(result.errors)))
    for row in result.rows:
        c=ET.SubElement(xml,'testcase',name=row['id'],time=str(row['seconds']))
        for e in row['errors']:ET.SubElement(c,'failure').text=e
    ET.ElementTree(xml).write(out/'junit.xml',encoding='utf8',xml_declaration=True)
    print(json.dumps({k:v for k,v in value.items()if k!='cases'}));return value['exit_code']
if __name__=='__main__':raise SystemExit(run(sys.argv[1]))
