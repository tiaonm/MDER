"""维护机制逐方法验收：只运行独立小型材料，不触发产品、原生引擎或目标。"""
from pathlib import Path
import argparse
import json
import unittest
import xml.etree.ElementTree as ET
from verification.d118.engineering import Result

MODULES=['verification.d121.test_retention','verification.d121.test_version_store',
         'verification.d121.test_diagnostics']

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',required=True)
    folder=Path(parser.parse_args().output);folder.mkdir(parents=True,exist_ok=False)
    suite=unittest.defaultTestLoader.loadTestsFromNames(MODULES)
    # 原始日志与逐方法结果只新增；每次运行有独立目录，不覆盖失败证据。
    with (folder/'unittest.log').open('x',encoding='utf8')as log:
        result=unittest.TextTestRunner(stream=log,verbosity=2,resultclass=Result).run(suite)
    root=ET.Element('testsuite',name='D121-retention-engineering',tests=str(result.testsRun),
                    failures=str(len(result.failures)),errors=str(len(result.errors)),skipped=str(len(result.skipped)))
    groups=[('failure',{t.id():msg for t,msg in result.failures}),
            ('error',{t.id():msg for t,msg in result.errors}),('skipped',{t.id():msg for t,msg in result.skipped})]
    for name,seconds in result.timings.items():
        row=ET.SubElement(root,'testcase',name=name,time='%.6f'%seconds)
        for kind,values in groups:
            if name in values:ET.SubElement(row,kind).text=values[name]
    with (folder/'junit.xml').open('xb')as stream:stream.write(ET.tostring(root,encoding='utf8',xml_declaration=True))
    value={'schema':'d121-engineering/1','passed':result.wasSuccessful(),'tests':result.testsRun,
           'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped),
           'target_applications_started':False,'docker_wsl_proxy_actions':False,'model_calls':0}
    with (folder/'result.json').open('x',encoding='utf8')as stream:json.dump(value,stream,ensure_ascii=False)
    print(json.dumps(value));return 0 if value['passed'] else 1
if __name__=='__main__':raise SystemExit(main())
