# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Explicit future engineering-only run. Not invoked during D100 preparation."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from pathlib import Path
import argparse
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import traceback
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[3]
CORE=ROOT/'规划/冻结计划/D100_standalone_launcher_core_v2.json'
INVENTORY=ROOT/'规划/冻结计划/D100_launcher_engineering_inventory_v2.json'
OUT=ROOT/'runtime/d100/launcher-engineering-01'
SOURCE_PATHS=('tools/d90_standalone_v2/policy.py','tools/d90_standalone_v2/runner.py',
              'verification/d90_standalone_v2/test_policy.py','verification/d90_standalone_v2/check_once.py')

def ref(p):
    b=p.read_bytes()
    return {'path':p.relative_to(ROOT).as_posix(),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}

def write(n,b):
    if not isinstance(b,bytes):b=(json.dumps(b,ensure_ascii=False,indent=2)+'\n').encode('utf-8')
    with (OUT/n).open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())

def methods(suite):
    for test in suite:
        if isinstance(test,unittest.TestSuite):yield from methods(test)
        else:yield test.id()

def main():
    ap=argparse.ArgumentParser(description='One explicit 52-method launcher engineering run; native launches denied.')
    ap.add_argument('--core-sha',required=True)
    args=ap.parse_args()
    if Path.cwd().resolve()!=ROOT or hashlib.sha256(CORE.read_bytes()).hexdigest()!=args.core_sha:
        raise ValueError('Wrong working root or exact core SHA.')
    core=json.loads(CORE.read_bytes())
    for row in core['files']+core['inputs']:
        p=(ROOT/row['path']).resolve()
        if not p.is_relative_to(ROOT) or ref(p)!=row:raise ValueError('Changed or missing frozen input: '+row['path'])
    if OUT.exists():raise ValueError('Engineering output already exists; no retry or overwrite.')
    OUT.mkdir(parents=True,exist_ok=False)
    temp=ROOT/'runtime/d100/engineering-temp'
    temp.mkdir(exist_ok=True)
    if temp.resolve()!=temp or any(temp.iterdir()):raise ValueError('Unexpected engineering temp ownership or contents.')
    attempts=[]
    def deny(*_args,**_kwargs):
        attempts.append('denied_native_process_attempt')
        raise AssertionError('Native process launch forbidden throughout launcher engineering.')
    log=io.StringIO()
    value={'schema':'d100-launcher-engineering-result/1','core_ref':ref(CORE),
           'status':'failed','tests_run':0,'method_ids':[],'source_refs':[ref(ROOT/p) for p in SOURCE_PATHS],
           'native_process_attempts':0,'skips':0,'expected_failures':0,'unexpected_successes':0,
           'builds':0,'Docker_WSL_calls':0,'original100_80_run':False}
    try:
        with patch.object(subprocess,'Popen',deny),patch.object(os,'system',deny),patch.object(os,'startfile',deny,create=True):
            spec=importlib.util.spec_from_file_location('d100_launcher_checks',working_path(ROOT, 'verification/d90_standalone_v2/test_policy.py'))
            module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
            suite=unittest.defaultTestLoader.loadTestsFromModule(module)
            ids=list(methods(suite))
            expected=json.loads(INVENTORY.read_bytes())['method_ids']
            if ids!=expected or len(ids)!=52:raise ValueError('Discovered methods/order differ from frozen52 inventory.')
            value['method_ids']=ids
            result=unittest.TextTestRunner(stream=log,verbosity=2,failfast=True).run(suite)
            value.update(tests_run=result.testsRun,skips=len(result.skipped),expected_failures=len(result.expectedFailures),
                         unexpected_successes=len(result.unexpectedSuccesses),failures=len(result.failures),errors=len(result.errors))
            ok=(result.wasSuccessful() and result.testsRun==52 and not attempts and
                not result.skipped and not result.expectedFailures and not result.unexpectedSuccesses)
            value['status']='passed' if ok else 'failed'
            xml=ET.Element('testsuite',name='D100-launcher52',tests=str(len(ids)),executed=str(result.testsRun),
                           failures=str(len(result.failures)),errors=str(len(result.errors)),
                           skipped=str(len(result.skipped)+len(ids)-result.testsRun))
            issues={t.id():('failure',s) for t,s in result.failures}
            issues.update({t.id():('error',s) for t,s in result.errors})
            skipped={t.id():s for t,s in result.skipped}
            # Failfast leaves later IDs not_run, never synthesize passing rows.
            for ordinal,mid in enumerate(ids):
                case=ET.SubElement(xml,'testcase',name=mid)
                if ordinal>=result.testsRun:ET.SubElement(case,'skipped',message='not_run_after_first_failure')
                elif mid in issues:tag,detail=issues[mid];ET.SubElement(case,tag).text=detail
                elif mid in skipped:ET.SubElement(case,'skipped',message=skipped[mid])
            write('junit.xml',ET.tostring(xml,encoding='utf-8',xml_declaration=True))
    except BaseException:
        write('failure-original.txt',traceback.format_exc().encode('utf-8'))
    value['native_process_attempts']=len(attempts)
    write('unittest.log',log.getvalue().encode('utf-8'))
    value['evidence_refs']=[ref(OUT/'unittest.log')]
    for p in (OUT/'junit.xml',OUT/'failure-original.txt'):
        if p.is_file():value['evidence_refs'].append(ref(p))
    write('result.json',value)
    print(json.dumps({'status':value['status'],'methods_run':value['tests_run'],'result':str(OUT/'result.json')},ensure_ascii=False))
    return 0 if value['status']=='passed' else 1

if __name__=='__main__':
    raise SystemExit(main())
