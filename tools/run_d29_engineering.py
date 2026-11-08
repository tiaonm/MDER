"""Record actual Stage 7 and related engineering JUnit, without engines."""
import argparse
from datetime import datetime,timezone
import io
import json
from pathlib import Path
import time
import unittest
import xml.etree.ElementTree as ET
from tools.run_d27_engineering import Recorded,MODULES as RELATED

ROOT=Path(__file__).resolve().parents[1]


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--folder',type=Path,required=True);args=p.parse_args();folder=args.folder.resolve()
    if not folder.is_relative_to(ROOT/'runtime/d29/acceptance'):raise ValueError('FOLDER_SCOPE')
    modules=['verification.test_d29_retests','verification.test_d28_assessments',*RELATED]
    stream=io.StringIO();started=time.perf_counter()
    result=unittest.TextTestRunner(stream=stream,verbosity=2,resultclass=Recorded).run(unittest.defaultTestLoader.loadTestsFromNames(modules))
    elapsed=time.perf_counter()-started
    suite=ET.Element('testsuite',name='Stage7 and related engineering',tests=str(result.testsRun),failures=str(len(result.failures)),errors=str(len(result.errors)),skipped=str(len(result.skipped)),time=str(elapsed),timestamp=datetime.now(timezone.utc).isoformat())
    for row in result.rows:
        classname,_,name=row['id'].rpartition('.');case=ET.SubElement(suite,'testcase',classname=classname,name=name,time=str(row['elapsed']))
        for kind,message in row['problems']:ET.SubElement(case,kind).text=message
        if row['skipped'] is not None:ET.SubElement(case,'skipped',message=row['skipped'])
    with (folder/'engineering.junit.xml').open('xb') as output:output.write(ET.tostring(suite,encoding='utf-8',xml_declaration=True))
    with (folder/'engineering.log').open('x',encoding='utf-8') as output:output.write(stream.getvalue())
    report={'schema':'d29-engineering/v1','tests':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped),'passed':result.wasSuccessful(),'elapsed_seconds':elapsed,'modules':modules}
    with (folder/'engineering.json').open('x',encoding='utf-8') as output:json.dump(report,output,indent=2)
    print(json.dumps(report));return 0 if result.wasSuccessful() else 1


if __name__=='__main__':raise SystemExit(main())
