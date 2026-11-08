"""Only new versioned execution receipts; no old result is ever edited."""
from pathlib import Path
import hashlib,json
from .common import require,verify_file,strict_json,digest,save_new

ROOT=Path(__file__).resolve().parents[2]
BIND='规划/冻结计划/D49_offline_A1_actual_artifacts_binding_v1.json'
def load_binding(expected):
    p=ROOT/BIND;require(digest(p.read_bytes())==expected,'ACTUAL_BINDING_CONFIRMATION')
    value=strict_json(p.read_bytes());require(value['schema']=='d49-offline-a1-actual-artifact-binding/v1','BINDING_SCHEMA')
    for row in value['execution_references']:verify_file(ROOT/row['path'],row)
    return value
def reference(p):
    p=Path(p);return {'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':digest(p.read_bytes())}
def check_engineering_receipt(path,binding_sha):
    p=Path(path).resolve();base=(ROOT/'runtime/offline-a1/0.2.0-rc1/engineering').resolve()
    require(p.is_relative_to(base) and p.name=='result.json','ENGINEERING_RECEIPT_SCOPE')
    value=strict_json(p.read_bytes());require(value['binding_sha256']==binding_sha and value['suite']=='offline-a1-v2-engineering32/v1','ENGINEERING_BINDING')
    ledger=strict_json((ROOT/'runtime/offline-a1/0.2.0-rc1/engineering-intent.json').read_bytes())
    require(ledger['run_id']==value['run_id']==p.parent.name and ledger['binding_sha256']==binding_sha,'ENGINEERING_ADMISSION_IDENTITY')
    require(value['tests']==32 and value['failures']==0 and value['errors']==0 and value['skipped']==0 and value['passed'] is True,'ENGINEERING_MUST_PASS')
    require(value['case_ids']==['P'+str(i).zfill(2) for i in range(1,9)]+['N'+str(i).zfill(2) for i in range(1,25)],'ENGINEERING_EXACT_CASES')
    for row in value['artifacts']:verify_file(ROOT/row['path'],row)
    import xml.etree.ElementTree as ET
    junit=next(ROOT/x['path'] for x in value['artifacts'] if x['path'].endswith('/junit.xml'));tree=ET.parse(junit).getroot()
    require(tree.get('tests')=='32' and tree.get('failures')=='0' and tree.get('errors')=='0' and tree.get('skipped')=='0','ENGINEERING_JUNIT')
    require(len(tree.findall('testcase'))==32 and not tree.findall('.//failure') and not tree.findall('.//error') and not tree.findall('.//skipped'),'ENGINEERING_JUNIT_ROWS')
    # The only future acceptance ledger path is version-specific and exclusive.
    return value
