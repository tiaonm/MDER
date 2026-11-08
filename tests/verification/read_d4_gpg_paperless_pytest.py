"""Read the one already committed new Paperless JUnit; no target calls."""
import argparse, json
from d4_remote import run_python

SCRIPT = r'''
from pathlib import Path
import hashlib,json,re,sys
root=Path('/srv/quality-platform-d4-6a76cca0b89a')
run='66a376a4-a034-4577-a4af-8c974013a96f'
def raw(path):
 assert path.is_relative_to(root) and not any(x.is_symlink() for x in (path,*path.parents)) and path.stat().st_size<=2*1024*1024
 return path.read_bytes()
release=root/'releases/platform-0.4.0rc7'
baseline=raw(root/'baselines/platform-0.4.0rc7.json')
assert hashlib.sha256(baseline).hexdigest()=='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
expected=json.loads(baseline)['files']
assert {p.relative_to(release).as_posix():hashlib.sha256(raw(p)).hexdigest() for p in release.rglob('*') if p.is_file()}==expected
sys.path.insert(0,str(release/'src'))
from quality_platform.d4_junit import parse_junit_xml
directory=root/'store/rc7-gpg-v1/evidence'/run
manifest=json.loads(raw(directory/'manifest.json'));subject=manifest['subject']
assert subject['run_id']==run and subject['scope_id']=='d1ed04e4-af2c-463c-816e-ac6dd751350d' and re.fullmatch('[0-9a-f-]{36}',subject['task_id'])
task=directory/subject['task_id'];xml=raw(task/'pytest/junit.xml')
execution=json.loads(raw(task/'pytest/execution.json'));parsed=parse_junit_xml(xml)
assert len(parsed['records'])==1
record=parsed['records'][0]
assert record['classname']=='documents.tests.test_api_documents.TestDocumentApi' and record['name']=='test_tag_color_default'
print(json.dumps({'run_id':run,'junit_path':str(task/'pytest/junit.xml'),'junit_sha256':hashlib.sha256(xml).hexdigest(),'counts':parsed['counts'],
 'test_node':'documents/tests/test_api_documents.py::TestDocumentApi::test_tag_color_default','outcome':record['outcome'],
 'exit_code':execution['exit_code'],'exit_reason':execution['exit_reason'],'target_requests':0,'database_calls':0,'writes':0}))
'''

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
    if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
    result=run_python(SCRIPT,label='read-fixed-new-paperless-original-junit',timeout_seconds=30)
    out={k:result[k] for k in ('exit_code','timed_out','diagnostics')}
    if result['exit_code']==0:out['fact']=json.loads(result['stdout'])
    print(json.dumps(out,ensure_ascii=False));return 0 if result['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
