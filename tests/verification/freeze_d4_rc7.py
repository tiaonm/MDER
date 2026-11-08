# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Freeze only the exact successfully Linux-tested RC7 platform; inert by default."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import argparse,hashlib,io,json,subprocess,sys,tarfile,zipfile
from pathlib import Path
from datetime import datetime,timezone

def sha(raw):return hashlib.sha256(raw).hexdigest()
def encoded(value):return (json.dumps(value,ensure_ascii=False,indent=2)+'\n').encode('utf-8')
def mapping(root):return {p.relative_to(root).as_posix():sha(p.read_bytes()) for p in root.rglob('*') if p.is_file()}

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--batch',required=True);p.add_argument('--acquisition',required=True);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 root=Path(__file__).resolve().parents[2];batch=root/'runtime/d4/components'/a.batch
 acquisition=batch/a.acquisition
 assert batch.parent==root/'runtime/d4/components' and batch.name.startswith('component-rc7-') and acquisition.parent==batch and acquisition.name.startswith('acquisition-')
 verified=json.loads((acquisition/'acquisition-verification.json').read_bytes());assert verified['successful'] is True and verified['cleanup']['confirmed'] is True and verified['current_local_platform_exactly_matches'] is True
 approval=root/'runtime/d4/approvals/schema-document4mib-v1/confirmation.json';assert sha(approval.read_bytes())=='8c1c7921b819624cd86526b1d2c5d7fee436f02e75cc03550352eeab556c0fd2'
 assert json.loads(approval.read_bytes())['state']=='confirmed'
 assert sha((approval.parent/'specification-proposed.md').read_bytes())=='0fd770dc6b827adfffe181ee5c02068950555d6888c51bb7346eed6d9418ee9d'
 result=json.loads((acquisition/'originals/result.json').read_bytes())
 worker=json.loads((acquisition/'originals/runtime/worker-result.json').read_bytes())
 assert result['successful'] is True and result['cleanup']['confirmed'] is True and worker['successful'] is True
 for part in [worker['components'],*worker['operator_components']]:
  assert part['counts']=={'passed':part['tests_run'],'failed':0,'error':0,'skipped':0,'expected_failure':0,'unexpected_success':0} and part['tests_run']>0
 assert {'test_d4_schema_document_limits','test_d4_schema_evidence_limits','test_d4_schema_supervisor_limits'}<=set(worker['components']['modules'])
 assert {'test_d4_rc7_operator','test_d4_rc7_final_audit','test_d4_rc7_collector_limits'}<=set(worker['operator_components'][0]['modules'])
 expected=json.loads((batch/'tested-platform-map.json').read_bytes());assert len(expected)>=45 and mapping(working_path(root, 'platform'))==expected
 for version in ('0.4.0rc2','0.4.0rc3','0.4.0rc4','0.4.0rc5','0.4.0rc6'):
  assert mapping(root/'releases'/('platform-'+version))==json.loads((root/'runtime/d4/baselines'/('platform-'+version+'.json')).read_bytes())['files']
 release=root/'releases/platform-0.4.0rc7';baseline=root/'runtime/d4/baselines/platform-0.4.0rc7.json'
 assert not release.exists() and not baseline.exists()
 archive=(batch/'input.tar.gz').read_bytes();files={}
 with tarfile.open(fileobj=io.BytesIO(archive),mode='r:gz') as ar:
  for item in ar.getmembers():
   if item.name.startswith('code/platform/') and item.isfile():
    name=item.name.removeprefix('code/platform/');assert name in expected and '..' not in Path(name).parts
    raw=ar.extractfile(item).read();assert sha(raw)==expected[name];files[name]=raw
 assert {name:sha(raw) for name,raw in files.items()}==expected
 release.mkdir()
 for name,raw in files.items():
  target=release/name;target.parent.mkdir(parents=True,exist_ok=True)
  with target.open('xb') as f:f.write(raw)
 argv=[sys.executable,'-X','utf8','-B',str(root/'规划/tools/check_project_portability.py'),'freeze','--platform-root',str(release),'--baseline',str(baseline),'--forbid-marker','inventree','--forbid-marker','paperless']
 run=subprocess.run(argv,capture_output=True,timeout=30)
 freeze={'argv':argv,'exit_code':run.returncode,'stdout':run.stdout.decode('utf-8'),'stderr':run.stderr.decode('utf-8')}
 with baseline.with_suffix('.freeze.json').open('xb') as f:f.write(encoded(freeze))
 assert run.returncode==0 and json.loads(run.stdout)['passed'] is True and mapping(release)==expected
 basis=baseline.with_suffix('.source-basis.zip')
 with zipfile.ZipFile(basis,'x',compression=zipfile.ZIP_DEFLATED) as z:
  for name,raw in sorted(files.items()):z.writestr(name,raw)
 record={'schema':'d4-frozen-release-record/v1','frozen_at':datetime.now(timezone.utc).isoformat(),'version':'0.4.0rc7','release_root':str(release),
  'baseline_sha256':sha(baseline.read_bytes()),'file_count':len(expected),'tested_platform_map':str((batch/'tested-platform-map.json').relative_to(root)),
  'tested_platform_map_sha256':sha((batch/'tested-platform-map.json').read_bytes()),'linux_component_job':'/srv/quality-platform-d4-6a76cca0b89a/operator-jobs/'+batch.name,
  'linux_component_tests':worker['components']['tests_run'],'linux_component_skips':0,'operator_component_tests':sum(part['tests_run'] for part in worker['operator_components']),'acquisition_verification':str((acquisition/'acquisition-verification.json').relative_to(root)),
  'source_basis_zip_sha256':sha(basis.read_bytes()),'tested_input_archive_sha256':sha(archive),
  'approval_sha256':sha((root/'runtime/d4/approvals/schema-document4mib-v1/confirmation.json').read_bytes()),'old_releases_preserved':True,'real_project_executions':0}
 with baseline.with_suffix('.freeze-record.json').open('xb') as f:f.write(encoded(record))
 print(json.dumps({'frozen':True,'version':'0.4.0rc7','files':46,'baseline_sha256':record['baseline_sha256'],'source_basis_zip_sha256':record['source_basis_zip_sha256']}));return 0
if __name__=='__main__':raise SystemExit(main())
