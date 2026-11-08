# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Exclusively publish a verified RC7 release, finite tools or original inputs."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import argparse,ast,base64,hashlib,io,json,tarfile
from pathlib import Path
from d4_remote import run_python

BASELINE='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
EXPECTED_FILES=46

def sha(raw):return hashlib.sha256(raw).hexdigest()

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('part',choices=('release','tools','audit','inputs'));p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 assert type(BASELINE)is str and len(BASELINE)==64 and type(EXPECTED_FILES)is int and EXPECTED_FILES>0,'original RC7 freeze required'
 root=Path(__file__).resolve().parents[2];files={};baseline=root/'runtime/d4/baselines/platform-0.4.0rc7.json'
 assert sha(baseline.read_bytes())==BASELINE
 release=root/'releases/platform-0.4.0rc7';entries=json.loads(baseline.read_bytes())['files']
 assert len(entries)==EXPECTED_FILES and {p.relative_to(release).as_posix():sha(p.read_bytes()) for p in release.rglob('*') if p.is_file()}==entries
 if a.part=='release':
  files.update({p.relative_to(root).as_posix():p.read_bytes() for p in release.rglob('*') if p.is_file()})
  for name in ('platform-0.4.0rc7.json','platform-0.4.0rc7.freeze.json','platform-0.4.0rc7.freeze-record.json','platform-0.4.0rc7.source-basis.zip'):files['baselines/'+name]=(baseline.parent/name).read_bytes()
 elif a.part=='tools':
  for name in ('prepare_d4_profile.py','prepare_d4_environments.py','setup_d4_linux.py','run_d4_checks.py','check_d4_control_preflight.py','audit_d4_database.py'):files['operator/normal-runtime-rc7-v2/'+name]=(working_path(root, 'verification')/name).read_bytes()
 elif a.part=='audit':
  for name in ('audit_d4_rc7_final.py','audit_d4_database.py','collect_d4_rc7_public.py'):files['operator/normal-audit-rc7-v1/'+name]=(working_path(root, 'verification')/name).read_bytes()
 else:
  for name in ('confirmation.json','specification-proposed.md'):files['approvals/schema-document4mib-v1/'+name]=(root/'runtime/d4/approvals/schema-document4mib-v1'/name).read_bytes()
 stream=io.BytesIO()
 with tarfile.open(fileobj=stream,mode='w:gz') as archive:
  for name,raw in files.items():
   member=tarfile.TarInfo(name);member.size=len(raw);member.mode=0o444;archive.addfile(member,io.BytesIO(raw))
 payload=stream.getvalue();mapping={name:sha(raw) for name,raw in files.items()}
 script=r'''
from pathlib import Path,PurePosixPath
import base64,hashlib,io,json,os,tarfile
root=Path('/srv/quality-platform-d4-6a76cca0b89a')
assert not root.is_symlink() and json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
for version in ('0.4.0rc2','0.4.0rc3','0.4.0rc4','0.4.0rc5','0.4.0rc6'):
 release=root/'releases'/('platform-'+version);assert {p.relative_to(release).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in release.rglob('*') if p.is_file()}==json.loads((root/'baselines'/('platform-'+version+'.json')).read_bytes())['files']
raw=base64.b64decode(PAYLOAD);assert hashlib.sha256(raw).hexdigest()==ARCHIVE_SHA;mapping=MAPPING
with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as archive:
 members=archive.getmembers();assert len(members)==len(mapping) and {p.name for p in members}==set(mapping)
 for member in members:
  p=root/member.name;assert member.isfile() and not PurePosixPath(member.name).is_absolute() and '..' not in PurePosixPath(member.name).parts and not p.exists() and not any(x.is_symlink() for x in (p,*p.parents))
 for member in members:
  p=root/member.name;data=archive.extractfile(member).read();assert hashlib.sha256(data).hexdigest()==mapping[member.name];p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
  with p.open('xb') as stream:os.fchmod(stream.fileno(),0o444);stream.write(data);stream.flush();os.fsync(stream.fileno())
if PART=='inputs':
 source=root/'registries/pending-rc6-v1.json';target=root/'registries/pending-rc7-v1.json';data=source.read_bytes()
 assert hashlib.sha256(data).hexdigest()=='762483185b147cd4e8e6a81964b5c39d0aedea24867ff321e3c463ca4b2dbb24' and not target.exists() and not source.is_symlink()
 value=json.loads(data);assert all(item['prepared'] is False for item in value['projects'].values())
 with target.open('xb') as stream:os.fchmod(stream.fileno(),0o444);stream.write(data);stream.flush();os.fsync(stream.fileno())
 mapping[target.relative_to(root).as_posix()]=hashlib.sha256(data).hexdigest()
if PART=='release':
 release=root/'releases/platform-0.4.0rc7';assert hashlib.sha256((root/'baselines/platform-0.4.0rc7.json').read_bytes()).hexdigest()==BASELINE_DIGEST
 assert {p.relative_to(release).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in release.rglob('*') if p.is_file()}==json.loads((root/'baselines/platform-0.4.0rc7.json').read_bytes())['files']
 for path in sorted([p for p in release.rglob('*') if p.is_dir()],key=lambda p:len(p.parts),reverse=True):os.chmod(path,0o555)
 os.chmod(release,0o555)
print(json.dumps({'deployed':True,'part':PART,'files':len(mapping),'mapping':mapping,'old_release_maps_unchanged':True,'service_actions':0,'database_writes':0}))
'''
 values={'PAYLOAD':base64.b64encode(payload).decode(),'ARCHIVE_SHA':sha(payload),'MAPPING':mapping,'PART':a.part,'BASELINE_DIGEST':BASELINE}
 for token in values:script=script.replace(token,'__D4_'+token+'__')
 for token,value in values.items():script=script.replace('__D4_'+token+'__',repr(value))
 ast.parse(script)
 r=run_python(script,label='deploy-frozen-rc7-'+a.part,timeout_seconds=40)
 result={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:
  result['result']=json.loads(r['stdout']);result['result'].pop('mapping')
 print(json.dumps(result,ensure_ascii=False));return 0 if r['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
