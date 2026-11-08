# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Exclusive deployment of the tested RC6 release or its finite normal tools."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import argparse,base64,hashlib,io,json,tarfile
from pathlib import Path
from d4_remote import run_python

def sha(raw):return hashlib.sha256(raw).hexdigest()
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('part',choices=('release','tools'));p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 root=Path(__file__).resolve().parents[2];files={}
 baseline=root/'runtime/d4/baselines/platform-0.4.0rc6.json'
 assert sha(baseline.read_bytes())=='803ee836a8a516f84e70ae044ee1b10d65045ddc7ac4a0abb16797d6c5ab7eb7'
 release=root/'releases/platform-0.4.0rc6';entries=json.loads(baseline.read_bytes())['files']
 assert len(entries)==46 and {x.relative_to(release).as_posix():sha(x.read_bytes()) for x in release.rglob('*') if x.is_file()}==entries
 if a.part=='release':
  files.update({x.relative_to(root).as_posix():x.read_bytes() for x in release.rglob('*') if x.is_file()})
  for n in ('platform-0.4.0rc6.json','platform-0.4.0rc6.freeze.json','platform-0.4.0rc6.freeze-record.json','platform-0.4.0rc6.source-basis.zip'):files['baselines/'+n]=(baseline.parent/n).read_bytes()
 else:
  for n in ('prepare_d4_profile.py','prepare_d4_environments.py','setup_d4_linux.py','run_d4_checks.py','check_d4_control_preflight.py','audit_d4_database.py'):files['operator/normal-runtime-rc6-v2/'+n]=(working_path(root, 'verification')/n).read_bytes()
 stream=io.BytesIO()
 with tarfile.open(fileobj=stream,mode='w:gz') as ar:
  for name,raw in files.items():
   item=tarfile.TarInfo(name);item.size=len(raw);item.mode=0o444;ar.addfile(item,io.BytesIO(raw))
 archive=stream.getvalue();mapping={n:sha(raw) for n,raw in files.items()}
 script='''import pathlib,json,base64,hashlib,io,tarfile,os
r=pathlib.Path('/srv/quality-platform-d4-6a76cca0b89a');assert json.loads((r/'owner.json').read_bytes())['session']=='6a76cca0b89a'
for version in ('0.4.0rc2','0.4.0rc3','0.4.0rc4','0.4.0rc5'):
 p=r/'releases'/('platform-'+version);assert {x.relative_to(p).as_posix():hashlib.sha256(x.read_bytes()).hexdigest() for x in p.rglob('*') if x.is_file()}==json.loads((r/'baselines'/('platform-'+version+'.json')).read_bytes())['files']
raw=base64.b64decode(PAYLOAD);assert hashlib.sha256(raw).hexdigest()==ARCHIVE_SHA;mapping=MAPPING
with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as ar:
 members=ar.getmembers();assert len(members)==len(mapping) and {x.name for x in members}==set(mapping)
 for x in members:
  p=r/x.name;assert x.isfile() and not x.name.startswith('/') and '..' not in pathlib.PurePosixPath(x.name).parts and not p.exists() and not any(y.is_symlink() for y in (p,*p.parents))
 for x in members:
  p=r/x.name;data=ar.extractfile(x).read();assert hashlib.sha256(data).hexdigest()==mapping[x.name];p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
  with p.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())
  os.chmod(p,0o444)
if PART=='release':
 p=r/'releases/platform-0.4.0rc6';assert {x.relative_to(p).as_posix():hashlib.sha256(x.read_bytes()).hexdigest() for x in p.rglob('*') if x.is_file()}==json.loads((r/'baselines/platform-0.4.0rc6.json').read_bytes())['files']
 for d in sorted([x for x in p.rglob('*') if x.is_dir()],key=lambda x:len(x.parts),reverse=True):os.chmod(d,0o555)
 os.chmod(p,0o555)
print(json.dumps({'deployed':True,'part':PART,'files':mapping,'old_release_maps_unchanged':True,'container_actions':0,'database_writes':0}))
'''.replace('PAYLOAD',repr(base64.b64encode(archive).decode())).replace('ARCHIVE_SHA',repr(sha(archive))).replace('MAPPING',repr(mapping)).replace('PART',repr(a.part))
 r=run_python(script,label='deploy-frozen-rc6-'+a.part,timeout_seconds=40)
 if r['exit_code']==0:
  v=json.loads(r['stdout']);count=len(v.pop('files'));print(json.dumps({**v,'files_written':count,'transport':r['diagnostics']}))
 else:print(json.dumps(r,ensure_ascii=False))
 return 0 if r['exit_code']==0 else 1
if __name__=='__main__':raise SystemExit(main())
