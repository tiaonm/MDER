# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Collect only the actual immutable §11 preparation folder; never run code."""
import argparse,base64,hashlib,io,json,stat,tarfile
from datetime import datetime,timezone
from pathlib import Path,PurePosixPath
from uuid import uuid4
from d4_remote import run_python

SCRIPT=r'''
from pathlib import Path
import base64,hashlib,io,json,stat,tarfile
root=Path('/srv/quality-platform-d4-6a76cca0b89a');folder=root/'system-dependencies/paperless-gpg-v1/20261024T112331Z-b5e9588a'
assert not any(p.is_symlink() for p in (folder,*folder.parents))
original=(folder/'environment.json').read_bytes();assert hashlib.sha256(original).hexdigest()=='a8568cad4136b9cc5972758dfaf43165b9da5369a90bb24602ceb39fad58c012'
value=json.loads(original);assert value['cleanup_confirmed'] is True and value['image_id']=='sha256:3a1497618e316bebdcdb27ed43059fd286500fa07b7ca069d633648349870a59'
files=[];total=0;memory=io.BytesIO()
with tarfile.open(fileobj=memory,mode='w:gz') as bundle:
 for p in sorted(folder.rglob('*')):
  s=p.lstat();assert not stat.S_ISLNK(s.st_mode)
  if stat.S_ISDIR(s.st_mode):continue
  assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=128*1024*1024 and len(files)<128
  raw=p.read_bytes();assert len(raw)==s.st_size;total+=len(raw);assert total<=196*1024*1024
  name=p.relative_to(root).as_posix();digest=hashlib.sha256(raw).hexdigest();files.append({'path':name,'sha256':digest,'size_bytes':len(raw)})
  item=tarfile.TarInfo(name);item.size=len(raw);item.mode=0o444;bundle.addfile(item,io.BytesIO(raw))
assert (folder/'environment.json').read_bytes()==original
archive=memory.getvalue();assert len(archive)<=64*1024*1024
print(json.dumps({'archive_b64':base64.b64encode(archive).decode(),'archive_sha256':hashlib.sha256(archive).hexdigest(),'files':files,'bytes_uncompressed':total,'originals_rewritten':False,'business_actions':0,'database_connections':0}))
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 r=run_python(SCRIPT,label='collect-fixed-gpg-environment-originals',timeout_seconds=60)
 if r['exit_code']!=0:print(json.dumps({k:r[k] for k in ('exit_code','timed_out','diagnostics')}));return 1
 value=json.loads(r['stdout']);archive=base64.b64decode(value.pop('archive_b64'),validate=True);assert hashlib.sha256(archive).hexdigest()==value['archive_sha256']
 root=Path(__file__).resolve().parents[2];out=root/'runtime/d4/system-dependencies'/('acquisition-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid4().hex[:8])
 assert not any(p.is_symlink() for p in (out,*out.parents) if p.exists());out.mkdir(parents=True,exist_ok=False)
 files={f['path']:f for f in value['files']};assert len(files)==len(value['files'])
 with (out/'originals.tar.gz').open('xb') as s:s.write(archive)
 with tarfile.open(fileobj=io.BytesIO(archive),mode='r:gz') as bundle:
  members=bundle.getmembers();assert len(members)==len(files)
  for item in members:
   path=PurePosixPath(item.name);assert item.isfile() and not path.is_absolute() and '..' not in path.parts and '\\' not in item.name and item.name in files
   content=bundle.extractfile(item).read();row=files[item.name];assert len(content)==row['size_bytes'] and hashlib.sha256(content).hexdigest()==row['sha256']
   target=out/'originals'/Path(*path.parts);target.parent.mkdir(parents=True,exist_ok=True)
   with target.open('xb') as s:s.write(content)
 with (out/'acquisition.json').open('x',encoding='utf-8') as s:json.dump(value|{'transport':r['diagnostics']},s,ensure_ascii=False,indent=2)
 print(json.dumps({'directory':str(out),'files_verified':len(files),'bytes_uncompressed':value['bytes_uncompressed'],'archive_sha256':value['archive_sha256'],'originals_rewritten':False}));return 0

if __name__=='__main__':raise SystemExit(main())
