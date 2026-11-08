# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Collect only the actual new public ready binding/profile/input originals."""
import argparse,base64,hashlib,io,json,tarfile
from datetime import datetime,timezone
from pathlib import Path,PurePosixPath
from uuid import uuid4
from d4_remote import run_python

SCRIPT=r'''
from pathlib import Path
import base64,hashlib,importlib.util,io,json,stat,tarfile
root=Path('/srv/quality-platform-d4-6a76cca0b89a');folder=root/'environment-preparations/rc7-gpg-v1/20261024T113451Z-6ed7b66c'
tool=root/'operator/normal-audit-rc7-v2/collect_d4_rc7_public_v2.py';assert hashlib.sha256(tool.read_bytes()).hexdigest()=='51d200d98715d8c97270d60e3e8e55197aae2469aa5dc94d4d1984c3adf73e84'
spec=importlib.util.spec_from_file_location('fixed_public_checker',tool);public=importlib.util.module_from_spec(spec);spec.loader.exec_module(public)
binding_raw=(folder/'environment-binding.json').read_bytes();assert hashlib.sha256(binding_raw).hexdigest()=='2fb3b9b500d1f509f8ad317640474eb703a19181fd36ddd4f238805eeb8ebd4c'
binding=public.strict_json(binding_raw)
wanted=[folder/'environment-binding.json',folder/'manifest.json',Path(binding['registry']['path']),Path(binding['original_profile']['path']),
 root/'control-preflight/rc7-gpg-v1/20261024T112956Z-2031bd0c/result.json',root/'operator/normal-runtime-rc7-gpg-v1/deployment-manifest.json',
 root/'operator-jobs/normal-rc7-gpg-v1-prepare-ready-20261024T113026Z-a77d0e2f/result.json',
 root/'operator-jobs/normal-rc7-gpg-v1-publish-ready-20261024T113516Z-30f1edd0/result.json']
wanted += [Path(row['path']) for row in binding['inputs'].values()]
for project in ('inventree','paperless'):
 wanted += [root/'project-configs/rc7-gpg-v1'/project/name for name in ('startup.yaml','identity_data.yaml','business_rules.yaml')]
files=[];excluded=[];memory=io.BytesIO();total=0
with tarfile.open(fileobj=memory,mode='w:gz') as bundle:
 for p in sorted(set(wanted)):
  assert p.is_relative_to(root) and not any(v.is_symlink() for v in (p,*p.parents)) and 'settings' not in p.name
  s=p.stat();assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=2*1024*1024
  raw=p.read_bytes();total+=len(raw);assert total<=16*1024*1024;name=p.relative_to(root).as_posix()
  row={'path':name,'sha256':hashlib.sha256(raw).hexdigest(),'size_bytes':len(raw)};issue=public.public_issue(raw,name)
  if issue:excluded.append({**row,'reason':issue});continue
  files.append(row);item=tarfile.TarInfo(name);item.size=len(raw);item.mode=0o444;bundle.addfile(item,io.BytesIO(raw))
assert (folder/'environment-binding.json').read_bytes()==binding_raw
raw=memory.getvalue();print(json.dumps({'archive_b64':base64.b64encode(raw).decode(),'archive_sha256':hashlib.sha256(raw).hexdigest(),'files':files,'excluded_hash_only':excluded,'originals_rewritten':False,'business_actions':0,'database_connections':0}))
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 r=run_python(SCRIPT,label='collect-fixed-gpg-ready-public-inputs',timeout_seconds=30)
 if r['exit_code']!=0:print(json.dumps({k:r[k] for k in ('exit_code','timed_out','diagnostics')}));return 1
 v=json.loads(r['stdout']);raw=base64.b64decode(v.pop('archive_b64'),validate=True);assert hashlib.sha256(raw).hexdigest()==v['archive_sha256']
 out=Path(__file__).resolve().parents[2]/'runtime/d4/gpg-ready-public'/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid4().hex[:8]);out.mkdir(parents=True)
 files={r['path']:r for r in v['files']};assert len(files)==len(v['files'])
 with (out/'public-originals.tar.gz').open('xb') as s:s.write(raw)
 with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as bundle:
  members=bundle.getmembers();assert len(members)==len(files)
  for item in members:
   path=PurePosixPath(item.name);assert item.isfile() and not path.is_absolute() and '..' not in path.parts and '\\' not in item.name and item.name in files
   b=bundle.extractfile(item).read();assert len(b)==files[item.name]['size_bytes'] and hashlib.sha256(b).hexdigest()==files[item.name]['sha256']
   target=out/'originals'/Path(*path.parts);target.parent.mkdir(parents=True,exist_ok=True)
   with target.open('xb') as s:s.write(b)
 with (out/'acquisition.json').open('x',encoding='utf-8') as s:json.dump(v|{'transport':r['diagnostics']},s,ensure_ascii=False,indent=2)
 print(json.dumps({'directory':str(out),'files_verified':len(files),'excluded_hash_only':v['excluded_hash_only'],'originals_rewritten':False}));return 0

if __name__=='__main__':raise SystemExit(main())
