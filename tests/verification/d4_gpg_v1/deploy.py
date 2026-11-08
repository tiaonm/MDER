"""Exclusively deploy this fixed gpg-v1 tool closure; default zero task I/O.

This installs no packages and starts no container, DB, service or project.
Every new tool/data destination is opened xb; existing tools are never replaced.
"""
import argparse,base64,hashlib,io,json
from pathlib import Path
import tarfile
try:from . import gpg_binding as b
except ImportError:import gpg_binding as b


def payload():
    folder=Path(__file__).resolve().parent;project=folder.parent.parent
    files={(b.TOOL_ROOT.relative_to(b.ROOT)/p.name).as_posix():p.read_bytes() for p in folder.iterdir()
        if p.is_file() and p.suffix in {'.py','.json','.md'}}
    for ref in ('inventree','paperless'):
        for name in b.NAMES:
            files[(b.TOOL_ROOT.relative_to(b.ROOT)/'project-inputs'/ref/name).as_posix()]=(project/'verification/projects/d4-gpg-v1'/ref/name).read_bytes()
    b.require(b.sha(files[(b.TOOL_ROOT.relative_to(b.ROOT)/'run_d4_checks.py').as_posix()])=='ce788650a80910b88ed08af96f1f71f0b9aacfc9c82ef069d08ae76d08624da8',
        'GPG_ORIGINAL_EXECUTION_CLIENT_CHANGED')
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w:gz') as bundle:
        for name,raw in sorted(files.items()):
            item=tarfile.TarInfo(name);item.mode=0o444;item.size=len(raw);bundle.addfile(item,io.BytesIO(raw))
    return stream.getvalue(),{name:b.sha(raw) for name,raw in files.items()}


def script(archive,mapping):
    source=r'''
import base64,hashlib,io,json,os,pathlib,stat,tarfile
r=pathlib.Path(ROOT_VALUE);tools=r/'operator/normal-runtime-rc7-gpg-v1'
def ordinary(p):
 for part in (*reversed(p.parents),p):assert not part.is_symlink()
 return p
assert json.loads(ordinary(r/'owner.json').read_bytes())['session']=='6a76cca0b89a'
for version in ('0.4.0rc2','0.4.0rc3','0.4.0rc4','0.4.0rc5','0.4.0rc6','0.4.0rc7'):
 root=ordinary(r/'releases'/('platform-'+version));baseline=ordinary(r/'baselines'/('platform-'+version+'.json'))
 assert {p.relative_to(root).as_posix():hashlib.sha256(ordinary(p).read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}==json.loads(baseline.read_bytes())['files']
assert hashlib.sha256((r/'baselines/platform-0.4.0rc7.json').read_bytes()).hexdigest()==BASELINE_VALUE
assert hashlib.sha256(ordinary(r/'approvals/paperless-gpg-v1/confirmation.json').read_bytes()).hexdigest()==APPROVAL_VALUE
assert hashlib.sha256(ordinary(r/'approvals/paperless-gpg-v1/specification-proposed.md').read_bytes()).hexdigest()==SPEC_VALUE
assert not tools.exists() and not tools.is_symlink()
raw=base64.b64decode(ARCHIVE_VALUE,validate=True);assert hashlib.sha256(raw).hexdigest()==ARCHIVE_SHA_VALUE
mapping=MAP_VALUE
with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as bundle:
 members=bundle.getmembers();assert len(members)==len(mapping) and {i.name for i in members}==set(mapping)
 for item in members:
  p=r/item.name;assert item.isfile() and not item.name.startswith('/') and '..' not in pathlib.PurePosixPath(item.name).parts
  assert p.is_relative_to(tools) and not p.exists() and not any(x.is_symlink() for x in (p,*p.parents))
 for item in members:
  p=r/item.name;content=bundle.extractfile(item).read();assert hashlib.sha256(content).hexdigest()==mapping[item.name]
  p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
  with p.open('xb') as stream:stream.write(content);stream.flush();os.fsync(stream.fileno())
  os.chmod(p,0o444)
record={'schema':'d4-gpg-v1-tool-deployment/v1','environment_revision':'rc7-gpg-v1','files':mapping,'archive_sha256':ARCHIVE_SHA_VALUE,'overwrite':False,'container_actions':0,'project_executions':0}
with (tools/'deployment-manifest.json').open('xb') as stream:stream.write((json.dumps(record,sort_keys=True,indent=2)+'\n').encode());stream.flush();os.fsync(stream.fileno())
print(json.dumps({'deployed':True,'files_written':len(mapping)+1,'tool_root':str(tools),'deployment_sha256':hashlib.sha256((tools/'deployment-manifest.json').read_bytes()).hexdigest(),'container_actions':0,'project_executions':0}))
'''
    for name,value in {'ROOT_VALUE':b.ROOT.as_posix(),'BASELINE_VALUE':b.BASELINE,'APPROVAL_VALUE':b.APPROVAL_SHA,'SPEC_VALUE':b.SPECIFICATION_SHA,
        'ARCHIVE_VALUE':base64.b64encode(archive).decode(),'ARCHIVE_SHA_VALUE':b.sha(archive),'MAP_VALUE':mapping}.items():source=source.replace(name,repr(value))
    return source


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args(argv)
    if not a.execute:print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'network_requests':0}));return 0
    archive,mapping=payload()
    try:from .transport import run_python
    except ImportError:from transport import run_python
    result=run_python(script(archive,mapping),label='deploy-gpg-v1-preparation-tools',timeout_seconds=45)
    print(json.dumps({'exit_code':result['exit_code'],'timed_out':result['timed_out'],'diagnostics':result['diagnostics'],
        'result':json.loads(result['stdout']) if result['exit_code']==0 and not result['timed_out'] else None}));return 0 if result['exit_code']==0 and not result['timed_out'] else 1


if __name__=='__main__':raise SystemExit(main())
