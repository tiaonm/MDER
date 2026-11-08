"""Classify one original failed command; never export arbitrary stderr values."""
import argparse,json
from d4_remote import run_python

SCRIPT=r'''
from pathlib import Path
import hashlib,json,re
root=Path('/srv/quality-platform-d4-6a76cca0b89a');run='b314c105-2b1d-45e6-afa3-e9cd19226a02';op='32c22d55-814c-420d-953f-1f61efaeca25'
def raw(p):
 assert p.is_relative_to(root) and not any(x.is_symlink() for x in (p,*p.parents)) and p.stat().st_size<=2*1024*1024
 return p.read_bytes()
body=json.loads(raw(root/'supervisor/rc7/paperless'/op/'receipt.json'))['body'];assert body['run_id']==run and body['error']=='SUPERVISOR_INITIALIZATION_FAILED' and body['cleanup']['confirmed'] is True
resources=[v for v in body['resources'] if v['action_key']=='init-01'];assert len(resources)==1
action=resources[0]['action_id'];assert re.fullmatch('[0-9a-f-]{36}',action)
folder=root/'runs/rc7/paperless'/run/op/'workspace/actions'/action
execution=json.loads(raw(folder/'execution.json'));assert execution.get('exit_reason') in {'exited','timeout','launch_error','signal','worker_result_unavailable'}
out={'run_id':run,'operation_id':op,'initialization_error':'SUPERVISOR_INITIALIZATION_FAILED','cleanup_confirmed':True,
 'original_exit_code':execution.get('exit_code'),'original_exit_reason':execution['exit_reason'],'logs':{}}
for name in ('stdout.log','stderr.log'):
 data=raw(folder/name);tokens=(b'OperationalError',b'ImproperlyConfigured',b'ModuleNotFoundError',b'ImportError',b'LookupError',b'PermissionError',b'FileNotFoundError',b'OSError',b'TypeError',b'AttributeError',b'IntegrityError',b'CommandError',b'ConnectionError',b'libmagic',b'libpq',b'pikepdf',b'langdetect',b'nltk',b'redis',b'Redis',b'Permission denied',b'unable to open database',b'no such table',b'No such file or directory',b'No module named')
 known_frames=['manage.py','paperless/settings.py','paperless/checks.py','paperless/urls.py','documents/apps.py','documents/views.py','documents/tasks.py','documents/consumer.py','documents/parsers.py','documents/utils.py','paperless_tesseract/parsers.py','paperless_tesseract/checks.py','django/core/management/base.py','django/core/checks/registry.py','django/db/backends/sqlite3/base.py','django/db/migrations/executor.py','django/conf/__init__.py','ocrmypdf/__init__.py','ocrmypdf/api.py','ocrmypdf/_exec/ghostscript.py','ocrmypdf/_exec/tesseract.py','ocrmypdf/subprocess/__init__.py','subprocess.py','pypdfium2/__init__.py','nltk/__init__.py']
 frames=[]
 for filename,line in re.findall(rb'File "([^"\r\n]+)", line ([0-9]{1,7})',data):
  for known in known_frames:
   if filename.decode('utf-8',errors='replace').endswith('/'+known):frames.append({'source':known,'line':int(line)})
 binaries=('gs','tesseract','unpaper','pdfinfo','optipng','jbig2','pngquant','qpdf','convert','magick','pdftotext','file','gpg','gpg2')
 missing=[v for v in binaries if any((b"No such file or directory: '"+prefix+v.encode()+b"'") in data or (b'No such file or directory: "'+prefix+v.encode()+b'"') in data for prefix in (b'',b'/usr/bin/',b'/bin/',b'/usr/local/bin/'))]
 out['logs'][name]={'size_bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),'fixed_markers_present':[v.decode() for v in tokens if v in data],'known_source_frames':frames,'known_missing_binaries':missing}
pytest='28f094bb-0d90-48ee-a72e-881b70473b71';manifest=json.loads(raw(root/'store/rc7/evidence'/pytest/'manifest.json'));task=manifest['subject']['task_id'];assert re.fullmatch('[0-9a-f-]{36}',task)
observation=json.loads(raw(root/'store/rc7/evidence'/pytest/task/'observation.json'));counts=observation['coverage']['pytest'];assert set(counts)=={'records','failures','errors','skipped'} and all(type(v)is int or v is None for v in counts.values());out['pytest_formal_counts']=counts
print(json.dumps(out))
'''

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args()
 if not a.execute:print(json.dumps({'prepared_only':True,'task_io':0}));return 0
 r=run_python(SCRIPT,label='read-fixed-rc7-paperless-initialization-failure',timeout_seconds=30);out={k:r[k] for k in ('exit_code','timed_out','diagnostics')}
 if r['exit_code']==0:out['diagnosis']=json.loads(r['stdout'])
 print(json.dumps(out,ensure_ascii=False));return 0 if r['exit_code']==0 else 1

if __name__=='__main__':raise SystemExit(main())
