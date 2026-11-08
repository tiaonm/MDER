"""Finite §11 preparation: original Paperless image + official bookworm gpg.

No arbitrary package, base image, repository, application, source or command
input. Default is inert. APT only downloads in a disposable preparation domain;
the derivative is built offline from the frozen exact deb bytes. No application
code is mounted or imported, and no service, DB or target is contacted.
"""
from __future__ import annotations
import argparse
from datetime import datetime,timezone
import hashlib,json,os,re,shutil,signal,sys,time
from pathlib import Path
from uuid import uuid4

ROOT=Path('/srv/quality-platform-d4-6a76cca0b89a')
BASE='sha256:364480d769f9b8eb1b0cd93d1429c085cdec3047a39215bcecc264054a30c5af'
BASELINE='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
APPROVAL='6caa5882f11dd1eaba86d5840b1c36bfb522e5509da8c6499fa70597fd20f124'
SPEC='a9e4554948ef74d2d66b232e352f918fdffb2edd38ff1a77aad89c3df94c88e4'
KEYRING='506b815cbb32d9b6066b4a2aa524071e071761e7e7f68c3ac74f3061ba852017'
RECIPE_SHA='30c352aec9ac48931f9885e5b6398fe7e078094b6772d008c1b61528143e020e'

def require(value,code):
 if not value:raise ValueError(code)

def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(v):return (json.dumps(v,ensure_ascii=False,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
def raw(path,maximum=32*1024*1024):
 p=Path(path);require(p.is_relative_to(ROOT) and not any(v.is_symlink() for v in (p,*p.parents)),'GPG_OWNED_ORDINARY_PATH_REQUIRED')
 require(p.is_file() and p.stat().st_size<=maximum,'GPG_BOUNDED_FILE_REQUIRED');return p.read_bytes()
def put(p,b):
 with Path(p).open('xb') as s:s.write(b);s.flush();os.fsync(s.fileno())
def save(p,v):put(p,canonical(v))
def reference(p):return {'path':str(p),'sha256':sha(raw(p))}

INVENTORY=r'''
import hashlib,importlib.metadata,json,os,pathlib,re,stat,subprocess,sys,time
time.sleep(1)
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
site=pathlib.Path('/usr/local/lib/python3.12/site-packages');base=pathlib.Path('/usr/local')
files={};interpreter={};links={};parsers={}
for p in sorted(base.rglob('*')):
 s=p.lstat();name=p.relative_to(base).as_posix()
 if stat.S_ISLNK(s.st_mode):links[name]=os.readlink(p)
 elif stat.S_ISREG(s.st_mode):
  if p.is_relative_to(site):files[p.relative_to(site).as_posix()]=digest(p)
  else:interpreter[name]=digest(p)
 elif not stat.S_ISDIR(s.st_mode):raise RuntimeError('unexpected Python file kind')
for p in sorted(pathlib.Path('/opt/d4-parser').rglob('*')):
 if p.is_symlink():raise RuntimeError('parser link denied')
 if p.is_file():parsers[p.relative_to('/opt/d4-parser').as_posix()]=digest(p)
normalize=lambda v:re.sub('[-_.]+','-',v).lower()
installed={}
for d in importlib.metadata.distributions(path=[str(site)]):
 n=normalize(d.metadata['Name']);assert n not in installed;installed[n]=d.version
assert len(EXPECTED)==133 and all(installed.get(k)==v for k,v in EXPECTED.items())
args=['/usr/bin/dpkg-query','-W','-f=${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Status}\n']
r=subprocess.run(args,capture_output=True,timeout=10);assert r.returncode==0
system={}
for line in r.stdout.decode().splitlines():
 n,v,a,status=line.split('\t');assert status=='installed';n=n.split(':')[0];assert n not in system;system[n]={'version':v,'architecture':a}
v={'schema':'d4-gpg-environment-inventory/v1','site_packages_files':files,'interpreter_files':interpreter,
 'python_symlinks':links,'parser_files':parsers,'locked_distributions':EXPECTED,'installed_distributions':installed,
 'system_packages':system,'python_version':sys.version,'project_executions':0}
if GPG_CHECK:
 r=subprocess.run(['/usr/bin/gpg','--version'],capture_output=True,timeout=5);assert r.returncode==0
 line=r.stdout.decode().splitlines()[0];assert re.fullmatch(r'gpg \(GnuPG\) [0-9.]+',line)
 v['gpg_precheck']={'argv':['/usr/bin/gpg','--version'],'exit_code':0,'version_first_line':line,'application_executed':False}
pathlib.Path('/out',OUTPUT).write_text(json.dumps(v,sort_keys=True))
'''

PACKAGES=r'''
import hashlib,json,os,pathlib,re,shlex,subprocess,time
time.sleep(1)
out=pathlib.Path('/out');meta=out/'metadata';meta.mkdir();logs=out/'preparation-logs';logs.mkdir()
def sha(b):return hashlib.sha256(b).hexdigest()
def final(p):return PUBLIC+'/'+p.relative_to(out).as_posix()
def ref(p):return {'path':final(p),'sha256':sha(p.read_bytes())}
def save(p,v):
 with p.open('x') as s:json.dump(v,s,sort_keys=True,indent=2);s.write('\n');s.flush();os.fsync(s.fileno())
def run(argv,name,timeout=90,target=None):
 stdout=target or logs/(name+'.stdout');stderr=logs/(name+'.stderr')
 with stdout.open('xb') as o,stderr.open('xb') as e:r=subprocess.run(argv,stdout=o,stderr=e,timeout=timeout,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8','HOME':'/tmp','DEBIAN_FRONTEND':'noninteractive'})
 record={'argv':argv,'exit_code':r.returncode,'stdout':ref(stdout),'stderr':ref(stderr)};save(logs/(name+'.command.json'),record)
 if r.returncode:raise RuntimeError('GPG_PREPARATION_COMMAND_FAILED_'+name)
 return record,stdout
release={}
for line in pathlib.Path('/etc/os-release').read_text().splitlines():
 if '=' in line:
  k,v=line.split('=',1)
  if k in {'ID','VERSION_ID','VERSION_CODENAME'}:release[k]=shlex.split(v)[0]
assert release=={'ID':'debian','VERSION_ID':'12','VERSION_CODENAME':'bookworm'}
keyring=pathlib.Path('/usr/share/keyrings/debian-archive-keyring.gpg');assert sha(keyring.read_bytes())==KEYRING
source=pathlib.Path('/etc/apt/sources.list.d/debian.sources');assert sha(source.read_bytes())==SOURCES_SHA
assert not pathlib.Path('/etc/apt/sources.list').exists() and list(pathlib.Path('/etc/apt/sources.list.d').iterdir())==[source]
sources=source.read_text();assert sources.count('URIs: http://deb.debian.org/')==2
(out/'debian.sources').write_text(sources.replace('http://deb.debian.org/','https://deb.debian.org/'))
archives=out/'archives';archives.mkdir()
apt=['/usr/bin/apt-get','-o','Dir::Etc::sourcelist=/out/debian.sources','-o','Dir::Etc::sourceparts=-',
 '-o','APT::Sandbox::User=root','-o','Acquire::Languages=none','-o','Acquire::Retries=0',
 '-o','APT::Update::Error-Mode=any','-o','APT::Get::AllowUnauthenticated=false',
 '-o','Acquire::AllowInsecureRepositories=false','-o','Acquire::AllowDowngradeToInsecureRepositories=false',
 '-o','Dir::Cache::archives=/out/archives']
update,_=run(apt+['update'],'apt-update',180)
simulation,path=run(apt+['--simulate','--no-install-recommends','--no-upgrade','--no-remove','install','gpg'],'apt-simulate')
text=path.read_text();assert not re.search(r'^(Remv|Purg) ',text,re.M)
summary=re.search(r'([0-9]+) upgraded, ([0-9]+) newly installed, ([0-9]+) to remove',text)
assert summary and summary[1]=='0' and summary[3]=='0'
selected={}
for line in text.splitlines():
 if not line.startswith('Inst '):continue
 m=re.fullmatch(r'Inst ([a-z0-9][a-z0-9+.-]*)(?::(?:amd64|all))? \(([^ ]+) .* \[(amd64|all)\]\)',line)
 assert m and m[1] not in selected;selected[m[1]]={'version':m[2],'architecture':m[3]}
assert 'gpg' in selected and 1<=len(selected)<=16 and len(selected)==int(summary[2])
# --no-upgrade alone does not forbid dependency upgrades; the exact simulation
# and the existing dpkg rows jointly forbid each upgrade/removal before download.
before=json.loads((out/'inventory-before.json').read_text())['system_packages']
assert not(set(selected)&set(before))
download,_=run(apt+['--yes','--download-only','--no-install-recommends','--no-upgrade','--no-remove','install','gpg='+selected['gpg']['version']],'apt-download',180)
debfiles=list(archives.glob('*.deb'));assert len(debfiles)==len(selected)
actual={}
for number,p in enumerate(sorted(debfiles)):
 fields={}
 for key in ('Package','Version','Architecture'):
  _,f=run(['/usr/bin/dpkg-deb','--field',str(p),key],'deb-'+str(number)+'-'+key)
  fields[key]=f.read_text().strip()
 n=fields['Package'];assert n in selected and n not in actual and selected[n]=={'version':fields['Version'],'architecture':fields['Architecture']}
 actual[n]={'name':n,'version':fields['Version'],'architecture':fields['Architecture'],'filename':p.name,'size_bytes':p.stat().st_size,'sha256':sha(p.read_bytes()),'source':'upstream Debian binary package'}
metadata=[];signatures=[];matches={}
for repository,suite,prefix in [
 ('https://deb.debian.org/debian','bookworm','deb.debian.org_debian_dists_bookworm'),
 ('https://deb.debian.org/debian','bookworm-updates','deb.debian.org_debian_dists_bookworm-updates'),
 ('https://deb.debian.org/debian-security','bookworm-security','deb.debian.org_debian-security_dists_bookworm-security')]:
 original=pathlib.Path('/var/lib/apt/lists',prefix+'_InRelease');assert original.is_file()
 release_file=meta/(prefix+'_InRelease');release_file.write_bytes(original.read_bytes());release_hash=sha(release_file.read_bytes())
 check,stdout=run(['/usr/bin/gpgv','--keyring',str(keyring),'--status-fd','1',str(original)],'verify-'+suite)
 fingerprints=re.findall(r'^\[GNUPG:\] VALIDSIG ([A-F0-9]{40}) ',stdout.read_text(),re.M);assert fingerprints
 signatures.append({'inrelease_sha256':release_hash,**check,'valid_signer_fingerprints':fingerprints})
 metadata.append({'path':final(release_file),'sha256':release_hash,'role':'InRelease','repository_uri':repository,'suite':suite,'size_bytes':release_file.stat().st_size})
 packed=pathlib.Path('/var/lib/apt/lists',prefix+'_main_binary-amd64_Packages.lz4');assert packed.is_file()
 packages=meta/(prefix+'_Packages');run(['/usr/lib/apt/apt-helper','cat-file',str(packed)],'unpack-'+suite,30,target=packages)
 data=packages.read_bytes();assert len(data)<=128*1024*1024
 entry=re.findall(r'^ ([a-f0-9]{64})\s+([0-9]+)\s+main/binary-amd64/Packages$',release_file.read_text(),re.M)
 assert len(entry)==1 and entry[0]==(sha(data),str(len(data)))
 index_hash=sha(data);metadata.append({'path':final(packages),'sha256':index_hash,'role':'Packages','repository_uri':repository,'suite':suite,
  'release_sha256':release_hash,'release_entry_path':'main/binary-amd64/Packages','size_bytes':len(data)})
 for paragraph in data.split(b'\n\n'):
  line=paragraph.split(b'\n',1)[0]
  if not line.startswith(b'Package: '):continue
  n=line[9:].decode()
  if n not in actual:continue
  fields={}
  for row in paragraph.splitlines():
   if b': ' in row and not row.startswith(b' '):
    k,v=row.split(b': ',1)
    if k in {b'Package',b'Version',b'Architecture',b'Filename',b'SHA256',b'Size'}:fields[k.decode()]=v.decode()
  item=actual[n]
  if (fields.get('Version'),fields.get('Architecture'),fields.get('SHA256'),fields.get('Size'))!=(item['version'],item['architecture'],item['sha256'],str(item['size_bytes'])):continue
  filename=fields['Filename'];assert filename.startswith('pool/') and '..' not in filename.split('/') and re.fullmatch('[A-Za-z0-9_./+~:-]+',filename)
  matches.setdefault(n,{**item,'repository_uri':repository,'package_index_sha256':index_hash,'repository_filename':filename,'url':repository+'/'+filename})
assert set(matches)==set(actual)
evidence={'schema':'d4-gpg-official-repository-evidence/v1','keyring':{'image_id':BASE,'path':str(keyring),'sha256':KEYRING},
 'metadata':metadata,'signature_verifications':signatures,'apt_update':update,'apt_simulation':simulation,'apt_download':download,
 'original_source':{'path':str(source),'sha256':SOURCES_SHA},'source_transport_change_only':'http to https on same two official URIs'}
save(out/'repository-evidence.json',evidence)
inputs={'schema':'d4-gpg-official-debian-package-inputs/v1','base_image_id':BASE,'os_release':release,'requested_packages':['gpg'],
 'install_recommends':False,'upgraded':[],'removed':[],'packages':sorted(matches.values(),key=lambda p:p['name']),
 'repository_evidence':ref(out/'repository-evidence.json'),'frozen_before_install':True,'project_executions':0,'source_builds':0}
save(out/'package-inputs.json',inputs)
'''

class Preparation:
 def __init__(self,args,Job,process_identity):
  self.args,self.identity=args,process_identity;self.job=Job(args.job)
  self.job.labels={'quality-platform.preparation.d4.session':'6a76cca0b89a','quality-platform.preparation.d4.gpg-job':args.job.name}
  self.folder=ROOT/'system-dependencies/paperless-gpg-v1'/args.job.name.removeprefix('gpg-environment-')
  require(not any(v.is_symlink() for v in (self.folder,*self.folder.parents)),'GPG_OUTPUT_LINK_DENIED')
  self.folder.mkdir(mode=0o700,parents=True,exist_ok=False);self.cleanups=[];self.actions=0
 def container(self,label,script,*,network=False,root_user=False):
  job=self.job;name='d4-'+self.args.job.name+'-'+label
  argv=['create','--pull','never','--name',name,'--network','bridge' if network else 'none','--ipc','none',
   '--user','0:0' if root_user else '10001:10001','--cap-drop','ALL','--security-opt','no-new-privileges',
   '--pids-limit','64','--memory','1536m','--cpus','2','--mount','type=bind,src='+str(self.folder)+',dst=/out',
   '--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=32m,mode=1777','--entrypoint','/usr/local/bin/python']
  if not root_user:argv+=['--read-only']
  for k,v in job.labels.items():argv+=['--label',k+'='+v]
  image=getattr(self,'image',BASE) if label=='after' else BASE
  argv += [image,'-I','-S','-B','-c',script]
  save(self.args.job/(label+'-create-intent.json'),{'argv':argv,'application_inputs':[],'application_executions':0})
  job.creation_attempted=True;cid=job.docker(argv).stdout.decode().strip();i=json.loads(job.docker(['inspect',cid]).stdout)[0]
  job.handle={'id':i['Id'],'created':i['Created'],'image':image,'name':name};save(self.args.job/(label+'-handle.json'),job.handle)
  try:
   job.owned();job.docker(['start',cid]);state=job.owned()['State'];job.original=self.identity(state['Pid']);require(job.original is not None,'GPG_ORIGINAL_PREPARATION_PID_REQUIRED')
   save(self.args.job/(label+'-original-process.json'),job.original);end=time.monotonic()+(420 if network else 120)
   while job.owned()['State']['Running'] and time.monotonic()<end:time.sleep(.3)
   state=job.owned()['State'];require(not state['Running'] and state['ExitCode']==0,'GPG_PREPARATION_DID_NOT_EXIT_ZERO')
  finally:
   try:
    job.owned();job.docker(['logs','--tail','100',cid],allowed_failure=True)
   finally:job.close()
   self.cleanups.append({'label':label,**job.cleanup});save(self.args.job/(label+'-cleanup.json'),self.cleanups[-1])
   require(job.cleanup['confirmed'],'GPG_PREPARATION_CLEANUP_UNCONFIRMED')
   job.handle=None;job.creation_attempted=False;job.original=None;job.cleanup={'attempts':[],'confirmed':False}
 def execute(self):
  approval=ROOT/'approvals/paperless-gpg-v1/confirmation.json';require(sha(raw(approval))==APPROVAL,'GPG_APPROVAL_CHANGED')
  require(sha(raw(approval.with_name('specification-proposed.md')))==SPEC,'GPG_APPROVED_SPEC_CHANGED')
  a=json.loads(raw(approval));require(a['section']==11 and a['state']=='confirmed' and a['specification_sha256']==SPEC,'GPG_SCOPE_NOT_APPROVED')
  baseline=raw(ROOT/'baselines/platform-0.4.0rc7.json');require(sha(baseline)==BASELINE,'GPG_ORIGINAL_BASELINE_CHANGED')
  release=ROOT/'releases/platform-0.4.0rc7';expected=json.loads(baseline)['files']
  require(len(expected)==46 and {p.relative_to(release).as_posix():sha(raw(p)) for p in release.rglob('*') if p.is_file()}==expected,'GPG_FROZEN_PLATFORM_CHANGED')
  recipe_raw=raw(ROOT/'dependency-wheelhouse/20261022T174852Z-3027cc09/paperless.expected-environment.json');require(sha(recipe_raw)==RECIPE_SHA,'GPG_ORIGINAL_LOCK_RECIPE_CHANGED')
  recipe=json.loads(recipe_raw);locked={p['name']:p['version'] for p in recipe['packages']};require(len(locked)==133,'GPG_ORIGINAL_133_DISTRIBUTIONS_REQUIRED')
  base_raw=self.job.docker(['image','inspect',BASE]).stdout;base=json.loads(base_raw);require(len(base)==1 and base[0]['Id']==BASE,'GPG_EXACT_ORIGINAL_IMAGE_REQUIRED')
  require(base[0]['Config'].get('User','') in ('','0','0:0','root'),'GPG_UNEXPECTED_BASE_USER')
  require(not any(k.startswith('quality-platform.d4.') for k in (base[0]['Config'].get('Labels') or {})),'GPG_BASE_RESERVED_EXECUTION_LABELS')
  put(self.folder/'base-image-inspect.json',base_raw);os.chmod(self.folder,0o777)
  before_code=INVENTORY.replace('EXPECTED',repr(locked)).replace('GPG_CHECK','False').replace('OUTPUT',repr('inventory-before.json'))
  self.container('before',before_code)
  before=json.loads(raw(self.folder/'inventory-before.json'))
  probe=ROOT/'operator-jobs/gpg-base-probe-20261024T111442Z-08cb883f/out/inventory.json';v=json.loads(raw(probe))
  require(v['os_release']=={'ID':'debian','VERSION_CODENAME':'bookworm','VERSION_ID':'12'} and len(v['apt_sources'])==1,'GPG_EXACT_BASE_DEBIAN_SOURCES_REQUIRED')
  sources_sha=sha(v['apt_sources']['/etc/apt/sources.list.d/debian.sources'].encode())
  package_code=PACKAGES.replace('PUBLIC',repr(str(self.folder))).replace('KEYRING',repr(KEYRING)).replace('BASE',repr(BASE)).replace('SOURCES_SHA',repr(sources_sha))
  self.container('packages',package_code,network=True,root_user=True)
  inputs=json.loads(raw(self.folder/'package-inputs.json'));require(inputs['frozen_before_install'] is True and inputs['upgraded']==inputs['removed']==[],'GPG_PACKAGE_INPUT_FREEZE_REQUIRED')
  require(inputs['requested_packages']==['gpg'] and inputs['base_image_id']==BASE and inputs['install_recommends'] is False,'GPG_FINITE_PACKAGE_REQUEST_REQUIRED')
  packages=inputs['packages'];require(1<=len(packages)<=16 and 'gpg' in {p['name'] for p in packages},'GPG_FINITE_DEPENDENCY_SET_REQUIRED')
  context=self.args.job/'context';context.mkdir();debs=context/'debs';debs.mkdir();paths=[]
  for p in packages:
   require(p['name'] not in before['system_packages'] and re.fullmatch('[a-z0-9][a-z0-9+.-]*',p['name']),'GPG_UPGRADE_OR_INVALID_PACKAGE_DENIED')
   filename=p['filename'];require(re.fullmatch(r'[A-Za-z0-9_.+%~:-]+\.deb',filename),'GPG_EXACT_ARCHIVE_NAME_REQUIRED')
   data=raw(self.folder/'archives'/filename,32*1024*1024);require(sha(data)==p['sha256'] and len(data)==p['size_bytes'],'GPG_FROZEN_DEB_BYTES_CHANGED')
   put(debs/filename,data);paths.append('/opt/d4-system-dependencies/'+filename)
  argv=['/usr/bin/dpkg','--install',*paths]
  dockerfile=('FROM '+BASE+'\nCOPY debs/ /opt/d4-system-dependencies/\nRUN '+json.dumps(argv)+'\n').encode()
  put(context/'Dockerfile',dockerfile)
  save(self.folder/'build-inputs.json',{'base_image_id':BASE,'package_inputs':reference(self.folder/'package-inputs.json'),'dockerfile_sha256':sha(dockerfile),'install_argv':argv,'network':'none','project_executions':0})
  build=['build','--network','none','--pull=false','--rm','--force-rm','--iidfile',str(self.args.job/'image-id')]
  for k,v in self.job.labels.items():build+=['--label',k+'='+v]
  build+=['--file',str(context/'Dockerfile'),str(context)];self.job.build_pending=True
  self.job.docker(build,timeout=180);self.job.build_pending=False;self.image=(self.args.job/'image-id').read_text().strip()
  require(re.fullmatch('sha256:[0-9a-f]{64}',self.image) and self.image!=BASE,'GPG_NEW_IMMUTABLE_DERIVATIVE_REQUIRED')
  inspected_raw=self.job.docker(['image','inspect',self.image]).stdout;inspected_all=json.loads(inspected_raw)
  require(len(inspected_all)==1,'GPG_SINGLE_DERIVATIVE_IMAGE_REQUIRED');inspected=inspected_all[0]
  require(inspected['Id']==self.image and not any(k.startswith('quality-platform.d4.') for k in (inspected['Config'].get('Labels') or {})),'GPG_NEW_IMAGE_IDENTITY_OR_LABEL_CHANGED')
  put(self.folder/'image-inspect.json',inspected_raw)
  after_code=INVENTORY.replace('EXPECTED',repr(locked)).replace('GPG_CHECK','True').replace('OUTPUT',repr('inventory-after.json'))
  self.container('after',after_code);after=json.loads(raw(self.folder/'inventory-after.json'))
  for name in ('site_packages_files','interpreter_files','python_symlinks','parser_files','locked_distributions','installed_distributions','python_version'):
   require(before[name]==after[name],'GPG_ORIGINAL_PYTHON_FILES_OR_VERSION_CHANGED')
  require(all(after['system_packages'].get(k)==v for k,v in before['system_packages'].items()),'GPG_EXISTING_SYSTEM_PACKAGES_CHANGED')
  added=set(after['system_packages'])-set(before['system_packages']);require(added=={p['name'] for p in packages},'GPG_UNEXPECTED_SYSTEM_PACKAGE_ADDED')
  require(all(after['system_packages'][p['name']]=={'version':p['version'],'architecture':p['architecture']} for p in packages),'GPG_INSTALLED_SYSTEM_VERSION_CHANGED')
  comparison={'schema':'d4-gpg-python-files-comparison/v1','before':reference(self.folder/'inventory-before.json'),'after':reference(self.folder/'inventory-after.json'),
   'locked_distributions_count':133,'site_packages_files_unchanged':True,'interpreter_and_parser_unchanged':True,'existing_system_packages_unchanged':True,
   'system_packages_added':sorted(added),'python_symlinks_unchanged':True,'successful':True}
  save(self.folder/'python-comparison.json',comparison)
  require(sha(raw(ROOT/'baselines/platform-0.4.0rc7.json'))==BASELINE and {p.relative_to(release).as_posix():sha(raw(p)) for p in release.rglob('*') if p.is_file()}==expected,'GPG_PLATFORM_CHANGED_DURING_PREPARATION')
  return {'image_id':self.image,'gpg_precheck':after['gpg_precheck'],'system_package_count':len(packages)}

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--job',type=Path);p.add_argument('--execute',action='store_true');args=p.parse_args(argv)
 if not args.execute:print(json.dumps({'prepared_only':True,'task_io':0,'package_installs':0,'project_executions':0}));return 0
 require(sys.platform=='linux' and sys.dont_write_bytecode and args.job is not None,'GPG_NATIVE_B_AND_EXPLICIT_JOB_REQUIRED')
 require(args.job.parent==ROOT/'operator-jobs' and re.fullmatch('gpg-environment-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}',args.job.name),'GPG_FIXED_JOB_PARENT_REQUIRED')
 from build_d4_builder_image import Job,process_identity
 preparation=Preparation(args,Job,process_identity);started=datetime.now(timezone.utc).isoformat();begin=time.monotonic();result={};error=None
 signal.signal(signal.SIGALRM,lambda *_:(_ for _ in ()).throw(TimeoutError('bounded preparation job expired')));signal.alarm(900)
 try:result=preparation.execute()
 except Exception as exc:error=str(exc) if isinstance(exc,ValueError) and re.fullmatch('GPG_[A-Z0-9_]+',str(exc)) else type(exc).__name__
 finally:
  signal.alarm(0);preparation.job.close();cleanup={'containers':preparation.cleanups,'final':preparation.job.cleanup,
   'confirmed':preparation.job.cleanup['confirmed'] and all(v['confirmed'] for v in preparation.cleanups)}
  result.update(schema='d4-gpg-environment-preparation-result/v1',started_at=started,finished_at=datetime.now(timezone.utc).isoformat(),
   machine_elapsed_seconds=round(time.monotonic()-begin,6),error=error,cleanup=cleanup,project_executions=0,source_builds=0)
  result['successful']=error is None and 'image_id' in result and cleanup['confirmed'];save(preparation.folder/'result.json',result)
 if result['successful']:
  manifest={'schema':'d4-paperless-system-dependency-environment/v1','variant':'rc7-gpg-v1','project_ref':'paperless','environment_ref':'environment:d4-paperless-py312-v2',
   'platform_binding':{'execution_platform_version':'0.4.0rc7','execution_baseline_sha256':BASELINE},
   'approval':reference(ROOT/'approvals/paperless-gpg-v1/confirmation.json'),'base_image_id':BASE,'image_id':result['image_id'],
   'image_inspect':reference(preparation.folder/'image-inspect.json'),'system_package_inputs':reference(preparation.folder/'package-inputs.json'),
   'python_comparison':reference(preparation.folder/'python-comparison.json'),'preparation_result':reference(preparation.folder/'result.json'),
   'cleanup_confirmed':True,'project_executions':0,'source_builds':0}
  save(preparation.folder/'environment.json',manifest);result['manifest']=reference(preparation.folder/'environment.json')
 print(json.dumps({k:result.get(k) for k in ('successful','image_id','system_package_count','error','manifest')}|{'cleanup_confirmed':cleanup['confirmed'],'result':str(preparation.folder/'result.json')}));return 0 if result['successful'] else 1

if __name__=='__main__':raise SystemExit(main())
