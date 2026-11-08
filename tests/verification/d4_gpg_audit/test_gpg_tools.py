# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Local, explicitly synthetic preparation records plus preserved public bytes.

No service, package, source project, container, target or network is executed.
Recorded signature fixtures exercise attribution/binding, not cryptography.
"""
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from uuid import uuid4
import zipfile

from verification.d4_gpg_audit import bindings as gpg
from verification.d4_gpg_audit import audit_d4_rc7_gpg as audit
from verification.d4_gpg_audit import collect_d4_rc7_gpg as collect
from verification.d4_gpg_audit import retirement_guard as guard

LOCAL=Path(__file__).resolve().parents[3]
FIXTURES=Path(__file__).resolve().parent/'fixtures'
sys.path.insert(0,str(LOCAL/'releases/platform-0.4.0rc7/src'))
from quality_platform.d4_junit import observe_pytest

def raw(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()

def schema_package(source,*,kind='openapi'):
 run,task=str(uuid4()),str(uuid4());prefix='evidence/'+run+'/';path=task+'/contract/source.json'
 manifest={'schema':'d4-evidence-manifest/v1','kind':kind,'subject':{'run_id':run,'task_id':task,'execution_platform_version':collect.VERSION},
  'files':[{'path':path,'size_bytes':len(source),'sha256':gpg.sha(source)}]}
 files={prefix+'manifest.json':raw(manifest),prefix+path:source,'report.md':('[source](./'+prefix+path+')\n').encode(),
  'report_context.json':raw({'run':{'run_id':run,'execution_platform_version':collect.VERSION}})}
 memory=io.BytesIO()
 with zipfile.ZipFile(memory,'w',compression=zipfile.ZIP_DEFLATED) as package:
  for name,value in files.items():package.writestr(name,value)
 return memory.getvalue()

class PreparationFixture:
 def __init__(self):
  self.files={};self.parent=gpg.ROOT/'system-dependencies/paperless-gpg-v1/20261024T120000Z-1234abcd'
  self.root=gpg.ROOT/'environment-preparations/rc7-gpg-v1/20261024T120000Z-1234abcd'
  self.new=json.loads((FIXTURES/'input-baseline.json').read_bytes())
  self.old=json.loads((FIXTURES/'original-readiness.json').read_bytes())
  self.inputs={
   'baseline':self.put(gpg.ROOT/'input-baselines/rc7-gpg-v1.json',(FIXTURES/'input-baseline.json').read_bytes()),
   'original_readiness_baseline':self.put(gpg.ROOT/'input-baselines/readiness15-v1.json',(FIXTURES/'original-readiness.json').read_bytes()),
   'approval':self.put(gpg.ROOT/'approvals/paperless-gpg-v1/confirmation.json',(FIXTURES/'confirmation.json').read_bytes()),
   'specification':self.put(gpg.ROOT/'approvals/paperless-gpg-v1/specification-proposed.md',(FIXTURES/'specification-proposed.md').read_bytes())}
  self.image='sha256:'+'e'*64
  self.pkg={'name':'gpg','version':'1-fixture','architecture':'amd64','filename':'gpg.deb','repository_filename':'pool/main/g/gpg/gpg.deb',
   'url':'https://deb.debian.org/debian/pool/main/g/gpg/gpg.deb','size_bytes':3,'sha256':gpg.sha(b'deb'),
   'source':'upstream Debian binary package','repository_uri':'https://deb.debian.org/debian'}
  self.put(self.parent/'archives/gpg.deb',b'deb')
  index=('Package: gpg\nVersion: 1-fixture\nArchitecture: amd64\nFilename: pool/main/g/gpg/gpg.deb\nSize: 3\nSHA256: '+self.pkg['sha256']+'\n\n').encode()
  index_ref=self.put(self.parent/'Packages',index);self.pkg['package_index_sha256']=index_ref['sha256']
  release=('-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nSHA256:\n '+gpg.sha(index)+' '+str(len(index))+' main/binary-amd64/Packages\n').encode()
  release_ref=self.put(self.parent/'InRelease',release)
  empty=self.put(self.parent/'empty.log',b'');status=self.put(self.parent/'gpgv.stdout',('[GNUPG:] VALIDSIG '+'A'*40+' fixture\n').encode())
  repo={'schema':'d4-gpg-official-repository-evidence/v1','keyring':{'image_id':gpg.PAPERLESS_OLD_IMAGE,
   'path':'/usr/share/keyrings/debian-archive-keyring.gpg','sha256':'506b815cbb32d9b6066b4a2aa524071e071761e7e7f68c3ac74f3061ba852017'},
   'metadata':[{**release_ref,'role':'InRelease','repository_uri':'https://deb.debian.org/debian','suite':'bookworm','size_bytes':len(release)},
    {**index_ref,'role':'Packages','repository_uri':'https://deb.debian.org/debian','suite':'bookworm','size_bytes':len(index),
     'release_sha256':release_ref['sha256'],'release_entry_path':'main/binary-amd64/Packages'}],
   'signature_verifications':[{'inrelease_sha256':release_ref['sha256'],'exit_code':0,'argv':['/usr/bin/gpgv','--keyring','/usr/share/keyrings/debian-archive-keyring.gpg','--status-fd','1',release_ref['path']],
    'stdout':status,'stderr':empty,'valid_signer_fingerprints':['A'*40]}],
   'apt_update':{'argv':['/usr/bin/apt-get','update'],'exit_code':0,'stdout':empty,'stderr':empty}}
  self.repository=repo
  self.packages={'schema':'d4-gpg-official-debian-package-inputs/v1','base_image_id':gpg.PAPERLESS_OLD_IMAGE,
   'os_release':{'ID':'debian','VERSION_ID':'12','VERSION_CODENAME':'bookworm'},'requested_packages':['gpg'],'install_recommends':False,
   'upgraded':[],'removed':[],'packages':[self.pkg],'repository_evidence':self.put(self.parent/'repository-evidence.json',raw(repo)),'frozen_before_install':True}
  self.before={'schema':'d4-gpg-environment-inventory/v1','site_packages_files':{'fixed.py':'a'*64},'interpreter_files':{'bin/python3.12':'b'*64},
   'parser_files':{'yaml/__init__.py':'c'*64},'locked_distributions':{'package-'+str(n):'1' for n in range(133)},
   'system_packages':{'base':{'version':'1','architecture':'amd64'}},'python_symlinks':{'bin/python':'python3'},'python_version':'3.12.15 fixture',
   'project_executions':0,'installed_distributions':{**{'package-'+str(n):'1' for n in range(133)},'pip':'tool-1'}}
  self.after=deepcopy(self.before);self.after['system_packages']['gpg']={'version':'1-fixture','architecture':'amd64'}
  self.after['gpg_precheck']={'application_executed':False,'argv':['/usr/bin/gpg','--version'],'exit_code':0,'version_first_line':'gpg (GnuPG) 1'}
  self.compare={'schema':'d4-gpg-python-files-comparison/v1','before':self.put(self.parent/'before.json',raw(self.before)),
   'after':self.put(self.parent/'after.json',raw(self.after)),'locked_distributions_count':133,
   'site_packages_files_unchanged':True,'interpreter_and_parser_unchanged':True,'python_symlinks_unchanged':True,'existing_system_packages_unchanged':True,
   'system_packages_added':['gpg'],'successful':True}
  inspect_ref=self.put(self.parent/'image-inspect.json',raw([{'Id':self.image,'Config':{'Env':[]}}]))
  self.env={'schema':'d4-paperless-system-dependency-environment/v1','variant':gpg.VARIANT,'project_ref':'paperless','environment_ref':'environment:d4-paperless-py312-v2',
   'platform_binding':{'execution_platform_version':gpg.VERSION,'execution_baseline_sha256':gpg.BASELINE},'approval':self.inputs['approval'],
   'base_image_id':gpg.PAPERLESS_OLD_IMAGE,'image_id':self.image,'image_inspect':inspect_ref,
   'system_package_inputs':self.put(self.parent/'package-inputs.json',raw(self.packages)),
   'python_comparison':self.put(self.parent/'python-comparison.json',raw(self.compare)),
   'preparation_result':self.put(self.parent/'result.json',raw({'schema':'d4-gpg-environment-preparation-result/v1','successful':True,'cleanup':{'confirmed':True},
    'image_id':self.image,'project_executions':0,'source_builds':0,'system_package_count':1,'gpg_precheck':self.after['gpg_precheck']})),
   'cleanup_confirmed':True,'project_executions':0,'source_builds':0}
  self.binding={'schema':'d4-gpg-v1-environment-binding/v1','platform_binding':{**self.env['platform_binding'],'platform_files':46},
   'environment_revision':gpg.VARIANT,'database':'quality_d4_rc7_gpg_v1','roots':{k:str(gpg.ROOT/k/gpg.VARIANT) for k in gpg.ROOT_NAMES},'inputs':self.inputs,
   'registry':self.put(self.root/'registry.ready.json',raw({'schema':'d4-registry/v1','projects':{p:{'prepared':True,'environment':{'image_digest':image}}
    for p,image in [('inventree',gpg.INVENTREE_IMAGE),('paperless',self.image)]}})),
   'settings':{role:self.put(path,raw({'fixture':role})) for role,path in {'control':gpg.ROOT/'control-secrets'/gpg.VARIANT/'settings.ready-v1.json',
    **{p:gpg.ROOT/'supervisor-secrets'/gpg.VARIANT/p/'settings.ready-v1.json' for p in ('inventree','paperless')}}.items()},
   'images':{'inventree':{'image_digest':gpg.INVENTREE_IMAGE,'image_inspect':self.put(self.parent/'inventree-inspect.json',raw([{'Id':gpg.INVENTREE_IMAGE}]))},
    'paperless':{'image_digest':self.image,'image_inspect':inspect_ref,'provenance':self.put(self.parent/'environment.json',raw(self.env))}},
   'original_profile':self.put(gpg.ROOT/'profile-preparation.rc7-gpg-v1.json',raw({'fixture':'profile'})),
   'manifest':self.put(self.root/'manifest.json',raw({'fixture':'environment'}))}
 def put(self,path,value):
  self.files[str(path)]=value;return {'path':str(path),'sha256':gpg.sha(value)}
 def read(self,path):return self.files[str(path)]
 def update(self,name,value):
  self.env[name]=self.put(self.parent/('package-inputs.json' if name=='system_package_inputs' else 'python-comparison.json'),raw(value))
  self.binding['images']['paperless']['provenance']=self.put(self.parent/'environment.json',raw(self.env))

class GPGToolsTests(unittest.TestCase):
 def setUp(self):self.fixture=PreparationFixture()
 def test_all_prepare_defaults_have_zero_task_io(self):
  with patch.object(Path,'read_bytes',side_effect=AssertionError('task read')),redirect_stdout(io.StringIO()):
   self.assertEqual(audit.main([]),0);self.assertEqual(collect.main(['--phase','normal']),0);self.assertEqual(guard.main([]),0)
 def test_missing_real_retirement_identity_is_denied_before_any_io(self):
  with patch.object(Path,'read_bytes',side_effect=AssertionError('task read')),self.assertRaisesRegex(ValueError,'not yet bound'):guard.main(['--execute'])
 def test_fixed_binding_positive_and_no_old_database_root_or_baseline_reuse(self):
  gpg.validate_binding(self.fixture.binding,self.fixture.read)
  for name,value in [('database','quality_d4_rc7'),('environment_revision','rc7'),('platform_binding',{'execution_platform_version':'0.4.0rc8'})]:
   changed=deepcopy(self.fixture.binding);changed[name]=value
   with self.subTest(name=name),self.assertRaises(gpg.BindingError):gpg.validate_binding(changed,self.fixture.read)
 def test_same_platform_does_not_allow_old_scope_store_or_changed_image_binding(self):
  changed=deepcopy(self.fixture.binding);changed['roots']['store']=str(gpg.ROOT/'store/rc7')
  with self.assertRaises(gpg.BindingError):gpg.validate_binding(changed,self.fixture.read)
  changed=deepcopy(self.fixture.binding);changed['images']['paperless']['image_digest']=gpg.PAPERLESS_OLD_IMAGE
  with self.assertRaises(gpg.BindingError):gpg.validate_binding(changed,self.fixture.read)
 def test_only_paperless_environment_ref_byte_patch_is_permitted(self):
  for project in ('inventree','paperless'):
   raws={f:(FIXTURES/'projects'/project/f).read_bytes() for f in ('startup.yaml','identity_data.yaml','business_rules.yaml')}
   gpg.validate_config(project,raws,self.fixture.new)
   raws['startup.yaml']+=b'# extra adjustment\n'
   with self.assertRaises(gpg.BindingError):gpg.validate_config(project,raws,self.fixture.new)
 def test_source_provenance_recomputes_all_maps_and_keeps_debian_distinct(self):
  result=gpg.validate_provenance(self.fixture.binding,self.fixture.read)
  self.assertEqual(result['source'],'upstream Debian binary package');self.assertFalse(result['independent_repository_signature_verification'])
  self.assertEqual(result['locked_distributions'],133)
 def test_claimed_success_cannot_hide_python_byte_or_old_system_package_change(self):
  for key in ('site_packages_files','interpreter_files','parser_files','system_packages','python_symlinks','installed_distributions','python_version'):
   fixture=PreparationFixture();changed=deepcopy(fixture.after)
   if key=='system_packages':changed[key]['base']['version']='upgraded'
   elif key=='python_version':changed[key]+=' altered'
   elif key=='installed_distributions':changed[key]['pip']='tool-2'
   else:changed[key][next(iter(changed[key]))]='f'*64
   compare=deepcopy(fixture.compare);compare['after']=fixture.put(fixture.parent/'after.json',raw(changed));fixture.update('python_comparison',compare)
   with self.subTest(key=key),self.assertRaises(gpg.BindingError):gpg.validate_provenance(fixture.binding,fixture.read)
 def test_official_repository_package_sha_and_finite_closure_are_not_booleans(self):
  for key,value in [('repository_uri','https://deb.debian.org.attacker.invalid/debian'),('sha256','a'*64),('version','changed')]:
   fixture=PreparationFixture();packages=deepcopy(fixture.packages);packages['packages'][0][key]=value;fixture.update('system_package_inputs',packages)
   with self.subTest(key=key),self.assertRaises(gpg.BindingError):gpg.validate_provenance(fixture.binding,fixture.read)
 def test_recorded_signature_status_and_signed_package_index_digest_are_required(self):
  for field in ('signature','index'):
   fixture=PreparationFixture();repo=deepcopy(fixture.repository)
   if field=='signature':repo['signature_verifications'][0]['valid_signer_fingerprints']=['B'*40]
   else:repo['metadata'][1]['release_entry_path']='other/Packages'
   packages=deepcopy(fixture.packages);packages['repository_evidence']=fixture.put(fixture.parent/'repository-evidence.json',raw(repo));fixture.update('system_package_inputs',packages)
   with self.subTest(field=field),self.assertRaises(gpg.BindingError):gpg.validate_provenance(fixture.binding,fixture.read)
 def test_old_public_failure_originals_are_fixed_and_retain_exact_bytes(self):
  raw_record=(Path(__file__).parent/'prior-failure-retention.json').read_bytes();base=FIXTURES/'prior-failure-files'
  def reader(path):return (base/Path(*gpg.reference({'path':path,'sha256':'a'*64}).relative_to(gpg.ROOT).parts)).read_bytes()
  result=gpg.validate_old_failure(raw_record,reader);self.assertFalse(result['counted_toward_new_exit'])
  with self.assertRaises(gpg.BindingError):gpg.validate_old_failure(raw_record+b' ',reader)
 def test_pytest_errors_cannot_pass_with_completed_core_or_zero_failures(self):
  project='paperless';class_name='src.documents.tests.test_api_documents.TestDocumentApi';name='test_tag_color_default'
  xml=('<testsuite><testcase classname="'+class_name+'" name="'+name+'"/></testsuite>').encode()
  report={'entry':'pytest','error':None,'coverage':{'pytest':{'records':1,'failures':0,'errors':0,'skipped':0}},
   'checks':[{'unit':'JUnit记录','name':name,'target':class_name,'actual':'passed','started':True,'observation':'观察一致'}]}
  gpg.validate_pytest_oracle(project,{'exit_code':0,'exit_reason':'exited'},xml,report,observe_pytest)
  bad=xml.replace(b'/>',b'><error message="setup"/></testcase>')
  with self.assertRaises(gpg.BindingError):gpg.validate_pytest_oracle(project,{'exit_code':0,'exit_reason':'exited'},bad,report,observe_pytest)
  with self.assertRaises(gpg.BindingError):gpg.validate_pytest_oracle(project,{'exit_code':1,'exit_reason':'exited'},xml,report,observe_pytest)
 def test_pytest_wrong_node_or_false_committed_coverage_is_denied(self):
  xml=b'<testsuite><testcase classname="wrong" name="test_tag_color_default"/></testsuite>'
  with self.assertRaises(gpg.BindingError):gpg.validate_pytest_oracle('paperless',{'exit_code':0,'exit_reason':'exited'},xml,{},observe_pytest)
 def test_only_new_variant_acceptance_and_audit_paths_can_be_collected(self):
  path=str(gpg.ROOT/'acceptance/rc7-gpg-v1/inventree/20261024T120000Z-1234abcd/result.json')
  collect.validate_result_path(path,'normal')
  with self.assertRaises(ValueError):collect.validate_result_path(path.replace('rc7-gpg-v1','rc7'),'normal')
  collect.audit_reference(str(gpg.ROOT/'database-audits/rc7-gpg-v1/first-project/20261024T120000Z-1234abcd/result.json'),'a'*64)
 def test_selection_cannot_reuse_old_schema_or_add_runs(self):
  runs=[str(uuid4()) for _ in range(4)];value={'schema':'d4-rc7-gpg-final-selection/v1','phase':'first-project','platform_version':gpg.VERSION,'baseline_sha256':gpg.BASELINE,
   'projects':{'inventree':{'workspace_id':str(uuid4()),'scope_id':str(uuid4()),'runs':[{'run_id':r,'entry':e,'baseline_run_id':runs[2] if n==3 else None} for n,(r,e) in enumerate(zip(runs,['pytest','openapi','flow','flow']))]}}}
  self.assertEqual(len(audit.validate_selection(value)),4);value['schema']='d4-rc7-final-selection/v1'
  with self.assertRaises(audit.AuditError):audit.validate_selection(value)
 def test_missing_package_origin_or_failed_build_cleanup_denies_prepared_claim(self):
  for key in ('system_package_inputs','python_comparison','preparation_result'):
   fixture=PreparationFixture();fixture.env.pop(key);fixture.binding['images']['paperless']['provenance']=fixture.put(fixture.parent/'environment.json',raw(fixture.env))
   with self.subTest(key=key),self.assertRaises(gpg.BindingError):gpg.validate_provenance(fixture.binding,fixture.read)
 def test_unchanged_schema_metadata_exception_remains_exact_kind_task_path_only(self):
  document={'openapi':'3.0.3','paths':{},'components':{'schemas':{'User':{'type':'object','properties':{'password':{'type':'string','writeOnly':True}}}}}}
  source=raw(document);source+=b' '*(collect.MAX_MEMBER+100-len(source))
  checked=collect.inspect_package(schema_package(source),'normal')
  self.assertTrue(any(row['sha256']==gpg.sha(source) for row in checked['members']))
  with self.assertRaises(ValueError):collect.inspect_package(schema_package(source,kind='flow'),'normal')
  document['components']['schemas']['User']['properties']['password']['example']='explicit-test-secret'
  self.assertIsNotNone(collect.public_issue(collect.encoded(document),'source.json',schema_source=True))
 def test_ready_gate_rejects_missing_junit_or_five_budget_checks_in_audit(self):
  runs=[str(uuid4()) for _ in range(4)]
  value={'schema':'d4-rc7-gpg-final-database-audit/v1','platform_version':gpg.VERSION,'baseline_sha256':gpg.BASELINE,'platform_files':46,
   'environment_revision':gpg.VARIANT,'phase':'first-project','exit_satisfied':True,'fatal_error':None,'scope_ids':[str(uuid4())],
   'run_ids':runs,'runs':[{'run_id':run,'execution_state':'completed','cleanup_state':'cleaned'} for run in runs],
   'checks':[{'name':name,'run_id':run,'status':'passed'} for run in runs for name in guard.PER_RUN]
    +[{'name':name,'run_id':None,'status':'passed'} for name in guard.GLOBAL],
   'summary':{'passed':4*len(guard.PER_RUN)+len(guard.GLOBAL),'failed':0}}
  guard.validate_audit(value)
  value['checks']=[c for c in value['checks'] if c['name']!='normal_rc7_gpg_original_pytest_node_really_passes_without_junit_errors_or_skips']
  with self.assertRaises(ValueError):guard.validate_audit(value)

if __name__=='__main__':unittest.main(verbosity=2)
