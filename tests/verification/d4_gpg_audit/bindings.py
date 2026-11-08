"""Fixed RC7 GnuPG environment references; no I/O on import or caller limits.

The trusted auditor supplies the bounded, link-denying reader. This module
does not install packages, execute a source, connect to a service or infer facts
from an image name. Missing preparation facts deny execution.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import PurePosixPath
import re
from urllib.parse import urlsplit,unquote

ROOT=PurePosixPath('/srv/quality-platform-d4-6a76cca0b89a')
VARIANT='rc7-gpg-v1'
VERSION='0.4.0rc7'
BASELINE='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
INPUT_SHA='50b8e0e8f89234c7f5506e1cdbdfde4f385f6c9513812f19d75b6671614585cc'
OLD_INPUT_SHA='fe901e0fcaaf2c7ce866912478e6c1140f2996eb59985ba5ea7fdab02306c532'
APPROVAL_SHA='6caa5882f11dd1eaba86d5840b1c36bfb522e5509da8c6499fa70597fd20f124'
SPEC_SHA='a9e4554948ef74d2d66b232e352f918fdffb2edd38ff1a77aad89c3df94c88e4'
OLD_RETENTION_SHA='b935a33b5ff0f7eeb9d50921cc4dde308a3a5a09ca290dd9f0ff15db2df374a2'
INVENTREE_IMAGE='sha256:d853e2da72b65e6068e5f58562d93d377b451678e68def3b7e8bb1df3d8a0ce7'
PAPERLESS_OLD_IMAGE='sha256:364480d769f9b8eb1b0cd93d1429c085cdec3047a39215bcecc264054a30c5af'
HEX=re.compile('[0-9a-f]{64}\\Z')
IMAGE=re.compile('sha256:[0-9a-f]{64}\\Z')
ROOT_NAMES=('control-secrets','preparation-secrets','client-secrets','supervisor-secrets','runs','intake','supervisor','store','docker-config')

class BindingError(ValueError):
 def __init__(self,code):self.code=code;super().__init__(code)
def require(value,code):
 if not value:raise BindingError(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def decode(raw):
 def pairs(items):
  result={}
  for key,value in items:
   require(key not in result,'GPG_BINDING_DUPLICATE_KEY');result[key]=value
  return result
 return json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(BindingError('GPG_NONFINITE_VALUE')))
def reference(value,*,parent=None,name=None,expected=None):
 require(type(value) is dict and set(value)=={'path','sha256'} and type(value['path']) is str
  and type(value['sha256']) is str and HEX.fullmatch(value['sha256']),'GPG_BOUND_REFERENCE_REQUIRED')
 path=PurePosixPath(value['path'])
 require(path.is_absolute() and path.is_relative_to(ROOT) and str(path)==value['path']
  and '..' not in path.parts and '\\' not in value['path'],'GPG_OWNED_REFERENCE_REQUIRED')
 if parent is not None:require(path.is_relative_to(parent),'GPG_REFERENCE_PARENT_MISMATCH')
 if name is not None:require(path.name==name,'GPG_REFERENCE_NAME_MISMATCH')
 if expected is not None:require(value['sha256']==expected,'GPG_ORIGINAL_REFERENCE_DIGEST_CHANGED')
 return path
def bound_bytes(value,reader,**kwargs):
 path=reference(value,**kwargs);raw=reader(str(path))
 require(type(raw) is bytes and sha(raw)==value['sha256'],'GPG_REFERENCE_BYTES_CHANGED');return raw

def validate_inputs(new,old):
 names={p+'/'+f for p in ('inventree','paperless') for f in ('startup.yaml','identity_data.yaml','business_rules.yaml')}
 require(new.get('schema')=='d4-gpg-v1-input-baseline/v1' and new.get('environment_revision')==VARIANT
  and new.get('platform_version')==VERSION and new.get('platform_baseline_sha256')==BASELINE
  and new.get('original_readiness_baseline_sha256')==OLD_INPUT_SHA and set(new.get('files',{}))==names,
  'GPG_EXACT_INPUT_BASELINE_REQUIRED')
 require(old.get('schema')=='d4-approved-input-revision/v1' and set(old.get('files',{}))==names,'GPG_ORIGINAL_READINESS_INPUT_REQUIRED')
 for key,row in new['files'].items():
  require(type(row) is dict and set(row)=={'original_sha256','sha256','changed'}
   and type(row['changed']) is bool and HEX.fullmatch(row['sha256'])
   and row['original_sha256']==old['files'][key]['sha256'],'GPG_INPUT_LINEAGE_CHANGED')
  changed=key=='paperless/startup.yaml'
  require(row['changed'] is changed and ((row['sha256']!=row['original_sha256']) if changed else row['sha256']==row['original_sha256']),
   'GPG_ONLY_PAPERLESS_ENVIRONMENT_REFERENCE_CHANGE')
 return new

def validate_config(project,raws,baseline):
 require(project in {'inventree','paperless'} and set(raws)=={'startup.yaml','identity_data.yaml','business_rules.yaml'},'GPG_THREE_YAML_REQUIRED')
 for filename,raw in raws.items():
  row=baseline['files'][project+'/'+filename]
  require(sha(raw)==row['sha256'],'GPG_APPROVED_YAML_BYTES_CHANGED')
  if project=='paperless' and filename=='startup.yaml':
   new=b'environment_ref: environment:d4-paperless-py312-v2\n'
   old=b'environment_ref: environment:d4-paperless-py312-v1\n'
   require(raw.count(new)==1 and sha(raw.replace(new,old,1))==row['original_sha256'],'GPG_ONLY_ENVIRONMENT_REF_PATCH_ALLOWED')
  else:require(sha(raw)==row['original_sha256'],'GPG_OTHER_FIVE_YAML_CHANGED')
 return {name:baseline['files'][project+'/'+name]['sha256'] for name in raws}

def validate_binding(value,reader):
 keys={'schema','platform_binding','environment_revision','database','roots','inputs','registry','settings','images','original_profile','manifest'}
 require(type(value) is dict and set(value)==keys and value['schema']=='d4-gpg-v1-environment-binding/v1'
  and value['environment_revision']==VARIANT and value['database']=='quality_d4_rc7_gpg_v1'
  and value['platform_binding']=={'execution_platform_version':VERSION,'execution_baseline_sha256':BASELINE,'platform_files':46},'GPG_FIXED_PREPARED_ENVIRONMENT_REQUIRED')
 require(value['roots']=={key:str(ROOT/key/VARIANT) for key in ROOT_NAMES},'GPG_INDEPENDENT_ROOTS_REQUIRED')
 inputs=value['inputs'];require(type(inputs) is dict and set(inputs)=={'baseline','original_readiness_baseline','approval','specification'},'GPG_INPUT_BINDINGS_REQUIRED')
 new=decode(bound_bytes(inputs['baseline'],reader,parent=ROOT/'input-baselines',expected=INPUT_SHA))
 old=decode(bound_bytes(inputs['original_readiness_baseline'],reader,parent=ROOT/'input-baselines',name='readiness15-v1.json',expected=OLD_INPUT_SHA))
 validate_inputs(new,old)
 approval=decode(bound_bytes(inputs['approval'],reader,parent=ROOT/'approvals/paperless-gpg-v1',name='confirmation.json',expected=APPROVAL_SHA))
 bound_bytes(inputs['specification'],reader,parent=ROOT/'approvals/paperless-gpg-v1',name='specification-proposed.md',expected=SPEC_SHA)
 require(approval.get('schema')=='d4-design-confirmation/v1' and approval.get('state')=='confirmed' and approval.get('section')==11
  and approval.get('specification_sha256')==SPEC_SHA and approval.get('platform_baseline_sha256')==BASELINE,'GPG_USER_APPROVAL_REQUIRED')
 registry_path=reference(value['registry'],parent=ROOT/'environment-preparations'/VARIANT,name='registry.ready.json')
 require(registry_path.parent.parent==ROOT/'environment-preparations'/VARIANT,'GPG_NEW_REGISTRY_REQUIRED')
 registry=decode(bound_bytes(value['registry'],reader))
 require(registry.get('schema')=='d4-registry/v1' and set(registry.get('projects',{}))=={'inventree','paperless'},'GPG_TWO_PROJECT_REGISTRY_REQUIRED')
 settings=value['settings'];require(type(settings) is dict and set(settings)=={'control','inventree','paperless'},'GPG_THREE_ROLE_SETTINGS_REQUIRED')
 expected_settings={'control':ROOT/'control-secrets'/VARIANT/'settings.ready-v1.json',**{p:ROOT/'supervisor-secrets'/VARIANT/p/'settings.ready-v1.json' for p in ('inventree','paperless')}}
 for role,ref in settings.items():
  require(reference(ref)==expected_settings[role],'GPG_SETTINGS_ROLE_PATH_MISMATCH')
  # Hash private settings in the auditor, but never publish their contents.
  bound_bytes(ref,reader)
 images=value['images'];require(type(images) is dict and set(images)=={'inventree','paperless'},'GPG_TWO_IMAGE_BINDINGS_REQUIRED')
 for project,row in images.items():
  required={'image_digest','image_inspect'}|({'provenance'} if project=='paperless' else set())
  require(type(row) is dict and set(row)==required and type(row['image_digest']) is str and IMAGE.fullmatch(row['image_digest']),'GPG_IMAGE_DIGEST_REQUIRED')
  if project=='inventree':require(row['image_digest']==INVENTREE_IMAGE,'GPG_INVENTREE_IMAGE_CHANGED')
  else:require(row['image_digest']!=PAPERLESS_OLD_IMAGE,'GPG_PAPERLESS_NEW_IMAGE_REQUIRED')
  inspect=decode(bound_bytes(row['image_inspect'],reader))
  require(type(inspect) is list and len(inspect)==1 and inspect[0].get('Id')==row['image_digest'],'GPG_STANDARD_IMAGE_INSPECT_MISMATCH')
  require(registry['projects'][project].get('prepared') is True and registry['projects'][project].get('environment',{}).get('image_digest')==row['image_digest'],
   'GPG_READY_REGISTRY_IMAGE_MISMATCH')
 bound_bytes(images['paperless']['provenance'],reader)
 bound_bytes(value['original_profile'],reader)
 bound_bytes(value['manifest'],reader,parent=ROOT/'environment-preparations'/VARIANT)
 return {'baseline':new,'registry':registry,'binding':value}

def _inventory(value):
 required={'schema','site_packages_files','interpreter_files','parser_files','locked_distributions','system_packages',
  'installed_distributions','python_symlinks','python_version','project_executions'}
 require(type(value) is dict and required<=set(value) and not set(value)-required-{'gpg_precheck'}
  and value['schema']=='d4-gpg-environment-inventory/v1','GPG_DETAILED_INVENTORY_REQUIRED')
 for name in ('site_packages_files','interpreter_files','parser_files'):
  rows=value[name];require(type(rows) is dict and 0<len(rows)<=200000,'GPG_INVENTORY_MAP_REQUIRED')
  for path,digest in rows.items():
   require(type(path) is str and not PurePosixPath(path).is_absolute() and '..' not in PurePosixPath(path).parts
    and '\\' not in path and str(PurePosixPath(path))==path and type(digest) is str and HEX.fullmatch(digest),'GPG_INVENTORY_FILE_INVALID')
 locked=value['locked_distributions']
 require(type(locked) is dict and len(locked)==133 and all(type(k) is str and re.fullmatch('[a-z0-9]+(?:-[a-z0-9]+)*',k)
  and type(v) is str and v for k,v in locked.items()),'GPG_ORIGINAL_133_DISTRIBUTIONS_REQUIRED')
 require(type(value['installed_distributions']) is dict and set(locked)<=set(value['installed_distributions'])
  and all(type(k) is str and type(v) is str and v for k,v in value['installed_distributions'].items())
  and all(value['installed_distributions'][k]==v for k,v in locked.items()),'GPG_ALL_INSTALLED_DISTRIBUTIONS_REQUIRED')
 require(type(value['python_version']) is str and value['python_version'].startswith('3.12.')
  and type(value['project_executions']) is int and value['project_executions']==0
  and type(value['python_symlinks']) is dict and value['python_symlinks'],'GPG_ORIGINAL_PYTHON_LINKS_AND_VERSION_REQUIRED')
 for path,target in value['python_symlinks'].items():
  require(type(path) is str and not PurePosixPath(path).is_absolute() and '..' not in PurePosixPath(path).parts
   and type(target) is str and target and '\x00' not in target,'GPG_PYTHON_SYMLINK_ROW_INVALID')
 require(type(value['system_packages']) is dict and value['system_packages'],'GPG_SYSTEM_PACKAGE_INVENTORY_REQUIRED')
 for name,row in value['system_packages'].items():
  require(type(name) is str and re.fullmatch('[a-z0-9][a-z0-9+.-]*',name) and type(row) is dict
   and set(row)=={'version','architecture'} and all(type(v) is str and v for v in row.values()),'GPG_SYSTEM_PACKAGE_ROW_INVALID')
 return value

def _official_uri(value):
 require(type(value) is str,'GPG_ORIGINAL_OFFICIAL_REPOSITORY_REQUIRED')
 uri=urlsplit(value)
 require(uri.scheme in {'http','https'} and uri.hostname in {'deb.debian.org','security.debian.org'} and not uri.username and not uri.password
  and uri.port in {None,80,443} and not uri.query and not uri.fragment
  and uri.path in {'/debian','/debian-security'},'GPG_ORIGINAL_OFFICIAL_REPOSITORY_REQUIRED')

def repository_indexes(value,reader):
 require(type(value) is dict and value.get('schema')=='d4-gpg-official-repository-evidence/v1'
  and value.get('keyring')=={'image_id':PAPERLESS_OLD_IMAGE,'path':'/usr/share/keyrings/debian-archive-keyring.gpg',
   'sha256':'506b815cbb32d9b6066b4a2aa524071e071761e7e7f68c3ac74f3061ba852017'},'GPG_SIGNED_REPOSITORY_EVIDENCE_REQUIRED')
 rows=value.get('metadata');require(type(rows) is list and 2<=len(rows)<=16,'GPG_BOUND_REPOSITORY_METADATA_REQUIRED')
 raw_by_sha={};releases=set();indexes={}
 for row in rows:
  needed={'role','path','sha256','repository_uri','suite','size_bytes'}
  require(type(row) is dict and needed<=set(row) and row['role'] in {'InRelease','Packages'}
   and row['suite'] in {'bookworm','bookworm-updates','bookworm-security'},'GPG_REPOSITORY_METADATA_REQUIRED')
  _official_uri(row['repository_uri'])
  raw=bound_bytes({k:row[k] for k in ('path','sha256')},reader)
  require(type(row['size_bytes']) is int and 0<row['size_bytes']<=128*1024*1024 and len(raw)==row['size_bytes']
   and row['sha256'] not in raw_by_sha,'GPG_REPOSITORY_METADATA_BYTES_CHANGED')
  raw_by_sha[row['sha256']]=raw
  if row['role']=='InRelease':releases.add(row['sha256'])
 checks=value.get('signature_verifications');require(type(checks) is list and len(checks)==len(releases),'GPG_RECORDED_SIGNATURE_VALIDATION_REQUIRED')
 verified=set()
 for check in checks:
  argv=check.get('argv',[])
  require(type(check) is dict and check.get('inrelease_sha256') in releases and check['inrelease_sha256'] not in verified
   and type(check.get('exit_code')) is int and check['exit_code']==0 and type(argv) is list and len(argv)==6
   and argv[:5]==['/usr/bin/gpgv','--keyring','/usr/share/keyrings/debian-archive-keyring.gpg','--status-fd','1']
   and type(check.get('valid_signer_fingerprints')) is list and check['valid_signer_fingerprints']
   and all(type(fp) is str and re.fullmatch('[0-9a-fA-F]{40}',fp) for fp in check['valid_signer_fingerprints']),
   'GPG_RECORDED_SIGNATURE_VALIDATION_REQUIRED')
  stdout=bound_bytes(check['stdout'],reader);bound_bytes(check['stderr'],reader)
  status=stdout.decode('utf-8',errors='strict')
  require(all(re.search(r'\[GNUPG:\] VALIDSIG '+re.escape(fp)+r'\s',status,re.IGNORECASE) for fp in check['valid_signer_fingerprints']),
   'GPG_ORIGINAL_VALID_SIGNATURE_STATUS_REQUIRED')
  verified.add(check['inrelease_sha256'])
 require(verified==releases,'GPG_UNVERIFIED_RELEASE_REFERENCE')
 update=value.get('apt_update',{})
 require(type(update.get('exit_code')) is int and update['exit_code']==0 and type(update.get('argv')) is list and update['argv'],
  'GPG_ORIGINAL_APT_UPDATE_REQUIRED')
 for name in ('stdout','stderr'):bound_bytes(update[name],reader)
 for row in rows:
  if row['role']!='Packages':continue
  require(row.get('release_sha256') in verified and row.get('release_entry_path')=='main/binary-amd64/Packages','GPG_SIGNED_INDEX_CHAIN_REQUIRED')
  release=raw_by_sha[row['release_sha256']].decode('utf-8')
  entries=release.split('SHA256:\n',1)
  require(len(entries)==2,'GPG_SIGNED_RELEASE_SHA256_TABLE_REQUIRED')
  table=[]
  for line in entries[1].splitlines():
   if not line.startswith(' '):break
   table.append(line.strip().split())
  require([row['sha256'],str(row['size_bytes']),row['release_entry_path']] in table,'GPG_SIGNED_INDEX_HASH_OR_SIZE_MISMATCH')
  # Parse original full Debian control stanzas, without executing any package.
  records={}
  for stanza in raw_by_sha[row['sha256']].decode('utf-8').split('\n\n'):
   fields={}
   for line in stanza.splitlines():
    if line.startswith((' ','\t')):continue
    if ': ' in line:
     key,item=line.split(': ',1);require(key not in fields,'GPG_DUPLICATE_PACKAGE_INDEX_FIELD');fields[key]=item
   needed=('Package','Version','Architecture','Filename','Size','SHA256')
   if not fields:continue
   require(all(k in fields for k in needed),'GPG_PACKAGE_INDEX_ROW_INCOMPLETE')
   key=tuple(fields[k] for k in ('Package','Version','Architecture'))
   require(key not in records,'GPG_DUPLICATE_PACKAGE_INDEX_IDENTITY');records[key]=fields
  indexes[row['sha256']]={'records':records,'repository_uri':row['repository_uri']}
 require(indexes,'GPG_SIGNED_INDEX_CHAIN_REQUIRED');return indexes

def validate_provenance(binding,reader):
 """Recompute raw-map comparisons; recorded signature checks stay attributed."""
 image=binding['images']['paperless'];entry=image['provenance']
 path=reference(entry,parent=ROOT/'system-dependencies/paperless-gpg-v1',name='environment.json')
 env=decode(bound_bytes(entry,reader))
 required={'schema','variant','project_ref','environment_ref','platform_binding','approval','base_image_id','image_id','image_inspect',
  'system_package_inputs','python_comparison','preparation_result','cleanup_confirmed','project_executions','source_builds'}
 require(type(env) is dict and set(env)==required and env['schema']=='d4-paperless-system-dependency-environment/v1'
  and env['variant']==VARIANT and env['project_ref']=='paperless' and env['environment_ref']=='environment:d4-paperless-py312-v2'
  and env['platform_binding']=={'execution_platform_version':VERSION,'execution_baseline_sha256':BASELINE}
  and env['approval']==binding['inputs']['approval'] and env['base_image_id']==PAPERLESS_OLD_IMAGE
  and env['image_id']==image['image_digest'] and env['image_inspect']==image['image_inspect']
  and env['cleanup_confirmed'] is True and type(env['project_executions']) is int and env['project_executions']==0
  and type(env['source_builds']) is int and env['source_builds']==0,'GPG_SYSTEM_ENVIRONMENT_ORIGIN_REQUIRED')
 inputs=decode(bound_bytes(env['system_package_inputs'],reader,parent=path.parent,name='package-inputs.json'))
 require(inputs.get('schema')=='d4-gpg-official-debian-package-inputs/v1' and inputs.get('base_image_id')==PAPERLESS_OLD_IMAGE
  and inputs.get('os_release')=={'ID':'debian','VERSION_ID':'12','VERSION_CODENAME':'bookworm'}
  and inputs.get('requested_packages')==['gpg'] and inputs.get('install_recommends') is False
  and inputs.get('upgraded')==[] and inputs.get('removed')==[] and inputs.get('frozen_before_install') is True,'GPG_FINITE_ORIGINAL_DEBIAN_INPUTS_REQUIRED')
 repository=decode(bound_bytes(inputs['repository_evidence'],reader));indexes=repository_indexes(repository,reader)
 packages=inputs.get('packages');require(type(packages) is list and 0<len(packages)<=64,'GPG_FINITE_PACKAGE_LIST_REQUIRED')
 expected={}
 for row in packages:
  keys={'name','version','architecture','filename','repository_filename','url','size_bytes','sha256','source','repository_uri','package_index_sha256'}
  require(type(row) is dict and set(row)==keys and re.fullmatch('[a-z0-9][a-z0-9+.-]*',row.get('name',''))
   and row['name'] not in expected and row['source']=='upstream Debian binary package' and row['package_index_sha256'] in indexes
   and type(row['size_bytes']) is int and 0<row['size_bytes']<=32*1024*1024 and HEX.fullmatch(row['sha256']), 'GPG_EXACT_DEBIAN_PACKAGE_ROW_REQUIRED')
  _official_uri(row['repository_uri']);index=indexes[row['package_index_sha256']]
  filename=PurePosixPath(row['repository_filename']);uri=urlsplit(row['url']);base_uri=urlsplit(row['repository_uri'])
  require(not filename.is_absolute() and '..' not in filename.parts and str(filename)==row['repository_filename']
   and filename.parts[0]=='pool' and row['filename']==filename.name
   and (uri.scheme,uri.netloc)==(base_uri.scheme,base_uri.netloc) and not uri.query and not uri.fragment
   and unquote(uri.path)==base_uri.path+'/'+row['repository_filename'],'GPG_EXACT_ORIGINAL_DEB_LOCATION_REQUIRED')
  actual=index['records'].get((row['name'],row['version'],row['architecture']))
  require(row['repository_uri']==index['repository_uri'] and actual is not None
   and (row['repository_filename'],str(row['size_bytes']),row['sha256'])==(actual['Filename'],actual['Size'],actual['SHA256']),
   'GPG_ORIGINAL_INDEX_PACKAGE_SHA_OR_SIZE_CHANGED')
  deb=bound_bytes({'path':str(path.parent/'archives'/row['filename']),'sha256':row['sha256']},reader)
  require(len(deb)==row['size_bytes'],'GPG_ORIGINAL_DEB_BYTES_OR_SIZE_CHANGED')
  expected[row['name']]={'version':row['version'],'architecture':row['architecture']}
 require('gpg' in expected,'GPG_REQUESTED_PACKAGE_MISSING')
 comparison=decode(bound_bytes(env['python_comparison'],reader,parent=path.parent,name='python-comparison.json'))
 require(comparison.get('schema')=='d4-gpg-python-files-comparison/v1' and comparison.get('locked_distributions_count')==133
  and all(comparison.get(k) is True for k in ('site_packages_files_unchanged','interpreter_and_parser_unchanged','python_symlinks_unchanged','existing_system_packages_unchanged','successful')),
  'GPG_ORIGINAL_PYTHON_COMPARISON_REQUIRED')
 before=_inventory(decode(bound_bytes(comparison['before'],reader)));after=_inventory(decode(bound_bytes(comparison['after'],reader)))
 for key in ('site_packages_files','interpreter_files','parser_files','locked_distributions','installed_distributions','python_symlinks','python_version'):
  require(before.get(key)==after.get(key),'GPG_EXISTING_PYTHON_FILE_OR_VERSION_CHANGED')
 require(all(after['system_packages'].get(name)==row for name,row in before['system_packages'].items()),'GPG_EXISTING_SYSTEM_PACKAGE_CHANGED')
 added={name:row for name,row in after['system_packages'].items() if name not in before['system_packages']}
 require(added==expected and sorted(comparison.get('system_packages_added',[]))==sorted(added),'GPG_SYSTEM_PACKAGE_CLOSURE_CHANGED')
 require('gpg_precheck' not in before and after.get('gpg_precheck')=={'application_executed':False,'argv':['/usr/bin/gpg','--version'],
  'exit_code':0,'version_first_line':'gpg (GnuPG) '+expected['gpg']['version'].split('-')[0]},'GPG_VERSION_ONLY_PRECHECK_REQUIRED')
 result=decode(bound_bytes(env['preparation_result'],reader,parent=path.parent,name='result.json'))
 require(result.get('schema')=='d4-gpg-environment-preparation-result/v1' and result.get('successful') is True
  and result.get('cleanup',{}).get('confirmed') is True and result.get('image_id')==image['image_digest']
  and result.get('project_executions')==0 and result.get('source_builds')==0 and result.get('system_package_count')==len(expected)
  and result.get('gpg_precheck')==after['gpg_precheck'],'GPG_BUILD_CLEANUP_NOT_CONFIRMED')
 return {'schema':'d4-gpg-audited-environment-source/v1','environment_revision':VARIANT,'environment_ref':env['environment_ref'],
  'source':'upstream Debian binary package','base_image_id':env['base_image_id'],'image_id':env['image_id'],
  'provenance':entry,'package_input_ref':env['system_package_inputs'],'python_comparison_ref':env['python_comparison'],
  'locked_distributions':133,'python_file_counts':{k:len(before[k]) for k in ('site_packages_files','interpreter_files','parser_files')},
  'new_system_packages':expected,'repository_evidence':inputs['repository_evidence'],'recorded_signature_verification_exit':0,
  'independent_repository_signature_verification':False,'environment_preparation_not_project_execution':True}

def validate_old_failure(raw,reader):
 require(sha(raw)==OLD_RETENTION_SHA,'GPG_FIXED_OLD_FAILURE_REFERENCES_CHANGED')
 value=decode(raw)
 require(type(value) is dict and set(value)=={'schema','original_database','run_ids','files'}
  and value['schema']=='d4-gpg-old-failure-retention/v1' and value['original_database']=='quality_d4_rc7'
  and set(value['run_ids'])=={'28f094bb-0d90-48ee-a72e-881b70473b71','b314c105-2b1d-45e6-afa3-e9cd19226a02'}
  and len(value['run_ids'])==2 and type(value['files']) is list and 6<=len(value['files'])<=32,'GPG_ORIGINAL_FAILURE_RECORD_REQUIRED')
 paths=set()
 for row in value['files']:
  path=reference(row);require(path not in paths,'GPG_DUPLICATE_OLD_FAILURE_REFERENCE');paths.add(path);bound_bytes(row,reader)
 require(sum(p.name=='receipt.json' for p in paths)==2 and sum(p.name=='journal.json' for p in paths)==2
  and sum(p.suffix=='.zip' for p in paths)>=1 and any('database-audits/rc7/' in str(p) and p.name=='result.json' for p in paths),
  'GPG_OLD_RECEIPTS_JOURNALS_XML_PACKAGE_AND_AUDIT_REQUIRED')
 return {'original_database':'quality_d4_rc7','run_ids':value['run_ids'],'files':value['files'],'bytes_unchanged':True,'counted_toward_new_exit':False}

def validate_pytest_oracle(project,execution,xml,report,observe):
 require(project in {'inventree','paperless'},'GPG_FIXED_PYTEST_PROJECT_REQUIRED')
 require(execution.get('exit_code')==0 and type(execution.get('exit_code')) is int and execution.get('exit_reason')=='exited','GPG_PYTEST_NORMAL_ZERO_EXIT_REQUIRED')
 parsed=observe(0,xml,exit_reason='exited');junit=parsed.get('junit') or {};counts=junit.get('counts',{})
 require(parsed.get('tool_status')=='observed_consistent' and parsed.get('collection_error') is None and parsed.get('diagnostics')==[]
  and counts=={'records':1,'passed':1,'failed':0,'errors':0,'skipped':0,'xfail':0},'GPG_REAL_PYTEST_PASS_REQUIRED')
 expected={'inventree':('src.backend.InvenTree.stock.test_api.StocktakeTest','test_action'),
  'paperless':('src.documents.tests.test_api_documents.TestDocumentApi','test_tag_color_default')}[project]
 records=junit.get('records',[])
 require(len(records)==1 and (records[0].get('classname'),records[0].get('name'))==expected and records[0].get('outcome')=='passed','GPG_EXACT_ORIGINAL_TEST_NODE_REQUIRED')
 require(report.get('entry')=='pytest' and report.get('error') is None
  and report.get('coverage',{}).get('pytest')=={'records':1,'failures':0,'errors':0,'skipped':0},'GPG_ORIGINAL_PYTEST_COVERAGE_MISMATCH')
 checks=report.get('checks',[])
 require(len(checks)==1 and checks[0].get('observation')=='观察一致' and checks[0].get('unit')=='JUnit记录'
  and checks[0].get('name')==expected[1] and checks[0].get('target')==expected[0]
  and checks[0].get('actual')=='passed' and checks[0].get('started') is True,'GPG_COMMITTED_PYTEST_OBSERVATION_REQUIRED')
 return {'entry':'pytest','node':expected[0]+'::'+expected[1],'exit_code':0,'exit_reason':'exited','tool_status':'observed_consistent',
  'counts':counts,'xml_sha256':sha(xml),'formal_quality_verdict':None}
