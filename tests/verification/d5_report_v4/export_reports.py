# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline, append-only v4 projections of exactly seven original D4 bundles.

No DB, VM, target, collection, dependency installation or new Run is involved.
The new report/context are derived display data; evidence and historical
committed/verified facts retain their original bytes and attribution.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tarfile
from urllib.parse import unquote, urlsplit
from uuid import uuid4
import zipfile

WORKSPACE=Path(__file__).absolute().parents[2]
BASE=WORKSPACE/'runtime/d4/rc7-gpg-final-public/20261024T121650Z-normal-a093b7c6'
ORIGINALS=BASE/'originals'
GENERATOR=WORKSPACE/'releases/report-generator-0.5.0rc1'
GENERATOR_BASELINE_SHA='24e4975af5af7c35d94f31c8cf6c23a86c9642f8f099eb52599de78744046ab8'
ACQUISITION_SHA='0330614bfe7183f37b0a66edb859f773ec160b7c905a7d64dc8e33865f495c75'
LOCAL_SHA='ff1231e33ed6491098945ab80fd3d2dad44a48cf4440a7c301b8ffa61c7c58b9'
TAR_SHA='6e2bf28ca97bf7e82354a2cd7d45107f9835600273cb40f5b4489a63ba5b94f4'
AUDIT_SHA='9e5eb41b0f3868b01dd0a4666fb84e837cdaf1931e377b3f0b7cebbabd757761'
QA=WORKSPACE/'runtime/d4/report-qa/gpg-final-20261024T122222Z-47f710ac/result.json'
QA_SHA='b1187b79362610f1ffbed429b5135a427b550f34305822072f6d5f997d5e0696'
HOURS=QA.with_name('human-hours-clarification.json')
HOURS_SHA='445a771dcf75755c4bb9bbd02ec05668cfc22245f65bc07361509c665a7be14c'
INPUT_SHA='50b8e0e8f89234c7f5506e1cdbdfde4f385f6c9513812f19d75b6671614585cc'
BINDING_SHA='2fb3b9b500d1f509f8ad317640474eb703a19181fd36ddd4f238805eeb8ebd4c'
SYSTEM_SHA='a8568cad4136b9cc5972758dfaf43165b9da5369a90bb24602ceb39fad58c012'
PACKAGES_SHA='8fe7ab583b3431b57f5f2035d43b246f4e682989c5a4d1b80d035aa5dd2cdd79'
EXECUTION_SHA='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
IMAGES={'inventree':'sha256:d853e2da72b65e6068e5f58562d93d377b451678e68def3b7e8bb1df3d8a0ce7',
    'paperless':'sha256:3a1497618e316bebdcdb27ed43059fd286500fa07b7ca069d633648349870a59'}
GUEST='/srv/quality-platform-d4-6a76cca0b89a'
COLLECTOR=working_path(WORKSPACE, 'verification/d4_gpg_audit/collect_d4_rc7_gpg.py')
COLLECTOR_SHA='fc27d0bc6c47272c8fdf7808a5cc410f4b773f58a09e7d1db29dcf7c09c19148'
COLLECTOR_DEPENDENCIES={'bindings':'85e991e17b5d71fb0f73486dcc52a7bc43c97cbfcbf992e70075b6cec08f7616',
    'retirement_guard':'51326cf040111747474f68e2612ce3a0bf8cdceaf3f863fd4c8cf8acd1052422'}
HEX=re.compile('[0-9a-f]{64}\\Z')
MAX_TOTAL=64*1024*1024
MAX_ZIP=16*1024*1024

def require(value,message):
    if not value:raise ValueError(message)

def sha(value):return hashlib.sha256(value).hexdigest()
def encoded(value):return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf-8')+b'\n'

def decode(raw):
    def pairs(rows):
        result={}
        for key,value in rows:
            require(key not in result,'duplicate JSON key');result[key]=value
        return result
    return json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('nonfinite JSON')))

def ordinary(path,*,directory=False):
    path=Path(path).absolute()
    require(path.is_relative_to(WORKSPACE) and '..' not in path.parts,'outside owned workspace')
    for part in (*reversed(path.parents),path):
        info=part.lstat();require(not stat.S_ISLNK(info.st_mode) and not (getattr(info,'st_file_attributes',0) or 0)&0x400,'link/reparse path denied')
    info=path.stat();require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink==1,'ordinary original required')
    return path

def read(path,expected=None,*,sources=None,maximum=16*1024*1024):
    path=ordinary(path);info=path.stat();require(0<=info.st_size<=maximum,'bounded local original required')
    raw=path.read_bytes();require(len(raw)==info.st_size and (expected is None or sha(raw)==expected),'source SHA or size differs: '+path.name)
    if sources is not None:sources[str(path)]=sha(raw)
    return raw

def tree_map(root,sources=None):
    root=ordinary(root,directory=True);result={}
    for path in root.rglob('*'):
        ordinary(path,directory=path.is_dir())
        if path.is_file():result[path.relative_to(root).as_posix()]=sha(read(path,sources=sources))
    return result

def portable(name):
    require(type(name) is str and name and not any(ord(c)<32 or ord(c)==127 for c in name)
        and not any(c in name for c in '\\:%?#') and not name.startswith('/'),'unsafe relative package member')
    parts=name.split('/');devices={'con','prn','aux','nul'}|{p+str(n) for p in ('com','lpt') for n in range(1,10)}
    require(all(p and p not in {'.','..'} and p==p.rstrip(' .') and p.split('.')[0].casefold() not in devices for p in parts),'nonportable package path')
    return parts

def module_from(path,name):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

def original_zip_reader(sources):
    require(sys.dont_write_bytecode,'Python -B required for immutable source imports')
    read(COLLECTOR,COLLECTOR_SHA,sources=sources)
    for name,digest in COLLECTOR_DEPENDENCIES.items():
        path=COLLECTOR.parent/(name+'.py');read(path,digest,sources=sources)
        if name in sys.modules:require(Path(sys.modules[name].__file__)==path,'original collector dependency shadowed')
    sys.path.insert(0,str(COLLECTOR.parent))
    module=module_from(COLLECTOR,'_d5_original_zip_qa')
    for name in COLLECTOR_DEPENDENCIES:require(Path(sys.modules[name].__file__)==COLLECTOR.parent/(name+'.py'),'original collector import escaped')
    return module

def verify_tar(raw,expected):
    files={};total=0
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as archive:
        for member in archive:
            portable(member.name);require(member.isfile() and not member.issym() and not member.islnk(),'nonregular source TAR member')
            require(member.name not in files and 0<=member.size<=MAX_ZIP and len(files)<64,'source TAR bounds')
            stream=archive.extractfile(member);value=stream.read(member.size+1);require(len(value)==member.size,'source TAR size differs')
            total+=len(value);require(total<=MAX_TOTAL,'source TAR total bound');files[member.name]=value
    require(files==expected,'source TAR original bytes differ')

def load_sources():
    """Read only the fixed public originals and declared YAML; no generator import."""
    sources={};acq_raw=read(ORIGINALS/'acquisition.json',ACQUISITION_SHA,sources=sources)
    acq=decode(acq_raw);local_raw=read(BASE/'local-verification.json',LOCAL_SHA,sources=sources);local=decode(local_raw)
    require(acq['schema']=='d4-final-public-acquisition/v1' and acq['environment_revision']=='rc7-gpg-v1'
        and acq['phase']=='normal' and acq['excluded_hash_only']==[] and all(acq[k]==0 for k in ('business_actions','database_calls','docker_calls','guest_mutations')),'fixed original acquisition differs')
    require(local['manifest_sha256']==ACQUISITION_SHA and local['archive_sha256']==TAR_SHA and local['files_verified']==27
        and local['originals_rewritten'] is False and local['database_commit_verified_by_collector'] is False,'local original verification differs')
    files={};by_guest={};rows=acq['files'];require(len(rows)==27,'exact 27 public originals required')
    for row in rows:
        portable(row['archive_path']);require(row['archive_path'] not in files and row['guest_path'] not in by_guest,'duplicate acquisition source')
        value=read(ORIGINALS.joinpath(*row['archive_path'].split('/')),row['sha256'],sources=sources)
        require(len(value)==row['size_bytes'],'original acquisition size differs')
        files[row['archive_path']]=value;by_guest[row['guest_path']]=(row['archive_path'],value)
    actual={p.relative_to(ORIGINALS).as_posix() for p in ordinary(ORIGINALS,directory=True).rglob('*') if p.is_file()}
    require(actual==set(files)|{'acquisition.json'},'extra or missing public original')
    verify_tar(read(BASE/'public-originals.tar.gz',TAR_SHA,sources=sources),files|{'acquisition.json':acq_raw})
    def bound(reference):
        require(type(reference) is dict and set(reference)=={'path','sha256'} and reference['path'] in by_guest,'uncollected public reference')
        alias,value=by_guest[reference['path']];require(sha(value)==reference['sha256'],'public reference SHA differs');return alias,value
    _,audit_raw=bound(acq['final_audit']);require(sha(audit_raw)==AUDIT_SHA,'wrong original final audit')
    audit=decode(audit_raw);require(audit['summary']=={'passed':131,'failed':0} and audit['exit_satisfied'] is True
        and not audit.get('fatal_error') and all(r['status']=='passed' for r in audit['checks']),'original final audit incomplete')
    qa_raw=read(QA,QA_SHA,sources=sources);qa=decode(qa_raw)
    require(qa['successful'] is True and qa['summary']=={'passed':155,'failed':0} and qa['originals_modified'] is False,'original delivery QA differs')
    hours_raw=read(HOURS,HOURS_SHA,sources=sources);hours=decode(hours_raw)
    require(hours['schema']=='d4-human-hours-clarification/v1' and hours['original_qa']['sha256']==QA_SHA
        and hours['human_hours'] is None and hours['reason']=='user_cannot_recall' and hours['new_qa_execution'] is False
        and hours['original_qa_bytes_preserved'] is True,'original human-hours clarification differs')
    binding_alias,binding_raw=bound(acq['environment_binding']);require(sha(binding_raw)==BINDING_SHA,'wrong fixed environment binding')
    binding=decode(binding_raw);_,input_raw=bound(binding['inputs']['baseline']);require(sha(input_raw)==INPUT_SHA,'wrong approved input baseline')
    baseline=decode(input_raw);require(baseline['schema']=='d4-gpg-v1-input-baseline/v1' and baseline['platform_baseline_sha256']==EXECUTION_SHA,'approved input lineage differs')
    source_check=next(r['detail'] for r in audit['checks'] if r['name']=='both_original_third_party_sources_and_three_yaml_unchanged_before_after')
    import yaml  # Only the SHA-bound original declarative YAML is decoded.
    startups={};yaml_raw={}
    for project in ('inventree','paperless'):
        for name in ('startup.yaml','business_rules.yaml','identity_data.yaml'):
            key=project+'/'+name;row=baseline['files'][key]
            value=read(working_path(WORKSPACE, 'verification/projects/d4-gpg-v1')/project/name,row['sha256'],sources=sources,maximum=64*1024)
            require(source_check[project]['config_sha256'][name]==sha(value),'audit/YAML input source differs')
            if name=='startup.yaml':yaml_raw[project]=value;startups[project]=yaml.safe_load(value)
        require(startups[project]['snapshot']['tree_sha256']==source_check[project]['source_tree_sha256']
            and binding['images'][project]['image_digest']==IMAGES[project],'project source or immutable image differs')
    system_alias,system_raw=bound(binding['images']['paperless']['provenance']);require(sha(system_raw)==SYSTEM_SHA,'wrong system provenance')
    system=decode(system_raw);package_alias,package_raw=bound(system['system_package_inputs']);require(sha(package_raw)==PACKAGES_SHA,'wrong package inputs')
    validate_system(binding,system,decode(package_raw),startups['paperless'])
    collector=original_zip_reader(sources);packages=[]
    expected={p['run_id']:p for p in qa['packages']};require(len(expected)==7,'exact seven original QA packages required')
    for alias,value in files.items():
        if not alias.endswith('.zip'):continue
        checked=collector.inspect_package(value,'normal')
        with zipfile.ZipFile(io.BytesIO(value)) as bundle:members={name:bundle.read(name) for name in bundle.namelist()}
        context=decode(members['report_context.json']);run=context['run']['run_id'];project=alias.split('/')[1]
        require(run in expected and expected[run]['zip_path']==alias and expected[run]['zip_sha256']==sha(value),'source ZIP not in original QA')
        manifest_name='evidence/'+run+'/manifest.json';manifest=decode(members[manifest_name]);subject=manifest['subject']
        require(manifest['kind']==expected[run]['entry'] and subject['target_snapshot_id']==context['target']['snapshot_id']
            and subject['target_snapshot_id']==context['observation']['target_snapshot_id'],'original target/manifest binding differs')
        for key in ('run_id','task_id','attempt_id','operation_id','workspace_id','scope_id'):
            require(subject[key]==context['run'][key],'original subject differs')
        require(context['run']['execution_platform_version']=='0.4.0rc7' and context['run']['execution_state']=='completed'
            and context['run']['cleanup_state']=='cleaned' and context['observation']['verified'] is True
            and context['observation']['committed_at'] and context['target']['target_ref']==startups[project]['target_ref']
            and context['target']['revision_digest']==startups[project]['snapshot']['tree_sha256'],'historical committed observation/target differs')
        audited=next(r for r in audit['checks'] if r['run_id']==run and r['name']=='original_signed_intake_and_committed_manifest_all_file_bytes_match')
        require(audited['detail']['manifest_sha256']==sha(members[manifest_name]),'historical audited manifest differs')
        require('pytest_selection' not in context and 'system_dependencies' not in context,'original context already changed')
        packages.append({'alias':alias,'raw':value,'members':members,'context':context,'run_id':run,'project':project,'entry':manifest['kind'],'manifest':manifest,'qa':checked})
    require(len(packages)==7 and {p['run_id'] for p in packages}==set(expected),'exact seven source Runs required')
    original_release_files=decode(next(value for name,value in files.items() if name.endswith('/baseline.executed.json')))['files']
    require(len(original_release_files)==46 and tree_map(WORKSPACE/'releases/platform-0.4.0rc7',sources)==original_release_files,'original execution release complete map differs')
    return {'sources':sources,'acquisition':acq_raw,'local_verification':local_raw,'files':files,'binding':binding,
        'binding_raw':binding_raw,'input_raw':input_raw,'startups':startups,'yaml_raw':yaml_raw,'system':system,
        'system_raw':system_raw,'package_inputs':decode(package_raw),'package_raw':package_raw,'audit_raw':audit_raw,'qa_raw':qa_raw,'hours_raw':hours_raw,'packages':packages,
        'original_release_files':original_release_files}

def validate_system(binding,system,packages,startup):
    require(system['schema']=='d4-paperless-system-dependency-environment/v1' and system['project_ref']=='paperless'
        and system['environment_ref']==startup['environment_ref']=='environment:d4-paperless-py312-v2'
        and system['image_id']==binding['images']['paperless']['image_digest']==IMAGES['paperless']
        and system['cleanup_confirmed'] is True and system['project_executions']==system['source_builds']==0,'cross-environment dependency source denied')
    require(packages['schema']=='d4-gpg-official-debian-package-inputs/v1' and packages['os_release']=={'ID':'debian','VERSION_CODENAME':'bookworm','VERSION_ID':'12'}
        and packages['requested_packages']==['gpg'] and len(packages['packages'])==3,'exact approved Debian increment required')
    wanted={'gpg':('2.2.40-1.1+deb12u2','5bb24757dc7206f42f419cc1309a4496d1e8ef2b1b539e095ad1c173ef6aa65d'),
        'gpgconf':('2.2.40-1.1+deb12u2','ce17a8b76468d3f4d6448efdeb5dab8a2613a9e0eb2c37f0987418a0d3ebd5a0'),
        'libassuan0':('2.5.5-5','5912430927da16ccc831459679207fdbb9dfc5a206f2bab8d6f36d5a1ab53e25')}
    require({p['name'] for p in packages['packages']}==set(wanted),'extra/duplicate system package')
    for row in packages['packages']:
        require((row['version'],row['sha256'])==wanted[row['name']] and row['architecture']=='amd64'
            and row['source']=='upstream Debian binary package' and row['repository_uri']=='https://deb.debian.org/debian'
            and row['url'].startswith(row['repository_uri']+'/pool/'),'unapproved system package origin')

def supplement(package,state):
    original=package['context'];context=deepcopy(original);project=package['project'];startup=state['startups'][project]
    require(original['target']['target_ref']==startup['target_ref'] and original['target']['revision_digest']==startup['snapshot']['tree_sha256'],'cross-project display source denied')
    binding={'run_id':original['run']['run_id'],'target_snapshot_id':original['target']['snapshot_id'],'verification_ref':original['observation']['verification_ref']}
    source={'ref':'approved-input-baseline:'+INPUT_SHA+'#'+project+'/startup.yaml','sha256':sha(state['yaml_raw'][project]),
        'locator':'startup.pytest.paths; environment_ref='+startup['environment_ref'],'path':'projection_sources/'+project+'/startup.yaml'}
    if package['entry']=='pytest':context['pytest_selection']={'binding':binding,'selectors':deepcopy(startup['pytest']['paths']),'source':source}
    dependencies={'binding':deepcopy(binding),'environment_ref':startup['environment_ref'],'image_digest':state['binding']['images'][project]['image_digest']}
    if project=='paperless':
        validate_system(state['binding'],state['system'],state['package_inputs'],startup)
        dependencies.update(source={'ref':'original-package-inputs:'+PACKAGES_SHA,'sha256':PACKAGES_SHA,
            'locator':'packages; approved Paperless environment increment only','path':'projection_sources/paperless/package-inputs.json'},
            packages=[{key:row[key] for key in ('name','version','architecture','source','sha256')} for row in state['package_inputs']['packages']],completeness='approved_increment_only')
    else:
        require(dependencies['image_digest']==IMAGES['inventree'],'wrong InvenTree image')
        dependencies.update(source={'ref':'original-environment-binding:'+BINDING_SHA,'sha256':BINDING_SHA,'locator':'images.inventree; system packages not inventoried',
            'path':'projection_sources/environment-binding.json'},packages=[],completeness='not_inventoried')
    context['system_dependencies']=dependencies
    stripped={k:v for k,v in context.items() if k not in {'pytest_selection','system_dependencies'}}
    require(stripped==original,'historical context facts changed')
    return context

def relative_links(markdown,files):
    links=[]
    for value in re.findall(r'\]\(([^)]+)\)',markdown):
        if value.startswith('#'):continue
        parsed=urlsplit(value)
        if parsed.scheme in {'http','https'}:continue
        require(not parsed.scheme and not parsed.netloc and not parsed.query and not parsed.fragment,'nonrelative customer link')
        name=unquote(parsed.path);name=name[2:] if name.startswith('./') else name;portable(name)
        require(name in files,'missing customer relative link: '+name);links.append(name)
    return links

def project_bundle(package,state,renderer,generator):
    context=supplement(package,state);project=package['project'];original=package['members']
    # Keep the historical report at the bundle root: its unchanged ./evidence
    # links retain their original base without copying evidence a second time.
    attachments={'original-report.md':original['report.md'],
        'original-report_context.json':original['report_context.json'],
        'projection_sources/acquisition.json':state['acquisition'],'projection_sources/local-verification.json':state['local_verification'],
        'projection_sources/input-baseline.json':state['input_raw'],'projection_sources/'+project+'/startup.yaml':state['yaml_raw'][project],
        'projection_sources/environment-binding.json':state['binding_raw'],'projection_sources/audit-131.json':state['audit_raw'],
        'projection_sources/delivery-qa-155.json':state['qa_raw'],'projection_sources/human-hours-clarification.json':state['hours_raw'],
        'projection_sources/generator-baseline.json':generator['baseline_raw'],
        'projection_sources/renderer.py':generator['renderer_raw'],'projection_sources/customer_observation_v4.md':generator['template_raw']}
    if project=='paperless':attachments.update({'projection_sources/paperless/system-environment.json':state['system_raw'],
        'projection_sources/paperless/package-inputs.json':state['package_raw']})
    for key in ('pytest_selection','system_dependencies'):
        if key in context:
            ref=context[key]['source'];require(ref['path'] in attachments and sha(attachments[ref['path']])==ref['sha256'],'display source attachment differs')
    metadata=renderer.report_template_metadata();require(metadata==generator['template_metadata'],'generator template changed')
    markdown=renderer.render_report(context)+'\n\n本报告是原历史观察的离线展示投影，不是新运行、新收集或新的 Control 回复。原执行与已提交事实未改写；[投影来源](./projection.json)、[原报告](./original-report.md)、[原上下文](./original-report_context.json)、[人时缺失说明](./projection_sources/human-hours-clarification.json)。\n'
    files={name:value for name,value in original.items() if name.startswith('evidence/')}
    files.update(attachments);files['report.md']=markdown.encode('utf-8');files['report_context.json']=encoded(context)
    proof={'schema':'d5-offline-report-projection/v1','derived_context_not_new_control_reply':True,'new_run':False,'new_collection':False,
        'run_id':package['run_id'],'project_ref':project,'entry':package['entry'],'execution_platform_version':'0.4.0rc7','execution_baseline_sha256':EXECUTION_SHA,
        'source_zip':{'acquisition_path':package['alias'],'sha256':sha(package['raw'])},
        'original_report_sha256':sha(original['report.md']),'original_context_sha256':sha(original['report_context.json']),
        'original_manifest_sha256':sha(original['evidence/'+package['run_id']+'/manifest.json']),
        'audit_source':{'path':'projection_sources/audit-131.json','sha256':AUDIT_SHA,'meaning':'historical self-audit, not rerun or independent verification'},
        'delivery_qa_source':{'path':'projection_sources/delivery-qa-155.json','sha256':QA_SHA,'meaning':'historical offline QA, not a new result'},
        'human_hours_clarification':{'path':'projection_sources/human-hours-clarification.json','sha256':HOURS_SHA,
            'meaning':'Original QA pending-confirmation wording is superseded; actual human-hours remain unknown, not zero or derived from machine time.'},
        'generator':{'version':'0.5.0rc1','baseline_sha256':generator['baseline_sha256'],'platform_files':47,
            'renderer_sha256':sha(generator['renderer_raw']),'template':metadata,'exporter_sha256':sha(read(Path(__file__)))},
        'source_attachments':[{'path':name,'size_bytes':len(value),'sha256':sha(value)} for name,value in sorted(attachments.items())],
        'changed_projection_members':['report.md','report_context.json'],'preserved_evidence':[{'path':name,'size_bytes':len(value),'sha256':sha(value)} for name,value in sorted(files.items()) if name.startswith('evidence/')],
        'full_upstream_pytest_collection_count':None,'full_upstream_pytest_collection_status':'unknown; no new collection',
        'formal_quality_security_verdict':None,'limitations':['Offline projection only; original DB/signature/cleanup conclusions are attributed to the fixed historical 131-check audit.',
            'System packages are an approved Paperless increment or explicitly not inventoried; this is not a complete SBOM.']}
    files['projection.json']=encoded(proof);links=relative_links(markdown,files)
    relative_links(original['report.md'].decode('utf-8'),files)
    require({n:v for n,v in files.items() if n.startswith('evidence/')}=={n:v for n,v in original.items() if n.startswith('evidence/')},'original evidence bytes changed')
    require(sum(map(len,files.values()))<=MAX_ZIP,'new ZIP expanded limit')
    require(all(len(value)<=2*1024*1024 for name,value in files.items() if not name.startswith('evidence/')),'projection/source member exceeds original ordinary member limit')
    return files,{'run_id':package['run_id'],'project_ref':project,'entry':package['entry'],'relative_links':links,'projection':proof}

def load_generator(baseline_path):
    require(type(GENERATOR_BASELINE_SHA) is str and HEX.fullmatch(GENERATOR_BASELINE_SHA),'new report generator not frozen; no task IO')
    require(sys.dont_write_bytecode,'Python -B required before immutable generator imports')
    sources={};baseline_path=Path(baseline_path);baseline_raw=read(baseline_path,GENERATOR_BASELINE_SHA,sources=sources);baseline=decode(baseline_raw)
    expected=baseline['files'];require(len(expected)==47,'new generator full 47-file map required')
    actual=tree_map(GENERATOR,sources)
    require(actual==expected,'new generator complete files changed')
    src=GENERATOR/'src/quality_platform';name='_d5_frozen_report_generator'
    spec=importlib.util.spec_from_file_location(name,src/'__init__.py',submodule_search_locations=[str(src)])
    package=importlib.util.module_from_spec(spec);sys.modules[name]=package;spec.loader.exec_module(package)
    require(package.__version__=='0.5.0rc1','new generator version differs')
    module=module_from(src/'d4_report.py',name+'.d4_report');metadata=module.report_template_metadata()
    require(metadata['version']=='v4' and metadata['generator_version']=='0.5.0rc1','new v4 template required')
    renderer_raw=read(src/'d4_report.py');template_raw=read(src/'templates/customer_observation_v4.md')
    require(metadata['sha256']==sha(template_raw),'new template SHA differs')
    return module,{'baseline_raw':baseline_raw,'baseline_sha256':GENERATOR_BASELINE_SHA,'renderer_raw':renderer_raw,'template_raw':template_raw,'template_metadata':metadata,'sources':sources,'files':actual}

def write_zip(path,files):
    require(not path.exists() and not path.is_symlink(),'new ZIP already exists')
    with zipfile.ZipFile(path,'x',compression=zipfile.ZIP_DEFLATED) as archive:
        for name,value in sorted(files.items()):portable(name);archive.writestr(name,value)
    with zipfile.ZipFile(path) as archive:
        require(len(archive.namelist())==len(files) and {n:archive.read(n) for n in archive.namelist()}==files,'new package byte verification failed')

def execute(baseline_path):
    # This guard precedes even source-file reads or output-directory creation.
    require(type(GENERATOR_BASELINE_SHA) is str and HEX.fullmatch(GENERATOR_BASELINE_SHA),'new report generator not frozen; no task IO')
    require(sys.dont_write_bytecode,'Python -B required before task IO')
    renderer,generator=load_generator(baseline_path);state=load_sources();sources=state['sources']|generator['sources']
    root=WORKSPACE/'runtime/d5/report-v4';ancestor=root
    while not ancestor.exists():
        require(not ancestor.is_symlink(),'output ancestor link denied');ancestor=ancestor.parent
    ordinary(ancestor,directory=True);root.mkdir(parents=True,exist_ok=True);ordinary(root,directory=True)
    batch=root/(datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')+uuid4().hex[:8]);batch.mkdir(mode=0o700)
    started=datetime.now(timezone.utc).isoformat();packages=[]
    try:
        for package in sorted(state['packages'],key=lambda p:(p['project'],p['run_id'])):
            files,checked=project_bundle(package,state,renderer,generator)
            name=package['project']+'-'+package['entry']+'-'+package['run_id']+'.zip';write_zip(batch/name,files)
            packages.append({'path':name,'sha256':sha(read(batch/name)),'size_bytes':(batch/name).stat().st_size,**checked})
        require(all(sha(read(Path(path)))==digest for path,digest in sources.items()),'source originals or generator changed during export')
        require(tree_map(GENERATOR)==generator['files'] and tree_map(WORKSPACE/'releases/platform-0.4.0rc7')==state['original_release_files'],'complete release file set changed during projection')
        audit={'schema':'d5-offline-report-v4-export/v1','successful':True,'started_at':started,'finished_at':datetime.now(timezone.utc).isoformat(),
            'packages':packages,'source_hashes':sources,'originals_modified':False,'evidence_bytes_unchanged':True,'customer_packages':'ZIP only; no expanded duplicate',
            'generator_baseline_sha256':GENERATOR_BASELINE_SHA,'source_acquisition_sha256':ACQUISITION_SHA,'source_local_verification_sha256':LOCAL_SHA,
            'historical_audit_sha256':AUDIT_SHA,'historical_delivery_qa_sha256':QA_SHA,'human_hours_clarification_sha256':HOURS_SHA,
            'database_calls':0,'network_calls':0,'vm_calls':0,'new_runs':0,'new_collection':False,
            'human_hours':None,'independent_review':False}
        with (batch/'export_audit.json').open('xb') as stream:stream.write(encoded(audit))
        print(json.dumps({'output':str(batch),'packages':len(packages),'successful':True,'export_audit_sha256':sha(read(batch/'export_audit.json'))},ensure_ascii=False));return batch
    except Exception as error:
        with (batch/'export_failure.json').open('xb') as stream:stream.write(encoded({'schema':'d5-offline-report-v4-export-failure/v1','successful':False,'error_type':type(error).__name__,'completed_packages':len(packages),'new_runs':0,'database_calls':0,'network_calls':0}))
        raise

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--generator-baseline');parser.add_argument('--execute',action='store_true');args=parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'database_calls':0,'network_calls':0,'vm_calls':0,'new_runs':0}));return 0
    require(args.generator_baseline is not None,'explicit new generator baseline required before task IO')
    execute(args.generator_baseline);return 0

if __name__=='__main__':raise SystemExit(main())
