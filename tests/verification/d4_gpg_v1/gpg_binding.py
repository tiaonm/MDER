"""Fixed external environment binding for the approved RC7 gpg-v1 preparation.

No project-specific rule is added to the frozen platform. Import is inert.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import re
import stat

ROOT=Path('/srv/quality-platform-d4-6a76cca0b89a')
REVISION='rc7-gpg-v1'
VERSION='0.4.0rc7'
BASELINE='8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
FILES=46
DATABASE='quality_d4_rc7_gpg_v1'
APPROVAL=ROOT/'approvals/paperless-gpg-v1/confirmation.json'
APPROVAL_SHA='6caa5882f11dd1eaba86d5840b1c36bfb522e5509da8c6499fa70597fd20f124'
SPECIFICATION=ROOT/'approvals/paperless-gpg-v1/specification-proposed.md'
SPECIFICATION_SHA='a9e4554948ef74d2d66b232e352f918fdffb2edd38ff1a77aad89c3df94c88e4'
INPUT_BASELINE_SHA='50b8e0e8f89234c7f5506e1cdbdfde4f385f6c9513812f19d75b6671614585cc'
READINESS_BASELINE=ROOT/'input-baselines/readiness15-v1.json'
READINESS_BASELINE_SHA='fe901e0fcaaf2c7ce866912478e6c1140f2996eb59985ba5ea7fdab02306c532'
OLD_REGISTRY=ROOT/'registries/pending-rc7-v1.json'
OLD_REGISTRY_SHA='762483185b147cd4e8e6a81964b5c39d0aedea24867ff321e3c463ca4b2dbb24'
NEW_REGISTRY=ROOT/'registries/pending-rc7-gpg-v1.json'
CONFIG_ROOT=ROOT/'project-configs/rc7-gpg-v1'
INPUT_BASELINE=ROOT/'input-baselines/rc7-gpg-v1.json'
TOOL_ROOT=ROOT/'operator/normal-runtime-rc7-gpg-v1'
OLD_PAPERLESS_IMAGE='sha256:364480d769f9b8eb1b0cd93d1429c085cdec3047a39215bcecc264054a30c5af'
INVENTREE_IMAGE='sha256:d853e2da72b65e6068e5f58562d93d377b451678e68def3b7e8bb1df3d8a0ce7'
NAMES=('startup.yaml','business_rules.yaml','identity_data.yaml')
HEX=re.compile(r'[0-9a-f]{64}\Z')
IMAGE=re.compile(r'sha256:[0-9a-f]{64}\Z')


def require(value,code):
    if not value:raise ValueError(code)


def sha(raw):return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2,allow_nan=False)+'\n').encode('utf-8')


def decode(raw):
    def pairs(items):
        value={}
        for key,item in items:
            require(key not in value,'GPG_DUPLICATE_JSON_KEY');value[key]=item
        return value
    return json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,
        parse_constant=lambda _:(_ for _ in ()).throw(ValueError('GPG_NONFINITE_JSON')))


def regular(path,*,directory=False):
    path=Path(path).absolute()
    require(path==ROOT or path.is_relative_to(ROOT),'GPG_PATH_OUTSIDE_OWNED_ROOT')
    require('..' not in path.parts,'GPG_PATH_TRAVERSAL')
    for part in (*reversed(path.parents),path):
        info=part.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info,'st_file_attributes',0)&0x400,'GPG_LINK_DENIED')
    require(path.is_dir() if directory else path.is_file() and path.stat().st_nlink==1,'GPG_ORDINARY_INPUT_REQUIRED')
    return path


def read(path,*,expected=None,maximum=8*1024*1024):
    path=regular(path);require(path.stat().st_size<=maximum,'GPG_INPUT_LIMIT')
    raw=path.read_bytes();require(len(raw)<=maximum and (expected is None or sha(raw)==expected),'GPG_INPUT_SHA_CHANGED')
    return raw


def bound_reference(value,*,root=None):
    require(type(value) is dict and set(value)=={'path','sha256'} and type(value['path']) is str
        and type(value['sha256']) is str and HEX.fullmatch(value['sha256']),'GPG_BOUND_REFERENCE_REQUIRED')
    path=Path(value['path'])
    require(path.is_absolute() and '..' not in path.parts and (root is None or path.is_relative_to(root)),
        'GPG_BOUND_REFERENCE_OUTSIDE_DOMAIN')
    return read(path,expected=value['sha256'])


def approved():
    value=decode(read(APPROVAL,expected=APPROVAL_SHA))
    read(SPECIFICATION,expected=SPECIFICATION_SHA)
    require(value.get('schema')=='d4-design-confirmation/v1' and value.get('section')==11
        and value.get('state')=='confirmed' and value.get('platform_baseline_sha256')==BASELINE
        and value.get('specification_sha256')==SPECIFICATION_SHA,'GPG_CONFIRMED_SECTION11_REQUIRED')
    return value


def validate_yaml_revision(originals,revised,baseline):
    expected={p+'/'+n for p in ('inventree','paperless') for n in NAMES}
    require(set(originals)==set(revised)==expected and set(baseline.get('files',{}))==expected,'GPG_EXACT_SIX_YAML_REQUIRED')
    require(baseline.get('schema')=='d4-gpg-v1-input-baseline/v1' and baseline.get('environment_revision')==REVISION
        and baseline.get('platform_version')==VERSION and baseline.get('platform_baseline_sha256')==BASELINE
        and baseline.get('original_readiness_baseline_sha256')==READINESS_BASELINE_SHA,'GPG_INPUT_BASELINE_INVALID')
    for name in expected:
        row=baseline['files'][name];old,new=originals[name],revised[name]
        changed=name=='paperless/startup.yaml'
        require(set(row)=={'original_sha256','sha256','changed'} and row['original_sha256']==sha(old)
            and row['sha256']==sha(new) and row['changed'] is changed,'GPG_EXACT_ORIGINAL_INPUT_SHA_REQUIRED')
        if changed:
            before=b'environment_ref: environment:d4-paperless-py312-v1'
            require(old.count(before)==1 and new==old.replace(before,b'environment_ref: environment:d4-paperless-py312-v2',1),
                'GPG_ONLY_PAPERLESS_ENVIRONMENT_REF_CHANGE_ALLOWED')
        else:require(new==old,'GPG_OTHER_FIVE_YAML_UNCHANGED_REQUIRED')
    return True


def validate_image_input(path,expected):
    # Missing immutable image/provenance is a preparation blocker, never a
    # placeholder image, daemon lookup, implicit install or old-image fallback.
    require(path is not None and type(expected) is str and HEX.fullmatch(expected),'GPG_REAL_IMAGE_INPUT_REQUIRED_BEFORE_IO')
    path=Path(path)
    domain=ROOT/'system-dependencies/paperless-gpg-v1'
    require(path.name=='environment.json' and path.parent.parent==domain
        and re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}',path.parent.name),'GPG_FIXED_SYSTEM_ENVIRONMENT_REFERENCE_REQUIRED')
    value=decode(read(path,expected=expected));approved()
    required={'schema','variant','project_ref','environment_ref','platform_binding','approval','base_image_id','image_id',
        'image_inspect','system_package_inputs','python_comparison','preparation_result','cleanup_confirmed','project_executions','source_builds'}
    require(set(value)==required and value['schema']=='d4-paperless-system-dependency-environment/v1'
        and value['variant']==REVISION and value['project_ref']=='paperless'
        and value['environment_ref']=='environment:d4-paperless-py312-v2'
        and value['platform_binding']=={'execution_platform_version':VERSION,'execution_baseline_sha256':BASELINE}
        and value['approval']=={'path':str(APPROVAL),'sha256':APPROVAL_SHA}
        and value['base_image_id']==OLD_PAPERLESS_IMAGE and type(value['image_id']) is str and IMAGE.fullmatch(value['image_id'])
        and value['image_id']!=OLD_PAPERLESS_IMAGE and value['cleanup_confirmed'] is True
        and type(value['project_executions']) is int and value['project_executions']==0
        and type(value['source_builds']) is int and value['source_builds']==0,'GPG_SYSTEM_ENVIRONMENT_BINDING_INVALID')
    for key,name in (('image_inspect','image-inspect.json'),('system_package_inputs','package-inputs.json'),
            ('python_comparison','python-comparison.json'),('preparation_result','result.json')):
        require(value[key].get('path')==str(path.parent/name),'GPG_SYSTEM_ORIGINAL_REFERENCE_DIFFERS')
        raw=bound_reference(value[key],root=path.parent)
        if key=='image_inspect':
            inspected=decode(raw)
            require(type(inspected) is list and len(inspected)==1 and inspected[0].get('Id')==value['image_id'],
                'GPG_IMAGE_ID_INSPECT_MISMATCH')
    return {'image_digest':value['image_id'],'image_inspect':value['image_inspect'],
        'provenance':{'path':str(path),'sha256':expected}}


def prepared_inputs():
    value=decode(read(TOOL_ROOT/'inputs-result.json'))
    require(value.get('schema')=='d4-gpg-v1-input-preparation/v1' and value.get('environment_revision')==REVISION
        and value.get('platform_version')==VERSION and value.get('platform_baseline_sha256')==BASELINE
        and value.get('originals_unchanged') is True and value.get('changed_yaml_files')==1
        and value.get('unchanged_yaml_files')==5 and value.get('input_baseline')=={'path':str(INPUT_BASELINE),'sha256':INPUT_BASELINE_SHA}
        and value.get('pending_registry',{}).get('path')==str(NEW_REGISTRY),'GPG_REAL_PREPARED_INPUT_BINDING_REQUIRED')
    bound_reference(value['pending_registry'],root=ROOT/'registries')
    read(INPUT_BASELINE,expected=INPUT_BASELINE_SHA)
    return value


def environment_binding(manifest_path,manifest,gpg_image):
    """Build a public reference projection after the existing ready writes."""
    require(manifest.get('environment_revision')==REVISION,'GPG_MANIFEST_ENVIRONMENT_REVISION_DIFFERS')
    profile=ROOT/('profile-preparation.'+REVISION+'.json')
    projects=manifest['projects'];registry=manifest['outputs'][0]
    require(set(projects)=={'inventree','paperless'} and projects['inventree']['image_digest']==INVENTREE_IMAGE
        and projects['paperless']['image_digest']==gpg_image['image_digest'],'GPG_READY_IMAGES_DIFFER')
    def ref(path):
        path=Path(path);return {'path':str(path),'sha256':sha(read(path))}
    outputs={row['path']:row['sha256'] for row in manifest['outputs']}
    settings={'control':ROOT/'control-secrets'/REVISION/'settings.ready-v1.json',
        **{project:ROOT/'supervisor-secrets'/REVISION/project/'settings.ready-v1.json' for project in projects}}
    require(all(str(path) in outputs for path in settings.values()),'GPG_EXACT_READY_SETTINGS_REQUIRED')
    return {'schema':'d4-gpg-v1-environment-binding/v1','environment_revision':REVISION,
        'platform_binding':{'execution_platform_version':VERSION,'execution_baseline_sha256':BASELINE,'platform_files':FILES},
        'database':DATABASE,'roots':{name:str(ROOT/name/REVISION) for name in ('control-secrets','preparation-secrets',
            'client-secrets','supervisor-secrets','runs','intake','supervisor','store','docker-config')},
        'inputs':{'baseline':ref(INPUT_BASELINE),'original_readiness_baseline':ref(READINESS_BASELINE),
            'approval':ref(APPROVAL),'specification':ref(SPECIFICATION)},
        'registry':{'path':registry['path'],'sha256':registry['sha256']},
        'settings':{key:ref(path) for key,path in settings.items()},
        'images':{'inventree':{'image_digest':INVENTREE_IMAGE,'image_inspect':ref(projects['inventree']['image_inspect'])},
            'paperless':gpg_image},'original_profile':ref(profile),'manifest':ref(manifest_path)}


def validate_environment_binding(path,expected):
    require(path is not None and type(expected) is str and HEX.fullmatch(expected),'GPG_REAL_READY_BINDING_REQUIRED_BEFORE_IO')
    path=Path(path);domain=ROOT/'environment-preparations/rc7-gpg-v1'
    require(path.name=='environment-binding.json' and path.parent.parent==domain
        and re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}',path.parent.name),'GPG_EXACT_READY_BINDING_REFERENCE_REQUIRED')
    value=decode(read(path,expected=expected))
    require(set(value)=={'schema','environment_revision','platform_binding','database','roots','inputs','registry','settings','images','original_profile','manifest'}
        and value['schema']=='d4-gpg-v1-environment-binding/v1' and value['environment_revision']==REVISION
        and value['platform_binding']=={'execution_platform_version':VERSION,'execution_baseline_sha256':BASELINE,'platform_files':FILES}
        and value['database']==DATABASE and value['roots']=={name:str(ROOT/name/REVISION) for name in ('control-secrets','preparation-secrets',
            'client-secrets','supervisor-secrets','runs','intake','supervisor','store','docker-config')},'GPG_READY_BINDING_DOMAIN_DIFFERS')
    expected_inputs={'baseline':{'path':str(INPUT_BASELINE),'sha256':INPUT_BASELINE_SHA},
        'original_readiness_baseline':{'path':str(READINESS_BASELINE),'sha256':READINESS_BASELINE_SHA},
        'approval':{'path':str(APPROVAL),'sha256':APPROVAL_SHA},'specification':{'path':str(SPECIFICATION),'sha256':SPECIFICATION_SHA}}
    require(value['inputs']==expected_inputs,'GPG_READY_INPUT_OR_APPROVAL_CHANGED')
    for ref in value['inputs'].values():bound_reference(ref)
    images=value['images'];require(set(images)=={'inventree','paperless'} and images['inventree']['image_digest']==INVENTREE_IMAGE,
        'GPG_READY_TWO_IMAGES_REQUIRED')
    derived=validate_image_input(images['paperless']['provenance']['path'],images['paperless']['provenance']['sha256'])
    require(images['paperless']==derived,'GPG_READY_NEW_IMAGE_PROVENANCE_CHANGED')
    bound_reference(images['inventree']['image_inspect'])
    require(value['registry']['path']==str(path.parent/'registry.ready.json'),'GPG_READY_REGISTRY_OUTSIDE_BATCH')
    registry=decode(bound_reference(value['registry']))
    require(set(registry['projects'])=={'inventree','paperless'} and all(row['prepared'] is True for row in registry['projects'].values())
        and all(registry['projects'][ref]['environment']['image_digest']==images[ref]['image_digest'] for ref in images),
        'GPG_READY_REGISTRY_IMAGE_SET_CHANGED')
    require(set(value['settings'])=={'control','inventree','paperless'},'GPG_EXACT_THREE_READY_SETTINGS_REQUIRED')
    for role,ref in value['settings'].items():
        target=ROOT/'control-secrets'/REVISION/'settings.ready-v1.json' if role=='control' else ROOT/'supervisor-secrets'/REVISION/role/'settings.ready-v1.json'
        require(ref['path']==str(target),'GPG_READY_SETTINGS_PARENT_CHANGED')
        settings=decode(bound_reference(ref))
        require(settings.get('profile_revision')==REVISION and settings.get('registry_path')==value['registry']['path']
            and settings.get('registry_sha256')==value['registry']['sha256']
            and settings.get('platform_root')==str(ROOT/'releases'/('platform-'+VERSION))
            and settings.get('baseline_path')==str(ROOT/'baselines'/('platform-'+VERSION+'.json')),'GPG_READY_SETTINGS_RELEASE_OR_REGISTRY_CHANGED')
    require(value['original_profile']['path']==str(ROOT/('profile-preparation.'+REVISION+'.json'))
        and value['manifest']['path']==str(path.parent/'manifest.json'),'GPG_READY_ORIGINAL_REFERENCES_CHANGED')
    bound_reference(value['original_profile']);bound_reference(value['manifest'])
    return value
