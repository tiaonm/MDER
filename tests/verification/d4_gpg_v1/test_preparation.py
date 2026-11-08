# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Pure preparation guards. Synthetic records below are never execution facts."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from contextlib import redirect_stdout
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from . import gpg_binding as b
from . import create_database,prepare_inputs,prepare_profile,prepare_ready
from . import prepare_d4_environments as env
from . import prepare_d4_profile as profile
from . import setup_d4_linux as setup
from . import check_d4_control_preflight as preflight


class PreparationTests(unittest.TestCase):
    def test_defaults_do_not_read_task_files_connect_or_prepare(self):
        for module in (create_database,prepare_inputs,prepare_profile,prepare_ready,env,preflight):
            with self.subTest(module=module.__name__),patch.object(Path,'read_bytes',side_effect=AssertionError('task read')),redirect_stdout(io.StringIO()) as stream:
                self.assertEqual(module.main([]),0)
            result=json.loads(stream.getvalue())
            self.assertTrue(result.get('prepared_only'))

    def test_missing_new_immutable_image_fails_before_task_io(self):
        for path,digest in ((None,None),(str(b.ROOT/'missing'),'placeholder')):
            with patch.object(Path,'read_bytes',side_effect=AssertionError('task read')),self.assertRaisesRegex(ValueError,'BEFORE_IO'):
                b.validate_image_input(path,digest)
        with patch.object(Path,'read_bytes',side_effect=AssertionError('task read')),self.assertRaisesRegex(ValueError,'BEFORE_IO'):
            prepare_ready.main(['--execute'])

    def local_inputs(self):
        root=Path(__file__).resolve().parents[3]
        old={ref+'/'+name:(working_path(root, 'verification/projects/d4-readiness15')/ref/name).read_bytes()
            for ref in ('inventree','paperless') for name in b.NAMES}
        new={ref+'/'+name:(working_path(root, 'verification/projects/d4-gpg-v1')/ref/name).read_bytes()
            for ref in ('inventree','paperless') for name in b.NAMES}
        raw=Path(__file__).with_name('input-baseline.json').read_bytes()
        self.assertEqual(b.sha(raw),b.INPUT_BASELINE_SHA)
        return old,new,b.decode(raw)

    def test_six_real_local_yaml_have_exactly_one_approved_reference_change(self):
        old,new,baseline=self.local_inputs();self.assertTrue(b.validate_yaml_revision(old,new,baseline))
        self.assertEqual([key for key in old if old[key]!=new[key]],['paperless/startup.yaml'])
        self.assertEqual(sum(row['changed'] for row in baseline['files'].values()),1)

    def test_adjusting_hashes_cannot_hide_extra_yaml_or_startup_changes(self):
        old,new,baseline=self.local_inputs()
        for name in ('paperless/startup.yaml','inventree/business_rules.yaml'):
            changed=deepcopy(new);changed[name]+=b'\n# unauthorized extra declaration\n'
            adjusted=deepcopy(baseline);adjusted['files'][name]['sha256']=b.sha(changed[name])
            with self.subTest(name=name),self.assertRaises(ValueError):b.validate_yaml_revision(old,changed,adjusted)
        with self.assertRaises(ValueError):b.validate_yaml_revision(old,{**new,'fourth.yaml':b'bad'},baseline)

    def test_pending_projection_cannot_change_source_prepared_or_environment(self):
        old,new,baseline=self.local_inputs()
        registry={'schema':'d4-registry/v1','generation':1,'projects':{ref:{'prepared':False,
            'source_root':'explicit-test-source/'+ref,'source_tree_sha256':'explicit-test-tree',
            'config_dir':'explicit-test-old/'+ref,'config_sha256':{name:b.sha(old[ref+'/'+name]) for name in b.NAMES},
            'environment':{'explicit':'test pending record'}} for ref in ('inventree','paperless')}}
        result=prepare_inputs.revised_registry(registry,old,new,baseline)
        for ref in registry['projects']:
            self.assertEqual(result['projects'][ref]['environment'],registry['projects'][ref]['environment'])
            self.assertEqual(result['projects'][ref]['source_root'],registry['projects'][ref]['source_root'])
            self.assertIs(result['projects'][ref]['prepared'],False)
            self.assertIn('rc7-gpg-v1',result['projects'][ref]['config_dir'])
        registry['projects']['paperless']['prepared']=True
        with self.assertRaises(ValueError):prepare_inputs.revised_registry(registry,old,new,baseline)

    def test_profile_preparation_requires_the_exact_new_pending_publication(self):
        value={'schema':'d4-gpg-v1-input-preparation/v1','environment_revision':b.REVISION,
            'platform_version':b.VERSION,'platform_baseline_sha256':b.BASELINE,'originals_unchanged':True,
            'changed_yaml_files':1,'unchanged_yaml_files':5,
            'input_baseline':{'path':str(b.INPUT_BASELINE),'sha256':b.INPUT_BASELINE_SHA},
            'pending_registry':{'path':str(b.NEW_REGISTRY),'sha256':'a'*64}}
        with patch.object(b,'read',return_value=b.encoded(value)),patch.object(b,'bound_reference',return_value=b'fixture') as bound:
            b.prepared_inputs();self.assertEqual(bound.call_args.args[0],value['pending_registry'])
        value['pending_registry']['path']=str(b.OLD_REGISTRY)
        with patch.object(b,'read',return_value=b.encoded(value)),self.assertRaisesRegex(ValueError,'PREPARED_INPUT'):
            b.prepared_inputs()

    def test_profile_alias_keeps_original_platform_but_uses_nine_fresh_roots(self):
        root=Path('explicit-test-root');paths=profile.profile_paths(root,b.REVISION)
        self.assertEqual(profile.PROFILE_VERSIONS[b.REVISION],b.VERSION)
        self.assertEqual(profile.profile_manifest(root,b.REVISION),root/'profile-preparation.rc7-gpg-v1.json')
        self.assertEqual(len(paths),9)
        old=profile.profile_paths(root,'rc7')
        self.assertTrue(all(paths[key]!=old[key] for key in paths))
        settings={'profile':'d4-linux-private-v1','profile_revision':b.REVISION,
            'platform_root':str(root/'releases/platform-0.4.0rc7'),'baseline_path':str(root/'baselines/platform-0.4.0rc7.json'),
            'intake_root':str(paths['intake']),'db_file':str(paths['control-secrets']/'db.json'),'evidence_root':str(paths['store'])}
        self.assertEqual(setup.normal_profile_binding(settings,root),b.REVISION)
        for key in ('db_file','evidence_root','intake_root'):
            bad=dict(settings);bad[key]=bad[key].replace('rc7-gpg-v1','rc7')
            with self.subTest(key=key),self.assertRaises(ValueError):setup.normal_profile_binding(bad,root)

    def test_only_exact_original_cluster_and_new_database_name_are_allowed(self):
        old={'host':'127.0.0.1','port':15442,'dbname':'quality_d4','user':'d4_admin','password':'explicit-test-only'}
        control={**old,'user':'d2_control'}
        new={**old,'dbname':b.DATABASE};new_control={**control,'dbname':b.DATABASE}
        create_database.validate_credentials(old,new,new_control,control)
        self.assertEqual(setup.database_target(new,new_control),b.DATABASE)
        for database in ('quality_d4_rc7','quality_d4_rc8','quality_d4_rc7-gpg-v1'):
            with self.subTest(database=database),self.assertRaises(ValueError):
                setup.database_target({**new,'dbname':database},{**new_control,'dbname':database})
        with self.assertRaises(ValueError):create_database.validate_credentials(old,{**new,'password':'changed'},new_control,control)

    def test_thirty_real_preflight_checks_and_pending_settings_sha_are_required(self):
        value={'schema':'d4-control-preflight/v1','platform_version':b.VERSION,'execution_baseline_sha256':b.BASELINE,
            'settings_sha256':'a'*64,'control_preflight_passed':True,'all_listed_checks_executed':True,
            'fatal_error':None,'checks':[{'status':'passed'} for _ in range(30)]}
        prepare_ready.validate_preflight(value,'a'*64)
        value['checks'][0]['status']='unexecuted'
        with self.assertRaises(ValueError):prepare_ready.validate_preflight(value,'a'*64)
        self.assertEqual(preflight.PLATFORM_FILES[b.VERSION],46)
        self.assertEqual(preflight.BASELINES[b.VERSION],b.BASELINE)

    def test_new_system_image_manifest_binds_all_original_files_and_rejects_old_image(self):
        with TemporaryDirectory() as directory,patch.object(b,'ROOT',Path(directory)),patch.object(b,'approved',return_value=True):
            folder=b.ROOT/'system-dependencies/paperless-gpg-v1/20261024T120000Z-1234abcd';folder.mkdir(parents=True)
            new_image='sha256:'+'a'*64
            references={}
            for key,name in (('image_inspect','image-inspect.json'),('system_package_inputs','package-inputs.json'),
                    ('python_comparison','python-comparison.json'),('preparation_result','result.json')):
                value=[{'Id':new_image}] if key=='image_inspect' else {'explicit_synthetic_fixture':True}
                raw=b.encoded(value);(folder/name).write_bytes(raw);references[key]={'path':str(folder/name),'sha256':b.sha(raw)}
            value={'schema':'d4-paperless-system-dependency-environment/v1','variant':b.REVISION,'project_ref':'paperless',
                'environment_ref':'environment:d4-paperless-py312-v2',
                'platform_binding':{'execution_platform_version':b.VERSION,'execution_baseline_sha256':b.BASELINE},
                'approval':{'path':str(b.APPROVAL),'sha256':b.APPROVAL_SHA},'base_image_id':b.OLD_PAPERLESS_IMAGE,
                'image_id':new_image,**references,'cleanup_confirmed':True,'project_executions':0,'source_builds':0}
            path=folder/'environment.json';raw=b.encoded(value);path.write_bytes(raw)
            result=b.validate_image_input(path,b.sha(raw));self.assertEqual(result['image_digest'],new_image)
            (folder/'python-comparison.json').write_bytes(b'changed original')
            with self.assertRaisesRegex(ValueError,'SHA_CHANGED'):b.validate_image_input(path,b.sha(raw))
            value['image_id']=b.OLD_PAPERLESS_IMAGE;raw=b.encoded(value);path.write_bytes(raw)
            with self.assertRaisesRegex(ValueError,'BINDING_INVALID'):b.validate_image_input(path,b.sha(raw))

    def test_original_top_level_tool_bytes_are_preserved(self):
        original=json.loads(Path(__file__).with_name('original-tools.json').read_bytes())
        top=Path(__file__).resolve().parent.parent
        for name,digest in original['originals'].items():
            with self.subTest(name=name):self.assertEqual(b.sha((top/name).read_bytes()),digest)

    def test_new_tool_closure_imports_its_local_copies_and_fixed_revision(self):
        directory=Path(__file__).resolve().parent
        for module in (profile,setup,env,preflight):
            self.assertEqual(Path(module.__file__).resolve().parent,directory)
        self.assertEqual(env.parse_args([]).profile_revision,b.REVISION)
        self.assertEqual(env.execution_binding(b.REVISION,b.BASELINE),(b.VERSION,b.BASELINE))
        source=Path(setup.__file__).read_text(encoding='utf-8')
        self.assertIn('docker-config/rc7-gpg-v1/operator',source)
        self.assertIn('choices=("migrate", "bootstrap", "start")',source)


if __name__=='__main__':unittest.main(verbosity=2)
