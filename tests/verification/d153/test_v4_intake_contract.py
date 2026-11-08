"""D153新版配方与解释器声明材料接入契约；仅有良性字节及内存仓储。

本组不选择或抓取新项目，不连接真实数据库、安装依赖或启动目标；
旧TestCase只借fixture helper、不继承，避免重复发现整组旧方法。
固定历史SHA用于证明旧原件没有随新包重写，不把这些成绩迁给新版本。
"""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import base64
import json
import unittest
from unittest.mock import patch

from verification.d116 import test_rule_lifecycle as old_lifecycle
from verification.d117 import test_rule_datasets as old_datasets
from product_console.security import contracts as c
from product_console.security.ai import recipe_registry as registry
from product_console.security.ai import rule_datasets as datasets
from product_console.security.ai import rule_lifecycle as lifecycle
from product_console.store import StoreError


ROOT = Path(__file__).resolve().parents[3]
V4 = 'python-request-deserialization/0.4.0-rc1'
NORMAL = b'def normal():\n    return 1\n'
OLD_FILES = {
    'src/product_console/security/ai/deserialization_engine.py':'b30c2fa028d226fea537bf99356d411dc46d51fdbcf9df30857f6b6d7f5f3951',
    'src/product_console/security/ai/deserialization_engine_v2.py':'27abce047e4ac5a87e4bb8f54ea9c62b28627e7f1a240fa4e01405e3f6bd11ef',
    'src/product_console/security/ai/deserialization_engine_v3.py':'7327a6acf7e7cdb251675cf215cc2e980e8c589fbdce6cb144d064c5c624429b',
    'rules/python-request-deserialization/0.1.0-rc1/recipe.json':'be2a3ffb240257f6546b0169fb7246b27631bc1e84524a54558e1e1e72dff930',
    'rules/python-request-deserialization/0.1.0-rc1/function-models.json':'e94bef50c437fed6ec90de45a61e9c725f3fea4cd08a9a0c74d73278452f0a5d',
    'rules/python-request-deserialization/0.1.0-rc1/corpus.json':'87566bb0e5d2a575a0f2d08ed7e9001ddbbbcaa548f0ce87733e70b3772c009b',
    'rules/python-request-deserialization/0.2.0-rc1/recipe.json':'127b877d179ddf9f85a4b036c36c07d69a2feaa52b352e14e96483457a4b0942',
    'rules/python-request-deserialization/0.2.0-rc1/function-models.json':'2ebc33d4a85d148121dd58160eda52e3a3401d0028a83eeb74ce81179a5f7f38',
    'rules/python-request-deserialization/0.2.0-rc1/corpus.json':'0cb02c9dd9829a35bcd373149a37ba07e9c600febe065a64b8c5c9c9d3655111',
    'rules/python-request-deserialization/0.3.0-rc1/recipe.json':'a47abf49a0826f4261a26990cc5acd9fb84a52d5d4016906a341d5ecbc39c158',
    'rules/python-request-deserialization/0.3.0-rc1/function-models.json':'a2f06f491ab6b800a94d94154a46cd0f1ed134c4e932eb54b5169bf6c2dcc348',
    'rules/python-request-deserialization/0.3.0-rc1/corpus.json':'ad059f38ba9a775333a7aa62c0121d662c5d6b20aaf179e342e7be04f76c96b3',
}
STRICT_PATH = 'runtime/d151/regression/run-20261108-195511-de98fd/unchanged-legacy40-comparison.json'
STRICT_SHA = '0b9953dc65f5959562a9dea08f8f71aff67dfc7b94615bb69815539b5723e99e'


def original(identity, path, raw):
    """URL仅作内存工程来源声明，不表示已联网取得或独立审核该原件。"""
    return {'id':identity, 'path':path, 'content_base64':base64.b64encode(raw).decode('ascii'),
        'sha256':c.digest(raw), 'origin':{'url':'https://raw.githubusercontent.com/example/intake-control/'+'b'*40+'/'+path,
            'revision':'b'*40, 'license':'engineering-only declared provenance'}}


def payload(identity=V4, *, declaration=b'3.12.16\n', dependencies=True):
    """声明材料独立存dependency_files；用例只引用Python源码，不给声明补安装事实。"""
    value={'name':'D153 version declaration intake control',
        'recipe_sha256':c.digest(c.encoded(registry.recipe(identity))),
        'files':[original('module','app/module.py',NORMAL)],
        'cases':[{'id':'normal','file_id':'module','start_line':1,'end_line':2,'expected':'no_candidate',
            'oracle':{'kind':'operator_review_required','reference':'benign in-memory contract fixture',
                'note':'只核材料与分母接线，不是独立效果真值。'}}]}
    if dependencies:
        value['dependency_files']=[original('runtime-version','app/.python-version',declaration)]
    return value


class Rejects:
    """所有负例必须产生受控产品错误，不能用意外Python异常冒充拒绝。"""
    def rejects(self,operation,code=None):
        with self.assertRaises(StoreError) as caught:operation()
        if code:self.assertEqual(caught.exception.code,'SECURITY_'+code)


class V4Registry(Rejects,unittest.TestCase):
    """新方法显式分派、完整配置和传递依赖身份相互独立断言。"""
    def changed_identity(self,relative):
        value=registry.recipe(V4);before=registry.identity(value)
        target=ROOT/relative;read=Path.read_bytes
        # 在内存读边界增加字节，不修改已冻结模块；捕获继承实现漏绑身份。
        suffix=b'\n'if target.suffix=='.json'else b'\n# identity mutation\n'
        with patch.object(Path,'read_bytes',lambda path:read(path)+suffix if path==target else read(path)):
            self.assertNotEqual(registry.identity(value),before,relative)

    def test_01_v4_is_explicit_constant_and_not_default(self):
        self.assertEqual(registry.DESERIALIZATION_V4_ID,V4)
        self.assertIn(V4,registry.IDS)
        self.assertNotEqual(registry.full_id(registry.recipe()),V4)
        self.assertEqual(registry.full_id(registry.recipe(V4)),V4)

    def test_02_v4_dispatch_does_not_alias_old_module(self):
        self.assertEqual(Path(registry.module(V4).__file__).name,'deserialization_engine_v4.py')
        for identity in (registry.DESERIALIZATION_ID,registry.DESERIALIZATION_V2_ID,registry.DESERIALIZATION_V3_ID):
            self.assertIsNot(registry.module(V4),registry.module(identity))

    def test_03_unknown_version_not_fallback(self):
        self.rejects(lambda:registry.recipe('python-request-deserialization/0.4.0-other'),'RULE_RECIPE')

    def test_04_unknown_recipe_field_rejected(self):
        value=registry.recipe(V4);value['runtime_verified']=True
        self.rejects(lambda:registry.validate(value),'RULE_RECIPE')

    def test_05_forged_function_model_digest_rejected(self):
        value=registry.recipe(V4);value['function_models_ref']['sha256']='0'*64
        self.rejects(lambda:registry.validate(value),'RULE_RECIPE')

    def test_06_identity_binds_v4_author_bytes(self):
        self.changed_identity('src/product_console/security/ai/deserialization_engine_v4.py')

    def test_07_identity_binds_inherited_v3_bytes(self):
        self.changed_identity('src/product_console/security/ai/deserialization_engine_v3.py')

    def test_08_identity_binds_actual_E_bridge(self):
        self.changed_identity('src/product_console/security/ai/e_summary_bridge.py')

    def test_09_identity_binds_actual_E_summary_code(self):
        self.changed_identity('src/security_engine/semantics/summaries.py')

    def test_10_v2_v3_v4_dependency_support_has_exact_recipe_identity(self):
        for identity in (registry.DESERIALIZATION_V2_ID,registry.DESERIALIZATION_V3_ID,V4):
            value=registry.recipe(identity)
            self.assertTrue(registry.supports_dependency_materials(value))
            self.assertTrue(registry.supports_dependency_materials(c.digest(c.encoded(value))))
        self.assertFalse(registry.supports_dependency_materials('0'*64))

    def test_11_python_version_is_v4_dependency_not_source(self):
        value=registry.recipe(V4)
        self.assertEqual(registry.intake_kind('app/.python-version',value),'dependency')
        self.assertEqual(registry.intake_kind('app/requirements.txt',value),'dependency')
        self.assertEqual(registry.intake_kind('app/module.py',value),'source')
        self.assertEqual(registry.intake_kind('app/helper.pyw',value),'source')

    def test_12_old_methods_cannot_borrow_new_python_version_role(self):
        for identity in (registry.DEFAULT_ID,registry.DESERIALIZATION_ID,registry.DESERIALIZATION_V2_ID,registry.DESERIALIZATION_V3_ID):
            self.assertIsNone(registry.intake_kind('app/.python-version',registry.recipe(identity)))

    def test_13_unknown_material_name_not_general_upload(self):
        for name in ('app/python-version','app/.PYTHON-VERSION','app/.python-version.txt','app/runtime.txt','app/pyproject.toml'):
            self.assertIsNone(registry.intake_kind(name,registry.recipe(V4)))

    def test_14_internal_corpus_is_own_v4_package(self):
        info=registry.internal_corpus(registry.recipe(V4))
        self.assertEqual(info['path'],'rules/python-request-deserialization/0.4.0-rc1/corpus.json')
        self.assertEqual(info['sha256'],c.digest((ROOT/info['path']).read_bytes()))

    def test_15_old_three_packages_and_algorithm_original_bytes_unchanged(self):
        for path,digest in OLD_FILES.items():
            with self.subTest(path=path):self.assertEqual(c.digest((ROOT/path).read_bytes()),digest)

    def test_16_old_strict_comparison_failure_and_labels_not_rewritten(self):
        raw=(ROOT/STRICT_PATH).read_bytes();self.assertEqual(c.digest(raw),STRICT_SHA)
        result=json.loads(raw)
        self.assertFalse(result['passed']);self.assertFalse(result['expectations_modified'])
        self.assertEqual(result['counts'],{'passed':35,'total':40})

    def test_47_identity_binds_parent_constructor_recipe_bytes(self):
        self.changed_identity('rules/python-request-deserialization/0.3.0-rc1/recipe.json')

    def test_48_identity_binds_parent_constructor_model_bytes(self):
        self.changed_identity('rules/python-request-deserialization/0.3.0-rc1/function-models.json')


class V4DeclarationManifest(Rejects,unittest.TestCase):
    """登记阶段核运输、身份和作用域，不解析声明取得运行时信任。"""
    key=old_datasets.Datasets.key
    register=old_datasets.Datasets.register
    rehash=old_datasets.Datasets.rehash

    def setUp(self):old_datasets.Datasets.setUp(self)

    def test_17_python_version_original_is_distinct_dependency(self):
        value=payload();stored=self.register(value)
        self.assertEqual(len(stored['files']),1);self.assertEqual(len(stored['cases']),1)
        self.assertEqual(stored['dependency_files'][0]['path'],'app/.python-version')
        self.assertEqual(base64.b64decode(stored['dependency_files'][0]['content_base64']),b'3.12.16\n')
        self.assertEqual(stored['source_bytes'],len(NORMAL)+len(b'3.12.16\n'))
        self.assertNotIn('installed',stored['dependency_files'][0])
        self.assertEqual(stored['status'],'pending');self.assertEqual(self.service.get(stored['id']),stored)

    def test_18_BOM_CRLF_declaration_is_not_normalized(self):
        raw=b'\xef\xbb\xbf3.14.0\r\n';stored=self.register(payload(declaration=raw))
        self.assertEqual(base64.b64decode(stored['dependency_files'][0]['content_base64']),raw)
        self.assertEqual(stored['dependency_files'][0]['sha256'],c.digest(raw))

    def test_19_old_recipe_sha_cannot_add_python_version_role(self):
        for identity in (registry.DEFAULT_ID,registry.DESERIALIZATION_ID,registry.DESERIALIZATION_V2_ID,registry.DESERIALIZATION_V3_ID):
            self.rejects(lambda identity=identity:self.register(payload(identity)))

    def test_20_python_version_cannot_be_case_source_or_source_file(self):
        value=payload();value['cases'][0]['file_id']='runtime-version'
        self.rejects(lambda:self.register(value),'RULE_DATASET_CASE_REFERENCE')
        value=payload(dependencies=False);value['files'][0]=original('module','app/.python-version',b'3.12.16\n')
        self.rejects(lambda:self.register(value),'RULE_DATASET_LANGUAGE')

    def test_21_requirements_and_python_version_share_declaration_bound(self):
        value=payload();value['dependency_files'].append(original('packages','app/requirements.txt',b'PyYAML==6.0\n'))
        stored=self.register(value)
        self.assertEqual(len(stored['dependency_files']),2);self.assertEqual(len(stored['cases']),1)

    def test_22_sixteen_declarations_are_accepted_without_expanding_case_denominator(self):
        value=payload();value['files']=[];value['dependency_files']=[]
        for index in range(16):
            value['files'].append(original('module'+str(index),'app'+str(index)+'/module.py',NORMAL))
            value['dependency_files'].append(original('version'+str(index),'app'+str(index)+'/.python-version',b'3.12.16\n'))
        value['cases'][0]['file_id']='module0'
        stored=self.register(value)
        self.assertEqual(len(stored['dependency_files']),16);self.assertEqual(len(stored['cases']),1)

    def test_23_seventeen_declarations_rejected(self):
        value=payload();value['dependency_files']=[original('v'+str(i),'app'+str(i)+'/.python-version',b'3.12.16\n')for i in range(17)]
        self.rejects(lambda:self.register(value),'RULE_DATASET_DEPENDENCY')

    def test_24_exact_256KiB_original_transport_boundary(self):
        raw=b'3.12.16\n'+b'#'*(256*1024-len(b'3.12.16\n'))
        stored=self.register(payload(declaration=raw))
        self.assertEqual(stored['dependency_files'][0]['bytes'],256*1024)

    def test_25_over_256KiB_original_rejected(self):
        self.rejects(lambda:self.register(payload(declaration=b'#'*(256*1024+1))))

    def test_26_unknown_dependency_filename_rejected(self):
        for path in ('app/.python-version.txt','app/setup.cfg','app/runtime.txt','app/helper.py'):
            value=payload();value['dependency_files'][0]=original('runtime-version',path,b'3.12.16\n')
            self.rejects(lambda:self.register(value),'RULE_DATASET_DEPENDENCY')

    def test_27_unknown_truth_fields_not_accepted_in_material(self):
        for field in ('installed','verified_runtime','minor_version'):
            value=payload();value['dependency_files'][0][field]=True
            self.rejects(lambda:self.register(value),'FIELDS')

    def test_28_forged_declaration_digest_rejected(self):
        value=payload();value['dependency_files'][0]['sha256']='0'*64
        self.rejects(lambda:self.register(value),'RULE_DATASET_FILE_DIGEST')

    def test_29_declaration_invalid_utf8_or_base64_rejected(self):
        self.rejects(lambda:self.register(payload(declaration=b'3.12.16\xff')),'RULE_DATASET_ENCODING')
        value=payload();value['dependency_files'][0]['content_base64']='not!base64'
        self.rejects(lambda:self.register(value),'RULE_DATASET_BASE64')

    def test_30_duplicate_id_or_path_cannot_hide_declaration(self):
        value=payload();value['dependency_files'][0]['id']='module'
        self.rejects(lambda:self.register(value),'RULE_DATASET_DUPLICATE')
        value=payload();value['dependency_files'].append({**deepcopy(value['dependency_files'][0]),'id':'another'})
        self.rejects(lambda:self.register(value),'RULE_DATASET_DUPLICATE')

    def test_31_other_repository_cannot_lend_python_minor(self):
        value=payload();item=value['dependency_files'][0]
        item['origin']['url']=item['origin']['url'].replace('/intake-control/','/another-project/')
        self.rejects(lambda:self.register(value),'RULE_DATASET_DEPENDENCY_SCOPE')

    def test_32_other_revision_cannot_lend_python_minor(self):
        value=payload();item=value['dependency_files'][0]
        item['origin']['url']=item['origin']['url'].replace('b'*40,'c'*40);item['origin']['revision']='c'*40
        self.rejects(lambda:self.register(value),'RULE_DATASET_DEPENDENCY_SCOPE')

    def test_33_renamed_upstream_directory_cannot_lend_python_minor(self):
        value=payload();item=value['dependency_files'][0]
        item['origin']['url']=item['origin']['url'].replace('/app/.python-version','/unrelated/.python-version')
        self.rejects(lambda:self.register(value),'RULE_DATASET_DEPENDENCY_SCOPE')

    def test_34_sibling_declaration_without_consumer_rejected(self):
        value=payload();value['dependency_files'][0]=original('runtime-version','sibling/.python-version',b'3.12.16\n')
        self.rejects(lambda:self.register(value),'RULE_DATASET_DEPENDENCY_SCOPE')

    def test_35_traversal_not_accepted_as_version_material(self):
        for path in ('../.python-version','C:/.python-version','/.python-version','app\\.python-version'):
            value=payload();value['dependency_files'][0]['path']=path
            self.rejects(lambda:self.register(value))

    def test_36_stored_record_rehash_cannot_hide_declared_installed_fact(self):
        stored=self.register(payload());changed=deepcopy(stored['dependency_files']);changed[0]['installed']=True
        self.rehash(stored['id'],dependency_files=changed)
        self.rejects(lambda:self.service.get(stored['id']))

    def test_37_legacy_without_optional_field_is_not_rewritten(self):
        for identity in (registry.DESERIALIZATION_ID,registry.DESERIALIZATION_V2_ID,registry.DESERIALIZATION_V3_ID):
            value=payload(identity,dependencies=False);stored=self.register(value)
            self.assertNotIn('dependency_files',stored)
            self.assertNotIn('dependency_files',self.service.get(stored['id']))

    def test_38_other_workspace_cannot_read_declaration_record(self):
        stored=self.register(payload());self.store.workspace='another-workspace'
        self.rejects(lambda:self.service.get(stored['id']),'RULE_DATASET_NOT_FOUND')


class V4Lifecycle(Rejects,unittest.TestCase):
    """普通内存生命周期接线，不运行平台或把受托审核升级成外部独立认证。"""
    key=old_lifecycle.Lifecycle.key

    def setUp(self):
        old_lifecycle.Lifecycle.setUp(self)
        self.root=registry.ROOT;self.broker.root=self.root;self.service.root=self.root
        self.source['rule_recipe_ids']=list(registry.IDS)
        self.exp.rows.clear();self.exp.insert(None,'experience','exp',deepcopy(self.source))
        self.dataset_repo=old_lifecycle.ScopedRepo(self.store)
        adapter=patch.object(datasets,'DatasetRepository',return_value=self.dataset_repo)
        adapter.start();self.addCleanup(adapter.stop)
        self.datasets=datasets.Datasets(self.broker)

    def draft(self,identity=V4,**extra):
        return self.service.create({'experience_version':self.source['id'],'recipe_id':identity,
            'expected_recipe_sha256':c.digest(c.encoded(registry.recipe(identity))),**extra},self.key('draft'))

    def external(self,draft,value):
        pending=self.datasets.register(value,self.key('dataset'))
        approved=self.datasets.review(pending['dataset_id'],{'expected_previous_id':pending['id'],
            'status':'approved','origin':'delegated_source_review',
            'note':'本次仅核内存工程材料的来源、固定预期及资料隔离接线，不声称操作员本人独立认证。',
            'confirm_origin':True,'confirm_oracle':True,'confirm_separation':True},self.key('review'))
        return self.service.evaluate(draft['id'],{'expected_draft_sha256':draft['sha256'],
            'dataset_version':approved['id']},self.key('evaluate'))

    def test_39_v4_draft_binds_actual_recipe_and_engine(self):
        draft=self.draft();self.assertEqual(registry.full_id(draft['recipe']),V4)
        self.assertEqual(draft['engine_sha256'],registry.identity(draft['recipe']))

    def test_40_old_recipe_hash_cannot_authorize_new_draft(self):
        self.rejects(lambda:self.draft(expected_recipe_sha256=c.digest(c.encoded(registry.recipe(registry.DESERIALIZATION_V3_ID)))),
            'RULE_RECIPE_CHANGED')

    def test_41_old_approval_without_v4_does_not_gain_v4_scope(self):
        self.source['rule_recipe_ids']=[registry.DESERIALIZATION_V3_ID]
        self.exp.rows.clear();self.exp.insert(None,'experience','exp',deepcopy(self.source))
        self.rejects(self.draft,'RULE_RECIPE_SCOPE')

    def test_42_v4_external_context_aggregates_but_counts_source_cases_only(self):
        draft=self.draft()
        with patch.object(registry,'analyze_project',wraps=registry.analyze_project)as project:
            result=self.external(draft,payload())
        self.assertEqual(project.call_count,1)
        self.assertEqual(project.call_args.args[0],{'app/module.py':NORMAL,'app/.python-version':b'3.12.16\n'})
        self.assertEqual(result['counts']['total'],1);self.assertEqual(result['results'][0]['file_id'],'module')
        self.assertTrue(result['passed']);self.assertFalse(result['promotion_eligible'])

    def test_43_actual_analysis_declaration_does_not_prove_installed_runtime(self):
        result=registry.analyze_project({'app/module.py':NORMAL,'app/.python-version':b'3.14.0\n'},registry.recipe(V4))
        self.assertFalse(result['source_execution']);self.assertFalse(result['security_confirmation'])
        sources=[row for row in result['files']if row['path']=='app/module.py']
        self.assertEqual(len(sources),1)
        self.assertFalse(sources[0]['runtime_condition']['deployment_verified'])

    def test_44_snapshot_trial_reads_version_only_as_dependency(self):
        draft=self.draft();files={'app/module.py':NORMAL,'app/.python-version':b'3.12.16\n',
            'app/requirements.txt':b'PyYAML==6.0\n','app/runtime.txt':b'not eligible'}
        reads=[];entries=[{'path':p,'bytes':len(raw),'sha256':c.digest(raw)}for p,raw in files.items()]
        snapshot={'id':'ss-control','project_id':'project-control','upload_id':'upload-control',
            'source_sha256':'a'*64,'selection_sha256':'b'*64,'files':entries}
        def read(_upload,entry):
            reads.append(entry['path']);return files[entry['path']]
        projects=SimpleNamespace(detail=lambda *args,**kwargs:{'snapshot':snapshot},sources=SimpleNamespace(read=read))
        with patch.object(lifecycle,'SecurityProjects',return_value=projects):
            result=self.service.run(draft['id'],{'snapshot_id':snapshot['id'],'expected_draft_sha256':draft['sha256']},self.key('trial'))
        self.assertEqual(set(reads),{'app/module.py','app/.python-version','app/requirements.txt'})
        self.assertEqual(sum(row.get('path')=='app/module.py'for row in result['coverage']),1)
        self.assertFalse(result['source_execution']);self.assertEqual(result['model_calls'],0)
        self.assertIsInstance(result['runtime_resolution'],list)
        resolutions=[row['runtime_resolution']for row in result['runtime_resolution']if row['path']=='app/module.py']
        self.assertEqual(len(resolutions),1);self.assertEqual(resolutions[0]['minor'],'3.12')
        self.assertFalse(resolutions[0]['installed']);self.assertFalse(resolutions[0]['deployment_verified'])

    def test_45_shadowed_same_name_not_builtin_fromhex_model(self):
        # 仅解析参数遮蔽材料；不执行用户对象，不凭字符串方法名借用内建模型。
        raw=b'import pickle\ndef view(request,bytes):\n return pickle.loads(bytes.fromhex(request.body))\n'
        result=registry.analyze(raw,'app/views.py',registry.recipe(V4))
        self.assertFalse(result['candidates']);self.assertTrue(result['gaps'])

    def test_46_cross_recipe_evaluation_reference_rejected(self):
        draft=self.draft()
        with patch.object(lifecycle.Datasets,'approved',return_value={'recipe_sha256':c.digest(c.encoded(registry.recipe(registry.DESERIALIZATION_V3_ID)))}):
            self.rejects(lambda:self.service.evaluate(draft['id'],{'expected_draft_sha256':draft['sha256'],
                'dataset_version':'foreign:1'},self.key('foreign')),'RULE_DATASET_METHOD')

    def test_49_internal_case_materials_reach_actual_project_analysis_and_saved_references(self):
        """隔离一个良性内部case，验证传入真实声明而不是把宿主minor或标签充当材料。"""
        draft=self.draft();raw=b'3.14.0\n'
        corpus={'id':'d153-intake-internal-control/1','origin':'in_memory_engineering_not_unseen',
            'cases':[{'id':'normal','path':'app/module.py','source':NORMAL.decode(),
                'materials':{'app/.python-version':raw.decode()},'expected':'no_candidate'}]}
        encoded=c.encoded(corpus);path=ROOT/'runtime/d153/intake-engineering-corpus-not-persisted.json'
        info={'path':path.relative_to(ROOT).as_posix(),'sha256':c.digest(encoded),'bytes':len(encoded)}
        read=Path.read_bytes
        # 只替换明确内存corpus的位置和字节；实际analyze_project及版本解析器不替代。
        with patch.object(lifecycle,'corpus_identity',return_value=info),\
                patch.object(Path,'read_bytes',lambda p:encoded if p==path else read(p)),\
                patch.object(registry,'analyze_project',wraps=registry.analyze_project)as project:
            result=self.service.evaluate(draft['id'],{'expected_draft_sha256':draft['sha256']},self.key('internal'))
        self.assertEqual(project.call_count,1)
        self.assertEqual(project.call_args.args[0],{'app/module.py':NORMAL,'app/.python-version':raw})
        self.assertEqual(result['counts']['total'],1);self.assertTrue(result['passed'])
        self.assertFalse(result['independent_external']);self.assertFalse(result['promotion_eligible'])
        row=result['results'][0]
        self.assertEqual(row['material_references'],[{'path':'app/.python-version','bytes':len(raw),
            'sha256':c.digest(raw),'role':'dependency'}])
        runtime=row['result']['runtime_resolution']
        self.assertEqual(runtime['minor'],'3.14');self.assertFalse(runtime['installed'])
        self.assertFalse(runtime['deployment_verified']);self.assertEqual(runtime['selected_path'],'app/.python-version')
        self.assertEqual(runtime['evidence'][0]['source_sha256'],c.digest(raw))


if __name__=='__main__':
    unittest.main(verbosity=2)
