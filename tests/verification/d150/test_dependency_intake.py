"""D150依赖材料接线契约：原字节、范围与旧协议分别核对。

本组只使用良性源码文本和内存仓储，不连接真实数据库，不启动目标，
也不把内存接线通过当作外部项目效果。旧TestCase仅借fixture helper，
不继承以免重复发现整组历史方法。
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


def original(identity, path, raw):
    """每件材料自带准确字节摘要及固定修订；URL在本组只是工程声明。"""
    return {'id': identity, 'path': path, 'content_base64': base64.b64encode(raw).decode('ascii'),
        'sha256': c.digest(raw), 'origin': {
            'url': 'https://raw.githubusercontent.com/example/intake-control/' + 'b' * 40 + '/' + path,
            'revision': 'b' * 40, 'license': 'engineering control; no external attestation'}}


def body(*, dependency=True, raw=b'def normal():\n    return 1\n', requirement=b'PyYAML==3.13\n'):
    """源码和依赖保持分型；oracle只给源码区间，依赖不充当正常检测分母。"""
    value = {'name': 'D150 dependency intake engineering control',
        'recipe_sha256': c.digest(c.encoded(registry.recipe(registry.DESERIALIZATION_V2_ID))),
        'files': [original('module', 'app/module.py', raw)],
        'cases': [{'id': 'normal', 'file_id': 'module', 'start_line': 1,
            'end_line': len(raw.splitlines()), 'expected': 'no_candidate',
            'oracle': {'kind': 'operator_review_required', 'reference': 'engineering fixed range',
                'note': '仅验证材料运输和范围，不构成真实独立外部真值。'}}]}
    if dependency:
        value['dependency_files'] = [original('dependency', 'app/requirements.txt', requirement)]
    return value


class DependencyManifest(unittest.TestCase):
    """新增字段按新版摘要准入；旧载荷/旧行没有字段时不补空数组。"""
    def setUp(self):
        old_datasets.Datasets.setUp(self)

    key = old_datasets.Datasets.key
    register = old_datasets.Datasets.register
    review = old_datasets.Datasets.review
    rehash = old_datasets.Datasets.rehash

    def rejects(self, fn, code=None):
        """拒绝必须是受控产品错误，不能靠Python异常意外使负例通过。"""
        with self.assertRaises(StoreError) as caught:
            fn()
        if code:
            self.assertEqual(caught.exception.code, 'SECURITY_' + code)

    def test_01_legacy_manifest_absence_preserves_exact_shape(self):
        value = old_datasets.payload()
        normalized = datasets._manifest(value)
        self.assertNotIn('dependency_files', normalized)
        stored = self.register(value)
        self.assertNotIn('dependency_files', stored)
        self.assertEqual(self.service.get(stored['id']), stored)

    def test_02_new_dependency_original_bytes_and_total_preserved(self):
        value = body(); stored = self.register(value)
        self.assertEqual(stored['dependency_files'][0]['sha256'], value['dependency_files'][0]['sha256'])
        self.assertEqual(base64.b64decode(stored['dependency_files'][0]['content_base64']), b'PyYAML==3.13\n')
        expected = sum(len(base64.b64decode(row['content_base64'])) for row in value['files'] + value['dependency_files'])
        self.assertEqual(stored['source_bytes'], expected)
        self.assertEqual(self.service.get(stored['id']), stored)

    def test_03_old_recipe_cannot_opt_into_dependency_by_field(self):
        for identity in (registry.DEFAULT_ID, registry.DESERIALIZATION_ID):
            value = body(); value['recipe_sha256'] = c.digest(c.encoded(registry.recipe(identity)))
            self.rejects(lambda: self.register(value))

    def test_04_unknown_recipe_hash_cannot_opt_in(self):
        value = body(); value['recipe_sha256'] = '0' * 64
        self.rejects(lambda: self.register(value))

    def test_05_empty_dependency_list_is_not_absence(self):
        value = body(); value['dependency_files'] = []
        self.rejects(lambda: self.register(value))

    def test_06_dependency_list_must_be_array(self):
        for malformed in (None, {}, 'requirements.txt'):
            value = body(); value['dependency_files'] = malformed
            self.rejects(lambda: self.register(value))

    def test_07_dependency_count_remains_bounded(self):
        value = body(); value['dependency_files'] = [original('dep-' + str(i),
            'app' + str(i) + '/requirements.txt', b'PyYAML==3.13\n') for i in range(17)]
        self.rejects(lambda: self.register(value))

    def test_08_non_requirements_dependency_path_is_not_general_upload(self):
        for name in ('config.js', 'requirements.json', 'pyproject.toml', 'requirements-dev.txt', 'helper.py'):
            value = body(); value['dependency_files'][0]['path'] = name
            self.rejects(lambda: self.register(value))

    def test_09_dependency_cannot_satisfy_case_source_reference(self):
        value = body(); value['cases'][0]['file_id'] = 'dependency'; value['cases'][0]['end_line'] = 1
        self.rejects(lambda: self.register(value), 'RULE_DATASET_CASE_REFERENCE')

    def test_10_duplicate_id_across_source_and_dependency_rejected(self):
        value = body(); value['dependency_files'][0]['id'] = 'module'
        self.rejects(lambda: self.register(value))

    def test_11_duplicate_dependency_paths_rejected(self):
        value = body(); value['dependency_files'].append({**deepcopy(value['dependency_files'][0]), 'id': 'other'})
        self.rejects(lambda: self.register(value))

    def test_12_dependency_digest_is_recomputed(self):
        value = body(); value['dependency_files'][0]['sha256'] = '0' * 64
        self.rejects(lambda: self.register(value), 'RULE_DATASET_FILE_DIGEST')

    def test_13_dependency_base64_is_closed(self):
        value = body(); value['dependency_files'][0]['content_base64'] = '!notbase64!'
        self.rejects(lambda: self.register(value), 'RULE_DATASET_BASE64')

    def test_14_dependency_bytes_not_normalized_or_installed(self):
        raw = b'\xef\xbb\xbf# exact declaration, not installed evidence\r\nPyYAML==3.13\r\n'
        value = body(requirement=raw); stored = self.register(value)
        self.assertEqual(base64.b64decode(stored['dependency_files'][0]['content_base64']), raw)
        self.assertEqual(stored['dependency_files'][0]['sha256'], c.digest(raw))
        self.assertEqual(len(stored['cases']), 1)
        self.assertEqual(len(stored['files']), 1)

    def test_15_dependency_invalid_utf8_rejected(self):
        self.rejects(lambda: self.register(body(requirement=b'PyYAML==3.13\n\xff')))

    def test_16_include_and_markers_preserved_not_resolved_during_intake(self):
        raw = b'-r other.txt\nPyYAML==3.13; python_version < "3"\n'
        stored = self.register(body(requirement=raw))
        self.assertEqual(base64.b64decode(stored['dependency_files'][0]['content_base64']), raw)
        self.assertEqual(stored['status'], 'pending')

    def test_17_dependency_traversal_rejected_before_storage(self):
        for name in ('../requirements.txt', 'C:/requirements.txt', '/requirements.txt', 'a\\requirements.txt'):
            value = body(); value['dependency_files'][0]['path'] = name
            self.rejects(lambda: self.register(value))
        self.assertEqual(self.repo.rows, [])

    def test_18_dependency_origin_requires_exact_revision(self):
        value = body(); value['dependency_files'][0]['origin']['url'] = 'https://example.com/main/requirements.txt'
        self.rejects(lambda: self.register(value), 'RULE_DATASET_URL_REVISION')

    def test_19_dependency_extra_truth_fields_rejected(self):
        value = body(); value['dependency_files'][0]['installed'] = True
        self.rejects(lambda: self.register(value), 'FIELDS')

    def test_20_source_array_still_rejects_text_requirements(self):
        value = body(dependency=False); value['files'][0] = original('module', 'requirements.txt', b'PyYAML==3.13\n')
        value['cases'][0]['end_line'] = 1
        self.rejects(lambda: self.register(value), 'RULE_DATASET_LANGUAGE')

    def test_21_history_omits_dependency_content_but_get_preserves_it(self):
        stored = self.register(body()); view = self.service.history()['items'][0]
        self.assertNotIn('content_base64', view['files'][0])
        self.assertNotIn('content_base64', view['dependency_files'][0])
        self.assertEqual(view['sha256'], stored['sha256'])
        self.assertEqual(self.service.get(stored['id']), stored)

    def test_22_rehash_cannot_hide_dependency_byte_count_tamper(self):
        stored = self.register(body()); changed = deepcopy(stored['dependency_files'])
        changed[0]['bytes'] += 1
        self.rehash(stored['id'], dependency_files=changed)
        self.rejects(lambda: self.service.get(stored['id']), 'RULE_DATASET_CONTENT')

    def test_23_rehash_cannot_hide_total_source_bytes_tamper(self):
        stored = self.register(body()); self.rehash(stored['id'], source_bytes=stored['source_bytes'] - 1)
        self.rejects(lambda: self.service.get(stored['id']), 'RULE_DATASET_CONTENT')

    def test_24_new_recipe_without_dependency_field_stays_optional(self):
        stored = self.register(body(dependency=False))
        self.assertNotIn('dependency_files', stored)
        self.assertNotIn('dependency_files', self.service.history()['items'][0])

    def test_35_dependency_without_source_consumer_rejected(self):
        value = body(); value['dependency_files'][0] = original('dependency', 'other/requirements.txt', b'PyYAML==3.13\n')
        self.rejects(lambda: self.register(value), 'RULE_DATASET_DEPENDENCY_SCOPE')

    def test_36_other_repository_cannot_lend_dependency_version(self):
        value = body()
        row = value['dependency_files'][0]
        row['origin']['url'] = row['origin']['url'].replace('/intake-control/', '/unrelated-project/')
        self.rejects(lambda: self.register(value), 'RULE_DATASET_DEPENDENCY_SCOPE')

    def test_37_other_revision_cannot_lend_dependency_version(self):
        value = body(); row = value['dependency_files'][0]
        row['origin']['revision'] = 'c' * 40
        row['origin']['url'] = row['origin']['url'].replace('b' * 40, 'c' * 40)
        self.rejects(lambda: self.register(value), 'RULE_DATASET_DEPENDENCY_SCOPE')

    def test_38_other_upstream_directory_cannot_be_renamed_into_scope(self):
        value = body(); row = value['dependency_files'][0]
        row['origin']['url'] = row['origin']['url'].replace('/app/requirements.txt', '/different/requirements.txt')
        self.rejects(lambda: self.register(value), 'RULE_DATASET_DEPENDENCY_SCOPE')

    def test_39_other_host_cannot_lend_dependency_version(self):
        value = body(); row = value['dependency_files'][0]
        row['origin']['url'] = row['origin']['url'].replace('raw.githubusercontent.com', 'example.com')
        self.rejects(lambda: self.register(value), 'RULE_DATASET_DEPENDENCY_SCOPE')

    def test_40_each_covered_source_requires_same_upstream_mapping(self):
        value = body(); other = original('other', 'app/other.py', b'def normal():\n    return 2\n')
        other['origin']['url'] = other['origin']['url'].replace('/intake-control/', '/other-project/')
        value['files'].append(other)
        self.rejects(lambda: self.register(value), 'RULE_DATASET_DEPENDENCY_SCOPE')

    def test_41_root_requirements_applies_to_exact_upstream_subdirectory(self):
        # payload的源码路径含子目录，上游URL也保留该子目录，不能只按basename借版本。
        value = body(); value['dependency_files'][0] = original('dependency', 'requirements.txt', b'PyYAML==3.13\n')
        stored = self.register(value)
        self.assertEqual(stored['dependency_files'][0]['path'], 'requirements.txt')
        self.assertEqual(stored['files'][0]['path'], 'app/module.py')
        self.assertEqual(self.service.get(stored['id']), stored)


class InputSelection(unittest.TestCase):
    """选择器由准确配方决定；依赖上下文不扩展成任意文件执行入口。"""
    def test_25_v2_supports_exact_recipe_and_sha(self):
        value = registry.recipe(registry.DESERIALIZATION_V2_ID)
        self.assertTrue(registry.supports_dependency_materials(value))
        self.assertTrue(registry.supports_dependency_materials(c.digest(c.encoded(value))))

    def test_26_old_methods_do_not_gain_dependency_semantics(self):
        for identity in (registry.DEFAULT_ID, registry.DESERIALIZATION_ID):
            value = registry.recipe(identity)
            self.assertFalse(registry.supports_dependency_materials(value))
            self.assertFalse(registry.supports_dependency_materials(c.digest(c.encoded(value))))

    def test_27_v2_source_and_dependency_are_distinct(self):
        value = registry.recipe(registry.DESERIALIZATION_V2_ID)
        self.assertEqual(registry.intake_kind('app/views.py', value), 'source')
        self.assertEqual(registry.intake_kind('app/tool.pyw', value), 'source')
        self.assertEqual(registry.intake_kind('app/requirements.txt', value), 'dependency')

    def test_28_non_supported_materials_stay_out(self):
        value = registry.recipe(registry.DESERIALIZATION_V2_ID)
        for name in ('app/package.json', 'app/payload.bin', 'app/requirements-dev.txt', 'app/readme.md'):
            self.assertIsNone(registry.intake_kind(name, value))


class LifecycleDependencyInput(unittest.TestCase):
    """只借历史内存fixture；真实分析结果由新方法返回，不预先拼命中回执。"""
    key = old_lifecycle.Lifecycle.key
    rejects = old_lifecycle.Lifecycle.rejects

    def setUp(self):
        old_lifecycle.Lifecycle.setUp(self)
        self.fixture_root = self.root
        self.root = registry.ROOT; self.broker.root = self.root; self.service.root = self.root
        self.source['rule_recipe_ids'] = list(registry.IDS)
        self.exp.rows.clear(); self.exp.insert(None, 'experience', 'exp', deepcopy(self.source))
        self.dataset_repo = old_lifecycle.ScopedRepo(self.store)
        adapter = patch.object(datasets, 'DatasetRepository', return_value=self.dataset_repo)
        adapter.start(); self.addCleanup(adapter.stop)
        self.datasets = datasets.Datasets(self.broker)

    def create(self, identity=None):
        """每个方法新建自己的草稿和身份，不让旧批准继承新的实现摘要。"""
        identity = registry.DESERIALIZATION_V2_ID if identity is None else identity
        value = registry.recipe(identity)
        return self.service.create({'experience_version': self.source['id'], 'recipe_id': identity,
            'expected_recipe_sha256': c.digest(c.encoded(value))}, self.key('draft'))

    def external(self, draft, value):
        pending = self.datasets.register(value, self.key('dataset'))
        approved = self.datasets.review(pending['dataset_id'], {'expected_previous_id': pending['id'],
            'status': 'approved', 'origin': 'delegated_source_review',
            'note': '内存工程控制，受托审核，不宣称独立操作员或真实部署版本。',
            'confirm_origin': True, 'confirm_oracle': True, 'confirm_separation': True}, self.key('review'))
        return self.service.evaluate(draft['id'], {'expected_draft_sha256': draft['sha256'],
            'dataset_version': approved['id']}, self.key('evaluate'))

    def trial(self, draft, files):
        """替代只读原件仓储但不替代分析器；记录每个被读取的精确path。"""
        read = []
        entries = [{'path': path, 'bytes': len(raw), 'sha256': c.digest(raw)} for path, raw in files.items()]
        snapshot = {'id': 'ss-control', 'project_id': 'project-control', 'upload_id': 'upload-control',
            'source_sha256': 'a' * 64, 'selection_sha256': 'b' * 64, 'files': entries}
        def source_read(_upload, entry):
            read.append(entry['path']); return files[entry['path']]
        projects = SimpleNamespace(detail=lambda *args, **kwargs: {'snapshot': snapshot},
            sources=SimpleNamespace(read=source_read))
        with patch.object(lifecycle, 'SecurityProjects', return_value=projects):
            result = self.service.run(draft['id'], {'snapshot_id': snapshot['id'],
                'expected_draft_sha256': draft['sha256']}, self.key('trial'))
        return result, read

    def test_29_external_v2_materials_are_aggregated_once(self):
        draft = self.create(); value = body()
        with patch.object(registry, 'analyze_project', wraps=registry.analyze_project) as project, \
                patch.object(registry, 'analyze', side_effect=AssertionError('v2 dependency context must not be lost')):
            result = self.external(draft, value)
        self.assertEqual(project.call_count, 1)
        actual = project.call_args.args[0]
        self.assertEqual(actual, {'app/module.py': b'def normal():\n    return 1\n', 'app/requirements.txt': b'PyYAML==3.13\n'})
        self.assertEqual(result['counts']['total'], 1)
        self.assertEqual(result['results'][0]['file_id'], 'module')
        self.assertFalse(result['promotion_eligible'])

    def test_30_old_external_evaluation_keeps_single_file_dispatch(self):
        draft = self.create(registry.DESERIALIZATION_ID); value = body(dependency=False)
        value['recipe_sha256'] = draft['recipe_sha256']
        with patch.object(registry, 'analyze', wraps=registry.analyze) as single, \
                patch.object(registry, 'analyze_project', side_effect=AssertionError('old external method changed')):
            result = self.external(draft, value)
        self.assertEqual(single.call_count, 1); self.assertTrue(result['passed'])

    def test_31_snapshot_trial_reads_exact_requirements_without_install(self):
        draft = self.create()
        result, read = self.trial(draft, {'app/module.py': b'def normal():\n    return 1\n',
            'app/requirements.txt': b'PyYAML==3.13\n', 'readme.md': b'not analysis input'})
        self.assertEqual(set(read), {'app/module.py', 'app/requirements.txt'})
        self.assertFalse(result['source_execution']); self.assertEqual(result['model_calls'], 0)
        self.assertEqual(sum(row.get('path') == 'app/module.py' for row in result['coverage']), 1)

    def test_32_old_snapshot_trial_does_not_consume_requirements(self):
        draft = self.create(registry.DESERIALIZATION_ID)
        _, read = self.trial(draft, {'app/module.py': b'def normal():\n    return 1\n',
            'app/requirements.txt': b'PyYAML==3.13\n'})
        self.assertEqual(read, ['app/module.py'])

    def test_33_only_dependencies_do_not_claim_source_completed(self):
        draft = self.create(); result, _ = self.trial(draft, {'app/requirements.txt': b'PyYAML==3.13\n'})
        self.assertEqual(result['state'], 'not_applicable')
        self.assertEqual(result['candidates'], [])

    def test_34_requirements_version_reaches_real_external_analysis(self):
        raw = b'from flask import request\nimport yaml\ndef view():\n    return yaml.load(request.cookies.get("state"))\n'
        draft = self.create(); value = body(raw=raw); value['cases'][0]['expected'] = 'candidate'
        result = self.external(draft, value)
        self.assertTrue(result['passed'], result['results'])
        hit = result['results'][0]['candidates'][0]
        dependency_sha = value['dependency_files'][0]['sha256']
        self.assertIn(dependency_sha, json.dumps(hit, ensure_ascii=False))
        self.assertEqual(hit['classification'], 'candidate_only')
        self.assertTrue(hit['review_required'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
