"""D145纯宿主边界：良性字节/隔离替身，不派发引擎、Docker或目标。"""
from contextlib import nullcontext
from copy import deepcopy
import hashlib
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tests'))
from verification.d145 import runner as r
from verification.d145 import comparator as q
from verification.d145 import model_schema as ms


def source(name, raw=b'value=1\n'):
    return {'path': name, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'language': 'python' if name.endswith('.py') else 'javascript',
            'source_ref': {'path': 'materials/' + name, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}}


def scope(files=1):
    return {'schema': 'd145-native-phase-scope/1', 'primary_revision': r.REVISION, 'workspace': r.WORKSPACE,
            'budget': deepcopy(r.BUDGET), 'method_ref': {'path': 'method.json', 'bytes': 1, 'sha256': '1' * 64},
            'projects': [{'name': 'benign', 'files': [source('file%03d.py' % n) for n in range(files)]}]}


class ScopeTests(unittest.TestCase):
    def test_32_38_64_source_boundaries_are_explicit(self):
        for number in (32, 38, 64):
            with self.subTest(number=number): self.assertEqual(len(r.validate_scope(scope(number))['projects'][0]['files']), number)

    def test_65_is_rejected_not_silently_sliced(self):
        with self.assertRaisesRegex(ValueError, 'SOURCE_COUNT_64'): r.validate_scope(scope(65))

    def test_memory_deadline_and_shared_budget_cannot_be_relaxed(self):
        for key in ('host_minimum_bytes', 'file_deadline_ms', 'docker_commands_maximum', 'cleanup_reserve', 'wall_seconds_maximum'):
            value = scope(); value['budget'][key] -= 1
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'BUDGET_CHANGED'): r.validate_scope(value)

    def test_duplicate_casefold_or_language_mismatch_rejected(self):
        value = scope(2); value['projects'][0]['files'][1]['path'] = 'FILE000.py'
        with self.assertRaises(ValueError): r.validate_scope(value)
        value = scope(); value['projects'][0]['files'][0]['language'] = 'javascript'
        with self.assertRaisesRegex(ValueError, 'SOURCE_LANGUAGE'): r.validate_scope(value)

    def test_model_case_isolated_without_fake_companion(self):
        value = scope(3); case = {'id': 'one', 'path': 'file000.py', 'case_files': ['file000.py', 'file002.py']}
        group = value['projects'][0]; group['model_cases'] = [case]
        single = q.isolated_scope(value, group, case)
        self.assertEqual([row['path'] for row in single['projects'][0]['files']], case['case_files'])
        self.assertEqual(single['expected_case_count'], 1)
        with self.assertRaisesRegex(ValueError, 'CASE_FILE_SET'): q.isolated_scope(value, group, {**case, 'case_files': ['not-declared.py']})

    def test_case_context_does_not_leak_other_case_xml(self):
        value = scope(); group = value['projects'][0]
        group['context_files'] = [{'path': 'a.xml'}, {'path': 'b.xml'}]
        case = {'id': 'one', 'path': 'file000.py', 'case_files': ['file000.py'], 'case_context_files': ['b.xml']}
        single = q.isolated_scope(value, group, case)
        self.assertEqual(single['projects'][0]['auxiliary_files'], [{'path': 'b.xml'}])
        with self.assertRaisesRegex(ValueError, 'CASE_CONTEXT_FILES'): q.isolated_scope(value, group, {**case, 'case_context_files': ['absent.xml']})

    def test_frozen_plan_order_and_full_effect_reuse_are_mandatory(self):
        phases = [{'id': name, 'revision': r.METHODS[name][0], 'rule_pack': r.METHODS[name][1],
            'kind': 'reference_reuse' if name == 'full-effect' else 'reference' if name in ('targeted', 'independent') else 'model',
            'scope_ref': {'path': 'scope.json' if name == 'full-effect' else ('scope.json' if name == 'targeted' else name + '.json'), 'bytes': 1, 'sha256': '1' * 64}}
            for name in r.PHASES]
        phases[5]['reuse_phase'] = 'targeted'; phases[0]['target_requirements_ref'] = {'path': 'requirements.json', 'bytes': 1, 'sha256': '1' * 64}
        plan = {'schema': 'd145-phase-plan/1', 'version': r.VERSION, 'budget': deepcopy(r.BUDGET), 'phases': phases}
        self.assertEqual(r.validate_plan(plan), plan)
        changed = deepcopy(plan); changed['phases'][5]['scope_ref']['path'] = 'different.json'
        with self.assertRaisesRegex(ValueError, 'FULL_EFFECT_SAME_JOB'): r.validate_plan(changed)
        changed = deepcopy(plan); changed['phases'][0], changed['phases'][1] = changed['phases'][1], changed['phases'][0]
        with self.assertRaisesRegex(ValueError, 'PHASE_ORDER'): r.validate_plan(changed)


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.install = {'revision': r.REVISION, 'rule_pack': r.PACK, 'composition_sha256': '1' * 64,
                        'rule_pack_sha256': '2' * 64, 'model_pack_sha256': '3' * 64}
        self.request = {'id': 'new-task', 'snapshot': {'id': 'new-source'}, 'specification': {
            'engine_revision': r.REVISION, **{k: v for k, v in self.install.items() if k != 'revision'}}}
        self.body = {'task_id': 'new-task', 'snapshot_id': 'new-source',
                     **{k: self.install[k] for k in ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')}}

    def test_new_exact_descriptor_is_accepted(self):
        result = q.require_current_identity(self.request, self.body, self.body, self.body, self.install)
        self.assertEqual(result['engine_revision'], r.REVISION)

    def test_old_job_cannot_be_relabelled_as_current_compatibility(self):
        request = deepcopy(self.request); request['specification']['engine_revision'] = 'e0015-i3'
        with self.assertRaisesRegex(ValueError, 'CURRENT_METHOD'): q.require_current_identity(request, self.body, self.body, self.body, self.install)
        body = {**self.body, 'task_id': 'old-task'}
        with self.assertRaisesRegex(ValueError, 'CURRENT_JOB'): q.require_current_identity(self.request, body, self.body, self.body, self.install)

    def test_model_composition_or_source_snapshot_cannot_be_borrowed(self):
        for key, value in (('model_pack_sha256', '4' * 64), ('snapshot_id', 'old-source')):
            with self.subTest(key=key), self.assertRaises(ValueError): q.require_current_identity(self.request, {**self.body, key: value}, self.body, self.body, self.install)

    def candidate(self):
        location = {'path': 'file000.py', 'span': {'start_byte': 5, 'end_byte': 8}}
        item = {'sink_model': {'id': 'precise-model', 'target': 'dbapi.cursor.execute'}, 'sink_location': location,
                'source_token': 'source:fixed', 'input_location': {'path': 'file000.py', 'span': {'start_byte': 0, 'end_byte': 2}},
                'evidence': {'paths': []}}
        item['evidence']['paths'] = [[{'operation': 'rule_source', 'location': item['input_location']}, {'operation': 'call', 'location': location}]]
        call = {'path': 'file000.py', 'span': location['span'], 'resolution': 'model_bound', 'target_api': 'dbapi.cursor.execute', 'model_id': 'precise-model'}
        return item, {'calls': [call]}

    def test_precise_api_same_span_and_source_path_are_required(self):
        item, analysis = self.candidate(); targets = ['dbapi.cursor.execute']
        self.assertTrue(q.precise_candidate(item, analysis, targets))
        for change in ('unbound', 'wrong_span', 'wrong_model', 'empty_path'):
            candidate, actual = deepcopy(item), deepcopy(analysis)
            if change == 'unbound': actual['calls'][0]['resolution'] = 'unknown'
            if change == 'wrong_span': actual['calls'][0]['span']['end_byte'] = 9
            if change == 'wrong_model': actual['calls'][0]['model_id'] = 'not-the-model'
            if change == 'empty_path': candidate['evidence']['paths'] = []
            with self.subTest(change=change): self.assertFalse(q.precise_candidate(candidate, actual, targets))

    def test_hypothesis_or_other_api_cannot_count_as_fixed(self):
        item, analysis = self.candidate()
        self.assertFalse(q.precise_candidate(item, analysis, ['other.execute']))
        item['sink_model']['target'] = 'hypothesis.sequelize.instance.query'
        self.assertFalse(q.precise_candidate(item, analysis, [item['sink_model']['target']]))


class ModelSchemaTests(unittest.TestCase):
    def material(self):
        raw = b'value=1\n'
        contexts = []
        for name, text in (('positive', '<views><view name="safe"/></views>'), ('normal', '<views/>')):
            body = text.encode('utf8')
            contexts.append({'path': name + '/settings/views.xml', 'logical_path': 'settings/views.xml',
                'role': 'xml_static_context', 'content': text, 'bytes': len(body), 'sha256': hashlib.sha256(body).hexdigest()})
        case = {'id': 'model-positive', 'path': 'main.py', 'case_files': ['main.py'], 'case_context_files': [contexts[0]['path']],
            'rule_id': 'native.path', 'mechanism': 'static model', 'purpose': 'positive', 'candidate_expected': True,
            'start_line': 1, 'end_line': 1, 'requires_model_target': 'builtin.open'}
        return {'schema': 'e0016-native-materials/1', 'source_execution': False, 'native_executed': False,
            'not_independent_holdout': True, 'groups': [{'name': 'static-xml',
            'files': [{'path': 'main.py', 'content': raw.decode(), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(), 'language': 'python'}],
            'context_files': contexts, 'cases': [case]}]}

    def model_scope(self):
        material = self.material(); group = material['groups'][0]
        files = [{**{k: row[k] for k in ('path', 'bytes', 'sha256', 'language')}, 'source_ref': {'path': 'materials/' + row['path'], 'bytes': row['bytes'], 'sha256': row['sha256']}} for row in group['files']]
        aux = [{**{k: row[k] for k in ('path', 'logical_path', 'bytes', 'sha256')}, 'source_ref': {'path': 'materials/' + row['path'], 'bytes': row['bytes'], 'sha256': row['sha256']}} for row in group['context_files']]
        return {**scope(), 'projects': [{'name': group['name'], 'files': files, 'auxiliary_files': sorted(aux, key=lambda row: row['path']), 'model_cases': group['cases']}], 'expected_case_count': 1}

    def test_material_schema_and_complete_author_purpose_are_required(self):
        value = self.material(); self.assertIs(ms.validate_material(value), value)
        for key, changed in (('schema', 'other/1'), ('source_execution', 0), ('native_executed', True), ('not_independent_holdout', False)):
            broken = deepcopy(value); broken[key] = changed
            with self.subTest(key=key), self.assertRaises(ValueError): ms.validate_material(broken)

    def test_invalid_rule_id_and_blank_mechanism_rejected_before_materialization(self):
        for key, bad in (('rule_id', 'wrong.rule'), ('rule_id', []), ('mechanism', ''), ('mechanism', None)):
            value = self.material(); value['groups'][0]['cases'][0][key] = bad
            with self.subTest(key=key, bad=bad), self.assertRaisesRegex(ValueError, 'CASE_RULE'): ms.validate_material(value)

    def test_bool_is_not_integer_or_string_and_purpose_must_agree(self):
        for bad in (0, 1, 'true', None):
            value = self.material(); value['groups'][0]['cases'][0]['candidate_expected'] = bad
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, 'CASE_BOOL'): ms.validate_material(value)
        for purpose in ('normal', 'unsupported_guard', 'other'):
            value = self.material(); value['groups'][0]['cases'][0]['purpose'] = purpose
            with self.subTest(purpose=purpose), self.assertRaisesRegex(ValueError, 'CASE_PURPOSE'): ms.validate_material(value)

    def test_range_uses_original_typed_integer_and_order_rules(self):
        for start, end in ((True, 1), (1, False), (0, 1), (3, 1), ('1', 2)):
            value = self.material(); case = value['groups'][0]['cases'][0]; case.update(start_line=start, end_line=end)
            with self.subTest(start=start, end=end), self.assertRaisesRegex(ValueError, 'CASE_RANGE'): ms.validate_material(value)

    def test_required_and_forbidden_targets_are_mutually_exclusive_and_nonblank(self):
        value = self.material(); value['groups'][0]['cases'][0]['forbidden_model_target'] = 'builtin.open'
        with self.assertRaisesRegex(ValueError, 'CASE_TARGETS'): ms.validate_material(value)
        value['groups'][0]['cases'][0]['forbidden_model_target'] = None
        value['groups'][0]['cases'][0]['requires_model_target'] = ''
        with self.assertRaisesRegex(ValueError, 'CASE_TARGETS'): ms.validate_material(value)

    def test_duplicate_case_ids_across_groups_rejected(self):
        value = self.material(); other = deepcopy(value['groups'][0]); other['name'] = 'second'; value['groups'].append(other)
        with self.assertRaisesRegex(ValueError, 'CASE_ID'): ms.validate_material(value)

    def test_missing_or_duplicate_case_source_paths_rejected(self):
        for files in ([], ['not-in-group.py'], ['main.py', 'main.py']):
            value = self.material(); value['groups'][0]['cases'][0]['case_files'] = files
            with self.subTest(files=files), self.assertRaisesRegex(ValueError, 'CASE_FILES'): ms.validate_material(value)

    def test_context_ids_map_to_same_logical_path_in_separate_cases_only(self):
        value = self.model_scope(); group = value['projects'][0]
        other = deepcopy(group['model_cases'][0]); other.update(id='model-normal', purpose='normal', candidate_expected=False,
            case_context_files=['normal/settings/views.xml']); group['model_cases'].append(other); value['expected_case_count'] = 2
        self.assertIs(ms.validate_model_scope(value), value); r.validate_scope(value)
        first = q.isolated_scope(value, group, group['model_cases'][0]); second = q.isolated_scope(value, group, group['model_cases'][1])
        for case_scope in (first, second):
            r.validate_scope(case_scope); row, = case_scope['projects'][0]['auxiliary_files']
            self.assertEqual(row['path'], 'settings/views.xml'); self.assertNotIn('logical_path', row)
        self.assertNotEqual(first['projects'][0]['auxiliary_files'][0]['source_ref'], second['projects'][0]['auxiliary_files'][0]['source_ref'])

    def test_two_context_variants_selected_in_same_case_are_rejected(self):
        value = self.model_scope(); case = value['projects'][0]['model_cases'][0]
        case['case_context_files'] = ['positive/settings/views.xml', 'normal/settings/views.xml']
        with self.assertRaisesRegex(ValueError, 'CONTEXT_LOGICAL_COLLISION'): ms.validate_model_scope(value)

    def test_missing_context_id_or_duplicate_source_id_rejected(self):
        value = self.material(); group = value['groups'][0]; group['cases'][0]['case_context_files'] = ['missing.xml']
        with self.assertRaisesRegex(ValueError, 'CASE_CONTEXT_FILES'): ms.validate_material(value)
        value = self.material(); group = value['groups'][0]; group['context_files'].append(deepcopy(group['context_files'][0]))
        with self.assertRaisesRegex(ValueError, 'CONTEXT_DUPLICATE'): ms.validate_material(value)

    def test_xml_role_logical_path_and_source_bytes_are_not_guessed(self):
        for key, bad in (('role', 'source'), ('logical_path', '../views.xml'), ('sha256', '0' * 64), ('bytes', True)):
            value = self.material(); value['groups'][0]['context_files'][0][key] = bad
            with self.subTest(key=key), self.assertRaises(ValueError): ms.validate_material(value)

    def test_xml_dtd_is_rejected_even_if_size_and_digest_are_updated(self):
        value = self.material(); row = value['groups'][0]['context_files'][0]; body = b'<!DOCTYPE views><views/>'
        row.update(content=body.decode(), bytes=len(body), sha256=hashlib.sha256(body).hexdigest())
        with self.assertRaisesRegex(ValueError, 'CONTEXT_DTD_ENTITY'): ms.validate_material(value)

    def test_scope_freeze_rejects_bad_case_before_reading_any_source_or_running(self):
        value = self.model_scope(); value['projects'][0]['model_cases'][0]['candidate_expected'] = 1
        with patch.object(r, 'read_ref', side_effect=AssertionError('must not read sources for malformed schema')) as reader:
            with self.assertRaisesRegex(ValueError, 'CASE_BOOL'): r.freeze_oracles({'phases': [{'id': 'new-models', 'kind': 'model'}]}, {'new-models': value})
        reader.assert_not_called()

    def test_all_three_frozen_legacy_case_catalogues_keep_original_semantics(self):
        for relative in ('runtime/d142/mechanisms/evaluation-scope.json', 'runtime/d142/compatibility/evaluation-scope.json', 'runtime/d142/models/evaluation-scope.json'):
            original = r.document((ROOT / relative).read_bytes())
            with self.subTest(scope=relative): self.assertIs(ms.validate_model_scope(original), original)


class FileTests(unittest.TestCase):
    def setUp(self):
        # 先加载冻结的小helper，之后只把它的根指向良性临时材料，不读取引擎输出。
        r.utility(); self.real_core = r.load_frozen('core')
        self.temp = tempfile.TemporaryDirectory(prefix='d145-pure-'); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve(); self.home = self.root / 'runtime/d145'; self.home.mkdir(parents=True)
        for module, key, value in ((r, 'ROOT', self.root), (r, 'HOME', self.home), (q, 'ROOT', self.root)):
            item = patch.object(module, key, value); item.start(); self.addCleanup(item.stop)

    def write(self, name, body):
        path = self.root / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(body if type(body) is bytes else r.encoded(body)); return path

    def test_independent_counter_counts_failed_intents_and_never_old_round(self):
        self.write('runtime/d145/run-native-targeted-x/projects/a/management/a.intent.json', {})
        self.write('runtime/d145/run-native-models-x/projects/a/management/b.intent.json', {})
        self.write('runtime/d142/run-old/management/not-ours.intent.json', {})
        self.assertEqual(r.count(), 2)

    def test_aux_changes_signature_even_if_python_source_is_identical(self):
        self.write('tests/verification/d145/runner.py', b'# benign author identity')
        with patch.object(r, 'load_frozen', return_value=SimpleNamespace(project_signature=lambda p,s,i: {}, validate_project=lambda *a,**kw: {}, Meter=type('Meter', (), {'__init__': lambda s,x: None}))) :
            current = scope(); core = r.load_core(current)
            before = core.project_signature(current['projects'][0], current, {})
            current['projects'][0]['auxiliary_files'] = [{'path': 'db/a.xml', 'bytes': 1, 'sha256': '4' * 64, 'source_ref': {'path': 'a.xml', 'bytes': 1, 'sha256': '4' * 64}}]
            after = core.project_signature(current['projects'][0], current, {})
            self.assertNotEqual(before, after)

    def core(self, prior):
        class Held(ValueError): pass
        meter = SimpleNamespace(cli_class=lambda: object)
        return SimpleNamespace(execution_lock=lambda: nullcontext(), checked_method=lambda s: ({}, {}, {}, {}), Meter=lambda s: meter,
            native_container=SimpleNamespace(DockerCommands=object, execute=Mock()), prior_project=Mock(return_value=prior),
            PriorProjectHeld=Held, gate=Mock(side_effect=AssertionError('must not dispatch')), release_proof=Mock())

    def test_full_effect_missing_original_never_falls_back_to_new_job(self):
        core = self.core(None)
        with patch.object(r, 'load_core', return_value=core):
            result = r.run_projects(self.home / 'run-native-reuse-x', scope(), 123, reuse_only=True)
        self.assertFalse(result['passed']); self.assertIn('REUSE_REQUIRED_NO_DISPATCH_FALLBACK', result['error'])
        core.native_container.execute.assert_not_called(); core.gate.assert_not_called()

    def test_completed_same_signature_job_is_revalidated_not_redispatched(self):
        prior = {'name': 'benign', 'task_id': 'same-task', 'snapshot_id': 'same-source', 'directory': 'original', 'passed': True, 'reused': True, 'resource_proof': {'released': True}}
        core = self.core(prior)
        with patch.object(r, 'load_core', return_value=core):
            result = r.run_projects(self.home / 'run-native-reuse-x', scope(), 123, reuse_only=True)
        self.assertTrue(result['passed']); self.assertEqual(result['projects'][0]['task_id'], 'same-task')
        core.native_container.execute.assert_not_called()

    def test_actual_prior_glob_sees_native_directory_and_holds_unfinished_intent(self):
        core = self.real_core; core.ROOT, core.HOME = self.root, self.home
        core.project_signature = lambda p,s,i: {'frozen': True}
        self.write('runtime/d145/run-native-targeted-x/projects/benign/project-signature.json', {'frozen': True})
        self.write('runtime/d145/run-native-targeted-x/projects/benign/launch-intent.json', {'task_id': 'pending'})
        with self.assertRaises(core.PriorProjectHeld): core.prior_project(scope()['projects'][0], scope(), {})

    def test_actual_prior_different_scope_is_not_an_eligible_result(self):
        core = self.real_core; core.ROOT, core.HOME = self.root, self.home
        core.project_signature = lambda p,s,i: {'scope': 'current'}
        self.write('runtime/d145/run-native-targeted-x/projects/benign/project-signature.json', {'scope': 'old'})
        self.write('runtime/d145/run-native-targeted-x/projects/benign/launch-intent.json', {})
        self.assertIsNone(core.prior_project(scope()['projects'][0], scope(), {}))

    def test_aux_manifest_full_inventory_and_supported_job_are_not_conflated(self):
        value = scope(); project = value['projects'][0]
        self.write(project['files'][0]['source_ref']['path'], b'value=1\n')
        raw = b'<items><entry name="safe"/></items>'
        path = self.write('materials/db/allowed.xml', raw)
        project['auxiliary_files'] = [{'path': 'db/allowed.xml', 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(), 'source_ref': r.ref(path)}]
        rules = {'rules': [{'id': 'native.sql'}]}
        install = {'revision': r.REVISION, 'rule_pack': r.PACK, 'rule_pack_sha256': r.c.digest(r.c.encoded(rules)),
            'composition_sha256': '1' * 64, 'model_pack_sha256': '2' * 64, 'composition_path': 'runtime/benign',
            'image_id': 'sha256:' + '3' * 64, 'docker_sha256': '4' * 64, 'worker_path': 'worker.py',
            'adapter_version': 'native-i3-adapter/0.1.0-rc1', 'engineering_workspaces': [r.WORKSPACE]}
        core = self.real_core; core.project_signature = lambda *a: {'benign': True}
        request, job = r.prepare_job(core, self.home / 'run-native-author-x/projects/benign', project, value, install, rules)
        self.assertEqual([row['path'] for row in job['files']], ['file000.py'])
        self.assertEqual([row['path'] for row in request['specification']['project_inventory']], ['db/allowed.xml', 'file000.py'])
        sidecar_path = self.home / 'run-native-author-x/projects/benign/job/static-context-inputs.json'
        sidecar = r.document(sidecar_path.read_bytes())
        self.assertEqual(sidecar['inventory_sha256'], request['specification']['project_source_sha256'])
        self.assertEqual(sidecar['task_id'], job['task_id']); self.assertEqual(sidecar['files'][0]['role'], 'xml_static_context')

    def test_xml_dtd_and_unsupported_source_role_rejected_before_job(self):
        value = scope(); row = {'path': 'db/config.xml', 'bytes': 18, 'sha256': '1' * 64,
                              'source_ref': {'path': 'cfg.xml', 'bytes': 18, 'sha256': '1' * 64}}
        value['projects'][0]['auxiliary_files'] = [row]
        self.assertEqual(r.validate_scope(value)['projects'][0]['auxiliary_files'][0]['path'], 'db/config.xml')
        value['projects'][0]['auxiliary_files'][0]['path'] = 'extra.py'
        with self.assertRaisesRegex(ValueError, 'AUX_NOT_XML'): r.validate_scope(value)

    def test_dataset_subset_of_38_job_is_valid_but_external_source_rejected(self):
        value = scope(38); value['expected_case_count'] = 1; project = value['projects'][0]
        project['dataset_ref'] = {'path': 'dataset.json', 'bytes': 2, 'sha256': '1' * 64}
        good = {k: project['files'][0][k] for k in ('path', 'bytes', 'sha256', 'language')}
        checked = {'manifest': {'files': [good], 'cases': [{'id': 'reference'}], 'separation': {'used_for_development': False}}}
        plan = {'phases': [{'id': 'independent', 'kind': 'reference'}]}
        with patch.object(r, 'read_ref', side_effect=lambda row: b'{}' if row['path'] == 'dataset.json' else b'value=1\n'), patch.object(r, 'validate_dataset_manifest', return_value=checked):
            r.freeze_oracles(plan, {'independent': value})
            checked['manifest']['files'][0] = {**good, 'path': 'not-in-job.py'}
            with self.assertRaisesRegex(ValueError, 'DATASET_OUTSIDE_JOB'): r.freeze_oracles(plan, {'independent': value})

    def test_shared_wall_includes_old_attempt_and_does_not_count_native_subdirs_twice(self):
        current = self.home / 'run-20261107-210000-eeeeee'; current.mkdir()
        self.write('runtime/d145/run-20261107-200000-aaaaaa/wall-accounting.json', {'seconds': 55.25})
        self.write('runtime/d145/run-native-targeted-x/result.json', {})
        self.assertEqual(r.utility().wall_spent(current), 55.25)
        self.write('runtime/d145/run-20261107-190000-bbbbbb/no-wall.json', {})
        with self.assertRaisesRegex(ValueError, 'PRIOR_WALL_UNKNOWN'): r.utility().wall_spent(current)

    def test_two_reference_projects_keep_full_denominator_on_effect_mismatch(self):
        value = scope(); value['projects'] = [{'name': name, 'files': []} for name in ('first', 'second')]
        template = {'cases': [{'case_id': 'one', 'expected': 'positive', 'candidate_observed': False, 'gap_observed': False,
                              'outcome': 'unknown', 'evidence': []}], 'unlabelled_candidate_ids': []}
        execution = {'projects': [{'name': name, 'passed': True, 'directory': str(self.home / name)} for name in ('first', 'second')]}
        with patch.object(q, 'compare_project', return_value=template) as compare:
            result = r.evaluate_references(execution, value, self.home)
        self.assertEqual(compare.call_count, 2); self.assertEqual(result['reference_case_count'], 2)
        self.assertEqual(result['counts']['positive_not_reported'], 2); self.assertFalse(result['observations_all_matched'])
        self.assertIsNone(result['precision']); self.assertIsNone(result['recall'])
        self.assertEqual(result['formal_verdict'], 'unknown')


if __name__ == '__main__': unittest.main()
