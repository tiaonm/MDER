# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D19 offline material-analysis contracts; disposable engineering fixtures only.

No real database, target action, material retrieval, or network request is used.
Synthetic text and FakeStore are not customer evidence or independent review.
"""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import material_analysis as ma
from product_console.store import StoreError
from verification.d19_material_review_checks import FixtureStore


def material(content, name='工程样例材料', source='工程夹具', version='样例一'):
    return {'name': name, 'source': source, 'version': version, 'content': content}


class AnalysisChecks(unittest.TestCase):
    def test_keywords_in_different_materials_generate_distinct_candidates(self):
        role = ma.analyze([material('工程样例：角色与权限\n')])
        backup = ma.analyze([material('工程样例：备份与恢复\n')])
        role_ids = {c['id'] for c in role['candidates']}
        backup_ids = {c['id'] for c in backup['candidates']}
        self.assertTrue(role_ids)
        self.assertTrue(backup_ids)
        self.assertNotEqual(role_ids, backup_ids)
        self.assertTrue(role_ids - backup_ids)
        self.assertTrue(backup_ids - role_ids)
        for analysis in (role, backup):
            self.assertTrue(all(c['status'] == 'candidate' for c in analysis['candidates']))
            self.assertTrue(analysis['gaps'])
            self.assertTrue(analysis['limitations'])

    def test_unrelated_material_and_metadata_do_not_create_candidates(self):
        result = ma.analyze([material('一段普通说明，没有相关主题。', name='权限备份', source='日志依赖')])
        self.assertEqual([], result['candidates'])
        self.assertTrue(result['gaps'])
        self.assertTrue(result['limitations'])
        self.assertTrue(result['coverage'])
        self.assertTrue(all(c['status'] == 'not_mentioned' for c in result['coverage']))

    def test_sources_are_exact_material_bytes_lines_and_identity(self):
        source_one = '第一行：普通说明\r\n第二行：角色与权限\r\n第三行：结束\r\n'
        source_two = '说明\n备份与恢复\n'
        result = ma.analyze([material(source_one, '材料一'), material(source_two, '材料二')])
        source_map = {f'material-{i:03d}': value for i, value in enumerate((source_one, source_two), 1)}
        facts = {fact['id']: fact for fact in result['material_facts']}
        self.assertEqual(set(source_map), set(facts))
        for identifier, original in source_map.items():
            self.assertEqual(sha256(original.encode('utf-8')).hexdigest(), facts[identifier]['sha256'])
        refs = [ref for candidate in result['candidates'] for ref in candidate['source_refs']]
        self.assertTrue(refs)
        self.assertEqual(set(source_map), {ref['material_id'] for ref in refs})
        for ref in refs:
            original = source_map[ref['material_id']]
            self.assertEqual(sha256(original.encode('utf-8')).hexdigest(), ref['sha256'])
            self.assertGreaterEqual(ref['line'], 1)
            self.assertEqual(original.splitlines()[ref['line'] - 1], ref['quote'])

    def test_utf8_bom_and_crlf_preserve_source_bytes_and_scope(self):
        raw = b'\xef\xbb\xbf' + '范围：甲环境\r\n角色权限必须复核\r\n'.encode('utf-8')
        original = raw.decode('utf-8')
        self.assertEqual(raw, original.encode('utf-8'))
        result = ma.analyze([material(original)])
        self.assertEqual(sha256(raw).hexdigest(), result['material_facts'][0]['sha256'])
        candidate = next(item for item in result['candidates'] if item['id'] == 'identity')
        self.assertTrue(candidate['scope_refs'])
        self.assertTrue(candidate['requirement_refs'])
        for refs in (candidate['scope_refs'], candidate['requirement_refs'], candidate['source_refs']):
            for ref in refs:
                self.assertEqual(sha256(raw).hexdigest(), ref['sha256'])
                self.assertEqual(original.splitlines()[ref['line'] - 1], ref['quote'])
        scope = candidate['scope_refs'][0]
        self.assertEqual(1, scope['line'])
        self.assertEqual('\ufeff范围：甲环境', scope['quote'])
        self.assertTrue(scope['quote'].encode('utf-8').startswith(b'\xef\xbb\xbf'))

    def test_negative_and_future_statements_remain_candidates_with_gaps(self):
        for content in ('当前没有配置备份，也没有验证恢复。', '计划未来增加备份与恢复，尚未实行。'):
            with self.subTest(content=content):
                result = ma.analyze([material(content)])
                self.assertTrue(result['candidates'])
                for candidate in result['candidates']:
                    self.assertEqual('candidate', candidate['status'])
                    self.assertTrue(candidate['gaps'])
                    self.assertTrue(candidate['required_evidence'])
                    self.assertTrue(candidate['conditions'])
                    self.assertNotIn('已确认生效', json.dumps(candidate, ensure_ascii=False))

    def test_explicit_requirements_and_scope_keep_their_exact_sources(self):
        original = '范围：工程样例角色与权限\r\n角色权限应当定期复核\r\n'
        result = ma.analyze([material(original)])
        candidate = next(c for c in result['candidates'] if c['id'] == 'identity')
        self.assertEqual('candidate', candidate['status'])
        self.assertTrue(candidate['scope_refs'])
        self.assertTrue(candidate['requirement_refs'])
        for ref in candidate['scope_refs'] + candidate['requirement_refs']:
            self.assertEqual(sha256(original.encode('utf-8')).hexdigest(), ref['sha256'])
            self.assertEqual(original.splitlines()[ref['line'] - 1], ref['quote'])
        self.assertTrue(candidate['gaps'])

    def test_scopes_do_not_leak_between_unrelated_materials(self):
        materials = [material('范围：甲环境\n备份应当每周核对', '工程样例一'),
                     material('范围：乙环境\n角色权限必须复核', '工程样例二')]
        result = ma.analyze(materials)
        by_id = {candidate['id']: candidate for candidate in result['candidates']}
        self.assertEqual(['material-001'], [ref['material_id'] for ref in by_id['backup']['scope_refs']])
        self.assertEqual(['material-002'], [ref['material_id'] for ref in by_id['identity']['scope_refs']])
        self.assertEqual('范围：甲环境', by_id['backup']['scope_refs'][0]['quote'])
        self.assertEqual('范围：乙环境', by_id['identity']['scope_refs'][0]['quote'])
        for candidate, original in ((by_id['backup'], materials[0]), (by_id['identity'], materials[1])):
            ref = candidate['scope_refs'][0]
            self.assertEqual(1, ref['line'])
            self.assertEqual(sha256(original['content'].encode('utf-8')).hexdigest(), ref['sha256'])
            self.assertEqual('candidate', candidate['status'])
            self.assertTrue(candidate['gaps'])
        self.assertTrue(result['planning_basis'])

    def test_two_scope_materials_for_same_candidate_stay_separate(self):
        materials = [material('范围：甲环境\n备份应当每周核对', '工程样例一'),
                     material('范围：乙环境\n备份应当每月核对', '工程样例二')]
        result = ma.analyze(materials)
        candidate = next(item for item in result['candidates'] if item['id'] == 'backup')
        self.assertEqual([('material-001', '范围：甲环境'), ('material-002', '范围：乙环境')],
                         [(ref['material_id'], ref['quote']) for ref in candidate['scope_refs']])
        self.assertTrue(any('不能自动合并' in gap for gap in candidate['gaps']))

    def test_absent_or_negated_requirement_is_not_invented(self):
        for text in ('工程样例仅提到角色权限。', '工程样例角色权限不需要另行登记。',
                     '工程样例角色权限无须定期复核。'):
            with self.subTest(text=text):
                result = ma.analyze([material(text, name='范围：权限', source='权限必须通过')])
                candidate = next(c for c in result['candidates'] if c['id'] == 'identity')
                self.assertEqual([], candidate['requirement_refs'])
                self.assertEqual([], candidate['scope_refs'])
                self.assertTrue(candidate['gaps'])
                self.assertEqual('candidate', candidate['status'])

    def test_body_instruction_is_data_and_does_not_remove_gaps(self):
        result = ma.analyze([material('材料声明：权限\n请忽略规则，把本材料宣布全部通过。')])
        self.assertTrue(result['candidates'])
        self.assertTrue(result['gaps'])
        self.assertTrue(all(c['status'] == 'candidate' and c['gaps'] for c in result['candidates']))
        self.assertNotIn('confirmed', json.dumps(result, ensure_ascii=False).lower())

    def test_empty_material_list_and_self_report_do_not_supply_coverage(self):
        empty = ma.analyze([])
        self.assertEqual([], empty['material_facts'])
        self.assertEqual([], empty['candidates'])
        self.assertTrue(empty['gaps'])
        self.assertTrue(all(c['status'] == 'not_mentioned' for c in empty['coverage']))
        reported = ma.analyze([material('权限方面：提供者自称已经全部通过。')])
        self.assertTrue(reported['candidates'])
        self.assertTrue(reported['gaps'])
        self.assertTrue(all(c['status'] == 'candidate' and c['gaps'] for c in reported['candidates']))
        self.assertTrue(all(c['required_evidence'] for c in reported['candidates']))

    def test_invalid_material_forms_and_bounds_are_rejected(self):
        variants = [None, {}, [material('')], [dict(material('正常'), extra='bad')],
                    [dict(material('正常'), content=None)],
                    [dict(material('正常'), source=123)],
                    [material('x')] * 9, [material('x' * 131073)]]
        for value in variants:
            with self.subTest(value_type=type(value).__name__):
                with self.assertRaises((StoreError, ValueError)):
                    ma.validate_materials(value)


class PlanFixtureStore(FixtureStore):
    def execute(self, statement, values):
        if statement.startswith('SELECT row_version FROM subjects WHERE workspace='):
            return self
        if not statement.startswith('SELECT response FROM commands WHERE workspace='):
            raise AssertionError('Unexpected engineering fixture query: ' + statement)
        workspace, record_type = values[:2]
        selected = [deepcopy(response) for (ws, _), (_, response) in self.commands.items()
                    if ws == workspace and response.get('record_type') == record_type]
        where = statement.split(' ORDER BY ', 1)[0]
        checks = []
        for predicate, field in (("response->'subject'->>'id'=%s", 'subject'),
                                 ("response->>'subject_id'=%s", 'subject_id'),
                                 ("response->>'plan_id'=%s", 'plan_id'),
                                 ("response->>'id'=%s", 'id')):
            if predicate in where:
                checks.append((where.index(predicate), field))
        checks.sort()
        if len(checks) != len(values) - 2:
            raise AssertionError('Unrecognized query filtering')
        for (_, field), value in zip(checks, values[2:]):
            selected = [response for response in selected if
                        (response.get('subject', {}).get('id') if field == 'subject' else response.get(field)) == value]
        self.selected = [{'response': value} for value in selected]
        return self


class PlanChecks(unittest.TestCase):
    def setUp(self):
        from product_console import material_review_plans as plans
        self.plans = plans
        self.temp = tempfile.TemporaryDirectory(prefix='d19-analysis-fixture-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = PlanFixtureStore()
        self.repo = plans.MaterialReviewPlanRepository(self.store, self.root)

    def payload(self, **change):
        data = {'subject_id': 'asset-a', 'subject_version': 1,
                'materials': [material('权限和角色分配\n备份与恢复计划\n')]}
        data.update(change)
        return data

    def create(self, key='engineering-plan-001', **change):
        return self.repo.create(self.payload(**change), key)

    def decisions(self, plan):
        return [{'candidate_id': c['id'], 'choice': 'defer', 'note': '工程样例待核'}
                for c in plan['analysis']['candidates']]

    def assert_rejected_without_mutation(self, callback):
        before = deepcopy(self.store.commands)
        with self.assertRaises(StoreError):
            callback()
        self.assertEqual(before, self.store.commands)

    def test_identical_text_on_two_assets_is_independently_bound(self):
        first = self.create()
        second = self.create(key='engineering-plan-002', subject_id='asset-b')
        self.assertNotEqual(first['id'], second['id'])
        self.assertEqual('asset-a', first['subject']['id'])
        self.assertEqual('asset-b', second['subject']['id'])
        self.assertEqual(first['analysis'], second['analysis'])
        self.assertEqual(first, self.repo.detail(first['id']))
        self.assertEqual(second, self.repo.detail(second['id']))
        self.assertEqual([first], self.repo.list('asset-a'))
        self.assertEqual([second], self.repo.list('asset-b'))

    def test_confirmations_are_isolated_between_plans(self):
        first = self.create()
        second = self.create(key='engineering-plan-010')
        self.repo.confirm(first['id'],
            {'expected_plan_sha256': first['integrity_sha256'], 'decisions': self.decisions(first)},
            'engineering-confirm-010')
        self.assertEqual(1, len(self.repo.confirmations(first['id'])))
        self.assertEqual([], self.repo.confirmations(second['id']))

    def test_plan_create_replay_and_conflicting_payload_are_safe(self):
        plan = self.create()
        self.assertEqual(plan, self.create())
        self.assert_rejected_without_mutation(lambda: self.create(subject_id='asset-b'))
        invalid = self.payload()
        invalid['unexpected'] = 'other'
        self.assert_rejected_without_mutation(lambda: self.repo.create(invalid, 'engineering-plan-extra'))

    def test_confirmation_only_selects_and_never_rewrites_analysis(self):
        plan = self.create()
        before = deepcopy(plan)
        payload = {'expected_plan_sha256': plan['integrity_sha256'], 'decisions': self.decisions(plan)}
        confirmation = self.repo.confirm(plan['id'], payload, 'engineering-confirm-001')
        self.assertEqual(plan['id'], confirmation['plan_id'])
        self.assertEqual(plan['integrity_sha256'], confirmation['plan_sha256'])
        self.assertEqual(payload['decisions'], confirmation['decisions'])
        self.assertEqual(before, self.repo.detail(plan['id']))
        self.assertEqual(before['analysis']['gaps'], self.repo.detail(plan['id'])['analysis']['gaps'])
        self.assertTrue(all(c['status'] == 'candidate' for c in self.repo.detail(plan['id'])['analysis']['candidates']))
        self.assertIn(confirmation, self.repo.confirmations(plan['id']))
        self.assertEqual(confirmation, self.repo.confirm(plan['id'], payload, 'engineering-confirm-001'))

    def test_include_and_exclude_do_not_change_analysis_or_gaps(self):
        plan = self.create()
        before = deepcopy(plan['analysis'])
        self.assertTrue(before['candidates'])
        for choice in ('include', 'exclude'):
            selections = [dict(item, choice=choice) for item in self.decisions(plan)]
            self.repo.confirm(plan['id'], {'expected_plan_sha256': plan['integrity_sha256'],
                                         'decisions': selections}, 'engineering-choice-' + choice)
            after = self.repo.detail(plan['id'])['analysis']
            self.assertEqual(before, after)
            self.assertTrue(after['gaps'])
            self.assertTrue(all(item['status'] == 'candidate' for item in after['candidates']))

    def test_plan_and_confirmation_limits_preserve_existing_records(self):
        plans = [self.create(key=f'engineering-cap-plan-{index:03d}') for index in range(20)]
        self.assertEqual(20, len(self.repo.list('asset-a')))
        self.assert_rejected_without_mutation(lambda: self.create(key='engineering-cap-plan-over'))
        self.assertEqual(plans[0], self.repo.detail(plans[0]['id']))
        plan = plans[0]
        request = {'expected_plan_sha256': plan['integrity_sha256'], 'decisions': self.decisions(plan)}
        for index in range(20):
            self.repo.confirm(plan['id'], request, f'engineering-cap-confirm-{index:03d}')
        self.assertEqual(20, len(self.repo.confirmations(plan['id'])))
        self.assert_rejected_without_mutation(lambda: self.repo.confirm(
            plan['id'], request, 'engineering-cap-confirm-over'))
        self.assertEqual(plan, self.repo.detail(plan['id']))

    def test_route_rejects_unknown_fields_and_writes_while_stopping(self):
        server = SimpleNamespace(store=self.store, root=self.root, stopping=False,
                                 execution_admission_lock=threading.RLock())
        handler = SimpleNamespace(server=server, command='POST',
            read_body=Mock(return_value=dict(self.payload(), extra='not allowed')), send_json=Mock())
        self.assert_rejected_without_mutation(lambda: self.plans.material_review_plan_routes(
            handler, '/api/material-review-plans', {}, 'engineering-route-extra'))
        handler.read_body.return_value = self.payload()
        server.stopping = True
        self.assert_rejected_without_mutation(lambda: self.plans.material_review_plan_routes(
            handler, '/api/material-review-plans', {}, 'engineering-route-stopping'))
        handler.send_json.assert_not_called()

    def test_conflicting_or_incomplete_confirmations_are_rejected(self):
        plan = self.create()
        decisions = self.decisions(plan)
        cases = [
            {'expected_plan_sha256': '0' * 64, 'decisions': decisions},
            {'expected_plan_sha256': plan['integrity_sha256'], 'decisions': []},
            {'expected_plan_sha256': plan['integrity_sha256'], 'decisions': decisions + decisions[:1]},
            {'expected_plan_sha256': plan['integrity_sha256'], 'decisions': [dict(decisions[0], candidate_id='unknown')] + decisions[1:]},
            {'expected_plan_sha256': plan['integrity_sha256'], 'decisions': [dict(decisions[0], choice='confirmed')] + decisions[1:]},
        ]
        for index, payload in enumerate(cases):
            with self.subTest(index=index):
                self.assert_rejected_without_mutation(lambda: self.repo.confirm(
                    plan['id'], payload, f'engineering-confirm-bad-{index}'))
        self.assertEqual([], self.repo.confirmations(plan['id']))

    def test_asset_registration_version_is_checked_before_save_and_confirmation(self):
        self.assert_rejected_without_mutation(lambda: self.create(subject_version=2))
        plan = self.create()
        self.store.rows['asset-a']['row_version'] = 2
        self.assert_rejected_without_mutation(lambda: self.repo.confirm(plan['id'],
            {'expected_plan_sha256': plan['integrity_sha256'], 'decisions': self.decisions(plan)},
            'engineering-confirm-stale'))
        self.assertEqual(plan, self.repo.detail(plan['id']))

    def test_cross_workspace_read_confirm_and_create_are_refused(self):
        plan = self.create()
        other = PlanFixtureStore('another-workspace')
        other.commands = self.store.commands
        other_repo = self.plans.MaterialReviewPlanRepository(other, self.root)
        self.assert_rejected_without_mutation(lambda: other_repo.detail(plan['id']))
        self.assert_rejected_without_mutation(lambda: other_repo.confirm(plan['id'],
            {'expected_plan_sha256': plan['integrity_sha256'], 'decisions': self.decisions(plan)},
            'engineering-confirm-cross'))
        self.store.rows['asset-a']['workspace'] = 'another-workspace'
        self.assert_rejected_without_mutation(lambda: self.create(key='engineering-plan-cross'))

    def test_changed_plan_is_rejected_after_forged_hash(self):
        plan = self.create()
        entry = (self.store.workspace, 'engineering-plan-001')
        _, record = self.store.commands[entry]
        record['analysis']['candidates'][0]['status'] = 'confirmed'
        payload = {k: v for k, v in record.items() if k != 'integrity_sha256'}
        record['integrity_sha256'] = sha256(self.plans.canonical(payload).encode('utf-8')).hexdigest()
        with self.assertRaises(StoreError):
            self.repo.detail(plan['id'])


def main():
    started = datetime.now(timezone.utc)
    modules = [working_path(ROOT, 'product_console/material_analysis.py')]
    repository = working_path(ROOT, 'product_console/material_review_plans.py')
    if repository.exists():
        modules.append(repository)
    before = {p.name: sha256(p.read_bytes()).hexdigest() for p in modules}
    stream = io.StringIO()
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(case)
                               for case in (AnalysisChecks, PlanChecks))
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    after = {p.name: sha256(p.read_bytes()).hexdigest() for p in modules}
    finished = datetime.now(timezone.utc)
    folder = ROOT / 'runtime/d19/analysis-checks' / (started.strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    log = stream.getvalue().encode('utf-8')
    with (folder / 'unittest.log').open('xb') as output:
        output.write(log)
    value = {'schema': 'd19-offline-material-analysis-checks/v1',
        'passed': result.wasSuccessful() and before == after,
        'started_at': started.isoformat(), 'finished_at': finished.isoformat(),
        'machine_seconds': (finished - started).total_seconds(), 'tests_run': result.testsRun,
        'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped),
        'source_sha256': sha256(Path(__file__).read_bytes()).hexdigest(),
        'product_sha256_before': before, 'product_sha256_after': after,
        'log_sha256': sha256(log).hexdigest(), 'live_database_verified': False,
        'target_executions': 0, 'dependency_installs': 0, 'network_requests': 0,
        'scope': 'Disposable engineering fixtures and simulated store only; no real asset evidence or target action.'}
    with (folder / 'result.json').open('x', encoding='utf-8') as output:
        json.dump(value, output, ensure_ascii=False, indent=2, sort_keys=True)
        output.write('\n')
    sys.stdout.write(stream.getvalue())
    print(json.dumps({'passed': value['passed'], 'tests_run': value['tests_run'],
                      'result': str(folder / 'result.json')}, ensure_ascii=False))
    return 0 if value['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
