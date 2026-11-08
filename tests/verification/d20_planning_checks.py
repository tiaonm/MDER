# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# 源码绑定补充计划的离线检查源码：原记录复制到临时目录，FakeStore不代表真实数据库准入，本轮不运行。
"""Offline D20 source-bound supplemental planning contracts.

Copies approved D15/D16/D17 records into a disposable directory and uses a
FakeStore. Project files are only read as data; no target code is executed.
"""
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import local_projects as lp
from product_console import project_environments as pe
from product_console import supplemental_planning as sp
from product_console import supplemental_suite as suite
from product_console.store import StoreError
from verification.d15_local_project_checks import FakeStore


# 按相对路径盘点本目录全部文件摘要，拒绝分支也须证明没有暗写其他文件。
def files(root):
    return {p.relative_to(root).as_posix(): sha256(p.read_bytes()).hexdigest()
            for p in root.rglob('*') if p.is_file()}


class SupplementalPlanningChecks(unittest.TestCase):
    # 复制D15／D16／D17批准材料，每项独立FakeStore与目录，负例不改冻结原件。
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='d20-planning-engineering-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for relative in ('runtime/d15/imports', 'runtime/d16/environments', 'runtime/d17/planning'):
            source = ROOT / relative / sp.IMPORT_ID
            destination = self.root / relative / sp.IMPORT_ID
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(source, destination)
        self.import_folder = self.root / 'runtime/d15/imports' / sp.IMPORT_ID
        self.record = lp.read_json(self.import_folder / 'record.json')
        self.intent = lp.read_json(self.import_folder / 'intent.json')
        self.store = FakeStore()
        self.store.workspace = self.intent['workspace']
        self.store.rows = [{'id': self.record['project_id'], 'workspace': self.store.workspace,
            'kind': 'project', 'name': self.record['name'], 'revision': 'source-sha256:' + sp.SOURCE_SHA,
            'target': 'local-import:' + sp.IMPORT_ID, 'profile': lp.PROFILE,
            'identity_ref': sp.IMPORT_ID, 'notes': '', 'row_version': 1}]
        self.repo = sp.SupplementalRepository(self.root, self.store)
        self.originals = files(self.import_folder)

    # 构造四项精确预期绑定供版本负例修改，不从测试名自动补预期。
    def payload(self, **changes):
        value = {'import_id': sp.IMPORT_ID, 'expected_project_version': 1,
                 'expected_source_sha256': sp.SOURCE_SHA, 'expected_plan_revision': 2,
                 'expected_environment_revision': 2}
        value.update(changes)
        return value

    # 通过真实仓库接口生成计划，缺口不能由夹具直接伪写成已生成记录。
    def create(self, key='d20-engineering-plan-1', **changes):
        return self.repo.create(self.payload(**changes), key)['plan']

    # 采用确认独立绑定计划SHA，不回写计划正文。
    def confirm(self, plan, key='d20-engineering-confirm-1'):
        return self.repo.confirm(plan['id'], {'expected_plan_sha256': plan['sha256']}, key)['confirmation']

    # 既核预期拒绝码，也核目录摘要不变，不能仅以抛异常算无副作用。
    def reject(self, action, code=None):
        before = files(self.root)
        with self.assertRaises(StoreError) as failure:
            action()
        if code is not None:
            self.assertEqual(code, failure.exception.code)
        self.assertEqual(before, files(self.root))

    # 逐引用核真实原文件SHA、行范围和摘录，oracle只能为source_declaration，不冒充独立业务规则。
    def test_three_cases_have_exact_original_lines_hashes_and_explicit_limits(self):
        plan = self.create()
        self.assertEqual(list(suite.CASE_IDS), [case['id'] for case in plan['cases']])
        self.assertEqual(suite.SUITE_SHA256, plan['suite']['sha256'])
        self.assertEqual(suite.SUITE_BYTES, plan['suite']['content'].encode('utf-8'))
        self.assertTrue(plan['limitations'])
        entries = {entry['path']: entry for entry in self.record['files']}
        for case in plan['cases']:
            self.assertEqual('source_declaration', case['oracle_kind'])
            self.assertTrue(case['source_refs'])
            self.assertTrue(case['conditions'])
            self.assertTrue(case['limitations'])
            for ref in case['source_refs']:
                raw = (self.import_folder / 'source' / ref['path']).read_bytes()
                self.assertEqual(entries[ref['path']]['sha256'], sha256(raw).hexdigest())
                self.assertEqual(sha256(raw).hexdigest(), ref['sha256'])
                lines = raw.decode('utf-8').splitlines()
                self.assertTrue(1 <= ref['line_start'] <= ref['line_end'] <= len(lines))
                self.assertEqual('\n'.join(lines[ref['line_start'] - 1:ref['line_end']]), ref['quote'])
        self.assertEqual(self.originals, files(self.import_folder))

    # 外部不得塞任意expected或cases替代平台冻结候选。
    def test_user_cannot_supply_expectation_or_extra_fields(self):
        self.reject(lambda: self.repo.create(self.payload(expected='任意预期'), 'd20-engineering-reject-1'), 'SUPPLEMENTAL_FIELDS')
        self.reject(lambda: self.repo.create(self.payload(cases=[]), 'd20-engineering-reject-2'), 'SUPPLEMENTAL_FIELDS')

    # 原样重放返回原计划；同键不同版本拒绝且不得产生新文件。
    def test_idempotent_replay_and_conflicting_request_keep_original(self):
        first = self.repo.create(self.payload(), 'd20-engineering-replay')
        second = self.repo.create(self.payload(), 'd20-engineering-replay')
        self.assertTrue(first['created'])
        self.assertFalse(second['created'])
        self.assertEqual(first['plan'], second['plan'])
        self.reject(lambda: self.repo.create(self.payload(expected_plan_revision=1), 'd20-engineering-replay'),
                    'IDEMPOTENCY_CONFLICT')

    # 确认另存不可变记录，原计划字节不动；重放与准入引用同一suite。
    def test_confirmation_is_separate_immutable_and_replayable(self):
        plan = self.create()
        path = self.repo.base / (plan['id'] + '.json')
        before = path.read_bytes()
        confirmation = self.confirm(plan)
        self.assertEqual(before, path.read_bytes())
        self.assertEqual(plan, self.repo.detail(plan['id'])['plan'])
        self.assertEqual(plan['sha256'], confirmation['plan_sha256'])
        self.assertEqual(list(suite.CASE_IDS), confirmation['case_ids'])
        replay = self.repo.confirm(plan['id'], {'expected_plan_sha256': plan['sha256']}, 'd20-engineering-confirm-1')
        self.assertFalse(replay['created'])
        self.assertEqual(confirmation, replay['confirmation'])
        _, _, binding = self.repo.admitted(plan['id'], plan['sha256'], confirmation['id'], plan['binding'])
        self.assertEqual(suite.SUITE_SHA256, binding['suite_sha256'])

    # 确认不能跨计划借用，也不能忽略所引用计划的精确SHA。
    def test_cross_plan_confirmation_and_wrong_sha_are_rejected(self):
        first = self.create()
        confirmation = self.confirm(first)
        second = self.create(key='d20-engineering-plan-2')
        self.reject(lambda: self.repo.admitted(second['id'], second['sha256'], confirmation['id'], second['binding']),
                    'SUPPLEMENTAL_CONFIRMATION_REQUIRED')
        self.reject(lambda: self.repo.admitted(first['id'], '0' * 64, confirmation['id'], first['binding']),
                    'SUPPLEMENTAL_CONFIRMATION_REQUIRED')

    # 登记版本已变时旧计划不能新确认或新准入，不能只凭源SHA没变继承。
    def test_changed_project_version_cannot_confirm_or_admit_old_plan(self):
        plan = self.create()
        confirmation = self.confirm(plan)
        self.store.rows[0]['row_version'] = 2
        self.reject(lambda: self.repo.confirm(plan['id'], {'expected_plan_sha256': plan['sha256']}, 'd20-engineering-confirm-new'))
        self.reject(lambda: self.repo.admitted(plan['id'], plan['sha256'], confirmation['id'], plan['binding']))

    # 环境另存新修订后，旧绑定不能继续当作当前条件。
    def test_changed_environment_cannot_confirm_or_admit_old_plan(self):
        plan = self.create()
        confirmation = self.confirm(plan)
        env = pe.EnvironmentRepository(self.root, self.store)
        env.configure(sp.IMPORT_ID, {'expected_source_sha256': sp.SOURCE_SHA, 'expected_project_version': 1,
            'expected_revision': 2, 'profile_id': pe.PROFILE_ID, 'test_path': 'tests', 'timeout_seconds': 60},
            'd20-engineering-env-change')
        self.reject(lambda: self.repo.confirm(plan['id'], {'expected_plan_sha256': plan['sha256']}, 'd20-engineering-confirm-env'))
        self.reject(lambda: self.repo.admitted(plan['id'], plan['sha256'], confirmation['id'], plan['binding']))

    # 只改临时副本预期并重算封印／sidecar，语义重建仍须发现伪造，不仅核自洽摘要。
    def test_forged_plan_and_recomputed_sidecar_still_fail_semantic_check(self):
        plan = self.create()
        path = self.repo.base / (plan['id'] + '.json')
        record = lp.read_json(path)
        item = record['record']
        item['cases'][0]['expected'] = '工程夹具中被修改的预期'
        record['record'] = sp.seal({k: v for k, v in item.items() if k != 'sha256'})
        raw = lp.encoded(record)
        path.write_bytes(raw)
        Path(str(path) + '.sha256').write_text(lp.digest(raw) + '  ' + path.name + '\n', encoding='ascii')
        self.reject(lambda: self.repo.detail(plan['id']), 'SUPPLEMENTAL_RECORD_CHANGED')

    # bool伪版本、未知项目和非法ID均走拒绝，不放宽固定范围。
    def test_invalid_versions_ids_and_unsupported_project_are_rejected(self):
        for field in ('expected_project_version', 'expected_plan_revision', 'expected_environment_revision'):
            self.reject(lambda field=field: self.repo.create(self.payload(**{field: True}), 'd20-engineering-version'),
                        'SUPPLEMENTAL_VERSION')
        self.reject(lambda: self.repo.create(self.payload(import_id='local-' + '0' * 32), 'd20-engineering-other'),
                    'SUPPLEMENTAL_SCOPE')
        self.reject(lambda: self.repo.detail('../invalid'), 'SUPPLEMENTAL_ID')
        self.reject(lambda: self.repo.confirm('../invalid', {'expected_plan_sha256': '0' * 64}, 'd20-engineering-invalid'),
                    'SUPPLEMENTAL_ID')

    # 仅删临时副本一份原件，核缺失拒绝及其余文件保留。
    def test_missing_original_is_refused_and_preserves_other_files(self):
        (self.import_folder / 'source/flaskr/db.py').unlink()
        self.reject(lambda: self.repo.create(self.payload(), 'd20-engineering-missing'))


# 若显式执行才生成新批次和unittest日志，产品文件前后摘要核对另列；本轮注释不调用入口。
def main():
    started = datetime.now(timezone.utc)
    names = ['product_console/supplemental_planning.py', 'product_console/supplemental_suite.py']
    before = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in names}
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(SupplementalPlanningChecks))
    after = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in names}
    finished = datetime.now(timezone.utc)
    folder = ROOT / 'runtime/d20/planning-checks' / (started.strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    log = stream.getvalue().encode('utf-8')
    (folder / 'unittest.log').write_bytes(log)
    receipt = {'schema': 'd20-offline-planning-checks/v1', 'passed': result.wasSuccessful() and before == after,
        'started_at': started.isoformat(), 'finished_at': finished.isoformat(),
        'machine_seconds': (finished - started).total_seconds(), 'tests_run': result.testsRun,
        'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped),
        'source_sha256': sha256(Path(__file__).read_bytes()).hexdigest(), 'product_sha256_before': before,
        'product_sha256_after': after, 'log_sha256': sha256(log).hexdigest(),
        'target_executions': 0, 'dependency_installs': 0, 'external_requests': 0,
        'scope': 'Read-only approved source copied to disposable fixtures; simulated Store; no target execution.'}
    with (folder / 'result.json').open('x', encoding='utf-8') as output:
        json.dump(receipt, output, ensure_ascii=False, indent=2, sort_keys=True)
        output.write('\n')
    sys.stdout.write(stream.getvalue())
    print(json.dumps({'passed': receipt['passed'], 'tests_run': receipt['tests_run'], 'result': str(folder / 'result.json')}, ensure_ascii=False))
    return 0 if receipt['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
