"""五管理命令补分类的纯工程正负例；只复制公开管理原件，不运行Docker或原生任务。"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from . import admin_resolution as a

ROOT = Path(__file__).resolve().parents[4]
OBS = 'runtime/d146/r3/resource-continuation/process-observation-01.json'


def raw(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')


class AdminResolutionTests(unittest.TestCase):
    """输入事实来自准确历史字节；变异仅作用于测试私有临时根。"""

    @classmethod
    def setUpClass(cls):
        inventory = json.loads((ROOT / a.INVENTORY_REF['path']).read_bytes())
        names = [row['path'] for row in inventory['refs']] + [a.INVENTORY_REF['path'], a.TRANSCRIPT_REF['path'], OBS]
        cls.fixture = {name: (ROOT / name).read_bytes() for name in names}

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='d146-admin-pure-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name, value in self.fixture.items():
            self.write(name, value)
        self.value = a.resolution_document(self.root, a._ref(self.root, OBS))
        self.save()

    def write(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value)

    def save(self):
        self.write(a.RESOLUTION_PATH, raw(self.value))
        self.reference = a.resolution_reference(self.root)

    def rejects(self):
        with self.assertRaises((ValueError, OSError)):
            a.validate(self.root, self.reference)

    def observation(self, change):
        value = json.loads((self.root / OBS).read_bytes())
        change(value)
        self.write(OBS, raw(value))
        self.value['process_observation_ref'] = a._ref(self.root, OBS)
        self.save()

    def test_exact_five_paths_and_no_native_helper_proof(self):
        paths = a.validate(self.root, self.reference)
        self.assertEqual(paths, tuple((self.root / name).resolve() for name in a.INTENT_PATHS))
        self.assertFalse(self.value['native_helper_proof'])
        self.assertFalse(self.value['historical_PID_proof'])
        self.assertEqual(self.value['budget'], {'before': 42, 'management_commands': 5, 'cumulative_after': 47, 'commands_deducted': False})

    def test_all_dependencies_and_precise_ref_are_bound(self):
        refs = a.dependency_refs(self.root, self.reference)
        self.assertEqual(len(refs), 26)
        self.assertEqual(len({row['path'] for row in refs}), 26)
        self.assertIn(self.reference, refs)
        self.assertIn(a.INVENTORY_REF, refs)
        self.assertIn(a.TRANSCRIPT_REF, refs)

    def test_wall_charge_is_233_upper_bound_once_not_elapsed(self):
        self.assertEqual(a.charge_seconds(self.root, self.reference), 233)
        self.assertIs(self.value['admin_wall_charge']['charge_once'], True)
        self.assertIs(self.value['admin_wall_charge']['actual_elapsed_seconds_claimed'], False)

    def test_changed_intent_sha_is_rejected(self):
        name = a.INTENT_PATHS[0]
        self.write(name, (self.root / name).read_bytes() + b' ')
        self.rejects()

    def test_missing_stdout_cannot_be_replaced_by_accepted(self):
        (self.root / (a.STARTUP + '/health.stdout.log')).unlink()
        self.rejects()

    def test_unknown_current_process_reading_is_rejected(self):
        self.observation(lambda value: value['snapshots'][0]['unreadable_processes'].append({'pid': 17, 'error': 'AccessDenied'}))
        self.rejects()

    def test_actual_docker_cli_still_alive_is_rejected(self):
        self.observation(lambda value: value['snapshots'][1]['docker_cli_processes'].append({'pid': 18, 'exe': a.EXE, 'argv': a.ARGV[0]}))
        self.rejects()

    def test_observation_with_wrong_executable_identity_is_rejected(self):
        self.observation(lambda value: value['executable'].__setitem__('sha256', '0' * 64))
        self.rejects()

    def test_observation_argv_changes_cannot_close_intents(self):
        self.observation(lambda value: value['original_argv'][0].append('--unapproved'))
        self.rejects()

    def test_single_or_unordered_snapshot_is_rejected(self):
        self.observation(lambda value: value.__setitem__('snapshots', value['snapshots'][:1]))
        self.rejects()

    def test_read_error_cannot_be_concealed_with_extra_complete_field(self):
        self.observation(lambda value: value.__setitem__('complete', True))
        self.rejects()

    def test_extra_orphan_intent_is_not_blanket_ignored(self):
        self.write(a.STARTUP + '/management/06.intent.json', raw({'argv': a.ARGV[0]}))
        self.rejects()

    def test_extra_cid_or_execution_record_is_rejected(self):
        self.write(a.STARTUP + '/cid', b'unapproved-container')
        self.rejects()

    def test_forged_historical_pid_proof_is_rejected(self):
        self.value['historical_PID_proof'] = True
        self.save()
        self.rejects()

    def test_budget_is_not_deducted_or_floated(self):
        self.value['budget']['before'] = 42.0
        self.save()
        self.rejects()

    def test_subset_and_extra_resolution_fields_are_rejected(self):
        self.value['intent_refs'] = self.value['intent_refs'][:4]
        self.value['accepted'] = True
        self.save()
        self.rejects()

    def test_duplicate_json_key_is_rejected(self):
        value = raw(self.value)
        self.write(a.RESOLUTION_PATH, b'{"schema":"forged",' + value[1:])
        self.reference = a.resolution_reference(self.root)
        self.rejects()

    def test_resolution_digest_and_path_are_not_optional(self):
        wrong = deepcopy(self.reference)
        wrong['sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            a.validate(self.root, wrong)
        wrong = deepcopy(self.reference)
        wrong['path'] = '../admin-resolution.json'
        with self.assertRaises(ValueError):
            a.validate(self.root, wrong)

    def test_original_source_files_are_not_modified(self):
        a.validate(self.root, self.reference)
        for name, before in self.fixture.items():
            self.assertEqual((self.root / name).read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
