"""Pure positive/negative replay. Never launches Linux or fabricates live grades."""
import copy
import json
from pathlib import Path
import unittest
from verification.e1_acceptance_v15 import namespace_resources as N
from verification.e1_acceptance_v15 import receipts as R


class NamespaceResourceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = json.loads((Path(__file__).parent/'fixtures/namespace-resource-replay.json').read_bytes())
        self.fields = copy.deepcopy(self.fixture['fields'])
        self.engine = self.fields['engine_id']

    def raw(self):
        return ('PROCROOT-FS/1\n' + ''.join('@@'+k+'\n'+self.fields[k]+'\n' for k in self.fixture['field_order'])).encode()

    def parse(self):
        return N.parse_probe(self.raw(), self.engine, '/var/lib/docker')

    def reject(self):
        with self.assertRaises(R.ContractError):
            self.parse()

    def test_001_actual_source_replay(self):
        result = self.parse()
        self.assertEqual(result['actual_bytes'], 1019671121920)
        self.assertEqual(result['daemon_pid'], 123)
        self.assertEqual(result['daemon_start_ticks'], 68346)
        self.assertEqual(result['selected_mount']['device'], '8:48')

    def test_002_engine_id_not_label(self):
        self.fields['engine_id'] = 'wrong'
        self.reject()

    def test_003_daemon_restart_detected(self):
        self.fields['end_stat'] = self.fields['end_stat'].replace(' 68346 ', ' 68347 ')
        self.reject()

    def test_004_namespace_change_detected(self):
        self.fields['end_ns'] = 'mnt:[123]'
        self.reject()

    def test_005_incomplete_framing_rejected(self):
        with self.assertRaises(R.ContractError):
            N.parse_probe(self.raw().split(b'@@end_stat')[0], self.engine, '/var/lib/docker')

    def test_006_multiple_daemons_not_guessed(self):
        self.fields['count'] = '2'
        self.reject()

    def test_007_other_data_root_rejected(self):
        with self.assertRaises(R.ContractError):
            N.parse_probe(self.raw(), self.engine, '/tmp')

    def test_008_device_mismatch_rejected(self):
        self.fields['device'] = '2097'
        self.reject()

    def test_009_wrong_df_device_rejected(self):
        self.fields['df'] = self.fields['df'].replace('/dev/sdd', '/dev/sde')
        self.reject()

    def test_010_negative_available_rejected(self):
        self.fields['fstat'] = '-1 4096 ext2/ext3 a39786944e74234b'
        self.reject()

    def test_011_invalid_block_units_rejected(self):
        self.fields['fstat'] = '248943145 1000 ext2/ext3 a39786944e74234b'
        self.reject()

    def test_012_duplicate_field_rejected(self):
        with self.assertRaises(R.ContractError):
            N.parse_probe(self.raw()+b'@@pid\n123\n', self.engine, '/var/lib/docker')

    def test_013_malformed_mount_not_accepted(self):
        self.fields['mountinfo'] = 'not a mount record'
        self.reject()

    def test_014_zero_free_is_zero_not_pass_label(self):
        self.fields['fstat'] = '0 4096 ext2/ext3 a39786944e74234b'
        self.assertEqual(self.parse()['actual_bytes'], 0)

    def test_015_lower_real_observation_used(self):
        self.fields['fstat'] = '1 4096 ext2/ext3 a39786944e74234b'
        result = self.parse()
        self.assertEqual(result['actual_bytes'], 4096)
        self.assertGreater(result['df_available_bytes'], result['actual_bytes'])

    def test_016_changed_end_engine_not_accepted(self):
        self.fields['end_engine_id'] = 'different'
        self.reject()
