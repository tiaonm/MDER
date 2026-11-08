"""新包宿主接线工程负例；不派发目标、容器或模型。"""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'src'))
from product_console.security import native_tool as tool, native_adapter as adapter


class HostAdapterTests(unittest.TestCase):
    def possible(self):
        point = {'span': {'marker': 'benign-same-span'}}
        return {'sink_model': {'id': adapter.POSSIBLE_SINK_MODEL, 'target': adapter.POSSIBLE_TARGET},
                'rule_id': 'native.sql', 'classification': 'candidate_only', 'review_required': True,
                'source_token': 'source.benign', 'source_model': {'id': 'benign-source'},
                'input_location': point, 'sink_location': {'span': point['span']},
                'conditions': ['只验证准确版本门，不执行资料。'],
                'evidence': {'state': 'partial_static',
                             'gaps': ['possible_receiver_identity', 'receiver_effect_unknown'],
                             'paths': [[{'operation': 'rule_source', 'location': point}]]}}

    def test_new_pack_keeps_adapter_and_stage_identity(self):
        self.assertEqual(tool.pack_version('e-development-mechanisms/0.2.4-rc1'),
                         ('native-i3-adapter/0.1.0-rc1', '0.2.0-rc1'))
        self.assertTrue(tool.project_format('e-development-mechanisms/0.2.4-rc1'))

    def test_unknown_version_is_not_a_compatible_fallback(self):
        with self.assertRaises(ValueError):
            tool.pack_version('e-development-mechanisms/0.2.5-rc1')
        self.assertFalse(tool.project_format('e-development-mechanisms/0.2.5-rc1'))

    def test_all_old_pack_identities_still_resolve(self):
        for version in ('0.2.1-rc1', '0.2.2-rc1', '0.2.3-rc1'):
            self.assertEqual(tool.pack_version('e-development-mechanisms/' + version),
                             ('native-i3-adapter/0.1.0-rc1', '0.2.0-rc1'))

    def test_new_candidate_is_not_ready_without_real_material(self):
        with tempfile.TemporaryDirectory(prefix='d145-host-pure-') as directory:
            self.assertFalse(tool.inspect(Path(directory), 'e0016-i3')['ready'])

    def test_possible_model_only_accepts_two_exact_approved_packs(self):
        for pack in ('e-development-mechanisms/0.2.3-rc1', 'e-development-mechanisms/0.2.4-rc1'):
            self.assertTrue(adapter.validate_possible_candidate(self.possible(), {'rule_pack': pack}))
        with self.assertRaises(ValueError):
            adapter.validate_possible_candidate(self.possible(), {'rule_pack': 'e-development-mechanisms/0.2.2-rc1'})

    def test_unknown_query_name_does_not_gain_possible_identity(self):
        row = self.possible(); row['sink_model']['id'] = 'unregistered.query'
        self.assertFalse(adapter.validate_possible_candidate(row, {'rule_pack': 'e-development-mechanisms/0.2.4-rc1'}))

    def test_possible_model_must_preserve_unknowns_and_real_source_path(self):
        for change in ('gap', 'source', 'state'):
            row = deepcopy(self.possible())
            if change == 'gap': row['evidence']['gaps'] = ['receiver_effect_unknown']
            elif change == 'source': row['evidence']['paths'] = []
            else: row['evidence']['state'] = 'model_supported_static'
            with self.assertRaises(ValueError):
                adapter.validate_possible_candidate(row, {'rule_pack': 'e-development-mechanisms/0.2.4-rc1'})

    def test_possible_call_fact_cannot_be_upgraded_to_model_bound(self):
        row = self.possible(); row['sink_location']['span'] = {'path': 'benign.js'}
        raw = {'observations': [row]}; spec = {'rule_pack': 'e-development-mechanisms/0.2.4-rc1'}
        call = {'path': 'benign.js', 'span': row['sink_location']['span'],
                'resolution': 'unknown', 'model_id': None}
        adapter.validate_candidate_calls(raw, spec, {'calls': [call]})
        call['resolution'] = 'model_bound'
        with self.assertRaises(ValueError):
            adapter.validate_candidate_calls(raw, spec, {'calls': [call]})


if __name__ == '__main__':
    unittest.main()
