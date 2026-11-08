"""E20组合入口纯工程例：复用冻结良性fixture，真正硬链接，不组合真实E20制品。"""
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[4]
for part in ('', 'src', 'tests'):
    sys.path.insert(0, str(ROOT / part))
from tools.native_i3_followup_v4 import compose as q

# 只私有加载原良性用例；不改旧文件、旧模块缓存或已冻结预期。
FIXTURE = ('tests/verification/d146/r3/test_compose.py',
           '897459662d3f8caa6d35bfa98a0ca3c90e98d81d496b8487aa953ae1b5bd5e75')
_path = ROOT / FIXTURE[0]; _body = _path.read_bytes()
if len(_body) != 10301 or hashlib.sha256(_body).hexdigest() != FIXTURE[1]:
    raise ValueError('E20_FROZEN_COMPOSE_FIXTURE_CHANGED')
_spec = importlib.util.spec_from_file_location('_e20_private_compose_fixture', _path)
_reference = importlib.util.module_from_spec(_spec)
exec(compile(_body, str(_path), 'exec'), _reference.__dict__)
_reference.q = q
_reference._fixture.q = q


class RetainedE20Checks(_reference.E19ParentBytesChecks):
    """沿原真实硬链及parent_bytes四项；仅把良性fixture的私有组合入口换成v4。"""
    test_extended_parent_not_silently_projected = _reference._fixture.ComposeTests.test_extended_installation_parent_is_not_silently_projected
    test_wrong_parent_manifest_rejected_before_output = _reference._fixture.ComposeTests.test_wrong_parent_manifest_is_rejected_before_output
    test_changed_zip_payload_original_identity_rejected = _reference._fixture.ComposeTests.test_changed_archive_payload_is_rejected_not_refreshed
    test_output_original_not_overwritten = _reference._fixture.ComposeTests.test_existing_output_is_never_overwritten
    test_rule_pack_and_worker_production_targets_stay_forbidden = _reference._fixture.ComposeTests.test_rule_pack_or_worker_cannot_be_modified_through_production_mapping
    test_unknown_host_profile_never_writes_registry = _reference._fixture.ComposeTests.test_unknown_profile_cannot_write_registry

    def public_approval_names(self):
        source = q.AUTHOR_PREFIX + 'security_engine/flow.py'
        self.approval['allowed_production_paths'] = [source]
        self.approval['production_mapping'] = {source: 'security_engine/flow.py'}
        self.refresh()
        return source

    def test_old_author_prefix_cannot_reach_public_composition(self):
        with patch.object(q, '_compose', side_effect=AssertionError('must not reach composition')) as operation:
            with self.assertRaisesRegex(ValueError, 'V4_AUTHOR_PREFIX'):
                q.compose(self.root, parent={}, approved_path=self.approval_path, out_home=self.root / 'unused', name='unused')
        operation.assert_not_called()

    def test_explicit_E20_prefix_reaches_only_fixed_public_contract(self):
        self.public_approval_names()
        with patch.object(q, '_compose', return_value={'pure_fixture_only': True}) as operation:
            self.assertEqual(q.compose(self.root, parent={}, approved_path=self.approval_path,
                out_home=self.root / 'unused', name='pure-test'), {'pure_fixture_only': True})
        values = operation.call_args.kwargs
        self.assertEqual(values['revision'], 'e0020-i3')
        self.assertEqual(values['parent_contract'], q.parent_contract())
        self.assertEqual(values['parent_contract']['parent_revision'], 'e0019-i3')

    def test_public_entry_rejects_old_revision_parent_without_creating_output(self):
        self.public_approval_names()
        old_parent = {**self.parent, 'revision': 'e0018-i3'}
        with self.assertRaisesRegex(ValueError, 'PARENT_IDENTITY'):
            q.compose(self.root, parent=old_parent, approved_path=self.approval_path,
                out_home=self.root / 'unused', name='public-not-created')
        self.assertFalse((self.root / q.base.COMPOSITIONS / 'public-not-created').exists())


class E20PublicContractChecks(unittest.TestCase):
    def test_exact_E19_parent_and_four_roles_are_fixed(self):
        value = q.parent_contract()
        self.assertEqual((value['manifest_ref']['bytes'], value['member_count']), (62393, 416))
        self.assertEqual(value['manifest_ref']['path'],
            'runtime/security/native-engine/v1/compositions/d146-r3-primary-r1/composition-manifest.json')
        self.assertEqual(value['manifest_ref']['sha256'], '14866e1b1197ce32626e40149b43da603274252bc8e7822dba34c1a82b1b7151')
        self.assertEqual(value['parent_revision'], 'e0019-i3')
        self.assertEqual(set(value['revisions']), {'e0020-i3', 'e0020-i3-compat15', 'e0020-i3-compat14', 'e0020-i3-compat13'})
        self.assertEqual(len(value['packs']), 4); self.assertEqual(len(value['worker_members']), 3)
        self.assertEqual(q.AUTHOR_PREFIX, 'engine_revisions/e0020_parameter_identity_rc1/')

    def test_contract_return_is_not_shared_mutable_state(self):
        before = q.parent_contract(); before['manifest_ref']['sha256'] = '0' * 64
        before['packs'].clear(); before['revisions'].clear()
        current = q.parent_contract()
        self.assertEqual(current['manifest_ref']['sha256'], q.PARENT_SHA)
        self.assertEqual(len(current['packs']), 4); self.assertEqual(len(current['revisions']), 4)

    def test_private_loading_does_not_rewrite_old_v3_or_v1_public_module(self):
        from tools.native_i3_followup_v3 import compose as old3
        from tools.native_i3_followup_v1 import compose as old1
        self.assertEqual(old3.PARENT_SHA, '8ef32ddc1e12fb245db876efbbc4ad6dc447f751036bab4b8fd629aca1ce545b')
        self.assertEqual(old3.ROLES['primary'][0], 'e0019-i3')
        self.assertEqual(old1.PARENT_SHA, '5124ef75abb73ab646b007a4a27523060a7124ce880ed8f62ce61ff50c6e401c')
        self.assertEqual(old1.ROLES['primary'][0], 'e0017-i3')

    def test_public_contract_override_is_not_an_accepted_argument(self):
        with self.assertRaises(TypeError):
            q.compose(ROOT, parent={}, approved_path='not-read', out_home='unused', name='unused', parent_contract={})

    def test_missing_E20_approval_remains_missing_not_fabricated(self):
        path = ROOT / 'runtime/d146/r3/engine-continuation-e0020/checks/not-created-approved.json'
        self.assertFalse(path.exists())
        with self.assertRaises(FileNotFoundError):
            q.compose(ROOT, parent={}, approved_path=path, out_home='not-created-output', name='not-created-composition')
        self.assertFalse(path.exists())


if __name__ == '__main__':
    unittest.main()
