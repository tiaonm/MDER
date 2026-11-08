"""统一保留机制的工程正负例；所有材料留在自有小型目录，不删除真实历史。"""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import hashlib
import importlib.util
import json
import os
import stat
import unittest
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location('d121_retention_under_test', ROOT / 'tools/maintenance/retention.py')
retention = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(retention)


class RetentionChecks(unittest.TestCase):
    def setUp(self):
        # 每方法独立原件，失败后也不析构目录；归档vault与模拟工作根同级。
        self.case = ROOT / 'runtime/d121/retention-unit-inputs' / uuid.uuid4().hex
        self.root = self.case / 'workspace'
        self.vault = self.case / 'vault'
        self.root.mkdir(parents=True)
        for relative in ('config', 'releases', 'src/product_console', 'execution_profiles',
                         'tests/verification', 'runtime/security/native-engine/v1'):
            (self.root / relative).mkdir(parents=True, exist_ok=True)
        self._write('tests/verification/workspace_acceptance.py', b'# isolated fixture, never executed\n')
        self._json('runtime/security/native-engine/v1/installation.json', {'schema': 'unit-no-native-installation/1'})
        self.old = self._write('releases/old/source.zip', b'original release payload\x00\xff')
        for name in ('current', 'stable', 'rollback', 'open'):
            self._write('releases/' + name + '/source.zip', ('fixture ' + name).encode())
        self.policy = {
            'schema': 'workspace-retention-policy/1', 'id': 'unit-policy/1',
            'archive_root': str(self.vault), 'minimum_age_hours': 0,
            'archive_release_prefixes': ['old','another'],
            'batch_max_bytes': 8 * 1024 * 1024, 'archive_free_reserve_bytes': 0,
            'component_roles': {'platform': {'current': 'releases/current',
                'stable': 'releases/stable', 'rollback': 'releases/rollback'}},
            'keep_hot': ['src', 'config', 'tools', 'tests', 'runtime/security', 'runtime/maintenance'],
            'open_issue_roots': ['releases/open'], 'producer_mode': 'content_addressed_delta_only',
            'unknown_state': 'hold', 'failed_diagnostics': 'keep_until_same_scope_resolution_proof',
            'historical_documents_are_hot_dependencies': False,
            'source_or_database_deletion': False, 'docker_wsl_proxy_actions': False,
        }
        self.allowed = True
        self._policy()
        self.service = retention.Retention(self.root, guard=lambda: self.allowed)

    def _write(self, name, raw):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return path

    def _json(self, name, value):
        return self._write(name, retention.encoded(value))

    def _policy(self):
        self.policy_path = self._json('config/retention-policy.json', self.policy)

    def _fresh(self):
        self._policy()
        return retention.Retention(self.root, guard=lambda: self.allowed)

    def _row(self, plan, path='releases/old/source.zip'):
        return next(row for row in plan['units'] if row['path'] == path)

    def _archive(self):
        return self.service.archive(self.service.plan(), self.vault)

    def _rewritten_archive(self, receipt, *, omit=(), extra=None, transform=None):
        # 损坏变体另写，不覆盖原归档；同时更新容器摘要，以触发成员级而非外层SHA门。
        target = self.case / ('mutated-' + uuid.uuid4().hex + '.zip')
        with zipfile.ZipFile(receipt['archive']) as source, zipfile.ZipFile(target, 'x') as out:
            for info in source.infolist():
                if info.filename in omit:
                    continue
                body = source.read(info.filename)
                if transform:
                    info, body = transform(info, body)
                out.writestr(info, body)
            for name, raw in (extra or {}).items():
                out.writestr(name, raw)
        changed = deepcopy(receipt)
        changed.update(archive=str(target), archive_bytes=target.stat().st_size,
                       archive_sha256=retention.file_sha(target))
        return changed

    def test_relative_forward_path_accepted(self):
        self.assertEqual(retention.relative('releases/v1/source.zip'), 'releases/v1/source.zip')

    def _acceptance_child(self,raw):
        p=self._write('runtime/acceptance/raw.dat',raw)
        self._json('runtime/acceptance/receipt.json',{'schema':'security-native-acceptance/v1',
            'evidence':[{'path':p.relative_to(self.root).as_posix(),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}]})
        self._json('runtime/security/native-engine/v1/installation.json',{'schema':'security-native-installation/v1',
            'composition_path':'runtime/native/current','acceptance_receipt':{'path':'runtime/acceptance/receipt.json'}})
        self.assertIn('runtime/acceptance/raw.dat',self.service.live_graph()['needs_open_file'])

    def test_acceptance_raw_list_is_not_reparsed_as_object(self):self._acceptance_child(b'[1,2,3]')
    def test_acceptance_raw_log_is_not_reparsed_as_JSON(self):self._acceptance_child(b'original diagnostic log\n')
    def test_acceptance_raw_binary_is_not_reparsed_as_UTF8(self):self._acceptance_child(b'\x00\xff\xfe')

    def test_relative_parent_traversal_rejected(self):
        with self.assertRaises(ValueError): retention.relative('releases/../secret')

    def test_relative_dot_component_rejected(self):
        with self.assertRaises(ValueError): retention.relative('releases/./source.zip')

    def test_relative_windows_backslash_rejected(self):
        with self.assertRaises(ValueError): retention.relative('releases\\v1\\source.zip')

    def test_relative_absolute_path_rejected(self):
        with self.assertRaises(ValueError): retention.relative('/outside/source.zip')

    def test_relative_drive_path_rejected(self):
        with self.assertRaises(ValueError): retention.relative('D:/outside/source.zip')

    def test_relative_control_characters_rejected(self):
        for bad in ('a\x00b', 'a\nb'):
            with self.subTest(value=repr(bad)), self.assertRaises(ValueError): retention.relative(bad)

    def test_ordinary_file_stays_exact_path(self):
        self.assertEqual(retention.ordinary(self.old), self.old.absolute())

    def test_ordinary_reparse_attribute_rejected(self):
        value = SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=1024)
        with patch.object(type(self.old), 'lstat', return_value=value):
            with self.assertRaises(ValueError): retention.ordinary(self.old)

    def test_json_duplicate_key_rejected(self):
        path = self._write('duplicate.json', b'{"x":1,"x":2}')
        with self.assertRaises(ValueError): retention.read_json(path)

    def test_json_nan_rejected(self):
        path = self._write('nan.json', b'{"x":NaN}')
        with self.assertRaises(ValueError): retention.read_json(path)

    def test_json_size_limit_rejected(self):
        path = self._write('oversize.json', b'{} ')
        with self.assertRaises(ValueError): retention.read_json(path, limit=2)

    def test_tree_binary_bytes_and_sha_are_exact(self):
        data = retention.tree(self.root, 'releases/old/source.zip')
        self.assertEqual(data['files'][0]['bytes'], len(self.old.read_bytes()))
        self.assertEqual(data['files'][0]['sha256'], hashlib.sha256(self.old.read_bytes()).hexdigest())

    def test_tree_empty_directory_preserved(self):
        directory = self.root / 'empty'
        directory.mkdir()
        data = retention.tree(self.root, 'empty')
        self.assertEqual(data['directories'], ['empty'])
        self.assertEqual(data['files'], [])

    def test_tree_duplicate_case_paths_rejected(self):
        folder = self.root / 'payload'
        folder.mkdir()
        member = self._write('payload/a', b'a')
        with patch.object(type(folder), 'rglob', return_value=iter((member, member))):
            with self.assertRaises(ValueError): retention.tree(self.root, 'payload')

    def test_current_stable_rollback_roles_all_keep_hot(self):
        plan = self.service.plan()
        for role in ('current', 'stable', 'rollback'):
            with self.subTest(role=role):
                self.assertEqual(self._row(plan, 'releases/' + role + '/source.zip')['state'], 'keep_hot_reference_or_role')

    def test_role_path_outside_workspace_rejected(self):
        self.policy['component_roles']['platform']['current'] = '../outside'
        with self.assertRaises(ValueError): self._fresh()

    def test_fourth_role_not_silently_accepted(self):
        self.policy['component_roles']['platform']['oldest'] = 'releases/old'
        with self.assertRaises(ValueError): self._fresh()

    def test_policy_source_deletion_flag_rejected(self):
        self.policy['source_or_database_deletion'] = True
        with self.assertRaises(ValueError): self._fresh()

    def test_policy_unknown_state_not_treated_as_empty(self):
        self.policy['unknown_state'] = 'delete'
        with self.assertRaises(ValueError): self._fresh()

    def test_policy_excess_batch_size_rejected(self):
        self.policy['batch_max_bytes'] = 9 * 1024**3
        with self.assertRaises(ValueError): self._fresh()

    def test_missing_guard_is_fail_closed(self):
        service = retention.Retention(self.root)
        self.assertFalse(service.plan()['guard_clear'])
        with self.assertRaises(ValueError): service.archive(service.plan(), self.vault)

    def test_old_unreferenced_payload_is_eligible(self):
        row = self._row(self.service.plan())
        self.assertEqual(row['state'], 'archive_eligible')
        self.assertEqual(row['tree']['path'], 'releases/old/source.zip')

    def test_explicit_hot_prefix_protected(self):
        self.policy['keep_hot'].append('releases/old')
        service = self._fresh()
        self.assertEqual(self._row(service.plan())['state'], 'keep_hot_reference_or_role')

    def test_open_issue_root_not_archived(self):
        self.assertEqual(self._row(self.service.plan(), 'releases/open/source.zip')['state'], 'keep_hot_reference_or_role')

    def test_new_live_reference_invalidates_plan(self):
        plan = self.service.plan()
        self._write('src/product_console/current.py', b"FILE='releases/old/source.zip'\n")
        with self.assertRaises(ValueError): self.service.check_plan(plan)

    def test_changed_source_invalidates_plan(self):
        plan = self.service.plan()
        self.old.write_bytes(b'changed')
        with self.assertRaises(ValueError): self.service.check_plan(plan)

    def test_added_directory_member_invalidates_tree(self):
        self._write('payload/a', b'a')
        before = retention.tree(self.root, 'payload')
        self._write('payload/b', b'b')
        self.assertNotEqual(before, retention.tree(self.root, 'payload'))

    def test_guard_not_clear_blocks_archive(self):
        plan = self.service.plan()
        self.allowed = False
        with self.assertRaises(ValueError): self.service.archive(plan, self.vault)

    def test_recent_payload_held(self):
        self.policy['minimum_age_hours'] = 24
        service = self._fresh()
        self.assertEqual(self._row(service.plan())['state'], 'hold_recent')

    def test_batch_capacity_does_not_partially_select_unit(self):
        self.policy['batch_max_bytes'] = 1
        service = self._fresh()
        plan = service.plan()
        self.assertEqual(self._row(plan)['state'], 'hold_batch_capacity')
        self.assertEqual(plan['eligible_bytes'], 0)

    def test_scan_error_is_hold_not_empty_payload(self):
        with patch.object(retention, 'tree', side_effect=OSError('synthetic denied')):
            self.assertEqual(self._row(self.service.plan())['state'], 'hold_scan_unknown')

    def test_build_without_result_or_closeout_held(self):
        self._write('runtime/d31/preparation/old/tool-context/zap/a.jar', b'jar fixture')
        row = self._row(self.service.plan(), 'runtime/d31/preparation/old/tool-context/zap')
        self.assertEqual(row['state'], 'hold_unclosed_or_unknown')

    def test_archive_complete_receipt_verified(self):
        receipt = self._archive()
        self.assertTrue(receipt['verified'])
        self.assertFalse(receipt['hot_copy_removed'])
        self.assertTrue(Path(receipt['archive']).is_file())

    def test_archive_inside_workspace_rejected(self):
        with self.assertRaises(ValueError): self.service.archive(self.service.plan(), self.root / 'local-vault')

    def test_empty_archive_plan_rejected(self):
        self.policy['keep_hot'].append('releases/old')
        service = self._fresh()
        with self.assertRaises(ValueError): service.archive(service.plan(), self.vault)

    def test_duplicate_payloads_store_one_blob(self):
        self._write('releases/another/source.zip', self.old.read_bytes())
        receipt = self._archive()
        with zipfile.ZipFile(receipt['archive']) as archive:
            blobs = [name for name in archive.namelist() if name.startswith('blobs/')]
            self.assertEqual(len(blobs), 1)
        self.assertEqual(len(self.service.verify_archive(receipt)['units']), 2)

    def test_changed_archive_outer_sha_rejected(self):
        receipt = self._archive()
        changed = deepcopy(receipt)
        changed['archive_sha256'] = 'f' * 64
        with self.assertRaises(ValueError): self.service.verify_archive(changed)

    def test_missing_archive_member_rejected(self):
        receipt = self._archive()
        changed = self._rewritten_archive(receipt, omit=('blobs/' + retention.file_sha(self.old),))
        with self.assertRaises(ValueError): self.service.verify_archive(changed)

    def test_extra_archive_member_rejected(self):
        changed = self._rewritten_archive(self._archive(), extra={'unexpected': b'not registered'})
        with self.assertRaises(ValueError): self.service.verify_archive(changed)

    def test_bad_blob_with_recomputed_zip_sha_rejected(self):
        def transform(info, body):
            return info, b'changed member' if info.filename.startswith('blobs/') else body
        changed = self._rewritten_archive(self._archive(), transform=transform)
        with self.assertRaises(ValueError): self.service.verify_archive(changed)

    def test_changed_index_not_accepted_by_zip_integrity(self):
        def transform(info, body):
            return info, b'{}' if info.filename == 'index.json' else body
        changed = self._rewritten_archive(self._archive(), transform=transform)
        with self.assertRaises(ValueError): self.service.verify_archive(changed)

    def test_symbolic_link_zip_member_rejected(self):
        def transform(info, body):
            if info.filename.startswith('blobs/'):
                info.create_system = 3
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
            return info, body
        changed = self._rewritten_archive(self._archive(), transform=transform)
        with self.assertRaises(ValueError): self.service.verify_archive(changed)

    def test_archive_does_not_modify_original_payload(self):
        before = self.old.read_bytes()
        self._archive()
        self.assertEqual(self.old.read_bytes(), before)

    def test_unverified_receipt_cannot_create_removal_ticket(self):
        receipt = self._archive()
        receipt['verified'] = False
        with self.assertRaises(ValueError): self.service.removal_ticket(receipt)

    def test_guard_change_after_archive_blocks_ticket(self):
        receipt = self._archive()
        self.allowed = False
        with self.assertRaises(ValueError): self.service.removal_ticket(receipt)

    def test_policy_change_after_archive_blocks_ticket(self):
        receipt = self._archive()
        self.policy['minimum_age_hours'] = 1
        self._policy()
        with self.assertRaises(ValueError): self.service.removal_ticket(receipt)

    def test_source_change_after_archive_blocks_ticket(self):
        receipt = self._archive()
        self.old.write_bytes(b'new source')
        with self.assertRaises(ValueError): self.service.removal_ticket(receipt)

    def test_forged_unregistered_unit_cannot_be_removed(self):
        plan = self.service.plan()
        unregistered = self._write('unregistered/a', b'not an allowed unit')
        fake = {'path': 'unregistered/a', 'kind': 'release_payload', 'proofs': [],
                'state': 'archive_eligible', 'tree': retention.tree(self.root, 'unregistered/a'), 'proof_refs': []}
        plan['units'].append(fake)
        with self.assertRaises(ValueError): self.service.check_plan(plan)
        self.assertEqual(unregistered.read_bytes(), b'not an allowed unit')

    def test_removal_ticket_is_not_itself_deletion(self):
        receipt = self._archive()
        ticket = self.service.removal_ticket(receipt)
        self.assertEqual(ticket['paths'], ['releases/old/source.zip'])
        self.assertTrue(self.old.is_file())

    def test_restore_exact_same_bytes_is_allowed(self):
        receipt = self._archive()
        before = self.old.read_bytes()
        self.service.restore(receipt)
        self.assertEqual(self.old.read_bytes(), before)

    def test_restore_refuses_overwrite_different_existing_bytes(self):
        receipt = self._archive()
        self.old.write_bytes(b'new unrelated bytes')
        with self.assertRaises(ValueError): self.service.restore(receipt)
        self.assertEqual(self.old.read_bytes(), b'new unrelated bytes')

    def test_restore_missing_fixture_from_archive(self):
        receipt = self._archive()
        original = self.old.read_bytes()
        # 此处只移除已归档的小型工程输入；另留原字节，失败也能诊断。
        (self.case / 'before-restore-original.bin').write_bytes(original)
        self.old.unlink()
        self.service.restore(receipt)
        self.assertEqual(self.old.read_bytes(), original)

    def test_repeated_restore_does_not_rewrite_existing_bytes(self):
        receipt = self._archive()
        self.service.restore(receipt)
        before = self.old.stat().st_mtime_ns
        self.service.restore(receipt)
        self.assertEqual(self.old.stat().st_mtime_ns, before)

    def test_restore_rejects_tampered_archive_before_writing(self):
        changed = self._rewritten_archive(self._archive(), extra={'../outside': b'bad'})
        with self.assertRaises(ValueError): self.service.restore(changed)
        self.assertFalse((self.case / 'outside').exists())

    def test_restore_destination_uses_original_relative_paths(self):
        receipt = self._archive()
        destination = self.case / 'recovered-workspace'
        self.service.restore(receipt, destination=destination)
        self.assertEqual((destination / 'releases/old/source.zip').read_bytes(), self.old.read_bytes())

    def test_windows_case_insensitive_overlap(self):
        self.assertTrue(retention.overlap('RELEASES/CURRENT/Source.zip','releases/current'))

    def test_windows_case_insensitive_protection(self):
        self.assertTrue(self.service.protected('RELEASES/CURRENT/source.zip',self.service.live_graph()))

    def test_ticket_rechecks_current_source(self):
        ticket=self.service.removal_ticket(self._archive())
        self.assertTrue(self.service.check_ticket(ticket,'releases/old/source.zip')['clear'])
        self.old.write_bytes(b'changed while batch waiting')
        with self.assertRaises(ValueError):self.service.check_ticket(ticket,'releases/old/source.zip')

    def test_ticket_rejects_replaced_implementation(self):
        ticket=self.service.removal_ticket(self._archive())
        with patch.object(retention,'implementation_sha',return_value='0'*64),self.assertRaises(ValueError):
            self.service.check_ticket(ticket)

    def test_ticket_rejects_new_activity(self):
        ticket=self.service.removal_ticket(self._archive());self.allowed=False
        with self.assertRaises(ValueError):self.service.check_ticket(ticket)

    def test_ticket_rejects_unlisted_source(self):
        ticket=self.service.removal_ticket(self._archive())
        with self.assertRaises(ValueError):self.service.check_ticket(ticket,'releases/current/source.zip')

    def _directory_archive(self,transform=None):
        # 新建真实的小型目录归档，再另造输入变体；不覆盖真实历史或原归档。
        parent='runtime/security/native-engine/v1/compositions/unit-old'
        self.policy['keep_hot']=[x for x in self.policy['keep_hot']if x!='runtime/security']
        self._json(parent+'/composition-manifest.json',{'schema':'native-source-composition/1','source_execution':False,'files':[]})
        self._write(parent+'/payload/a.bin',b'archived payload')
        (self.root/parent/'payload/empty').mkdir()
        self.service=self._fresh();receipt=self.service.archive(self.service.plan(),self.vault)
        if transform is None:return receipt,parent+'/payload'
        receipt=deepcopy(receipt);transform(receipt['plan'])
        index={'schema':'workspace-content-archive/1','plan_sha256':retention.sha(retention.encoded(receipt['plan'])),
               'units':[r for r in receipt['plan']['units']if r['state']=='archive_eligible']}
        raw=retention.encoded(index);target=self.case/('directory-variant-'+uuid.uuid4().hex+'.zip')
        with zipfile.ZipFile(receipt['archive'])as old,zipfile.ZipFile(target,'x')as new:
            for info in old.infolist():new.writestr(info,raw if info.filename=='index.json'else old.read(info.filename))
        receipt.update(archive=str(target),archive_bytes=target.stat().st_size,
                       archive_sha256=retention.file_sha(target),index_sha256=retention.sha(raw))
        return receipt,parent+'/payload'

    def _change_directories(self,plan,extra):
        row=next(r for r in plan['units']if r['kind']=='historical_composition')
        row['tree']['directories'].append(extra(row['path']))

    def test_ticket_rechecks_new_empty_directory(self):
        receipt,name=self._directory_archive();ticket=self.service.removal_ticket(receipt)
        (self.root/name/'new-empty').mkdir()
        with self.assertRaises(ValueError):self.service.check_ticket(ticket,name)

    def test_archive_directory_paths_cannot_escape_unit(self):
        receipt,_=self._directory_archive(lambda p:self._change_directories(p,lambda n:'src/unrelated'))
        with self.assertRaises(ValueError):self.service.verify_archive(receipt)

    def test_archive_directory_paths_cannot_traverse(self):
        receipt,_=self._directory_archive(lambda p:self._change_directories(p,lambda n:n+'/../escape'))
        with self.assertRaises(ValueError):self.service.verify_archive(receipt)

    def test_archive_directory_file_collision_rejected(self):
        receipt,_=self._directory_archive(lambda p:self._change_directories(p,lambda n:n+'/a.bin'))
        with self.assertRaises(ValueError):self.service.verify_archive(receipt)

    def test_archive_directory_case_collision_rejected(self):
        receipt,_=self._directory_archive(lambda p:self._change_directories(p,lambda n:n+'/EMPTY'))
        with self.assertRaises(ValueError):self.service.verify_archive(receipt)

    def test_restore_directory_conflict_is_preflighted(self):
        receipt,name=self._directory_archive();destination=self.case/'restore-destination'
        conflict=destination/name/'empty';conflict.parent.mkdir(parents=True);conflict.write_bytes(b'not directory')
        with self.assertRaises(ValueError):self.service.restore(receipt,destination)
        self.assertFalse((destination/'releases/old/source.zip').exists())

    def _resolved_copy(self):
        d=retention.diagnostics();parent='runtime/d999/round1'
        for name,raw in [('scope.json',b'fixed scope'),('oracle.json',b'fixed expected'),
                         ('failure.log',b'key failure'),('final.log',b'fix evidence'),
                         ('execution-copy/payload.bin',b'duplicate execution bytes')]:self._write(parent+'/'+name,raw)
        scope=[d.ref(self.root,parent+'/scope.json')];oracle=[d.ref(self.root,parent+'/oracle.json')]
        run={'schema':'workspace-maintenance-run/1','passed':False,'resources_released':True,
             'scope_inputs':scope,'scope_sha256':d.sha(d.encoded(scope)),
             'oracle_inputs':oracle,'oracle_sha256':d.sha(d.encoded(oracle)),
             'evidence':[d.ref(self.root,parent+'/failure.log')]}
        self._json(parent+'/failed.json',run)
        self._json(parent+'/fixed.json',{**run,'passed':True,'evidence':[d.ref(self.root,parent+'/final.log')]})
        d.register_resolution(self.root,'resolved-test',[parent+'/failed.json'],parent+'/fixed.json',
                              [parent+'/failure.log'],[parent+'/execution-copy'])
        return parent

    def test_resolved_copy_is_in_batch_plan(self):
        parent=self._resolved_copy();row=self._row(self.service.plan(),parent+'/execution-copy')
        self.assertEqual(row['state'],'archive_eligible')
        self.assertEqual(row['kind'],'resolved_execution_copy')

    def test_resolved_proofs_still_protected(self):
        parent=self._resolved_copy();graph=self.service.live_graph()
        for name in ('failed.json','fixed.json','failure.log','final.log','scope.json','oracle.json'):
            self.assertTrue(self.service.protected(parent+'/'+name,graph))

    def test_resolved_copy_cannot_override_current_hot_root(self):
        parent=self._resolved_copy();self.policy['keep_hot'].append(parent);self.service=self._fresh()
        self.assertEqual(self._row(self.service.plan(),parent+'/execution-copy')['state'],'keep_hot_reference_or_role')

    def test_resolution_change_blocks_batch_plan(self):
        parent=self._resolved_copy();self._write(parent+'/final.log',b'missing actual final')
        with self.assertRaises(ValueError):self.service.plan()

    def test_resolved_copy_uses_verified_archive_before_ticket(self):
        parent=self._resolved_copy();receipt=self._archive();ticket=self.service.removal_ticket(receipt,True)
        self.assertIn(parent+'/execution-copy',ticket['paths'])
        self.assertTrue((self.root/parent/'execution-copy/payload.bin').is_file())


if __name__ == '__main__':
    unittest.main()
