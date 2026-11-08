# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D3 provider boundary checks without a service, database, or real target."""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import base64
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID
from starlette.requests import Request

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(working_path(ROOT, 'platform/src')))
from quality_platform import __version__
from quality_platform import d3_supervisor as provider
from quality_platform.d2_supervisor import certificate_fingerprint


def manifest():
    target = ROOT / 'targets/d3_http/server.py'
    value = {name: str(uuid4()) for name in ('workspace_id', 'scope_id', 'run_id', 'task_id',
        'attempt_id', 'operation_id', 'target_snapshot_id', 'instance_id', 'provenance_ref',
        'source_assurance_ref', 'identity_ref', 'target_ref', 'driver_revision')}
    value.update(profile=provider.PROFILE, generation=1, scenario='normal',
        check=dict(provider.SCENARIOS['normal']),
        deadline_at=(datetime.now(timezone.utc) + timedelta(seconds=10)).isoformat(),
        execution_platform_version=__version__, execution_baseline_sha256='a' * 64,
        recipe={'interpreter': str(Path(sys._base_executable or sys.executable).resolve()),
            'script_path': str(target), 'script_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
            'cwd': str(target.parent), 'host': '127.0.0.1', 'port': 18761, 'target_ref': value['target_ref']})
    return value


class D3SupervisorTests(unittest.TestCase):
    def test_only_five_declared_scenarios_and_bounded_endpoints_are_accepted(self):
        for scenario, check in provider.SCENARIOS.items():
            with self.subTest(scenario=scenario):
                value = manifest()
                value.update(scenario=scenario, check=dict(check))
                self.assertEqual(provider.validate_manifest(value), value['recipe'])
        for mutation in ({'profile': 'd2-local-windows-v1'}, {'scenario': 'arbitrary'},
                {'check': {**manifest()['check'], 'path': '/outside'}},
                {'check': {**manifest()['check'], 'port': 80}},
                {'check': {**manifest()['check'], 'request_timeout_seconds': 30}}):
            with self.subTest(mutation=mutation):
                with self.assertRaises(provider.SupervisorError):
                    provider.validate_manifest({**manifest(), **mutation})

    def test_naive_deadline_target_binding_and_wrong_execution_release_are_rejected(self):
        for mutation in ({'deadline_at': '2026-10-22T10:00:00'}, {'target_ref': str(uuid4())},
                {'execution_platform_version': 'old-or-unverified'}):
            with self.subTest(mutation=mutation):
                with self.assertRaises(provider.SupervisorError):
                    provider.validate_manifest({**manifest(), **mutation})

    def test_complete_response_is_captured_with_real_bytes_and_check_marker(self):
        connection = Mock()
        response = Mock(status=200)
        raw = b'{"initialized":true}'
        response.getheaders.return_value = [('Content-Type', 'application/json'), ('Content-Length', str(len(raw)))]
        response.read.return_value = raw
        connection.getresponse.return_value = response
        with patch.object(provider.http.client, 'HTTPConnection', return_value=connection):
            capture, error = provider.read_check(provider.SCENARIOS['normal'])
        self.assertIsNone(error)
        self.assertIs(capture['request']['actually_sent'], True)
        self.assertEqual(capture['response']['body_sha256'], hashlib.sha256(raw).hexdigest())
        self.assertEqual(base64.b64decode(capture['response_body_b64']), raw)
        self.assertTrue(capture['response']['body_complete'])
        self.assertEqual(connection.request.call_args.kwargs['headers']['X-QP-Request-Kind'], 'check')
        connection.close.assert_called_once()

    def test_partial_body_is_retained_but_never_marked_complete(self):
        for raise_incomplete in (True, False):
            with self.subTest(raise_incomplete=raise_incomplete):
                connection, response = Mock(), Mock(status=200)
                response.getheaders.return_value = [('Content-Length', '100')]
                if raise_incomplete:
                    response.read.side_effect = provider.http.client.IncompleteRead(b'partial', 93)
                else:
                    response.read.return_value = b'partial'
                connection.getresponse.return_value = response
                with patch.object(provider.http.client, 'HTTPConnection', return_value=connection):
                    capture, error = provider.read_check(provider.SCENARIOS['normal'])
                self.assertIsNotNone(error)
                self.assertFalse(capture['response']['body_complete'])
                self.assertTrue(capture['response']['body_available'])
                self.assertEqual(base64.b64decode(capture['response_body_b64']), b'partial')

    def test_connection_refusal_records_no_send_and_no_fabricated_response(self):
        connection = Mock()
        connection.connect.side_effect = ConnectionRefusedError()
        with patch.object(provider.http.client, 'HTTPConnection', return_value=connection):
            capture, error = provider.read_check(provider.SCENARIOS['connection_failure'])
        self.assertEqual(error, 'SUPERVISOR_CONNECTION_FAILED')
        self.assertIs(capture['request']['actually_sent'], False)
        self.assertIsNone(capture['response']['status'])
        self.assertIsNone(capture['response']['body_sha256'])
        self.assertIsNone(capture['response_body_b64'])
        connection.request.assert_not_called()

    def test_http_timeout_and_connect_timeout_are_distinct_facts(self):
        for stage, expected, sent in (('connect', 'SUPERVISOR_CONNECTION_TIMEOUT', False),
                ('getresponse', 'SUPERVISOR_HTTP_TIMEOUT', True)):
            with self.subTest(stage=stage):
                connection = Mock()
                getattr(connection, stage).side_effect = TimeoutError()
                with patch.object(provider.http.client, 'HTTPConnection', return_value=connection):
                    capture, error = provider.read_check(provider.SCENARIOS['http_timeout'])
                self.assertEqual(error, expected)
                self.assertIs(capture['request']['actually_sent'], sent)
                self.assertIs(capture['response']['received'], False)

    def test_uncertain_http_write_is_not_falsely_recorded_as_unsent(self):
        connection = Mock()
        connection.request.side_effect = OSError()
        with patch.object(provider.http.client, 'HTTPConnection', return_value=connection):
            capture, error = provider.read_check(provider.SCENARIOS['normal'])
        self.assertEqual(error, 'SUPERVISOR_HTTP_INTERRUPTED')
        self.assertIsNone(capture['request']['actually_sent'])
        self.assertIs(capture['response']['received'], False)

    def test_monitor_and_worker_share_one_owned_cleanup_without_double_kill(self):
        resources = provider.OwnedResources()
        resources.expected = {'pid': 123, 'create_time': 1}
        result = {'confirmed': True, 'attempts': [{'confirmed': True}]}
        def cleanup(_expected):
            time.sleep(.02)
            return result
        outcomes = []
        with patch.object(provider, 'cleanup_owned', side_effect=cleanup) as cleanup_mock:
            workers = [threading.Thread(target=lambda: outcomes.append(resources.stop_owned())) for _ in range(2)]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(timeout=1)
            cleanup_mock.assert_called_once_with(resources.expected)
        self.assertEqual(len(outcomes), 2)
        self.assertTrue(all(item is result for item in outcomes))

    def run_monitor(self, decisions, *, cleanup_confirmed=True):
        supervisor = provider.Supervisor.__new__(provider.Supervisor)
        supervisor.trace = []
        decisions = iter(decisions)
        def poll(*_args):
            supervisor.trace.append('poll')
            decision = next(decisions)
            if isinstance(decision, Exception):
                raise decision
            return decision
        supervisor.poll_control = Mock(side_effect=poll)
        supervisor.progress = Mock(side_effect=lambda *_args, **_kwargs: supervisor.trace.append('progress'))
        supervisor.action = Mock(side_effect=AssertionError('No action retry permitted'))
        resources = provider.OwnedResources()
        resources.expected = {'pid': 123, 'create_time': 1}
        cleanup = {'confirmed': cleanup_confirmed, 'attempts': [{'confirmed': cleanup_confirmed}]}
        def perform_cleanup(_expected):
            supervisor.trace.append('cleanup')
            return cleanup
        with patch.object(provider, 'cleanup_owned', side_effect=perform_cleanup) as cleanup_mock:
            supervisor.monitor(manifest(), {}, {}, ROOT, resources, threading.Event())
            cleanup_mock.assert_called_once()
        supervisor.action.assert_not_called()
        return supervisor, resources

    def test_real_stop_decision_reports_ack_and_cleans_only_owned_resource(self):
        cancel_id = str(uuid4())
        supervisor, resources = self.run_monitor([{'stop': True, 'cancel_id': cancel_id, 'reason': 'manual'}])
        self.assertEqual(resources.stop['cancel_id'], cancel_id)
        self.assertEqual(supervisor.poll_control.call_count, 1)
        self.assertEqual(supervisor.progress.call_args.args[3], 'stop_accepted')
        self.assertTrue(resources.cleanup['confirmed'])

    def test_monitor_failure_stops_before_single_read_only_recheck_and_retains_error_history(self):
        supervisor, resources = self.run_monitor([
            provider.SupervisorError('SUPERVISOR_CONTROL_MONITOR_UNAVAILABLE'),
            {'stop': True, 'cancel_id': str(uuid4()), 'reason': 'manual'}])
        self.assertEqual(supervisor.poll_control.call_count, 2)
        self.assertEqual(resources.monitor_error_history[0]['code'], 'SUPERVISOR_CONTROL_MONITOR_UNAVAILABLE')
        self.assertIsNone(resources.monitor_error)
        self.assertTrue(resources.stop_recheck['read_only'])
        self.assertTrue(resources.stop_recheck['resolved'])
        self.assertTrue(resources.stop_recheck['cleanup_confirmed'])
        self.assertEqual(supervisor.trace, ['poll', 'cleanup', 'poll', 'progress'])

    def test_no_stop_fact_on_recheck_keeps_unknown_without_new_execution(self):
        supervisor, resources = self.run_monitor([
            provider.SupervisorError('SUPERVISOR_CONTROL_MONITOR_UNAVAILABLE'), {'stop': False}])
        self.assertEqual(supervisor.poll_control.call_count, 2)
        self.assertIsNotNone(resources.monitor_error)
        self.assertFalse(resources.stop_recheck['resolved'])
        self.assertIsNone(resources.stop)

    def test_second_monitor_failure_is_bounded_and_remains_unresolved(self):
        supervisor, resources = self.run_monitor([
            provider.SupervisorError('SUPERVISOR_CONTROL_MONITOR_UNAVAILABLE'),
            provider.SupervisorError('SUPERVISOR_CONTROL_MONITOR_UNAVAILABLE')])
        self.assertEqual(supervisor.poll_control.call_count, 2)
        self.assertFalse(resources.stop_recheck['resolved'])
        self.assertIn('error', resources.stop_recheck)
        self.assertIsNotNone(resources.monitor_error)

    def test_stop_recheck_cannot_resolve_unconfirmed_cleanup(self):
        _supervisor, resources = self.run_monitor([
            provider.SupervisorError('SUPERVISOR_CONTROL_MONITOR_UNAVAILABLE'),
            {'stop': True, 'cancel_id': str(uuid4()), 'reason': 'manual'}], cleanup_confirmed=False)
        self.assertFalse(resources.stop_recheck['resolved'])
        self.assertIsNotNone(resources.monitor_error)

    def test_supervisor_rejects_database_or_grant_signing_material(self):
        for forbidden in ('db_file', 'db', 'database', 'db_password', 'grant_private_key'):
            with self.subTest(forbidden=forbidden):
                with self.assertRaises(provider.SupervisorError) as captured:
                    provider.Supervisor({'profile': provider.PROFILE, forbidden: 'forbidden'})
                self.assertEqual(captured.exception.code, 'SUPERVISOR_FORBIDDEN_CREDENTIAL_CONFIGURATION')

    def test_d3_target_has_fixed_slow_delay_and_distinguishes_probes_from_check_events(self):
        spec = importlib.util.spec_from_file_location('d3_controlled_target_test', ROOT / 'targets/d3_http/server.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        handler_type = module.handler_type({'instance_id': str(uuid4())})
        handler = handler_type.__new__(handler_type)
        handler.path, handler.headers = '/slow', {'X-QP-Request-Kind': 'check'}
        handler.send_json = Mock()
        with patch.object(module.time, 'sleep') as sleep, patch.object(module, 'event') as event:
            handler.do_GET()
        sleep.assert_called_once_with(4)
        self.assertEqual([item.args[0] for item in event.call_args_list], ['check_received', 'response_sent'])
        handler.path, handler.headers = '/health', {}
        with patch.object(module, 'event') as event:
            handler.do_GET()
        event.assert_not_called()
        handler.path = '/slow?seconds=30'
        with patch.object(module.time, 'sleep') as sleep:
            handler.do_GET()
        sleep.assert_not_called()
        self.assertEqual(handler.send_json.call_args.args[0], 404)


class D3StopResolutionTests(unittest.TestCase):
    """Real local signatures and immutable files; OS/control actions are mocked."""
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='d3-stop-resolution-test-')
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        grant_key, receipt_key = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
        for name, key in (('grant', grant_key), ('receipt', receipt_key)):
            (self.directory / (name + '-private.pem')).write_bytes(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            (self.directory / (name + '-public.pem')).write_bytes(key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        now = datetime.now(timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'D3 component-only identity')])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(grant_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .sign(grant_key, None))
        (self.directory / 'identity.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self.settings = {'profile': provider.PROFILE, 'runtime_root': str(self.directory / 'runtime'),
            'platform_root': str(working_path(ROOT, 'platform')), 'receipt_private_key': str(self.directory / 'receipt-private.pem'),
            'grant_public_key': str(self.directory / 'grant-public.pem'), 'cert': str(self.directory / 'identity.pem'),
            'allowed_control_fingerprints': ['test-control-identity']}
        self.supervisor = provider.Supervisor(self.settings)
        self.manifest = manifest()
        self.manifest['execution_platform_version'] = '0.3.0rc2'
        self.folder = self.supervisor.runtime / self.manifest['operation_id']
        self.folder.mkdir()
        owned = {**self.manifest['recipe'], 'pid': 12345, 'create_time': 1234.5,
                 'instance_id': self.manifest['instance_id']}
        self.proof = {'pid': owned['pid'], 'create_time': owned['create_time'],
            'original_process_absent': True, 'original_listener_absent': True,
            'all_port_listeners_absent': True, 'other_listeners': [], 'prior_process_observation': None}
        original = {key: self.manifest[key] for key in provider.RECEIPT_BINDINGS}
        original.update(manifest_digest=provider.manifest_digest(self.manifest), status='unknown',
            error='SUPERVISOR_CONTROL_MONITOR_UNAVAILABLE',
            started_at=(now - timedelta(seconds=5)).isoformat(),
            ready_at=(now - timedelta(seconds=4.8)).isoformat(),
            check_started_at=(now - timedelta(seconds=4.5)).isoformat(),
            finished_at=(now - timedelta(seconds=4)).isoformat(),
            received_at=(now - timedelta(seconds=4)).isoformat(), check_count=1, probe_count=1,
            process={'ownership': owned, 'exit_code': 15,
                'started_observation': {'pid': owned['pid'], 'create_time': owned['create_time'],
                    'exe': owned['interpreter'], 'cwd': owned['cwd'],
                    'argv': [owned['interpreter'], '-B', owned['script_path']]},
                'listener_observation': [{'pid': owned['pid'], 'host': '127.0.0.1', 'port': 18761}]},
            cleanup={'confirmed': True, 'attempts': [{'resource': 'target', 'action': 'stop_owned_process',
                'at': (now - timedelta(seconds=4.1)).isoformat(), 'source': 'supervisor_os_observation',
                'confirmed': True, 'observation': deepcopy(self.proof)}]},
            actions=[{'kind': 'start', 'ordinal': 1, 'action_id': str(uuid4()), 'allowed': True, 'execute': True}],
            monitor_error_history=[{'code': 'SUPERVISOR_CONTROL_MONITOR_UNAVAILABLE', 'at': now.isoformat()}],
            stop_recheck={'resolved': False}, **provider.empty_capture(self.manifest['check']))
        self.original_body = original
        self.journal = {'operation_id': self.manifest['operation_id'], 'manifest_digest': original['manifest_digest'],
            'phase': 'receipted', 'status': 'unknown', 'started_at': original['started_at'],
            'finished_at': original['finished_at'], 'instance_id': original['instance_id'],
            'process': owned, 'started_observation': original['process']['started_observation'],
            'listener_observation': original['process']['listener_observation'], 'actions': original['actions']}
        self.write_original()
        (self.folder / 'journal.json').write_bytes(provider.canonical(self.journal))
        token_body = {key: self.manifest[key] for key in
            ('workspace_id', 'scope_id', 'run_id', 'attempt_id', 'operation_id', 'generation')}
        token_body.update(manifest_digest=provider.manifest_digest(self.manifest), audience='d2-supervisor',
            holder_fingerprint=certificate_fingerprint(self.settings['cert']),
            expires_at=(now - timedelta(hours=1)).isoformat())
        self.token = provider.sign(token_body, self.directory / 'grant-private.pem')
        self.cancel_id = str(uuid4())
        self.supervisor.poll_control = Mock(return_value={'stop': True, 'cancel_id': self.cancel_id,
            'cancellation_seq': 24, 'reason': 'deadline_exceeded'})
        self.supervisor.control = Mock(return_value={'accepted': True, 'resolved': True})
        self.supervisor.action = Mock(side_effect=AssertionError('No action authorization during reconciliation'))
        self.old_hashes = {name: hashlib.sha256((self.folder / name).read_bytes()).hexdigest()
            for name in ('receipt.json', 'journal.json')}

    def write_original(self):
        envelope = provider.sign(self.original_body, self.directory / 'receipt-private.pem')
        (self.folder / 'receipt.json').write_bytes(provider.canonical(envelope))
        return envelope

    def cleanup_result(self, *, confirmed=True):
        return {'confirmed': confirmed, 'attempts': [{'resource': 'target', 'action': 'stop_owned_process',
            'at': provider.utcnow(), 'source': 'supervisor_os_observation', 'confirmed': confirmed,
            'observation': deepcopy(self.proof)}]}

    def reconcile(self, *, cleanup=None):
        with patch.object(provider, 'reinspect_owned', return_value=cleanup or self.cleanup_result()) as cleanup_mock, \
                patch.object(provider, 'cleanup_owned', side_effect=AssertionError('Reinspection may not stop processes')):
            result = self.supervisor.reconcile(self.manifest, self.token)
        self.supervisor.action.assert_not_called()
        return result, cleanup_mock

    def assert_original_files_unchanged(self):
        self.assertEqual(self.old_hashes, {name: hashlib.sha256((self.folder / name).read_bytes()).hexdigest()
            for name in ('receipt.json', 'journal.json')})

    def test_expired_original_execution_token_authorizes_only_bound_stop_reinspection(self):
        with self.assertRaises(provider.SupervisorError):
            provider.validate_token(self.token, self.manifest, self.settings, active=True)
        result, cleanup = self.reconcile()
        self.assertTrue(result['reconciled'])
        self.assertFalse(result['replayed'])
        cleanup.assert_called_once_with(self.original_body['process']['ownership'])
        self.supervisor.action.assert_not_called()
        self.assertEqual(self.supervisor.control.call_args.args[0], '/supervisor/receipt')

    def test_new_fact_preserves_original_capture_times_error_actions_and_unknown_file(self):
        result, _cleanup = self.reconcile()
        body = result['envelope']['body']
        for key, value in self.original_body.items():
            if key not in {'status', 'cleanup'}:
                self.assertEqual(body[key], value, key)
        self.assertEqual(body['status'], 'failed')
        self.assertEqual(body['kind'], 'stop_resolution')
        resolution = body['resolution']
        original_envelope = json.loads((self.folder / 'receipt.json').read_bytes())
        self.assertEqual(resolution['original_unknown_digest'], provider.manifest_digest(original_envelope))
        self.assertEqual(resolution['original_finished_at'], self.original_body['finished_at'])
        self.assertEqual(resolution['producer_version'], '0.3.0rc3')
        self.assertEqual(body['execution_platform_version'], '0.3.0rc2')
        self.assertEqual(resolution['new_business_actions'], 0)
        self.assertEqual(resolution['cancel_id'], self.cancel_id)
        self.assertEqual(resolution['cancellation_seq'], 24)
        self.assertEqual(body['cleanup']['attempts'][:-1], self.original_body['cleanup']['attempts'])
        attempt = body['cleanup']['attempts'][-1]
        self.assertEqual(attempt['action'], 'reinspect_owned_process')
        self.assertEqual(attempt['at'], resolution['observed_at'])
        self.assert_original_files_unchanged()

    def test_repeated_reconcile_and_inspect_reuse_signed_resolution_without_another_os_action(self):
        first, _cleanup = self.reconcile()
        with patch.object(provider, 'reinspect_owned', side_effect=AssertionError('No second OS action')), \
                patch.object(provider, 'cleanup_owned', side_effect=AssertionError('Reinspection may not stop processes')):
            second = self.supervisor.reconcile(self.manifest, self.token)
            inspected = self.supervisor.inspect(self.manifest['operation_id'])
        self.assertTrue(second['replayed'])
        self.assertEqual(first['envelope'], second['envelope'])
        self.assertEqual(first['envelope'], inspected['envelope'])
        self.assertEqual(self.supervisor.poll_control.call_count, 1)
        self.assert_original_files_unchanged()

    def test_wrong_original_token_or_manifest_is_rejected_before_any_os_action(self):
        changed = {**self.manifest, 'scope_id': str(uuid4())}
        with patch.object(provider, 'reinspect_owned') as cleanup:
            with self.assertRaises(provider.SupervisorError):
                self.supervisor.reconcile(changed, self.token)
        cleanup.assert_not_called()
        self.supervisor.poll_control.assert_not_called()

    def test_corrupted_original_signature_is_rejected_before_poll_or_os_action(self):
        envelope = json.loads((self.folder / 'receipt.json').read_bytes())
        envelope['body']['error'] = 'tampered'
        (self.folder / 'receipt.json').write_bytes(provider.canonical(envelope))
        with patch.object(provider, 'reinspect_owned') as cleanup:
            with self.assertRaises(provider.SupervisorError) as captured:
                self.supervisor.reconcile(self.manifest, self.token)
        self.assertEqual(captured.exception.code, 'SUPERVISOR_HISTORICAL_SIGNATURE_INVALID')
        cleanup.assert_not_called()
        self.supervisor.poll_control.assert_not_called()

    def test_unknown_without_prior_confirmed_owned_stop_or_exit_code_is_not_reconciled(self):
        for mutation in ('cleanup', 'ownership', 'exit_code', 'journal'):
            with self.subTest(mutation=mutation):
                original = deepcopy(self.original_body)
                if mutation == 'cleanup':
                    self.original_body['cleanup']['confirmed'] = False
                elif mutation == 'ownership':
                    self.original_body['process']['ownership'] = None
                elif mutation == 'exit_code':
                    self.original_body['process']['exit_code'] = None
                else:
                    self.journal['manifest_digest'] = '0' * 64
                    (self.folder / 'journal.json').write_bytes(provider.canonical(self.journal))
                self.write_original()
                with patch.object(provider, 'reinspect_owned') as cleanup:
                    with self.assertRaises(provider.SupervisorError):
                        self.supervisor.reconcile(self.manifest, self.token)
                cleanup.assert_not_called()
                self.original_body = original
        self.supervisor.poll_control.assert_not_called()

    def test_no_latched_cancel_or_missing_sequence_cannot_authorize_reinspection(self):
        for decision in ({'stop': False}, {'stop': True, 'cancel_id': self.cancel_id},
                {'stop': True, 'cancel_id': self.cancel_id, 'cancellation_seq': 0},
                {'stop': True, 'cancel_id': self.cancel_id, 'cancellation_seq': True}):
            with self.subTest(decision=decision):
                self.supervisor.poll_control.return_value = decision
                with patch.object(provider, 'reinspect_owned') as cleanup:
                    with self.assertRaises(provider.SupervisorError):
                        self.supervisor.reconcile(self.manifest, self.token)
                cleanup.assert_not_called()
        self.assertFalse((self.folder / 'receipt.stop-resolution.json').exists())

    def test_unconfirmed_or_other_process_reinspection_never_creates_resolution(self):
        for mutation in ('unconfirmed', 'other_pid'):
            with self.subTest(mutation=mutation):
                result = self.cleanup_result(confirmed=mutation != 'unconfirmed')
                if mutation == 'other_pid':
                    result['attempts'][0]['observation']['pid'] += 1
                with self.assertRaises(provider.SupervisorError):
                    self.reconcile(cleanup=result)
                self.assertFalse((self.folder / 'receipt.stop-resolution.json').exists())
        self.assert_original_files_unchanged()

    def test_active_original_operation_is_not_concurrently_reconciled(self):
        self.supervisor.active.add(self.manifest['operation_id'])
        with patch.object(provider, 'reinspect_owned') as cleanup:
            with self.assertRaises(provider.SupervisorError) as captured:
                self.supervisor.reconcile(self.manifest, self.token)
        self.assertEqual(captured.exception.code, 'SUPERVISOR_ACTIVE_OPERATION')
        self.assertIn(self.manifest['operation_id'], self.supervisor.active)
        cleanup.assert_not_called()

    def test_valid_signature_cannot_hide_changed_capture_or_wrong_original_digest(self):
        result, _cleanup = self.reconcile()
        for mutation in ('capture', 'original_digest', 'capture_type', 'prefix_type'):
            with self.subTest(mutation=mutation):
                body = deepcopy(result['envelope']['body'])
                if mutation == 'capture':
                    body['request']['actually_sent'] = True
                elif mutation == 'original_digest':
                    body['resolution']['original_unknown_digest'] = '0' * 64
                elif mutation == 'capture_type':
                    body['request']['actually_sent'] = 0
                else:
                    body['cleanup']['attempts'][0]['confirmed'] = 1
                altered = provider.sign(body, self.directory / 'receipt-private.pem')
                (self.folder / 'receipt.stop-resolution.json').write_bytes(provider.canonical(altered))
                with self.assertRaises(provider.SupervisorError) as captured:
                    self.supervisor.inspect(self.manifest['operation_id'])
                self.assertEqual(captured.exception.code, 'SUPERVISOR_STOP_RESOLUTION_BINDING_INVALID')

    def test_read_only_reinspection_refuses_live_original_without_terminating_it(self):
        process = Mock()
        owned = self.original_body['process']['ownership']
        with patch.object(provider, 'observe_process', return_value=(process, True, {'pid': owned['pid']})), \
                patch.object(provider, 'tcp_listeners', return_value=[]), \
                patch.object(provider, 'cleanup_owned', side_effect=AssertionError('Read only')):
            result = provider.reinspect_owned(owned)
        self.assertFalse(result['confirmed'])
        self.assertFalse(result['attempts'][0]['observation']['original_process_absent'])
        process.terminate.assert_not_called()
        process.kill.assert_not_called()

    def test_read_only_reinspection_retains_pid_reuse_and_never_touches_other_process(self):
        process = Mock()
        owned = self.original_body['process']['ownership']
        reused = {'pid': owned['pid'], 'create_time': owned['create_time'] + 100}
        with patch.object(provider, 'observe_process', return_value=(process, False, reused)), \
                patch.object(provider, 'tcp_listeners', return_value=[]):
            result = provider.reinspect_owned(owned)
        self.assertTrue(result['confirmed'])
        self.assertEqual(result['attempts'][0]['observation']['pid_reused_observation'], reused)
        process.terminate.assert_not_called()
        process.kill.assert_not_called()

    def test_read_only_reinspection_requires_process_and_listener_observations(self):
        owned = self.original_body['process']['ownership']
        with patch.object(provider, 'observe_process', return_value=(None, False, None)), \
                patch.object(provider, 'tcp_listeners', return_value=[{'pid': owned['pid'], 'host': '127.0.0.1', 'port': 18761}]):
            self.assertFalse(provider.reinspect_owned(owned)['confirmed'])
        with patch.object(provider, 'observe_process', side_effect=provider.SupervisorError('QUERY_UNAVAILABLE')):
            result = provider.reinspect_owned(owned)
        self.assertFalse(result['confirmed'])
        self.assertEqual(result['attempts'][0]['observation']['error'], 'QUERY_UNAVAILABLE')

    def test_reconcile_endpoint_requires_control_identity_and_exact_command_shape(self):
        app = provider.create_app(self.settings)
        endpoint = next(route.endpoint for route in app.routes if route.path == '/reconcile')
        for caller, payload, expected in (('operator-or-unknown', {}, 'SUPERVISOR_CALLER_DENIED'),
                ('test-control-identity', {'run_id': self.manifest['run_id']}, 'SUPERVISOR_RECONCILE_INVALID')):
            with self.subTest(caller=caller):
                async def receive():
                    return {'type': 'http.request', 'body': provider.canonical(payload), 'more_body': False}
                request = Request({'type': 'http', 'tls_fingerprint': caller}, receive)
                with self.assertRaises(provider.SupervisorError) as captured:
                    # Every await here consumes an in-memory ASGI message.
                    # Drive it directly without creating a Windows event-loop
                    # self-socket in the filesystem-only component sandbox.
                    endpoint(request).send(None)
                self.assertEqual(captured.exception.code, expected)


if __name__ == '__main__':
    unittest.main()
