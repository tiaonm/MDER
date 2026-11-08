# D3监督端只观察固定目标并管理自己启动的原PID世代；取消先后及正式终态由Control决定。
"""Independent D3 provider for the approved fixed deadline/cancellation slice.

Control owns cancellation order and final states. This provider records actual
HTTP/process facts and stops only the original PID/create_time it started.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import socket
import ssl
import subprocess
import threading
import time
from urllib.parse import urlsplit

import psutil
from cryptography.hazmat.primitives import serialization
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from . import __version__
from .d2_common import canonical, serve_mtls, sha, sign, utcnow, write_json
from .d2_supervisor import (Supervisor as BaseSupervisor, SupervisorError,
    cleanup_owned, observe_process, read_health, require_health, tcp_listeners,
    uuid_text, validate_manifest as validate_base_manifest, validate_token)
from .release import regular_path, verify_release


PROFILE = 'd3-local-windows-v1'
POLL_INTERVAL_SECONDS = .05
SCENARIOS = {
    'normal': {'method': 'GET', 'path': '/health', 'port': 18761, 'request_timeout_seconds': 6},
    'deadline': {'method': 'GET', 'path': '/slow', 'port': 18761, 'request_timeout_seconds': 6},
    'manual_cancel': {'method': 'GET', 'path': '/slow', 'port': 18761, 'request_timeout_seconds': 6},
    'connection_failure': {'method': 'GET', 'path': '/health', 'port': 18762, 'request_timeout_seconds': 1},
    'http_timeout': {'method': 'GET', 'path': '/slow', 'port': 18761, 'request_timeout_seconds': 1},
}
RECEIPT_BINDINGS = ('workspace_id', 'scope_id', 'run_id', 'task_id', 'attempt_id', 'operation_id',
    'target_snapshot_id', 'instance_id', 'target_ref', 'driver_revision', 'provenance_ref',
    'source_assurance_ref', 'identity_ref', 'generation', 'profile', 'scenario', 'deadline_at',
    'check', 'execution_platform_version', 'execution_baseline_sha256')
RECIPE_FIELDS = ('interpreter', 'script_path', 'script_sha256', 'cwd', 'host', 'port', 'target_ref')


def aware_time(value):
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is None:
            raise ValueError
        return parsed
    except (ValueError, TypeError):
        raise SupervisorError('SUPERVISOR_RESOLUTION_TIME_INVALID') from None


def manifest_digest(manifest):
    return hashlib.sha256(canonical(manifest)).hexdigest()


# 只读复核原PID／创建时间和监听缺席，不发停止信号，不把PID复用当原进程仍活。
def reinspect_owned(expected):
    """Read-only OS proof; this resolver never terminates any process."""
    attempt = {'resource': 'target', 'action': 'reinspect_owned_process',
        'source': 'supervisor_os_observation', 'confirmed': False, 'observation': {}}
    try:
        process, matches, observed = observe_process(expected['pid'], expected)
        ports = tcp_listeners(expected['port'])
        pid_ports = [item for item in ports if item['pid'] == expected['pid']]
        original_absent = process is None or not matches
        attempt['confirmed'] = original_absent and not pid_ports
        attempt['observation'] = {'pid': expected['pid'], 'create_time': expected['create_time'],
            'prior_process_observation': observed, 'original_process_absent': original_absent,
            'original_listener_absent': not pid_ports, 'all_port_listeners_absent': not ports,
            'other_listeners': [item for item in ports if item['pid'] != expected['pid']],
            'pid_reused_observation': observed if process is not None and not matches else None}
    except Exception as exc:
        attempt['observation'] = {'pid': expected.get('pid'), 'create_time': expected.get('create_time'),
            'error': getattr(exc, 'code', 'SUPERVISOR_REINSPECTION_UNKNOWN')}
    attempt['at'] = utcnow()
    return {'confirmed': attempt['confirmed'], 'attempts': [attempt]}


def validate_manifest(manifest):
    if not isinstance(manifest, dict) or manifest.get('profile') != PROFILE:
        raise SupervisorError('SUPERVISOR_PROFILE_DENIED')
    recipe = validate_base_manifest({**manifest, 'profile': 'd2-local-windows-v1'})
    if manifest.get('target_ref') != recipe['target_ref']:
        raise SupervisorError('SUPERVISOR_TARGET_BINDING_INVALID')
    scenario = manifest.get('scenario')
    if scenario not in SCENARIOS or manifest.get('check') != SCENARIOS[scenario]:
        raise SupervisorError('SUPERVISOR_CHECK_PROFILE_DENIED')
    try:
        deadline = datetime.fromisoformat(manifest['deadline_at'])
        if deadline.utcoffset() is None:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise SupervisorError('SUPERVISOR_DEADLINE_INVALID') from None
    if manifest.get('execution_platform_version') != __version__:
        raise SupervisorError('SUPERVISOR_EXECUTION_VERSION_MISMATCH')
    return recipe


def empty_capture(check):
    return {'request': {'method': 'GET',
            'url': 'http://127.0.0.1:' + str(check['port']) + check['path'],
            'headers': {'Connection': 'close', 'X-QP-Request-Kind': 'check'},
            'body': None, 'actually_sent': False},
        'response': {'received': False, 'status': None, 'headers': {}, 'body_sha256': None,
            'captured_bytes': 0, 'body_complete': False, 'body_available': False,
            'missing_reason': 'CHECK_NOT_EXECUTED'}, 'response_body_b64': None}


# 连接、HTTP发送、响应捕获及超时各保留事实；写阶段不确定时actually_sent=None而非False。
def read_check(check):
    """One declared request, with connection and HTTP timeout facts kept apart."""
    result = empty_capture(check)
    request, response = result['request'], result['response']
    connection = http.client.HTTPConnection('127.0.0.1', check['port'],
        timeout=check['request_timeout_seconds'])
    connected = False
    error = None
    try:
        connection.connect()
        connected = True
        # A failed write cannot be represented as proof of no external action.
        request['actually_sent'] = None
        connection.request('GET', check['path'], headers=request['headers'])
        request['actually_sent'] = True
        wire_response = connection.getresponse()
        response.update(received=True, status=wire_response.status,
            headers={key.lower(): value for key, value in wire_response.getheaders()
                if key.lower() in {'content-type', 'content-length'}})
        raw = wire_response.read(4097)
        captured = raw[:4096]
        length = response['headers'].get('content-length')
        complete = (len(raw) <= 4096 and isinstance(length, str) and length.isascii()
            and length.isdigit() and int(length) == len(raw))
        response.update(body_sha256=hashlib.sha256(captured).hexdigest(),
            captured_bytes=len(captured), body_complete=complete, body_available=True,
            capture_state='complete' if complete else 'truncated', missing_reason=None)
        result['response_body_b64'] = base64.b64encode(captured).decode('ascii')
        if not complete:
            error = 'SUPERVISOR_HTTP_CAPTURE_INCOMPLETE'
            response['missing_reason'] = error
    except http.client.IncompleteRead as exc:
        captured = exc.partial[:4096]
        response.update(body_sha256=hashlib.sha256(captured).hexdigest(),
            captured_bytes=len(captured), body_complete=False, body_available=True,
            capture_state='incomplete', missing_reason='SUPERVISOR_HTTP_INTERRUPTED')
        result['response_body_b64'] = base64.b64encode(captured).decode('ascii')
        error = 'SUPERVISOR_HTTP_INTERRUPTED'
    except (TimeoutError, socket.timeout):
        error = 'SUPERVISOR_HTTP_TIMEOUT' if connected else 'SUPERVISOR_CONNECTION_TIMEOUT'
        response['missing_reason'] = error
    except (OSError, http.client.HTTPException):
        error = 'SUPERVISOR_HTTP_INTERRUPTED' if connected else 'SUPERVISOR_CONNECTION_FAILED'
        response['missing_reason'] = error
    finally:
        # The monitor stops the owned SUT first. This worker closes its own
        # connection after extracting any response already delivered to it.
        connection.close()
    result['received_at'] = utcnow()
    return result, error


class OwnedResources:
    """One real process cleanup, shared by monitor and request worker."""
    def __init__(self):
        self.expected = None
        self.lock = threading.Lock()
        self.cleanup = None
        self.stop = None
        self.monitor_error = None
        self.monitor_error_history = []
        self.stop_recheck = None

    # 监控线程和工作线程共享一次受锁保护的真实清理，避免重复停止同一资源。
    def stop_owned(self):
        with self.lock:
            if self.cleanup is None:
                if self.expected is None:
                    raise SupervisorError('SUPERVISOR_STOP_OWNERSHIP_UNAVAILABLE')
                self.cleanup = cleanup_owned(self.expected)
            return self.cleanup


class Supervisor(BaseSupervisor):
    def __init__(self, settings):
        if settings.get('profile') != PROFILE:
            raise SupervisorError('SUPERVISOR_PROFILE_DENIED')
        super().__init__(settings)
        self.active = set()

    def signed_file(self, path):
        """Verify historical provider facts with this service's existing key."""
        try:
            path = regular_path(path)
            if path.stat().st_size > 256 * 1024:
                raise ValueError
            envelope = json.loads(path.read_text(encoding='utf-8'))
            if set(envelope) != {'body', 'signature'} or not isinstance(envelope['body'], dict):
                raise ValueError
            key = serialization.load_pem_private_key(
                regular_path(Path(self.settings['receipt_private_key'])).read_bytes(), password=None)
            key.public_key().verify(base64.b64decode(envelope['signature'], validate=True), canonical(envelope['body']))
            return envelope
        except Exception:
            raise SupervisorError('SUPERVISOR_HISTORICAL_SIGNATURE_INVALID') from None

    # 完整重核旧unknown签名、journal及原停止事实；当前代码版本不能替旧事实背书。
    def original_stop_candidate(self, folder, *, manifest=None):
        """Resolve one immutable unknown; current execution version is irrelevant."""
        original = self.signed_file(folder / 'receipt.json')
        body = original['body']
        journal = json.loads(regular_path(folder / 'journal.json').read_text(encoding='utf-8'))
        try:
            if (body.get('status') != 'unknown' or 'resolution' in body or 'kind' in body
                    or body.get('profile') != PROFILE or body.get('scenario') not in SCENARIOS
                    or body.get('check') != SCENARIOS[body['scenario']]
                    or body['operation_id'] != folder.name or journal.get('operation_id') != body['operation_id']
                    or journal.get('manifest_digest') != body.get('manifest_digest')
                    or journal.get('phase') != 'receipted' or journal.get('status') != 'unknown'
                    or journal.get('finished_at') != body.get('finished_at')
                    or journal.get('started_at') != body.get('started_at')
                    or journal.get('instance_id') != body.get('instance_id')
                    or journal.get('actions') != body.get('actions')):
                raise ValueError
            for key in ('workspace_id', 'scope_id', 'run_id', 'task_id', 'attempt_id', 'operation_id',
                    'target_snapshot_id', 'instance_id', 'target_ref', 'identity_ref'):
                uuid_text(body.get(key))
            aware_time(body['finished_at'])
            if aware_time(body['received_at']) != aware_time(body['finished_at']):
                raise ValueError
            if manifest is not None:
                if (any(canonical(body.get(key)) != canonical(manifest[key]) for key in RECEIPT_BINDINGS)
                        or body.get('manifest_digest') != manifest_digest(manifest)):
                    raise ValueError
            process = body['process']
            owned = process['ownership']
            if (not isinstance(owned, dict) or type(owned.get('pid')) is not int or owned['pid'] <= 0
                    or type(owned.get('create_time')) not in (int, float)
                    or not math.isfinite(owned['create_time']) or owned['create_time'] <= 0
                    or type(process.get('exit_code')) is not int or journal.get('process') != owned
                    or journal.get('started_observation') != process.get('started_observation')
                    or journal.get('listener_observation') != process.get('listener_observation')):
                raise ValueError
            recipe = manifest['recipe'] if manifest is not None else {key: owned[key] for key in RECIPE_FIELDS}
            if (set(recipe) != set(RECIPE_FIELDS) or any(owned.get(key) != recipe[key] for key in RECIPE_FIELDS)
                    or recipe['host'] != '127.0.0.1' or type(recipe['port']) is not int or recipe['port'] != 18761
                    or recipe['target_ref'] != body['target_ref'] or owned.get('instance_id') != body['instance_id']):
                raise ValueError
            actual = process.get('started_observation')
            if (not isinstance(actual, dict) or actual.get('pid') != owned['pid']
                    or actual.get('create_time') != owned['create_time']
                    or actual.get('argv') != [recipe['interpreter'], '-B', recipe['script_path']]
                    or not isinstance(process.get('listener_observation'), list)
                    or not process['listener_observation']
                    or any(item.get('pid') != owned['pid'] or item.get('host') != '127.0.0.1'
                        or item.get('port') != 18761 for item in process['listener_observation'])):
                raise ValueError
            cleanup = body['cleanup']
            attempts = cleanup['attempts']
            if cleanup.get('confirmed') is not True or not isinstance(attempts, list) or not attempts:
                raise ValueError
            proof = attempts[-1].get('observation', {})
            if (attempts[-1].get('confirmed') is not True or proof.get('pid') != owned['pid']
                    or proof.get('create_time') != owned['create_time']
                    or proof.get('original_process_absent') is not True
                    or proof.get('original_listener_absent') is not True):
                raise ValueError
        except (KeyError, TypeError, ValueError, AttributeError, SupervisorError):
            raise SupervisorError('SUPERVISOR_UNKNOWN_STOP_PROOF_REQUIRED') from None
        return original, journal

    # 核清封套只能在原事实基础上追加resolution与一条复核尝试，禁止重写旧捕获或业务动作。
    def resolution_file(self, folder, original, *, envelope=None):
        envelope = self.signed_file(folder / 'receipt.stop-resolution.json') if envelope is None else envelope
        body, old = envelope['body'], original['body']
        try:
            if (set(body) != set(old) | {'kind', 'resolution'} or body.get('status') != 'failed'
                    or body.get('kind') != 'stop_resolution'
                    or any(canonical(body[key]) != canonical(value)
                        for key, value in old.items() if key not in {'status', 'cleanup'})):
                raise ValueError
            resolution = body['resolution']
            required = {'schema', 'original_unknown_digest', 'original_finished_at', 'observed_at', 'cancel_id',
                'cancellation_seq', 'original_status', 'source', 'producer_version', 'new_business_actions'}
            if (not isinstance(resolution, dict) or set(resolution) != required
                    or resolution['schema'] != 'd3-stop-resolution/v1'
                    or resolution['original_unknown_digest'] != manifest_digest(original)
                    or resolution['original_finished_at'] != old['finished_at']
                    or resolution['original_status'] != 'unknown'
                    or resolution['source'] != 'supervisor_original_operation_reinspection'
                    or resolution['producer_version'] != '0.3.0rc3'
                    or type(resolution['new_business_actions']) is not int or resolution['new_business_actions'] != 0
                    or type(resolution['cancellation_seq']) is not int or resolution['cancellation_seq'] < 1
                    or aware_time(resolution['observed_at']) < aware_time(old['finished_at'])
                    or aware_time(resolution['observed_at']) > datetime.now(timezone.utc) + timedelta(seconds=2)):
                raise ValueError
            uuid_text(resolution['cancel_id'])
            cleanup, old_cleanup = body['cleanup'], old['cleanup']
            if (set(cleanup) != set(old_cleanup) or cleanup.get('confirmed') is not True
                    or any(canonical(cleanup[key]) != canonical(value)
                        for key, value in old_cleanup.items() if key != 'attempts')
                    or len(cleanup['attempts']) != len(old_cleanup['attempts']) + 1
                    or canonical(cleanup['attempts'][:-1]) != canonical(old_cleanup['attempts'])):
                raise ValueError
            attempt = cleanup['attempts'][-1]
            proof, owned = attempt.get('observation', {}), old['process']['ownership']
            if (attempt.get('action') != 'reinspect_owned_process' or attempt.get('source') != 'supervisor_os_observation'
                    or attempt.get('confirmed') is not True or attempt.get('at') != resolution['observed_at']
                    or proof.get('pid') != owned['pid'] or proof.get('create_time') != owned['create_time']
                    or proof.get('original_process_absent') is not True or proof.get('original_listener_absent') is not True):
                raise ValueError
            expected = deepcopy(old)
            expected.update(status='failed', kind='stop_resolution', resolution=resolution, cleanup=cleanup)
            if canonical(expected) != canonical(body):
                raise ValueError
        except (KeyError, TypeError, ValueError, AttributeError, SupervisorError):
            raise SupervisorError('SUPERVISOR_STOP_RESOLUTION_BINDING_INVALID') from None
        return envelope

    def inspect(self, operation_id):
        operation_id = uuid_text(operation_id)
        folder = self.runtime / operation_id
        if folder.exists() and (folder / 'receipt.stop-resolution.json').exists():
            regular_path(folder, directory=True)
            original, _journal = self.original_stop_candidate(folder)
            envelope = self.resolution_file(folder, original)
            return {'ok': True, 'operation_id': operation_id, 'status': 'failed',
                    'reconciled': True, 'envelope': envelope}
        return super().inspect(operation_id)

    # 原操作不在active才可只读复核，再排他写新停止证明；旧receipt／journal均保留。
    def reconcile(self, manifest, token):
        """Append a current stopped proof for an original unknown operation."""
        validate_token(token, manifest, self.settings, active=False)
        operation = uuid_text(manifest.get('operation_id'))
        with self.lock:
            if operation in self.active:
                raise SupervisorError('SUPERVISOR_ACTIVE_OPERATION')
            self.active.add(operation)
        try:
            folder = regular_path(self.runtime / operation, directory=True)
            original, _journal = self.original_stop_candidate(folder, manifest=manifest)
            path = folder / 'receipt.stop-resolution.json'
            replayed = path.exists()
            if replayed:
                envelope = self.resolution_file(folder, original)
            else:
                decision = self.poll_control(manifest, token)
                if (decision.get('stop') is not True or type(decision.get('cancellation_seq')) is not int
                        or decision['cancellation_seq'] < 1):
                    raise SupervisorError('SUPERVISOR_LATCHED_STOP_REQUIRED')
                cancel_id = uuid_text(decision.get('cancel_id'))
                cleanup = reinspect_owned(original['body']['process']['ownership'])
                if (cleanup.get('confirmed') is not True or not isinstance(cleanup.get('attempts'), list)
                        or len(cleanup['attempts']) != 1 or cleanup['attempts'][0].get('confirmed') is not True):
                    raise SupervisorError('SUPERVISOR_REINSPECTION_UNCONFIRMED')
                observed_at = utcnow()
                body = deepcopy(original['body'])
                attempt = deepcopy(cleanup['attempts'][0])
                attempt.update(action='reinspect_owned_process', source='supervisor_os_observation', at=observed_at)
                body['cleanup']['attempts'].append(attempt)
                body.update(status='failed', kind='stop_resolution', resolution={
                    'schema': 'd3-stop-resolution/v1', 'original_unknown_digest': manifest_digest(original),
                    'original_finished_at': original['body']['finished_at'], 'observed_at': observed_at,
                    'cancel_id': cancel_id, 'cancellation_seq': decision['cancellation_seq'],
                    'original_status': 'unknown', 'source': 'supervisor_original_operation_reinspection',
                    'producer_version': __version__, 'new_business_actions': 0})
                envelope = sign(body, Path(self.settings['receipt_private_key']))
                self.resolution_file(folder, original, envelope=envelope)
                # Exclusive append: neither old receipt nor journal is rewritten.
                with path.open('xb') as stream:
                    stream.write(canonical(envelope) + b'\n')
                    stream.flush()
                    os.fsync(stream.fileno())
                self.resolution_file(folder, original)
            self.control('/supervisor/receipt', {'envelope': envelope})
            return {'ok': True, 'operation_id': operation, 'status': 'failed', 'reconciled': True,
                    'replayed': replayed, 'envelope': envelope}
        finally:
            with self.lock:
                self.active.discard(operation)

    # 独立有界mTLS连接不依赖慢请求线程；当前控制不可达不是继续执行的许可。
    def poll_control(self, manifest, token):
        # A separate bounded connection keeps inspection/polling independent of
        # the synchronous dispatch worker and the target's slow HTTP response.
        parsed = urlsplit(self.settings['control_url'])
        if parsed.scheme != 'https' or parsed.hostname != '127.0.0.1':
            raise SupervisorError('SUPERVISOR_CONTROL_ADDRESS_DENIED')
        context = ssl.create_default_context(cafile=self.settings['ca'])
        context.load_cert_chain(self.settings['cert'], self.settings['key'])
        connection = http.client.HTTPSConnection('127.0.0.1', parsed.port,
            context=context, timeout=1)
        try:
            payload = {'operation_id': manifest['operation_id'], 'token': token}
            connection.request('POST', '/supervisor/poll', body=canonical(payload),
                headers={'Content-Type': 'application/json'})
            response = connection.getresponse()
            raw = response.read(131073)
            if len(raw) > 131072:
                raise ValueError
            body = json.loads(raw)
            if response.status != 200 or not isinstance(body, dict) or type(body.get('stop')) is not bool:
                raise ValueError
            return body
        except Exception:
            raise SupervisorError('SUPERVISOR_CONTROL_MONITOR_UNAVAILABLE') from None
        finally:
            connection.close()

    def progress(self, manifest, journal, folder, kind, *, cancel_id=None):
        path = folder / ('progress.' + kind + '.json')
        if path.exists():
            envelope = json.loads(regular_path(path).read_text(encoding='utf-8'))
            old = envelope.get('body', {})
            if (old.get('manifest_digest') != journal['manifest_digest']
                    or old.get('kind') != kind or old.get('operation_id') != manifest['operation_id']
                    or old.get('cancel_id') != cancel_id):
                raise SupervisorError('SUPERVISOR_PROGRESS_REPLAY_CONFLICT')
            return self.control('/supervisor/progress', {'envelope': envelope})
        body = {**manifest, 'kind': kind, 'manifest_digest': journal['manifest_digest'],
            'started_at': journal['started_at'], 'recorded_at': utcnow(),
            'process': {'ownership': journal['process'],
                'started_observation': journal['started_observation'],
                'listener_observation': journal['listener_observation']}}
        if cancel_id is not None:
            body['cancel_id'] = cancel_id
        envelope = sign(body, Path(self.settings['receipt_private_key']))
        write_json(path, envelope)
        return self.control('/supervisor/progress', {'envelope': envelope})

    # 先尝试提交停止接收进度，但无论进度回报是否成功都停止原自有目标。
    def accept_stop(self, decision, manifest, journal, folder, resources):
        cancel_id = uuid_text(decision.get('cancel_id'))
        resources.stop = {'cancel_id': cancel_id, 'reason': decision.get('reason'),
            'deadline_exceeded_at': decision.get('deadline_exceeded_at'), 'accepted_at': utcnow()}
        try:
            self.progress(manifest, journal, folder, 'stop_accepted', cancel_id=cancel_id)
        finally:
            resources.stop_owned()

    # 停止决策或控制失联均触发原资源清理；随后仅一次状态复核，不重发启动／检查请求。
    def monitor(self, manifest, token, journal, folder, resources, done):
        while not done.is_set():
            try:
                decision = self.poll_control(manifest, token)
                if decision['stop']:
                    self.accept_stop(decision, manifest, journal, folder, resources)
                    return
            except Exception as exc:
                resources.monitor_error = getattr(exc, 'code', 'SUPERVISOR_CONTROL_MONITOR_UNAVAILABLE')
                resources.monitor_error_history.append({'at': utcnow(), 'code': resources.monitor_error})
                # Unavailable current control is never permission to continue.
                cleanup = resources.stop_owned()
                # A single read-only status reconciliation follows stopping.
                # No start/check action or external request is retried.
                resources.stop_recheck = {'attempted_at': utcnow(), 'operation_id': manifest['operation_id'],
                    'read_only': True, 'cleanup_confirmed': cleanup['confirmed'], 'resolved': False}
                try:
                    decision = self.poll_control(manifest, token)
                    resources.stop_recheck['decision'] = decision
                    if decision['stop'] and cleanup['confirmed'] is True:
                        self.accept_stop(decision, manifest, journal, folder, resources)
                        resources.monitor_error = None
                        resources.stop_recheck['resolved'] = True
                except Exception as recheck_error:
                    resources.stop_recheck['error'] = getattr(recheck_error, 'code',
                        'SUPERVISOR_CONTROL_MONITOR_UNAVAILABLE')
                return
            done.wait(POLL_INTERVAL_SECONDS)

    # 旧操作仅重贴既有事实；新操作核manifest及冻结基线后领取一次权，执行期间不占全局锁。
    def dispatch(self, manifest, token):
        operation = None
        with self.lock:
            validate_token(token, manifest, self.settings, active=False)
            digest = hashlib.sha256(canonical(manifest)).hexdigest()
            operation = uuid_text(manifest['operation_id'])
            folder = self.runtime / operation
            if folder.exists():
                regular_path(folder, directory=True)
                old = json.loads(regular_path(folder / 'journal.json').read_text(encoding='utf-8'))
                if old.get('manifest_digest') != digest:
                    raise SupervisorError('SUPERVISOR_OPERATION_PAYLOAD_CONFLICT')
                result = self.inspect(operation)
                if 'envelope' in result:
                    self.control('/supervisor/receipt', {'envelope': result['envelope']})
                return result
            recipe = validate_manifest(manifest)
            validate_token(token, manifest, self.settings, active=True)
            if regular_path(Path(recipe['script_path'])).is_relative_to(self.platform_root):
                raise SupervisorError('SUPERVISOR_TARGET_INSIDE_RELEASE')
            verified = verify_release(self.platform_root, Path(self.settings['baseline_path']))
            if manifest.get('execution_baseline_sha256') != verified['baseline_sha256']:
                raise SupervisorError('SUPERVISOR_EXECUTION_BASELINE_MISMATCH')
            registration = self.control('/supervisor/register', {'token': token, 'manifest': manifest})
            if registration.get('operation_id') != operation:
                raise SupervisorError('SUPERVISOR_REGISTRATION_MISMATCH')
            if registration.get('claim') is not True:
                return {'ok': True, 'operation_id': operation, 'status': 'unknown',
                    'reason': 'STABLE_OPERATION_ALREADY_CLAIMED'}
            folder.mkdir(exist_ok=False)
            journal = {'operation_id': operation, 'manifest_digest': digest, 'phase': 'claimed',
                'claimed_at': utcnow(), 'actions': []}
            write_json(folder / 'journal.json', journal)
            self.active.add(operation)
        # No global execution lock is held while HTTP or stop polling blocks.
        try:
            return self.execute(manifest, token, recipe, journal, folder)
        finally:
            with self.lock:
                self.active.discard(operation)

    # 真实身份核验后启动独立监控；finally核原目标停止与监控线程，任一未闭合都保留unknown。
    def execute(self, manifest, token, recipe, journal, folder):
        process, started_at, ready_at = None, None, None
        capture = empty_capture(manifest['check'])
        cleanup = {'attempts': [], 'confirmed': False}
        probe_count = check_count = 0
        status, error = 'failed', None
        resources = OwnedResources()
        done, monitor = threading.Event(), None
        try:
            if tcp_listeners(recipe['port']):
                raise SupervisorError('SUPERVISOR_PORT_OCCUPIED')
            if manifest['check']['port'] != recipe['port'] and tcp_listeners(manifest['check']['port']):
                raise SupervisorError('SUPERVISOR_UNREACHABLE_PORT_OCCUPIED')
            self.action(manifest, token, journal, folder, 'start', 1)
            if sha(Path(recipe['script_path'])) != recipe['script_sha256']:
                raise SupervisorError('SUPERVISOR_TARGET_CHANGED')
            env = {key: value for key, value in os.environ.items()
                if key.upper() in {'SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP'}}
            env.update(PYTHONIOENCODING='utf-8', PYTHONDONTWRITEBYTECODE='1',
                QP_INSTANCE_ID=manifest['instance_id'], QP_TARGET_REF=recipe['target_ref'],
                QP_HOST='127.0.0.1', QP_PORT='18761', QP_PARENT_PID=str(os.getpid()),
                QP_INITIALIZE='in_process')
            journal.update(phase='start_claimed', instance_id=manifest['instance_id'])
            write_json(folder / 'journal.json', journal)
            with (folder / 'stdout.log').open('xb') as output, (folder / 'stderr.log').open('xb') as stderr:
                process = subprocess.Popen([recipe['interpreter'], '-B', recipe['script_path']],
                    cwd=recipe['cwd'], env=env, stdin=subprocess.DEVNULL, stdout=output,
                    stderr=stderr, shell=False, close_fds=True,
                    **({'creationflags': subprocess.CREATE_NO_WINDOW} if os.name == 'nt' else {}))
            resources.expected = {**recipe, 'pid': process.pid,
                'create_time': psutil.Process(process.pid).create_time(), 'instance_id': manifest['instance_id']}
            started_at = utcnow()
            journal.update(phase='started', process=resources.expected, started_at=started_at)
            write_json(folder / 'journal.json', journal)
            startup_deadline = time.monotonic() + 4
            while time.monotonic() < startup_deadline:
                if process.poll() is not None:
                    raise SupervisorError('SUPERVISOR_TARGET_EXITED')
                ports = tcp_listeners(recipe['port'])
                if ports:
                    if any(item['pid'] != process.pid or item['host'] != '127.0.0.1' for item in ports):
                        raise SupervisorError('SUPERVISOR_LISTENER_OWNERSHIP_MISMATCH')
                    break
                time.sleep(.05)
            else:
                raise SupervisorError('SUPERVISOR_TARGET_NOT_LISTENING')
            proc, matches, observed = observe_process(process.pid, resources.expected)
            if proc is None or not matches or observed['parent_pid'] != os.getpid():
                raise SupervisorError('SUPERVISOR_STARTED_IDENTITY_MISMATCH')
            journal.update(started_observation=observed, listener_observation=ports)
            write_json(folder / 'journal.json', journal)
            self.progress(manifest, journal, folder, 'running')
            monitor = threading.Thread(target=self.monitor,
                args=(manifest, token, journal, folder, resources, done), daemon=True)
            monitor.start()
            for ordinal in range(1, 6):
                action = self.action(manifest, token, journal, folder, 'probe', ordinal)
                probe_count += 1
                probe = read_health(recipe)
                action.update(observed_at=probe['received_at'], received=probe['response']['received'],
                    response_body_sha256=probe['response']['body_sha256'])
                write_json(folder / 'journal.json', journal)
                try:
                    require_health(probe, resources.expected)
                    ready_at = utcnow()
                    break
                except SupervisorError as exc:
                    if exc.code == 'SUPERVISOR_HEALTH_BINDING_MISMATCH' or ordinal == 5:
                        raise
                    time.sleep(.05)
            self.action(manifest, token, journal, folder, 'check', 1)
            check_count = 1
            journal.update(phase='checking', check_count=check_count, ready_at=ready_at,
                check_started_at=utcnow())
            write_json(folder / 'journal.json', journal)
            capture, error = read_check(manifest['check'])
            journal.update(phase='captured', capture=capture, check_finished_at=utcnow())
            write_json(folder / 'journal.json', journal)
            if error is None:
                require_health(capture, resources.expected)
                status = 'finished'
            elif capture['request']['actually_sent'] is None:
                status = 'unknown'
        except Exception as exc:
            error = getattr(exc, 'code', 'SUPERVISOR_EXECUTION_FAILED')
            status = 'unknown' if process is not None and resources.expected is None else 'failed'
        finally:
            done.set()
            if resources.expected is not None:
                cleanup = resources.stop_owned()
            elif process is None:
                cleanup = {'attempts': [{'resource': 'target', 'action': 'not_started', 'at': utcnow(),
                    'source': 'supervisor_journal', 'confirmed': True,
                    'observation': {'process_created': False}}], 'confirmed': True}
            else:
                cleanup = {'attempts': [{'resource': 'target', 'action': 'identity_unavailable', 'at': utcnow(),
                    'source': 'supervisor_journal', 'confirmed': False,
                    'observation': {'pid': process.pid}}], 'confirmed': False}
            if monitor is not None:
                monitor.join(timeout=3)
                if monitor.is_alive():
                    resources.monitor_error = 'SUPERVISOR_MONITOR_END_UNCONFIRMED'
            if cleanup['confirmed'] is not True or resources.monitor_error is not None:
                status = 'unknown'
                error = resources.monitor_error or error
        finished_at = utcnow()
        names = ('workspace_id', 'scope_id', 'run_id', 'task_id', 'attempt_id', 'operation_id',
            'target_snapshot_id', 'driver_revision', 'provenance_ref', 'source_assurance_ref',
            'identity_ref', 'generation', 'profile', 'scenario', 'deadline_at', 'check',
            'execution_platform_version', 'execution_baseline_sha256')
        bundle = {name: manifest[name] for name in names}
        bundle.update(manifest_digest=journal['manifest_digest'], instance_id=manifest['instance_id'],
            target_ref=recipe['target_ref'], started_at=started_at, ready_at=ready_at,
            finished_at=finished_at, status=status, error=error,
            process={'ownership': resources.expected,
                'started_observation': journal.get('started_observation'),
                'listener_observation': journal.get('listener_observation'),
                'exit_code': process.poll() if process is not None else None},
            cleanup=cleanup, probe_count=probe_count, check_count=check_count,
            actions=journal['actions'], stop_observation=deepcopy(resources.stop),
            monitor_error_history=deepcopy(resources.monitor_error_history),
            stop_recheck=deepcopy(resources.stop_recheck),
            check_started_at=journal.get('check_started_at'), **capture)
        bundle['received_at'] = finished_at
        envelope = sign(bundle, Path(self.settings['receipt_private_key']))
        write_json(folder / 'receipt.json', envelope)
        journal.update(phase='receipted', status=status, finished_at=finished_at)
        write_json(folder / 'journal.json', journal)
        self.control('/supervisor/receipt', {'envelope': envelope})
        return {'ok': True, 'operation_id': manifest['operation_id'], 'status': status, 'envelope': envelope}


def create_app(settings):
    supervisor = Supervisor(settings)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.supervisor = supervisor

    def authenticated(request):
        if request.scope.get('tls_fingerprint') not in settings['allowed_control_fingerprints']:
            raise SupervisorError('SUPERVISOR_CALLER_DENIED')

    @app.exception_handler(SupervisorError)
    async def error_response(_request, exc):
        return JSONResponse(status_code=409, content={'ok': False, 'error': exc.code})

    @app.post('/dispatch')
    async def dispatch(request: Request):
        authenticated(request)
        body = await request.json()
        if not isinstance(body, dict) or set(body) != {'manifest', 'token'}:
            raise SupervisorError('SUPERVISOR_DISPATCH_INVALID')
        return await asyncio.to_thread(supervisor.dispatch, body['manifest'], body['token'])

    @app.post('/inspect')
    async def inspect(request: Request):
        authenticated(request)
        body = await request.json()
        if not isinstance(body, dict) or set(body) != {'operation_id'}:
            raise SupervisorError('SUPERVISOR_INSPECT_INVALID')
        return supervisor.inspect(body['operation_id'])

    @app.post('/reconcile')
    async def reconcile(request: Request):
        authenticated(request)
        body = await request.json()
        if not isinstance(body, dict) or set(body) != {'manifest', 'token'}:
            raise SupervisorError('SUPERVISOR_RECONCILE_INVALID')
        return await asyncio.to_thread(supervisor.reconcile, body['manifest'], body['token'])

    @app.post('/shutdown')
    async def shutdown(request: Request):
        authenticated(request)
        with supervisor.lock:
            if supervisor.active:
                raise SupervisorError('SUPERVISOR_ACTIVE_OPERATION')
            for folder in supervisor.runtime.iterdir():
                if folder.is_dir():
                    uuid_text(folder.name)
                    record = supervisor.inspect(folder.name)
                    if 'envelope' not in record or record['envelope']['body'].get('cleanup', {}).get('confirmed') is not True:
                        raise SupervisorError('SUPERVISOR_UNRESOLVED_RESOURCE')
            callback = getattr(app.state, 'shutdown_callback', None)
            if callback is None:
                raise SupervisorError('SUPERVISOR_SHUTDOWN_UNAVAILABLE')
            threading.Timer(.1, callback).start()
        return {'ok': True}

    return app


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--settings', type=Path, required=True)
    args = parser.parse_args(argv)
    settings = json.loads(regular_path(args.settings).read_text(encoding='utf-8'))
    if settings.get('host') != '127.0.0.1':
        raise SupervisorError('SUPERVISOR_LOOPBACK_ONLY')
    app = create_app(settings)
    serve_mtls(app, settings['host'], settings['port'], settings['cert'], settings['key'],
        settings['ca'], settings['allowed_control_fingerprints'])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
