# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Verify only the approved original D3 unknown operation's stop resolution.

Default is prepare-only. This external tool starts no service, signs no receipt,
changes no stored fact and runs no target action. The operator asks Control to
reconcile its own original manifest/token through the authenticated Supervisor.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
from uuid import uuid4

import psutil
import psycopg
from psycopg.rows import dict_row

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(working_path(ROOT, 'platform/src')))
from quality_platform.d2_common import D2Error, mtls_post, utcnow, verify
from run_d2_checks import listeners, original_alive, read, sha, write
from run_d3_checks import stable_digest

RUN_ID = '4e3017bd-c03f-4598-8d8d-f03ee085b98d'
OPERATION_ID = 'd4b8fb44-96af-4129-b180-2a317dc99316'
ORIGINAL_RECEIPT_SHA256 = '7dda0a5dc0dc9f463dd014a191e788c3ec9b2b03566debc75af1cf66db6a7669'
ORIGINAL_EXECUTION_VERSION = '0.3.0rc2'
RESOLUTION_PRODUCER_VERSION = '0.3.0rc3'
ORIGINAL_BATCH = ROOT / 'runtime/d3/checks/20261022T130858Z-537b5d8f'


def json_value(value):
    return json.loads(json.dumps(value, ensure_ascii=False, default=str))


class Reconciliation:
    def __init__(self):
        self.runtime = ROOT / 'runtime/d3'
        self.control = read(self.runtime / 'control-secrets/settings.json')
        self.operator = read(self.runtime / 'client-secrets/settings.json')
        self.db = read(self.control['db_file'])['control']
        self.folder = self.runtime / 'supervisor' / OPERATION_ID
        self.audit = self.runtime / 'reconciliations' / (
            datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-') + uuid4().hex[:8])
        self.audit.mkdir(parents=True, exist_ok=False)
        source = Path(__file__).read_bytes()
        with (self.audit / 'reconciler.executed.py').open('xb') as output:
            output.write(source)
            output.flush()
            os.fsync(output.fileno())
        helper_sources = []
        for name in ('run_d2_checks.py', 'run_d3_checks.py'):
            raw = (working_path(ROOT, 'verification') / name).read_bytes()
            snapshot = 'helper.' + name
            with (self.audit / snapshot).open('xb') as output:
                output.write(raw)
                output.flush()
                os.fsync(output.fileno())
            helper_sources.append({'source': 'verification/' + name, 'snapshot': snapshot,
                'sha256': hashlib.sha256(raw).hexdigest()})
        self.result = {'kind': 'approved_original_d3_unknown_stop_reconciliation',
            'run_id': RUN_ID, 'operation_id': OPERATION_ID, 'passed': False,
            'started_at': utcnow(), 'checks': [], 'calls': [],
            'new_run_created': False, 'target_action_requested': False,
            'services_started_by_verifier': False,
            'source_snapshot': {'path': 'reconciler.executed.py',
                'sha256': hashlib.sha256(source).hexdigest(), 'captured_before_requests': True,
                'helpers': helper_sources},
            'original_execution_version': ORIGINAL_EXECUTION_VERSION,
            'expected_resolution_producer_version': RESOLUTION_PRODUCER_VERSION,
            'audit_directory': str(self.audit)}

    def connect(self):
        return psycopg.connect(**self.db, row_factory=dict_row)

    def record(self, name, passed, observation=None):
        self.result['checks'].append({'check': name, 'passed': passed is True,
            'at': utcnow(), 'observation': json_value(observation)})
        write(self.audit / 'progress.json', self.result)
        if not passed:
            raise D2Error('D3_RECONCILIATION_CHECK_FAILED:' + name)

    def call(self, path):
        started = utcnow()
        result = mtls_post(self.operator['control_url'], path, {'run_id': RUN_ID},
            self.operator['cert'], self.operator['key'], self.operator['ca'])
        self.result['calls'].append({'path': path, 'requested_at': started,
            'received_at': utcnow(), 'authenticated_role': 'operator'})
        return result

    def original_files(self):
        paths = [self.folder / name for name in ('receipt.json', 'journal.json', 'stdout.log',
            'stderr.log', 'progress.running.json')]
        paths += [ORIGINAL_BATCH / name for name in ('result.json', 'verifier.executed.py',
            'deadline.before-cleanup.json', 'deadline.after-cleanup.json')]
        return {path.relative_to(ROOT).as_posix(): sha(path) for path in paths if path.exists()}

    def facts(self):
        with self.connect() as c:
            row = c.execute('SELECT manifest FROM d2.runs WHERE run_id=%s', (RUN_ID,)).fetchone()
            if row is None or row['manifest']['operation_id'] != OPERATION_ID:
                raise D2Error('D3_APPROVED_ORIGINAL_OPERATION_NOT_FOUND')
            manifest = row['manifest']
            states = {}
            for kind, key in (('Run', 'run_id'), ('Task', 'task_id'), ('Attempt', 'attempt_id'),
                    ('ExecutionOperation', 'operation_id')):
                stored = c.execute('SELECT body FROM d2.entities WHERE kind=%s AND id=%s AND workspace_id=%s AND scope_id=%s',
                    (kind, manifest[key], manifest['workspace_id'], manifest['scope_id'])).fetchone()
                if stored is None:
                    raise D2Error('D3_APPROVED_ORIGINAL_SCOPE_BINDING_MISSING')
                states[kind] = stored['body']
            events = c.execute('SELECT event_id::text,kind,id::text,version,edge,fact,recorded_at FROM d2.events WHERE id IN (%s,%s,%s,%s) ORDER BY recorded_at,event_id',
                (RUN_ID, manifest['task_id'], manifest['attempt_id'], OPERATION_ID)).fetchall()
            actions = c.execute('SELECT operation_id::text,kind,ordinal,action_id::text,created_at FROM d2.actions WHERE operation_id=%s ORDER BY kind,ordinal', (OPERATION_ID,)).fetchall()
            cancellation = c.execute('SELECT * FROM d2.d3_cancellations WHERE operation_id=%s', (OPERATION_ID,)).fetchone()
            progress = c.execute('SELECT * FROM d2.d3_progress WHERE operation_id=%s ORDER BY seq', (OPERATION_ID,)).fetchall()
            receipt = c.execute('SELECT * FROM d2.receipts WHERE operation_id=%s', (OPERATION_ID,)).fetchone()
            lock = c.execute('SELECT resource_key,run_id::text,quarantined FROM d2.target_locks WHERE run_id=%s', (RUN_ID,)).fetchone()
            reservations = c.execute('SELECT level,account_id::text,unit,amount,used,settled FROM d2.reservations WHERE run_id=%s ORDER BY level,unit', (RUN_ID,)).fetchall()
            accounts = c.execute('SELECT level,account_id::text,unit,reserved,consumed FROM d2.accounts WHERE scope_id=%s ORDER BY level,account_id,unit', (manifest['scope_id'],)).fetchall()
            counts = c.execute('SELECT (SELECT count(*) FROM d2.runs) AS runs,(SELECT count(*) FROM d2.actions) AS actions,(SELECT count(*) FROM d2.operations) AS operations').fetchone()
        return {'manifest': manifest, 'states': states, 'events': events, 'actions': actions,
            'cancellation': cancellation, 'progress': progress, 'receipt': receipt,
            'lock': lock, 'reservations': reservations, 'accounts': accounts, 'counts': counts}

    def save_facts(self, name):
        facts = self.facts()
        write(self.audit / (name + '.json'), json_value(facts))
        return facts

    def event_index(self, facts):
        return {row['event_id']: stable_digest(row) for row in facts['events']}

    def action_and_usage(self, facts):
        return {'counts': facts['counts'], 'actions': facts['actions'],
            'used': [{k: row[k] for k in ('level', 'account_id', 'unit', 'amount', 'used')}
                for row in facts['reservations']],
            'consumed': [{k: row[k] for k in ('level', 'account_id', 'unit', 'consumed')}
                for row in facts['accounts']]}

    def validate_resolution(self, original, resolution, facts):
        """Validate immutable capture separately from newly observed management facts."""
        body = verify(resolution, self.control['receipt_public_key'])
        changed = {'status', 'kind', 'cleanup', 'resolution'}
        unchanged = all(body.get(key) == value for key, value in original.items() if key not in changed)
        self.record('resolution_preserves_original_capture_binding_and_execution_span', unchanged
            and set(body) == set(original) | {'kind', 'resolution'}
            and body.get('execution_platform_version') == ORIGINAL_EXECUTION_VERSION
            and body.get('operation_id') == OPERATION_ID and body.get('run_id') == RUN_ID,
            {'original_execution_version': body.get('execution_platform_version'),
                'started_at': body.get('started_at'), 'finished_at': body.get('finished_at'),
                'received_at': body.get('received_at')})
        metadata = body.get('resolution', {})
        observed = datetime.fromisoformat(metadata.get('observed_at', ''))
        cancelled_at = facts['cancellation']['recorded_at']
        if isinstance(cancelled_at, str):
            cancelled_at = datetime.fromisoformat(cancelled_at)
        self.record('fresh_resolution_metadata_binds_unknown_cancel_source_and_actual_utc_observation',
            metadata.get('schema') == 'd3-stop-resolution/v1'
            and metadata.get('producer_version') == RESOLUTION_PRODUCER_VERSION
            and metadata.get('source') == 'supervisor_original_operation_reinspection'
            and metadata.get('original_unknown_digest') == stable_digest(read(self.folder / 'receipt.json'))
            and metadata.get('original_finished_at') == original['finished_at']
            and metadata.get('original_status') == 'unknown'
            and metadata.get('new_business_actions') == 0
            and metadata.get('cancel_id') == str(facts['cancellation']['cancel_id'])
            and metadata.get('cancellation_seq') == facts['cancellation']['seq']
            and observed.utcoffset() is not None
            and observed >= datetime.fromisoformat(original['finished_at'])
            and observed >= cancelled_at and observed <= datetime.now(timezone.utc), metadata)
        self.record('resolution_is_new_signed_failed_stop_fact_for_same_operation',
            body.get('kind') == 'stop_resolution' and body.get('status') == 'failed'
            and stable_digest(resolution) != stable_digest({'body': original,
                'signature': read(self.folder / 'receipt.json')['signature']}),
            {'kind': body.get('kind'), 'status': body.get('status'), 'error': body.get('error'),
                'resolution': body.get('resolution')})
        cleanup = body.get('cleanup', {})
        old_attempts = original['cleanup']['attempts']
        new_attempts = cleanup.get('attempts', [])
        last = new_attempts[-1] if new_attempts else {}
        proof = last.get('observation', {})
        owned = original['process']['ownership']
        self.record('resolution_appends_one_real_reinspection_without_rewriting_old_cleanup',
            cleanup.get('confirmed') is True and len(new_attempts) == len(old_attempts) + 1
            and new_attempts[:-1] == old_attempts and last.get('action') == 'reinspect_owned_process'
            and last.get('confirmed') is True and proof.get('pid') == owned['pid']
            and proof.get('create_time') == owned['create_time']
            and proof.get('original_process_absent') is True and proof.get('original_listener_absent') is True,
            last)
        self.record('new_resolution_is_persisted_as_verified_resolved_receipt', facts['receipt'] is not None
            and facts['receipt']['digest'] == stable_digest(resolution)
            and facts['receipt']['envelope'] == resolution,
            {'resolved_receipt_digest': facts['receipt']['digest'] if facts['receipt'] else None})
        return body

    def execute(self):
        before = None
        try:
            original_files = self.original_files()
            write(self.audit / 'original-files.before.json', original_files)
            original_envelope = read(self.folder / 'receipt.json')
            original = verify(original_envelope, self.control['receipt_public_key'])
            self.record('original_unknown_receipt_bytes_and_signature_match_preserved_failure',
                sha(self.folder / 'receipt.json') == ORIGINAL_RECEIPT_SHA256
                and original.get('status') == 'unknown' and original.get('operation_id') == OPERATION_ID
                and original.get('run_id') == RUN_ID,
                {'original_sha256': ORIGINAL_RECEIPT_SHA256, 'original_error': original.get('error'),
                    'execution_version': original.get('execution_platform_version')})
            before = self.save_facts('before')
            self.record('original_scope_unknown_and_quarantined_liability_are_retained_before_reconciliation',
                all(before['states'][kind]['execution_state'] == 'execution_unknown' for kind in ('Run', 'Task', 'Attempt'))
                and before['receipt'] is None and before['lock'] is not None
                and before['lock']['quarantined'] is True and len(before['reservations']) == 10
                and not any(row['settled'] for row in before['reservations']),
                {'workspace_id': before['manifest']['workspace_id'], 'scope_id': before['manifest']['scope_id'],
                    'lock': before['lock'], 'reservations': before['reservations']})
            prior_unknown = (before['states']['ExecutionOperation'].get('provider_state_raw') or {})
            self.record('operation_unknown_digest_is_bound_to_original_signed_receipt',
                prior_unknown.get('status') == 'unknown'
                and prior_unknown.get('receipt_digest') == stable_digest(original_envelope)
                and prior_unknown.get('envelope') == original_envelope)
            owned = original['process']['ownership']
            self.record('original_owned_process_and_listener_are_actually_absent_before_management_request',
                not original_alive(owned['pid'], owned['create_time'])
                and not any(port['pid'] == owned['pid'] for port in listeners(owned['port'])),
                {'pid': owned['pid'], 'create_time': owned['create_time'], 'listeners': listeners(owned['port'])})
            response = self.call('/reconcile')
            write(self.audit / 'reconcile-response.json', response)
            resolved = self.save_facts('resolved-before-commit')
            resolution_path = self.folder / 'receipt.stop-resolution.json'
            resolution = read(resolution_path)
            body = self.validate_resolution(original, resolution, resolved)
            self.record('management_reconciliation_does_not_start_or_send_business_actions',
                self.action_and_usage(before) == self.action_and_usage(resolved),
                {'counts_before': before['counts'], 'counts_after': resolved['counts'],
                    'action_count': len(resolved['actions'])})
            self.record('resolved_receipt_still_requires_commit_before_terminal_release',
                resolved['states']['Run']['execution_state'] not in {'completed', 'error', 'cancelled'}
                and resolved['lock'] is not None and not any(row['settled'] for row in resolved['reservations']))
            replay_response = self.call('/reconcile')
            replayed = self.save_facts('replayed-before-commit')
            self.record('same_resolution_replay_does_not_repeat_os_reinspection_or_database_events',
                replay_response.get('replayed') is True and replay_response.get('resolved') is True
                and read(resolution_path) == resolution and self.event_index(replayed) == self.event_index(resolved)
                and self.action_and_usage(replayed) == self.action_and_usage(resolved)
                and replayed['receipt'] == resolved['receipt'],
                {'response_replayed': replay_response.get('replayed'),
                    'resolution_sha256': sha(resolution_path)})
            committed = self.call('/commit')
            report = self.call('/report')
            write(self.audit / 'committed-reference.json', committed)
            write(self.audit / 'report.json', report)
            report_folder = self.audit / 'report'
            report_evidence = report_folder / 'evidence' / RUN_ID
            report_evidence.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(Path(self.control['evidence_root']) / committed['reference']['final_relative_path'],
                report_evidence)
            (report_folder / 'report.md').write_text(report['markdown'], encoding='utf-8')
            after = self.save_facts('after-commit')
            self.record('original_run_and_children_commit_cancelled_cleaned_with_ended_proof',
                all(after['states'][kind]['execution_state'] == 'cancelled'
                    and after['states'][kind]['cleanup_state'] == 'cleaned' for kind in ('Run', 'Task', 'Attempt'))
                and any(row['kind'] == 'ended' and row['digest'] == stable_digest(resolution) for row in after['progress']),
                {'observation_id': committed.get('observation_id'),
                    'resolution_producer_version': body.get('resolution', {}).get('producer_version')})
            self.record('only_original_unused_reservations_settle_and_target_lock_releases_after_commit',
                after['lock'] is None and len(after['reservations']) == 10
                and all(row['settled'] for row in after['reservations'])
                and self.action_and_usage(before) == self.action_and_usage(after),
                {'lock': after['lock'], 'reservations': after['reservations']})
            old_events = self.event_index(before)
            new_events = self.event_index(after)
            self.record('all_prior_unknown_events_and_original_files_remain_unchanged',
                all(new_events.get(key) == value for key, value in old_events.items())
                and self.original_files() == original_files,
                {'preserved_events': len(old_events), 'preserved_files': len(original_files),
                    'new_events': len(new_events) - len(old_events)})
            self.result.update(observation_id=committed.get('observation_id'),
                resolution_receipt_sha256=sha(resolution_path), resolved_receipt_digest=stable_digest(resolution),
                finished_original_execution_state='cancelled', finished_original_cleanup_state='cleaned')
            self.result['passed'] = True
        except Exception as exc:
            self.result['failure'] = {'type': type(exc).__name__, 'code': getattr(exc, 'code', 'D3_RECONCILIATION_FAILED'),
                'detail': str(exc)}
        finally:
            try:
                self.save_facts('final')
                write(self.audit / 'original-files.final.json', self.original_files())
            except Exception as exc:
                self.result['final_fact_capture_error'] = getattr(exc, 'code', type(exc).__name__)
            self.result['finished_at'] = utcnow()
            write(self.audit / 'result.json', self.result)
        return self.result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--execute', action='store_true', help='Requires the separately prepared approved RC3 services')
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({'prepared_only': True, 'services_started': False, 'new_run_created': False,
            'run_id': RUN_ID, 'operation_id': OPERATION_ID,
            'entry': 'operator -> Control /reconcile {run_id}; Control owns manifest/token transport',
            'requires': 'approved RC3 services already running; existing unknown and preserved original receipt'}))
        return 0
    result = Reconciliation().execute()
    print(json.dumps({'passed': result['passed'], 'checks': len(result['checks']),
        'checks_passed': sum(check['passed'] for check in result['checks']),
        'failure': result.get('failure'), 'audit_directory': result['audit_directory']}, ensure_ascii=True))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
