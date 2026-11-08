"""Frozen one-target B-017 Desktop runner; no retry, public target or forced stop."""
import argparse
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import time
import uuid
from common import *
import windows_facts as win

RPC_DEADLINE = None

def docker(args, timeout=10, check=True):
    if RPC_DEADLINE is not None:
        remaining = RPC_DEADLINE - time.monotonic()
        need(remaining > 0, 'management_total_deadline')
        timeout = min(timeout, remaining)
    result = subprocess.run([DOCKER, *args], capture_output=True, timeout=timeout)
    if check:
        need(result.returncode == 0, 'docker_' + args[0].replace('-', '_') + '_failed')
    return result

def inspect_container(cid):
    return read_json(docker(['container', 'inspect', cid]).stdout)[0]

def read_json(raw):
    from evaluate import strict_json
    return strict_json(raw)

def state(obj):
    s = obj['State']
    return {'id': obj['Id'], 'created': obj['Created'], 'image_id': obj['Image'],
            'status': s['Status'], 'running': s['Running'], 'pid': s['Pid'], 'exit_code': s['ExitCode'],
            'started_at': s['StartedAt'], 'finished_at': s['FinishedAt']}

def ports(obj):
    result = []
    for key, items in (obj['HostConfig'].get('PortBindings') or {}).items():
        for p in items or []:
            result.append({'container_port': int(key.split('/')[0]), 'host_ip': p['HostIp'], 'host_port': int(p['HostPort'])})
    return result

def network_facts(n):
    return {'id': n['Id'], 'name': n['Name'], 'driver': n['Driver'], 'internal': n['Internal'],
            'labels': {'b017_run': n.get('Labels', {}).get('b017_run')},
            'endpoints': sorted(x['EndpointID'] for x in (n.get('Containers') or {}).values())}

def created_facts(obj, net):
    h = obj['HostConfig']
    return {'id': obj['Id'], 'created': obj['Created'], 'image_id': obj['Image'], 'image_ref': obj['Config']['Image'],
            'user': obj['Config']['User'], 'labels': {'b017_run': obj['Config']['Labels'].get('b017_run')},
            'network_mode': h['NetworkMode'], 'internal_network_id': net['Id'], 'cap_drop': h.get('CapDrop') or [],
            'security_opt': h.get('SecurityOpt') or [], 'init': h.get('Init'), 'memory_bytes': h['Memory'],
            'nano_cpus': h['NanoCpus'], 'pids_limit': h['PidsLimit'], 'privileged': h['Privileged'],
            'pid_mode': h['PidMode'], 'binds': h.get('Binds') or [], 'mounts': [x['Destination'] for x in obj['Mounts']],
            'ports': ports(obj), 'read_only_root': h['ReadonlyRootfs']}

def identity(obj, cid, aid, source):
    need(obj['Id'] == cid and obj['Image'] == source['local_image_id'] and obj['Config']['Labels'].get('b017_run') == aid, 'resource_identity_conflict')

def preparation(workspace, baseline):
    need(os.name == 'nt', 'windows_profile_required')
    verify(baseline)
    need(HERE.is_relative_to(workspace/'releases') and Path(baseline).resolve().is_relative_to(workspace/'runtime/b017/baselines'), 'frozen_entry_required')
    source = read(HERE/'source-binding.json')
    need(source['revision_resolved'] == 'f189f521266f42c6bd05884468292000cee852ed', 'source_revision_unresolved')
    image = read_json(docker(['image', 'inspect', source['image_ref']]).stdout)[0]
    labels = image['Config'].get('Labels') or {}
    need(image['Id'] == source['local_image_id'] and image['Architecture'] == 'amd64' and image['Os'] == 'linux', 'image_identity_changed')
    need(labels.get('org.opencontainers.image.version') == '20.3.0' and labels.get('org.opencontainers.image.revision') == source['oci_revision'] and labels.get('org.opencontainers.image.source') == 'https://github.com/juice-shop/juice-shop', 'image_source_label_changed')
    need(image['Config'].get('User') == '65532' and not image['Config'].get('Volumes'), 'image_user_or_volume_changed')
    need(not win.listeners(), 'fixed_port_occupied')
    need(not (workspace/'runtime/b017/active.lock').exists(), 'existing_ownership_lock')
    server = docker(['version', '--format', '{{json .Server}}'])
    need(read_json(server.stdout)['Os'] == 'linux', 'linux_engine_required')
    return source

def main():
    global RPC_DEADLINE
    parser = argparse.ArgumentParser()
    parser.add_argument('--workspace', required=True)
    parser.add_argument('--baseline', required=True)
    parser.add_argument('--execute', action='store_true')
    args = parser.parse_args()
    workspace = Path(args.workspace).resolve()
    baseline = Path(args.baseline).resolve()
    source = preparation(workspace, baseline)
    if not args.execute:
        print(json.dumps({'status': 'prepared_only', 'profile_id': PROFILE, 'formal_requests': 0}))
        return 0
    install_stop()
    aid = 'b017-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-') + uuid.uuid4().hex[:12]
    root = workspace/'runtime/b017/runs'/aid
    root.mkdir(parents=True, exist_ok=False)
    lock = workspace/'runtime/b017/active.lock'
    write(lock, {'schema': 'b017-ownership/v1', 'analysis_id': aid, 'root': str(root), 'controller': win.process_identity(os.getpid()), 'at': now()})
    case = root/'case'
    original = case/'original'
    original.mkdir(parents=True)
    for name in ('startup.yaml', 'business_rules.yaml', 'identity_data.yaml', 'source-binding.json', 'oracle.json'):
        write(original/'inputs'/name, (HERE/name).read_bytes())
    write(original/'inputs/tool-baseline.json', baseline.read_bytes())
    write(original/'scope.json', {'schema': 'b017-scope/v1', 'analysis_id': aid, 'profile_id': PROFILE,
          'target_ref': 'owasp-juice-shop', 'version': '20.3.0', 'formal_expected': 15, 'trace_delivery': 'absent',
          'source_binding_sha256': sha((HERE/'source-binding.json').read_bytes()), 'tool_baseline_sha256': sha(baseline.read_bytes()),
          'created_at': now(), 'authority_ref': 'approved:B-017-20261026', 'evidence_origin': 'controlled_run'})
    journal = Journal(root/'controller-journal.jsonl', aid)
    journal.add('controller_started')
    started = time.monotonic()
    deadline = started + 300
    RPC_DEADLINE = deadline
    cid, nid, created_at = None, None, None
    network_create_dispatched = False
    container_create_dispatched = False
    cleanup_deadline = None
    worker = None
    worker_identity = None
    stdout_rows, stderr_parts = [], []
    events = queue.Queue()
    name = 'b017-' + uuid.uuid4().hex[:16]
    error = None
    closure = None

    def receiver():
        for line in worker.stdout:
            try:
                data = read_json(line)
                need(set(data) <= {'event', 'formal_started', 'formal_completed', 'aborted_reason', 'observed_secret_values', 'sealed_members', 'secret_references_released', 'reason'}, 'unknown_worker_event')
                stdout_rows.append(data)
                events.put(data)
            except Exception:
                events.put({'event': 'blocked', 'reason': 'invalid_worker_protocol'})

    def wait_event(expected, seconds):
        end = min(cleanup_deadline if cleanup_deadline is not None else deadline, time.monotonic() + seconds)
        while time.monotonic() < end:
            try:
                data = events.get(timeout=min(1, max(.01, end-time.monotonic())))
            except queue.Empty:
                need(worker.poll() is None, 'collector_exited_before_event')
                continue
            need(data['event'] != 'blocked', data.get('reason', 'collector_blocked'))
            need(data['event'] == expected, 'collector_event_order_invalid')
            return data
        raise RuntimeError('collector_event_timeout')

    try:
        network_create_dispatched = True
        journal.add('network_create_dispatched', detail=name)
        nid = docker(['network', 'create', '--driver', 'bridge', '--internal', '--label', 'b017_run='+aid, name]).stdout.decode().strip()
        need(re.fullmatch('[0-9a-f]{64}', nid), 'network_id_not_confirmed')
        journal.add('network_created', network_id=nid)
        container_create_dispatched = True
        journal.add('container_create_dispatched', detail=name, network_id=nid)
        cid = docker(['create', '--pull', 'never', '--name', name, '--network', nid, '--label', 'b017_run='+aid,
                      '--user', '65532', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--init',
                      '--cpus', '1', '--memory', '1073741824', '--pids-limit', '128',
                      '--publish', '127.0.0.1:18779:3000', source['image_ref']]).stdout.decode().strip()
        need(re.fullmatch('[0-9a-f]{64}', cid), 'container_id_not_confirmed')
        obj = inspect_container(cid)
        identity(obj, cid, aid, source)
        net = read_json(docker(['network', 'inspect', nid]).stdout)[0]
        facts = created_facts(obj, net)
        need(facts['user'] == '65532' and facts['cap_drop'] == ['ALL'] and facts['security_opt'] == ['no-new-privileges'] and facts['init'] is True and facts['memory_bytes'] == 1073741824 and facts['nano_cpus'] == 1000000000 and facts['pids_limit'] == 128 and not facts['privileged'] and not facts['pid_mode'] and not facts['binds'] and not facts['mounts'] and not facts['read_only_root'], 'container_profile_conflict')
        need(facts['ports'] == [{'container_port': 3000, 'host_ip': '127.0.0.1', 'host_port': 18779}] and net['Internal'] is True and net['Driver'] == 'bridge' and net['Labels']['b017_run'] == aid, 'network_profile_conflict')
        created_at = obj['Created']
        write(original/'management/created.json', {'schema': 'b017-created/v1', 'analysis_id': aid, 'observed_at': now(), 'container': facts, 'network': network_facts(net)})
        journal.add('container_created', container_id=cid, network_id=nid)
        need(time.monotonic() < deadline and not STOP.is_set(), 'execution_deadline_or_stop')
        docker(['start', cid])
        obj = inspect_container(cid)
        identity(obj, cid, aid, source)
        net = read_json(docker(['network', 'inspect', nid]).stdout)[0]
        need(obj['State']['Running'] and set(obj['NetworkSettings']['Networks']) == {name}, 'started_network_or_state_conflict')
        top_result = docker(['top', cid])
        top_text = top_result.stdout.decode('utf-8').splitlines()
        need(len(top_text) >= 2, 'container_process_table_missing')
        write(original/'management/started.json', {'schema': 'b017-started/v1', 'analysis_id': aid, 'observed_at': now(),
              'container': state(obj), 'network_id': nid, 'endpoint_ids': network_facts(net)['endpoints'],
              'top_lines': top_text, 'published_ports': ports(obj)})
        journal.add('container_started', container_id=cid, network_id=nid)
        worker = subprocess.Popen([sys.executable, '-X', 'utf8', '-B', str(HERE/'collector.py'), '--case', str(case), '--deadline-seconds', str(min(290, max(1, deadline-time.monotonic())))], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        worker_identity = win.process_identity(worker.pid)
        write(original/'management/collector-identity.json', {'schema': 'b017-collector-identity/v1',
              'analysis_id': aid, 'pid': worker_identity['pid'], 'start_token': worker_identity['start_token'],
              'executable_sha256': worker_identity['executable_sha256']})
        reader = threading.Thread(target=receiver, daemon=True)
        reader.start()
        err_reader = threading.Thread(target=lambda: stderr_parts.append(worker.stderr.read(65536)), daemon=True)
        err_reader.start()
        journal.add('collector_started', detail=str(worker.pid), container_id=cid, network_id=nid)
        collected = wait_event('collected', max(1, deadline-time.monotonic()))
        error = collected['aborted_reason']
        journal.add('collection_completed', detail='completed' if error is None else 'incomplete', container_id=cid, network_id=nid)
    except Exception as exc:
        error = str(exc) if isinstance(exc, RuntimeError) else 'execution_precondition_or_api_failure'
    finally:
        cleanup_start = time.monotonic()
        cleanup_deadline = cleanup_start + 180
        RPC_DEADLINE = cleanup_deadline
        attempts = []
        verified = False
        signal_sent = False
        signal_at = None
        exit_state = None
        removed = False
        net_removed = False
        endpoint_confirmed = False
        try:
            if cid:
                obj = inspect_container(cid)
                identity(obj, cid, aid, source)
                need(created_at is None or obj['Created'] == created_at, 'cleanup_creation_time_conflict')
                verified = True
                if obj['State']['Running']:
                    signal_at = now()
                    signal_sent = True
                    docker(['kill', '--signal', 'SIGTERM', cid], timeout=25)
                    journal.add('stop_dispatched', container_id=cid, network_id=nid)
                    end = time.monotonic() + 15
                    while True:
                        obj = inspect_container(cid)
                        identity(obj, cid, aid, source)
                        if not obj['State']['Running']:
                            break
                        need(time.monotonic() < end, 'termination_not_confirmed')
                        time.sleep(.25)
                exit_state = state(obj)
                need(exit_state['pid'] == 0 and not exit_state['running'] and exit_state['status'] in {'exited', 'created'}, 'container_exit_unknown')
                journal.add('container_exited', container_id=cid, network_id=nid)
                docker(['rm', cid])
                missing = docker(['container', 'inspect', cid], check=False)
                need(missing.returncode != 0 and b'no such' in missing.stderr.lower() and cid.encode() in missing.stderr, 'container_absence_unconfirmed')
                removed = True
                attempts.append({'action': 'nonforce_container_remove', 'at': now(), 'outcome': 'confirmed'})
            if nid:
                net = read_json(docker(['network', 'inspect', nid]).stdout)[0]
                need(net['Id'] == nid and net['Labels'].get('b017_run') == aid and not net.get('Containers'), 'network_cleanup_identity_or_endpoint_conflict')
                docker(['network', 'rm', nid])
                missing = docker(['network', 'inspect', nid], check=False)
                need(missing.returncode != 0 and b'not found' in missing.stderr.lower() and nid.encode() in missing.stderr, 'network_absence_unconfirmed')
                net_removed = True
                attempts.append({'action': 'empty_network_remove', 'at': now(), 'outcome': 'confirmed'})
            need(not win.listeners(), 'published_endpoint_remains')
            endpoint_confirmed = True
        except Exception as exc:
            error = error or (str(exc) if isinstance(exc, RuntimeError) else 'cleanup_api_unknown')
        closed = (not container_create_dispatched or bool(cid) and removed) and (not network_create_dispatched or bool(nid) and net_removed) and endpoint_confirmed
        closure = {'schema': 'b017-closure/v1', 'analysis_id': aid, 'observed_at': now(),
                   'status': 'confirmed' if closed else 'execution_unknown', 'container_id': cid, 'network_id': nid,
                   'identity_checked_before_signal': verified, 'signal_dispatched': signal_sent, 'signal_at': signal_at,
                   'exit_state': exit_state, 'container_removed': removed, 'network_removed': net_removed,
                   'container_inspect_not_found': removed, 'network_inspect_not_found': net_removed,
                   'network_create_dispatched': network_create_dispatched, 'container_create_dispatched': container_create_dispatched,
                   'published_endpoint_absent': endpoint_confirmed,
                   'os_independent_verified': False, 'application_database_closed': None, 'application_pending_transaction': None,
                   'attempts': attempts, 'cleanup_elapsed_seconds': time.monotonic()-cleanup_start}
        write(original/'management/closure.json', closure)
        journal.add('resource_cleanup_finished', detail=closure['status'], container_id=cid, network_id=nid)
        journal.close()
        write(original/'management/events.jsonl', (root/'controller-journal.jsonl').read_bytes())
    try:
        need(closure['status'] == 'confirmed', 'resource_cleanup_unknown')
        need(worker is not None and worker.poll() is None, 'collector_not_available_for_seal')
        need(error not in {'unexpected_secret_shape', 'literal_secret_in_body', 'private_header_value'}, 'private_value_or_shape_refused')
        worker.stdin.write(b'{"operation":"seal"}\n')
        worker.stdin.flush()
        wait_event('sealed', 60)
        worker.stdin.write(b'{"operation":"finish"}\n')
        worker.stdin.flush()
        wait_event('exiting', 15)
        worker.stdin.close()
        worker.wait(timeout=min(15, max(.01, cleanup_deadline-time.monotonic())))
        reader.join(timeout=min(2, max(0, cleanup_deadline-time.monotonic())))
        err_reader.join(timeout=min(2, max(0, cleanup_deadline-time.monotonic())))
        need(worker.returncode == 0 and win.original_gone(worker_identity), 'collector_exit_unknown')
        worker.stdout.close()
        worker.stderr.close()
        write(original/'management/collector-exit.json', {'schema': 'b017-collector-exit/v1', 'analysis_id': aid,
              'pid': worker_identity['pid'], 'start_token': worker_identity['start_token'],
              'executable_sha256': worker_identity['executable_sha256'], 'exit_code': worker.returncode,
              'original_gone': True, 'streams_closed': True, 'observed_at': now()})
        verify(baseline)
        need(time.monotonic() <= cleanup_deadline, 'cleanup_total_deadline')
        from delivery import deliver
        receipt = deliver(case, root/'delivery', HERE, baseline)
        need(time.monotonic() <= cleanup_deadline, 'cleanup_total_deadline')
        write(root/'outcome.json', {'schema': 'b017-run-outcome/v1', 'status': 'delivered', 'analysis_id': aid,
              'error': error, 'elapsed_seconds': time.monotonic()-started, 'closure_status': closure['status'], 'delivery': receipt})
        need(read(lock)['analysis_id'] == aid, 'ownership_lock_conflict')
        lock.unlink()
        print(json.dumps({'status': 'delivered', 'analysis_id': aid, 'root': str(root), 'formal_started': read(original/'collection.json')['formal_requests_started'], 'delivery': receipt}, ensure_ascii=False))
        return 0
    except Exception as exc:
        # Close the controller pipe; the holder observes EOF and releases its own references.
        if worker and worker.stdin and not worker.stdin.closed:
            worker.stdin.close()
        from delivery import ExportRefused
        write(root/'failure.json', {'schema': 'b017-failure/v1', 'analysis_id': aid, 'at': now(), 'error_type': type(exc).__name__,
              'reason': str(exc) if isinstance(exc, (RuntimeError, ExportRefused)) else 'delivery_or_worker_failure',
              'closure_status': closure['status'], 'ownership_retained': True})
        print(json.dumps({'status': 'blocked', 'root': str(root), 'closure_status': closure['status'], 'ownership_retained': True}))
        return 2

if __name__ == '__main__':
    raise SystemExit(main())
