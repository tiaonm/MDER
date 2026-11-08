"""Own fixed-loopback collector. Sensitive header values stay in this process."""
import argparse
import http.client
import hashlib
import json
from pathlib import Path
import socket
import sys
import time
import queue
import threading
from urllib.parse import urlencode
from http.cookies import SimpleCookie
from common import *
import evaluate

def event(name, **fields):
    print(json.dumps({'event': name, **fields}, ensure_ascii=False, allow_nan=False), flush=True)

def scan_value(raw):
    # Unknown credential-shaped values are never admitted as public product data.
    import re
    patterns = [rb'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY',
                rb'(?i)(?:authorization\s*:\s*(?:bearer|basic)|set-cookie\s*:)',
                rb'(?i)\b(?:password|passwd|secret|access_token|refresh_token)\s*[=:]\s*["\x27]?[A-Za-z0-9+/_.-]{8,}',
                rb'\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}']
    return any(re.search(pattern, raw) for pattern in patterns)

def collect(case, deadline):
    scope = read(case/'original/scope.json')
    secrets = []
    ids, ready_ids = [], []
    started = now()
    completed = 0
    ready_completed = 0
    aborted = None
    header_counts = {'set_cookie_count': 0, 'authorization_count': 0, 'proxy_authorization_count': 0}

    def request(request_id, phase, number, role, query, phase_deadline):
        nonlocal completed, ready_completed
        need(not STOP.is_set() and time.monotonic() < deadline, 'collection_deadline_or_stop')
        folder = case/'original/http'/request_id
        stamp = now()
        request_record = {'schema': 'b017-http-request/v1', 'request_id': request_id, 'phase': phase,
                          'round': number, 'role': role, 'method': 'GET', 'url': evaluate.URL,
                          'q': query, 'started_at': stamp}
        write(folder/'request.json', request_record)
        start = time.monotonic()
        raw = b''
        stored = b'{}'
        status, content_type, error = None, '', None
        connection = http.client.HTTPConnection('127.0.0.1', 18779, timeout=min(5, max(.001, phase_deadline-time.monotonic())))
        owned_socket = None
        timer = None
        try:
            connection.connect()
            owned_socket = connection.sock
            remaining = min(5 - (time.monotonic()-start), phase_deadline-time.monotonic())
            need(remaining > 0, 'request_timeout')
            def expire():
                try:
                    owned_socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            timer = threading.Timer(remaining, expire)
            timer.daemon = True
            timer.start()
            connection.request('GET', '/rest/products/search?' + urlencode({'q': query}), headers={'Accept': 'application/json', 'Connection': 'close'})
            response = connection.getresponse()
            status = response.status
            content_type = response.getheader('Content-Type', '')
            for name, value in response.getheaders():
                if name.lower() in {'set-cookie', 'authorization', 'proxy-authorization'}:
                    header_counts[{'set-cookie': 'set_cookie_count', 'authorization': 'authorization_count', 'proxy-authorization': 'proxy_authorization_count'}[name.lower()]] += 1
                    secrets.append(value.encode('utf-8'))
                    if name.lower() == 'set-cookie':
                        jar = SimpleCookie()
                        try:
                            jar.load(value)
                            secrets.extend(m.value.encode('utf-8') for m in jar.values() if m.value)
                        except Exception:
                            pass
            need(not any(value in content_type.encode('utf-8') for value in secrets if value)
                 and not scan_value(content_type.encode('utf-8')), 'private_header_value')
            raw = response.read(65537)
            need(len(raw) <= 65536, 'response_byte_limit')
            need(not any(value in raw for value in secrets if value), 'literal_secret_in_body')
            need(not scan_value(raw), 'unexpected_secret_shape')
            model = {'status': status, 'error': None, 'content_type': content_type}
            evaluate._product_ids(model, raw)
            stored = raw
        except (socket.timeout, TimeoutError):
            error = 'request_timeout'
        except (RuntimeError, evaluate.InvalidObservation) as exc:
            error = str(exc) if str(exc).replace('_', '').isalnum() else 'invalid_observation'
            if error in {'unexpected_secret_shape', 'literal_secret_in_body', 'private_header_value'}:
                raise RuntimeError(error) from None
        except (OSError, http.client.HTTPException):
            error = 'connection_or_protocol_error'
        finally:
            if timer:
                timer.cancel()
            connection.close()
            if owned_socket:
                owned_socket.close()
        elapsed = time.monotonic() - start
        write(folder/'body.json', stored)
        observation = {'schema': 'b017-http-response/v1', 'request_id': request_id, 'status': status,
                       'error': error, 'content_type': content_type, 'body_sha256': sha(raw),
                       'stored_body_sha256': sha(stored), 'bytes_received': len(raw),
                       'finished_at': now(), 'elapsed_seconds': elapsed}
        write(folder/'response.json', observation)
        if phase == 'formal':
            completed += 1
        else:
            ready_completed += 1
        return status == 200 and error is None

    try:
        ready = False
        for index in range(1, 7):
            request_id = 'ready-' + str(index)
            ready_ids.append(request_id)
            if request(request_id, 'readiness', 0, 'readiness', '', deadline):
                ready = True
                break
            if index < 6:
                STOP.wait(2)
        need(ready, 'readiness_failed')
        formal_deadline = min(deadline, time.monotonic() + 120)
        for number in (1, 2, 3):
            roles = ('baseline_before', 'false', 'true', 'literal', 'baseline_after') if number == 2 else evaluate.ROLES
            for role in roles:
                need(time.monotonic() < formal_deadline and not STOP.is_set(), 'formal_window_exhausted')
                request_id = 'r' + str(number) + '-' + role.replace('_', '-')
                ids.append(request_id)
                request(request_id, 'formal', number, role, evaluate.QUERIES[role], formal_deadline)
    except RuntimeError as exc:
        aborted = str(exc)
    record = {'schema': 'b017-http-collection/v1', 'analysis_id': scope['analysis_id'],
              'formal_request_ids': ids, 'readiness_request_ids': ready_ids, 'started_at': started,
              'finished_at': now(), 'formal_requests_started': len(ids), 'formal_responses_completed': completed,
              'readiness_requests_started': len(ready_ids), 'readiness_responses_completed': ready_completed,
              'aborted_reason': aborted}
    write(case/'original/collection.json', record)
    write(case/'original/management/secret-observation.json', {'schema': 'b017-secret-observation/v1',
          'analysis_id': scope['analysis_id'], 'header_counts': header_counts,
          'observed_distinct_scan_values': len(set(value for value in secrets if value)),
          'first_disk_handling': 'sensitive_header_values_never_written',
          'body_policy': 'closed_product_fields_known_value_and_shape_refusal'})
    return list(set(value for value in secrets if value)), record

def seal(case, secrets):
    originals = {p.relative_to(case).as_posix(): p.read_bytes() for p in sorted((case/'original').rglob('*')) if p.is_file()}
    need(not any(p.is_symlink() for p in (case/'original').rglob('*')), 'original_link_refused')
    descriptors = [descriptor(name, raw) for name, raw in sorted(originals.items())]
    index = {'schema': 'b017-sealed-index/v1', 'analysis_id': read(case/'original/scope.json')['analysis_id'], 'files': descriptors}
    write(case/'capture-index.json', index)
    coverage = {**originals, 'capture-index.json': (case/'capture-index.json').read_bytes()}
    for raw in coverage.values():
        need(not any(secret in raw for secret in secrets), 'literal_secret_found')
    receipt = {'schema': 'b017-literal-scan/v1', 'analysis_id': index['analysis_id'],
               'status': 'scanned' if secrets else 'not_applicable_empty_observed_set',
               'observed_secret_values': len(secrets), 'known_secret_values_retained_until_scan': True,
               'sealed_files': [descriptor(n, r) for n, r in sorted(coverage.items())],
               'private_material_found': False, 'passed': True, 'observed_at': now()}
    write(case/'literal-scan.json', receipt)
    return receipt

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--case', required=True)
    p.add_argument('--deadline-seconds', type=float, default=290)
    a = p.parse_args()
    case = Path(a.case).resolve()
    need(case.name == 'case' and case.parent.parent.name == 'runs', 'collector_case_boundary')
    install_stop()
    deadline = time.monotonic() + min(a.deadline_seconds, 290)
    secrets, collected = collect(case, deadline)
    control_deadline = time.monotonic() + 180
    commands = queue.Queue()
    def controls():
        buffer = b''
        while True:
            raw = os.read(0, 4096)
            if not raw:
                commands.put(b'')
                return
            buffer += raw
            if len(buffer) > 4096:
                commands.put(b'invalid')
                return
            while b'\n' in buffer:
                line, buffer = buffer.split(b'\n', 1)
                commands.put(line + b'\n')
    threading.Thread(target=controls, daemon=True).start()
    def next_control():
        while time.monotonic() < control_deadline and not STOP.is_set():
            try:
                return commands.get(timeout=min(.2, max(.001, control_deadline-time.monotonic())))
            except queue.Empty:
                pass
        secrets.clear()
        raise RuntimeError('control_deadline_or_stop')
    event('collected', formal_started=collected['formal_requests_started'], formal_completed=collected['formal_responses_completed'], aborted_reason=collected['aborted_reason'])
    command = next_control()
    need(command == b'{"operation":"seal"}\n', 'seal_command_required')
    receipt = seal(case, secrets)
    secrets.clear()
    event('sealed', observed_secret_values=receipt['observed_secret_values'], sealed_members=len(receipt['sealed_files']))
    need(next_control() == b'{"operation":"finish"}\n', 'finish_command_required')
    event('exiting', secret_references_released=True)
    return 0

if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as exc:
        event('blocked', reason=str(exc) if isinstance(exc, RuntimeError) else 'collector_failed')
        raise SystemExit(2)
