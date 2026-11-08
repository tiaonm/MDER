# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Collect only this GPG run's public service-retirement JSON originals.

Inert without --execute. The guest side only reads exact registered files;
there are no Docker, database, HTTP, signal, service or business operations.
Transport diagnostics retain the encoded response; the CLI never prints it.
This byte acquisition is not an independent review or fresh cleanup proof.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
from uuid import uuid4

GUEST = '/srv/quality-platform-d4-6a76cca0b89a'
FIRST = GUEST + '/operator-events/20261024T115951Z-adfdddaa'
BASELINE = '8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53'
TRANSPORT_SHA = '6a90db0ed03d2309feb9c5f47d2bb3c5db9cac5d5ba5f20bdc2aebb5328181f1'
FIRST_OPERATOR_SHA = '8ae51809a07b890127ea920a00226e0c220fe35c198ba88a4ced4869b25c3c6e'
FIRST_FINALIZER_SHA = '4a6ea7d957a8aa1af370332fd952611c1ed59874765bb48c1e47a388b9dc98a9'
FIRST_AUDIT_SHA = '3ef55ceb8fa65cf7e2fef26ed7b8b9f28a5a3369aae1154b8bbcef0c328f6a04'
FINAL_AUDIT = GUEST + '/database-audits/rc7-gpg-v1/both-projects/20261024T121559Z-54d9e17c/result.json'
FINAL_AUDIT_SHA = '9e5eb41b0f3868b01dd0a4666fb84e837cdaf1931e377b3f0b7cebbabd757761'
MARKER_SHA = '36b17f74a56eadf5a06b726c93c6878894a2a01a26f43d6bbc475f5dd530132d'
FIRST_FILES = {
    'unconfirmed.json': '62099b8e0746295b72fd7c5c34a1d949effe1e6bab9cc71d307e89b7af542939',
    'quiescence-preflight.json': '4f3089da46e79afed3f2fe750dac70345e71c14f2f82e7f209870857c5ed86df',
    'quiescence-supervisor-inventree-retired.json': '4f3089da46e79afed3f2fe750dac70345e71c14f2f82e7f209870857c5ed86df',
    'supervisor-inventree-physical-stop.json': '4c09a153deea968b38300ac94232427a0047178f3980d14558329e79ed33e4f4',
    'current-resource-observation.json': 'fff31e76c56e73d1d90faf9dce98c56d6a27f0d39dca2bff4ccf15254c5c3474',
    'finalized-first-retirement.json': 'a15a07af573280e2f2f7575b1e182481f8031b2fa0f9b36df54206e90742528d',
    'completed-shutdown-intent.json': MARKER_SHA,
}
RUNS = {
    '45a4c575-6d08-42e3-a309-ba6e9e173fe5', '8c7f4708-e34a-46d0-9331-dc74774c7a30',
    '5ebb6c36-8e65-49c1-b053-8710f0758425', '51e98ff3-b393-4782-8442-7a551dbd065b',
    '66a376a4-a034-4577-a4af-8c974013a96f', '7b9bc2ba-d87b-4ecb-bec7-2990f1a38e86',
    '3d68a363-097e-476a-9fd5-37c86e5e2428',
}
SCOPES = {'54a046a3-fa37-4113-a55b-cbbdbd5605f5', 'd1ed04e4-af2c-463c-816e-ac6dd751350d'}
SERVICE_IDS = {
    'control': '116743603f2c0f90e424b85d22a04bbc3c3f11f66e15f0743c12566188cec99b',
    'supervisor-paperless': '6c25129db7788f58154bf566272e6d55454b8ff8ee5e135136cbfd8a4b4b2f68',
}
QUIESCENCE = ('quiescence-preflight.json', 'quiescence-final.json', *(
    'quiescence-' + role + '-' + suffix + '.json'
    for role in ('control', 'supervisor-paperless')
    for suffix in ('before-shutdown', 'post-shutdown', 'retired')))
MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 8 * 1024 * 1024
MAX_FILES = 32
HEX = re.compile(r'[0-9a-f]{64}\Z')
BATCH = r'[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}'


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def arguments(path, digest):
    require(type(path) is str and re.fullmatch(re.escape(GUEST) + '/operator-events/' + BATCH + '/result[.]json', path),
            'only one actual final-pair event result path is allowed before task IO')
    require(type(digest) is str and HEX.fullmatch(digest), 'actual final result byte SHA256 required before task IO')
    require(str(PurePosixPath(path).parent) != FIRST, 'original failed first event is not a final-pair result')
    return path, digest


def strict_json(raw):
    require(type(raw) is bytes and len(raw) <= MAX_FILE, 'public JSON file exceeds 2 MiB')
    def pairs(items):
        out = {}
        for key, value in items:
            require(key not in out, 'duplicate JSON key denied')
            out[key] = value
        return out
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite JSON denied')))
    require(type(value) is dict, 'public JSON object required')
    # These exact producers emit references, counts, hashes and OS facts only.
    # Reference names such as stdout_path/metadata_sha256 are not raw captures.
    banned = {'password', 'passwd', 'token', 'capabilitytoken', 'privatekey', 'authorization', 'cookie',
              'setcookie', 'env', 'config', 'hostconfig', 'mounts', 'stdout', 'stderr', 'stdouthex',
              'stderrhex', 'logs', 'settings'}
    stack = [(value, 0)]; count = 0
    while stack:
        item, depth = stack.pop(); count += 1
        require(depth <= 64 and count <= 100000, 'bounded public JSON tree required')
        if type(item) is dict:
            for key, child in item.items():
                require(re.sub('[^a-z0-9]', '', key.casefold()) not in banned, 'secret or raw inspect/log body denied')
                stack.append((child, depth + 1))
        elif type(item) is list:
            stack.extend((child, depth + 1) for child in item)
        elif type(item) is str:
            require('-----BEGIN ' not in item and '\x00' not in item, 'key material/control bytes denied')
    return value


def read_guest(path, expected=None):
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts and str(path).startswith(GUEST + '/'), 'fixed guest root required')
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, 'st_file_attributes', 0) & 0x400, 'symlink/reparse path denied')
    info = path.stat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= MAX_FILE, 'ordinary single-link bounded public file required')
    with path.open('rb') as stream:
        raw = stream.read(MAX_FILE + 1)
    require(len(raw) == info.st_size and len(raw) <= MAX_FILE, 'public original changed or exceeded bound')
    require(expected is None or sha(raw) == expected, 'original byte SHA256 differs')
    strict_json(raw)
    return raw


def first_followup_path(finalized):
    require(finalized['schema'] == 'd4-first-supervisor-metadata-finalization/v1'
        and finalized['phase'] == 'first-supervisor' and finalized['cleanup_confirmed'] is True
        and finalized['original_operator_successful'] is False and finalized['original_failure_retained'] is True
        and finalized['original_operator_sha256'] == FIRST_OPERATOR_SHA
        and finalized['finalizer_source_sha256'] == FIRST_FINALIZER_SHA and finalized['audit_sha256'] == FIRST_AUDIT_SHA,
        'actual fixed first finalization/source lineage required')
    require(finalized['completed_marker'] == {'path': FIRST + '/completed-shutdown-intent.json', 'sha256': MARKER_SHA}, 'first completed marker differs')
    require(finalized['original_cgroup_path_persisted'] is False and finalized['fresh_original_cgroup_path_reobserved'] is False
        and finalized['original_physical_stop_record_retained'] is True and finalized['current_auxiliary_cgroup_is_not_original_path'] is True,
        'missing historical cgroup path must remain a recorded limitation')
    require(all(type(finalized[k]) is int and finalized[k] == 0 for k in
        ('additional_shutdown_requests', 'additional_remove_requests', 'signals_sent', 'business_actions')), 'metadata continuation must not repeat resource actions')
    refs = finalized['followup_originals']
    names = {'0-id-inspect.json', '0-name-inspect.json', '1-id-inspect.json', '1-name-inspect.json',
             'current-resources.json', 'quiescence-final-followup.json', 'archive-ready.json'}
    require(type(refs) is list and len(refs) == 7 and {PurePosixPath(x['path']).name for x in refs} == names, 'exact original followup reference set required')
    parents = {str(PurePosixPath(x['path']).parent) for x in refs}
    require(len(parents) == 1 and re.fullmatch(re.escape(FIRST) + '/metadata-followup-' + BATCH, next(iter(parents))), 'first followup reference escaped fixed event')
    require(all(set(x) == {'path', 'sha256'} and type(x['sha256']) is str and HEX.fullmatch(x['sha256']) for x in refs), 'exact original reference/hash shape required')
    return next(x for x in refs if PurePosixPath(x['path']).name == 'quiescence-final-followup.json')


def validate_audit(raw):
    require(sha(raw) == FINAL_AUDIT_SHA, 'actual final audit raw SHA differs')
    audit = strict_json(raw)
    require(audit['schema'] == 'd4-rc7-gpg-final-database-audit/v1' and audit['phase'] == 'both-projects'
        and audit['platform_version'] == '0.4.0rc7' and audit['baseline_sha256'] == BASELINE
        and audit['platform_files'] == 46 and audit['environment_revision'] == 'rc7-gpg-v1'
        and audit['exit_satisfied'] is True and audit['fatal_error'] is None
        and audit['summary'] == {'passed': 131, 'failed': 0} and set(audit['run_ids']) == RUNS
        and len(audit['run_ids']) == 7 and set(audit['scope_ids']) == SCOPES, 'actual complete seven-Run audit required')
    checks = audit['checks']
    require(len(checks) == 131 and all(x['status'] == 'passed' for x in checks)
        and len({(x['run_id'], x['name']) for x in checks}) == 131
        and sum(x['run_id'] is None for x in checks) == 12
        and all(sum(x['run_id'] == run for x in checks) == 17 for run in RUNS), 'actual 12 global plus 17 per-Run evidence checks required')
    return audit


def validate_bundle(files, final_result, final_sha, audit_raw):
    arguments(final_result, final_sha)
    require(type(files) is dict and len(files) <= MAX_FILES and sum(len(x) for x in files.values()) <= MAX_TOTAL, 'public acquisition file/total bound exceeded')
    decoded = {path: strict_json(raw) for path, raw in files.items()}
    for name, digest in FIRST_FILES.items():
        require(sha(files[FIRST + '/' + name]) == digest, 'fixed first original changed')
    first = decoded[FIRST + '/finalized-first-retirement.json']; ref = first_followup_path(first)
    require(sha(files[ref['path']]) == ref['sha256'], 'referenced original first final boundary differs')
    first_facts = decoded[FIRST + '/quiescence-preflight.json']['facts']
    require(all(decoded[p]['schema'] == 'd4-normal-rc7-quiescence/v1' and decoded[p]['passed'] is True
        and decoded[p]['facts'] == first_facts for p in (FIRST + '/quiescence-preflight.json',
        FIRST + '/quiescence-supervisor-inventree-retired.json', ref['path'])), 'first historical DB/FS boundary originals differ')
    require(decoded[FIRST + '/unconfirmed.json']['cleanup_confirmed'] is False, 'original failed retirement must remain failed')
    require(sha(files[final_result]) == final_sha, 'actual final result raw SHA differs')
    result = decoded[final_result]; event = str(PurePosixPath(final_result).parent)
    require(result['schema'] == 'd4-ready-rc7-gpg-v1-services-retirement/v1' and result['phase'] == 'final-pair'
        and result['cleanup_confirmed'] is True and result['completed'] == ['control', 'supervisor-paperless']
        and type(result['shutdown_requests']) is int and result['shutdown_requests'] == 2
        and type(result['signals_sent']) is int and result['signals_sent'] == 0 and result['force'] is False
        and result['audit_sha256'] == FINAL_AUDIT_SHA and HEX.fullmatch(result['operator_sha256']), 'actual successful final pair retirement required')
    intent = decoded[event + '/completed-shutdown-intent.json']
    require(intent['schema'] == 'd4-normal-rc7-gpg-v1-shutdown-intent/v1' and intent['events'] == event
        and intent['audit_sha256'] == FINAL_AUDIT_SHA and intent['method'] == 'mtls_shutdown_only' and intent['signals_allowed'] is False
        and len(intent['handles']) == 2 and {h['role']: h['id'] for h in intent['handles']} == SERVICE_IDS, 'final archived shutdown intent differs')
    facts = decoded[event + '/quiescence-preflight.json']['facts']
    for name in QUIESCENCE:
        value = decoded[event + '/' + name]
        require(value['schema'] == 'd4-normal-rc7-quiescence/v1' and value['passed'] is True and value['facts'] == facts, 'final original DB/FS boundaries differ')
    for role, cid in SERVICE_IDS.items():
        name = event + '/' + role + '-cgroup-binding.json'; binding = decoded[name]
        require(binding['schema'] == 'd4-normal-service-original-cgroup-binding/v1' and binding['handle']['role'] == role
            and binding['handle']['id'] == cid and binding['captured_before_shutdown_dispatch'] is True
            and sha(binding['proc_cgroup_raw'].encode('utf-8')) == binding['proc_cgroup_sha256']
            and '..' not in PurePosixPath(binding['relative_path']).parts
            and str(PurePosixPath('/sys/fs/cgroup') / binding['relative_path'].lstrip('/')) == binding['absolute_path']
            and PurePosixPath(binding['relative_path']).name == 'docker-' + cid + '.scope', 'final original cgroup binding differs')
        stopped = decoded[event + '/' + role + '-physical-stop.json']; last = stopped['attempts'][-1]
        require(stopped['confirmed'] is True and stopped['signals_sent'] == 0 and last['confirmed'] is True
            and last['state']['Running'] is False and last['state']['Pid'] == 0
            and last['listener']['listener_absent'] is True
            and stopped['original_cgroup_binding'] == {'path': name, 'sha256': sha(files[name])}, 'final physical-stop/original cgroup fact differs')
    expected = {FIRST + '/' + name for name in FIRST_FILES} | {ref['path'], final_result,
        event + '/completed-shutdown-intent.json'} | {event + '/' + name for name in QUIESCENCE} | {
        event + '/' + role + suffix for role in SERVICE_IDS for suffix in ('-cgroup-binding.json', '-physical-stop.json')}
    require(set(files) == expected, 'only the exact allowed public JSON set may be acquired')
    validate_audit(audit_raw)
    return {'first_failure_retained': True, 'first_original_cgroup_path_persisted': False,
        'final_cleanup_confirmed_recorded': True, 'final_pair_roles': list(SERVICE_IDS),
        'original_final_audit': {'path': FINAL_AUDIT, 'sha256': FINAL_AUDIT_SHA, 'recorded_evidence_checks': 131,
            'independent_database_or_signature_verification': False},
        'excluded_categories': ['original inspect captures/hex', 'raw logs', 'settings bodies', 'credentials/key material'],
        'database_calls': 0, 'container_calls': 0, 'service_calls': 0, 'guest_mutations': 0}


def collect_guest(final_result, final_sha):
    arguments(final_result, final_sha)
    files = {FIRST + '/' + name: read_guest(FIRST + '/' + name, digest) for name, digest in FIRST_FILES.items()}
    ref = first_followup_path(strict_json(files[FIRST + '/finalized-first-retirement.json']))
    files[ref['path']] = read_guest(ref['path'], ref['sha256'])
    files[final_result] = read_guest(final_result, final_sha)
    event = str(PurePosixPath(final_result).parent)
    allowed = ['completed-shutdown-intent.json', *QUIESCENCE, *(
        role + suffix for role in SERVICE_IDS for suffix in ('-cgroup-binding.json', '-physical-stop.json'))]
    for name in allowed:
        require(len(files) < MAX_FILES and sum(len(x) for x in files.values()) <= MAX_TOTAL, 'public acquisition bound exceeded')
        files[event + '/' + name] = read_guest(event + '/' + name)
    audit_raw = read_guest(FINAL_AUDIT, FINAL_AUDIT_SHA)
    facts = validate_bundle(files, final_result, final_sha, audit_raw)
    return {'schema': 'd4-gpg-management-public-transport/v1', 'facts': facts,
        'files': [{'path': p, 'sha256': sha(b), 'size_bytes': len(b), 'base64': base64.b64encode(b).decode('ascii')} for p, b in sorted(files.items())],
        'audit_validation_only_base64': base64.b64encode(audit_raw).decode('ascii')}


def exclusive(path, raw):
    for parent in (*reversed(path.parent.parents), path.parent):
        if parent.exists():
            info = parent.lstat()
            require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
                and not getattr(info, 'st_file_attributes', 0) & 0x400, 'local parent link/reparse denied')
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())


def execute(final_result, final_sha):
    arguments(final_result, final_sha)
    root = Path(__file__).resolve().parents[2]
    transport_path = working_path(root, 'verification/d4_remote.py')
    require(not transport_path.is_symlink() and sha(transport_path.read_bytes()) == TRANSPORT_SHA, 'fixed pinned SSH transport changed')
    own = Path(__file__).read_bytes(); own_sha = sha(own)
    # Execute these exact read-only collector bytes in memory, never install a
    # guest script or import an arbitrary remote module.
    script = 'import base64,hashlib,json\nraw=base64.b64decode(' + repr(base64.b64encode(own).decode('ascii')) + ')\n'
    script += 'assert hashlib.sha256(raw).hexdigest()==' + repr(own_sha) + '\n'
    script += "namespace={'__name__':'d4_management_public_guest'}\nexec(compile(raw,'<fixed-management-public-collector>','exec'),namespace)\n"
    script += 'print(json.dumps(namespace["collect_guest"](' + repr(final_result) + ',' + repr(final_sha) + '),separators=(",",":")))\n'
    spec = importlib.util.spec_from_file_location('d4_management_public_transport', transport_path)
    transport = importlib.util.module_from_spec(spec); spec.loader.exec_module(transport)
    reply = transport.run_python(script, label='collect-gpg-management-public', timeout_seconds=45)
    require(reply['exit_code'] == 0 and not reply['timed_out'], 'read-only acquisition failed; original transport diagnostics retained')
    require(len(reply['stdout'].encode('utf-8')) <= 16 * 1024 * 1024, 'bounded public transport required')
    body = json.loads(reply['stdout']); require(body['schema'] == 'd4-gpg-management-public-transport/v1', 'public response schema differs')
    require(type(body['files']) is list and len(body['files']) <= MAX_FILES, 'public file count exceeds bound')
    files = {}
    for item in body['files']:
        require(set(item) == {'path', 'sha256', 'size_bytes', 'base64'} and item['path'] not in files, 'exact nonduplicate public file record required')
        require(type(item['base64']) is str and len(item['base64']) <= 4 * ((MAX_FILE + 2) // 3), 'bounded encoded original required')
        raw = base64.b64decode(item['base64'], validate=True)
        require(sha(raw) == item['sha256'] and len(raw) == item['size_bytes'], 'transport original bytes changed')
        files[item['path']] = raw
    audit_raw = base64.b64decode(body['audit_validation_only_base64'], validate=True)
    facts = validate_bundle(files, final_result, final_sha, audit_raw)
    require(facts == body['facts'], 'guest/local public validation differs')
    batch = root / 'runtime/d4/management-public' / (datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-') + uuid4().hex[:8])
    require(not batch.exists() and not batch.is_symlink(), 'new local batch required')
    records = []
    for path, raw in sorted(files.items()):
        relative = PurePosixPath(path).relative_to(PurePosixPath(GUEST))
        target = batch / 'originals' / Path(*relative.parts)
        exclusive(target, raw)
        require(sha(target.read_bytes()) == sha(raw), 'saved original bytes differ')
        records.append({'guest_path': path, 'archive_path': 'originals/' + relative.as_posix(), 'sha256': sha(raw), 'size_bytes': len(raw)})
    manifest = {'schema': 'd4-gpg-management-public-acquisition/v1', 'acquired_at': datetime.now(timezone.utc).isoformat(),
        'collector_sha256': own_sha, 'transport_sha256': TRANSPORT_SHA, 'transport_diagnostics': reply['diagnostics'],
        'final_result': {'path': final_result, 'sha256': final_sha}, 'files': records, 'facts': facts,
        'total_bytes': sum(len(x) for x in files.values()), 'originals_rewritten': False, 'independent_review': False,
        'limitations': ['Read-only original-byte acquisition; recorded audit/cleanup conclusions are not independently repeated.',
            'The first retired Supervisor original cgroup path was not persisted; its current auxiliary sibling path is not substituted.',
            'The 131 audit entries include explicit non-applicable evidence branches and are not 131 product checks.']}
    raw = (json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('utf-8')
    exclusive(batch / 'acquisition.json', raw)
    print(json.dumps({'path': str(batch), 'files': len(records), 'bytes': manifest['total_bytes'],
        'acquisition_sha256': sha(raw), 'collector_sha256': own_sha, 'guest_mutations': 0}, ensure_ascii=False))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--final-result'); parser.add_argument('--final-result-sha256')
    parser.add_argument('--execute', action='store_true'); args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({'prepared_only': True, 'task_reads': 0, 'task_writes': 0, 'network_calls': 0})); return 0
    return execute(args.final_result, args.final_result_sha256)


if __name__ == '__main__':
    raise SystemExit(main())
