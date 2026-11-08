# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Prepare independent D3 local identities and fixed inputs; starts no service.

Uses the already approved env/d2 interpreter and existing external DB locator.
It never copies the DB password or gives the Supervisor database/Grant secrets.
Existing configuration and identities are refused rather than overwritten.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
from pathlib import Path
import sys
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import yaml

from prepare_d2_profile import ProfileError, checked, json_bytes, private_bytes, public_bytes, sha


ROOT = Path(__file__).resolve().parents[2]
PROFILE = 'd3-local-windows-v1'
SCENARIOS = {
    'normal': {'check': {'method': 'GET', 'path': '/health', 'port': 18761,
        'request_timeout_seconds': 6}, 'run_deadline_seconds': 10},
    'deadline': {'check': {'method': 'GET', 'path': '/slow', 'port': 18761,
        'request_timeout_seconds': 6}, 'run_deadline_seconds': 2},
    'manual_cancel': {'check': {'method': 'GET', 'path': '/slow', 'port': 18761,
        'request_timeout_seconds': 6}, 'run_deadline_seconds': 10},
    'connection_failure': {'check': {'method': 'GET', 'path': '/health', 'port': 18762,
        'request_timeout_seconds': 1}, 'run_deadline_seconds': 10},
    'http_timeout': {'check': {'method': 'GET', 'path': '/slow', 'port': 18761,
        'request_timeout_seconds': 1}, 'run_deadline_seconds': 10},
}


def new_ca(now):
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'D3 Controlled Local Test CA')])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
            key_encipherment=False, data_encipherment=False, key_agreement=False,
            key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256()))
    return key, cert


def new_identity(role, ca_key, ca_cert, now):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server = role in {'control', 'supervisor'}
    builder = (x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'd3-' + role)]))
        .issuer_name(ca_cert.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
            key_encipherment=True, data_encipherment=False, key_agreement=False,
            key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]
            + ([ExtendedKeyUsageOID.SERVER_AUTH] if server else [])), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    if server:
        builder = builder.add_extension(x509.SubjectAlternativeName([
            x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), critical=False)
    return key, builder.sign(ca_key, hashes.SHA256())


def paths(root):
    runtime = root / 'runtime/d3'
    return runtime, runtime / 'control-secrets', runtime / 'supervisor-secrets', runtime / 'client-secrets'


def settings_paths(root):
    runtime, control, supervisor, client = paths(root)
    return {'control': control / 'settings.json', 'supervisor': supervisor / 'settings.json',
        'operator': client / 'settings.json', 'control_client': control / 'dispatch-client.json',
        'unauthorized_client': client / 'unauthorized-client.json',
        'manifest': runtime / 'profile-preparation.json'}


def prepare(root):
    root = checked(root, exists=True)
    if sys.platform != 'win32':
        raise ProfileError('PROFILE_REQUIRES_WINDOWS')
    approved = checked(root / 'env/d2/Scripts/python.exe', exists=True)
    if os.path.normcase(str(approved)) != os.path.normcase(str(Path(sys.executable).resolve())):
        raise ProfileError('USE_APPROVED_D2_INTERPRETER')
    interpreter = checked(Path(sys._base_executable or sys.executable), exists=True)
    script = checked(root / 'targets/d3_http/server.py', exists=True)
    db_file = checked(root / 'runtime/d2/control-secrets/db.json', exists=True)
    runtime, control, supervisor, client = paths(root)
    locators = settings_paths(root)
    config_directory = root / 'project-configs/d3_http'
    if config_directory.exists() and list(config_directory.iterdir()):
        raise ProfileError('D3_CONFIG_DIRECTORY_NOT_EMPTY')
    ca_key, ca_cert = new_ca(datetime.now(timezone.utc))
    prepared_at = datetime.now(timezone.utc)
    identities = {role: new_identity(role, ca_key, ca_cert, prepared_at)
        for role in ('control', 'supervisor', 'operator', 'unauthorized')}
    grant, receipt = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
    fingerprints = {role: cert.fingerprint(hashes.SHA256()).hex() for role, (_, cert) in identities.items()}
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    outputs = {control / 'ca.key.pem': private_bytes(ca_key), control / 'ca.pem': ca_pem,
        supervisor / 'ca.pem': ca_pem, client / 'ca.pem': ca_pem,
        control / 'grant-private.pem': private_bytes(grant), control / 'grant-public.pem': public_bytes(grant),
        supervisor / 'grant-public.pem': public_bytes(grant),
        supervisor / 'receipt-private.pem': private_bytes(receipt), control / 'receipt-public.pem': public_bytes(receipt)}
    for role, directory in (('control', control), ('supervisor', supervisor), ('operator', client), ('unauthorized', client)):
        key, cert = identities[role]
        outputs[directory / (role + '.key.pem')] = private_bytes(key)
        outputs[directory / (role + '.pem')] = cert.public_bytes(serialization.Encoding.PEM)
    recipe = {'interpreter': str(interpreter), 'script_path': str(script),
        'script_sha256': sha(script.read_bytes()), 'cwd': str(script.parent),
        'host': '127.0.0.1', 'port': 18761, 'target_ref': str(uuid4())}
    business_rules = {'schema': 'business-rules/v1', 'profile': PROFILE, 'scenarios': SCENARIOS}
    identity_data = {'schema': 'identity-data/v1', 'profile': PROFILE,
        'identity_refs': [{'ref': 'anonymous', 'credential_source': None}], 'data_refs': []}
    configs = {'startup': {'schema': 'startup/v1', 'profile': PROFILE, 'recipe': recipe},
        'business_rules': business_rules, 'identity_data': identity_data}
    config_digests = {}
    for name, value in configs.items():
        raw = yaml.safe_dump(value, sort_keys=False, allow_unicode=True).encode('utf-8')
        outputs[config_directory / (name + '.yaml')] = raw
        config_digests[name] = sha(raw)
    control_url, supervisor_url = 'https://127.0.0.1:18543', 'https://127.0.0.1:18544'
    baseline = str(runtime / 'baselines/platform-0.3.0rc1.json')
    control_settings = {'profile': PROFILE, 'host': '127.0.0.1', 'port': 18543,
        'cert': str(control / 'control.pem'), 'key': str(control / 'control.key.pem'),
        'ca': str(control / 'ca.pem'), 'db_file': str(db_file),
        'receipt_public_key': str(control / 'receipt-public.pem'),
        'grant_private_key': str(control / 'grant-private.pem'), 'grant_public_key': str(control / 'grant-public.pem'),
        'project_config': str(config_directory), 'recipe': recipe, 'business_rules': business_rules,
        'identity_data': identity_data, 'config_digests': config_digests,
        'platform_root': str(working_path(root, 'platform')), 'baseline_path': baseline,
        'evidence_root': str(runtime / 'store'), 'runtime_root': str(runtime),
        'allowed_fingerprints': [fingerprints['operator'], fingerprints['supervisor']],
        'operator_fingerprint': fingerprints['operator'], 'supervisor_fingerprint': fingerprints['supervisor'],
        'control_url': control_url, 'supervisor_url': supervisor_url}
    supervisor_settings = {'profile': PROFILE, 'host': '127.0.0.1', 'port': 18544,
        'cert': str(supervisor / 'supervisor.pem'), 'key': str(supervisor / 'supervisor.key.pem'),
        'ca': str(supervisor / 'ca.pem'), 'grant_public_key': str(supervisor / 'grant-public.pem'),
        'receipt_private_key': str(supervisor / 'receipt-private.pem'), 'control_url': control_url,
        'runtime_root': str(runtime / 'supervisor'), 'platform_root': str(working_path(root, 'platform')),
        'baseline_path': baseline, 'allowed_control_fingerprints': [fingerprints['control']]}

    def caller(role, directory):
        return {'profile': PROFILE, 'cert': str(directory / (role + '.pem')),
            'key': str(directory / (role + '.key.pem')), 'ca': str(directory / 'ca.pem'),
            'control_url': control_url, 'supervisor_url': supervisor_url}

    outputs[locators['control']] = json_bytes(control_settings)
    outputs[locators['supervisor']] = json_bytes(supervisor_settings)
    outputs[locators['operator']] = json_bytes(caller('operator', client))
    outputs[locators['control_client']] = json_bytes(caller('control', control))
    outputs[locators['unauthorized_client']] = json_bytes(caller('unauthorized', client))
    manifest = {'schema': 'd3-profile-preparation/v1', 'profile': PROFILE,
        'prepared_at': prepared_at.isoformat(), 'services_started': False, 'target_started': False,
        'ports': {'control': 18543, 'supervisor': 18544, 'target': 18761, 'unreachable_check': 18762},
        'certificate_fingerprints': fingerprints, 'ca_fingerprint': ca_cert.fingerprint(hashes.SHA256()).hex(),
        'settings': {key: str(path) for key, path in locators.items() if key != 'manifest'},
        'config_digests': config_digests, 'target_script_sha256': recipe['script_sha256'],
        'scenario_profile': SCENARIOS, 'slow_response_seconds': 4,
        'external_database_locator': str(db_file),
        'private_material_boundaries': {'grant_private_key': 'D3 control-secrets only',
            'receipt_private_key': 'D3 supervisor-secrets only', 'ca_private_key': 'D3 control-secrets only',
            'database_password': 'existing D2 external db locator; never copied or sent to Supervisor'},
        'files': [{'path': path.relative_to(root).as_posix(), 'sha256': sha(raw), 'size_bytes': len(raw)}
            for path, raw in outputs.items() if not path.name.endswith('key.pem') and 'private' not in path.name]}
    outputs[locators['manifest']] = json_bytes(manifest)
    for path in outputs:
        checked(path)
        if path.exists():
            raise ProfileError('PROFILE_EXISTS_USE_CHECK_NO_OVERWRITE')
    for path, raw in outputs.items():
        checked(path.parent).mkdir(parents=True, exist_ok=True)
        checked(path.parent, exists=True)
        with path.open('xb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    return check(root)


def check(root):
    root = checked(root, exists=True)
    runtime, control, supervisor, client = paths(root)
    locators = settings_paths(root)
    manifest = json.loads(checked(locators['manifest'], exists=True).read_text(encoding='utf-8'))
    if manifest.get('profile') != PROFILE or manifest.get('scenario_profile') != SCENARIOS:
        raise ProfileError('D3_PROFILE_MANIFEST_INVALID')
    ca = x509.load_pem_x509_certificate((control / 'ca.pem').read_bytes())
    ca_key = serialization.load_pem_private_key((control / 'ca.key.pem').read_bytes(), password=None)
    if public_bytes(ca_key) != ca.public_key().public_bytes(serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo):
        raise ProfileError('PROFILE_CA_KEY_MISMATCH')
    ca.public_key().verify(ca.signature, ca.tbs_certificate_bytes, padding.PKCS1v15(), ca.signature_hash_algorithm)
    fingerprints = {}
    for role, directory in (('control', control), ('supervisor', supervisor), ('operator', client), ('unauthorized', client)):
        cert = x509.load_pem_x509_certificate((directory / (role + '.pem')).read_bytes())
        key = serialization.load_pem_private_key((directory / (role + '.key.pem')).read_bytes(), password=None)
        if cert.issuer != ca.subject or public_bytes(key) != cert.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo):
            raise ProfileError('PROFILE_CERTIFICATE_KEY_MISMATCH')
        ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
        if not cert.not_valid_before_utc <= datetime.now(timezone.utc) <= cert.not_valid_after_utc:
            raise ProfileError('PROFILE_CERTIFICATE_TIME_INVALID')
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
            raise ProfileError('PROFILE_CLIENT_EKU_MISSING')
        if role in {'control', 'supervisor'}:
            if ExtendedKeyUsageOID.SERVER_AUTH not in eku:
                raise ProfileError('PROFILE_SERVER_EKU_MISSING')
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            if ipaddress.ip_address('127.0.0.1') not in san.get_values_for_type(x509.IPAddress):
                raise ProfileError('PROFILE_SERVER_SAN_MISSING')
        fingerprints[role] = cert.fingerprint(hashes.SHA256()).hex()
    if fingerprints != manifest['certificate_fingerprints']:
        raise ProfileError('PROFILE_FINGERPRINTS_CHANGED')
    for entry in manifest['files']:
        path = checked(root / entry['path'], exists=True)
        if not path.is_relative_to(root):
            raise ProfileError('PROFILE_REFERENCE_OUTSIDE_WORKSPACE')
        raw = path.read_bytes()
        if len(raw) != entry['size_bytes'] or sha(raw) != entry['sha256']:
            raise ProfileError('PROFILE_PREPARATION_BYTES_CHANGED')
    settings = json.loads(locators['control'].read_text(encoding='utf-8'))
    worker = json.loads(locators['supervisor'].read_text(encoding='utf-8'))
    if settings['db_file'] != str(checked(root / 'runtime/d2/control-secrets/db.json', exists=True)):
        raise ProfileError('D3_EXTERNAL_DATABASE_LOCATOR_MISMATCH')
    if set(settings['allowed_fingerprints']) != {fingerprints['operator'], fingerprints['supervisor']}:
        raise ProfileError('PROFILE_CONTROL_ALLOWLIST_INVALID')
    if worker['allowed_control_fingerprints'] != [fingerprints['control']]:
        raise ProfileError('PROFILE_SUPERVISOR_ALLOWLIST_INVALID')
    if any(key in worker for key in ('db', 'db_file', 'database', 'db_password', 'grant_private_key')):
        raise ProfileError('PROFILE_SUPERVISOR_FORBIDDEN_MATERIAL')
    if (supervisor / 'grant-private.pem').exists() or (control / 'receipt-private.pem').exists():
        raise ProfileError('PROFILE_SIGNING_BOUNDARY_INVALID')
    if sha((root / 'targets/d3_http/server.py').read_bytes()) != manifest['target_script_sha256']:
        raise ProfileError('D3_TARGET_SOURCE_CHANGED')
    sample = b'd3-profile-key-boundary-check'
    for private_path, public_path in ((control / 'grant-private.pem', supervisor / 'grant-public.pem'),
            (supervisor / 'receipt-private.pem', control / 'receipt-public.pem')):
        private = serialization.load_pem_private_key(private_path.read_bytes(), password=None)
        public = serialization.load_pem_public_key(public_path.read_bytes())
        public.verify(private.sign(sample), sample)
    return {'prepared': True, 'checked': True, 'profile': PROFILE, 'services_started': False,
        'target_started': False, 'settings': {key: str(path) for key, path in locators.items()},
        'certificate_fingerprints': fingerprints, 'scenarios': list(SCENARIOS)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--prepare-only', action='store_true')
    args = parser.parse_args(argv)
    try:
        result = check(args.root) if args.check else prepare(args.root)
        print(json.dumps(result, ensure_ascii=True))
        return 0
    except Exception as exc:
        print(json.dumps({'prepared': False, 'error': getattr(exc, 'code', 'PROFILE_PREPARATION_FAILED')}, ensure_ascii=True))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
