# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Prepare the approved D2 local identities/settings; never starts a service.

Run with env/d2/Scripts/python.exe. Existing identities/configuration are not
overwritten. --check verifies the existing profile without changing any file.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import stat
import sys
from uuid import UUID

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import yaml


ROOT = Path(__file__).resolve().parents[2]
PROFILE = "d2-local-windows-v1"


class ProfileError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
        allow_nan=False) + "\n").encode("utf-8")


def checked(path, *, exists=False):
    path = Path(path).absolute()
    for ancestor in [*reversed(path.parents), path]:
        try:
            info = ancestor.lstat()
        except FileNotFoundError:
            if exists:
                raise ProfileError("PROFILE_REQUIRED_PATH_MISSING") from None
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ProfileError("PROFILE_LINK_OR_REPARSE_DENIED")
    return path.resolve(strict=exists)


def private_bytes(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())


def public_bytes(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo)


def new_ca(now):
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "D2 Controlled Local Test CA")])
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


def new_identity(role, ca_key, ca_cert, now, *, server=False):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "d2-" + role)])
    purposes = [ExtendedKeyUsageOID.CLIENT_AUTH]
    if server:
        purposes.append(ExtendedKeyUsageOID.SERVER_AUTH)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(ca_cert.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
            key_encipherment=True, data_encipherment=False, key_agreement=False,
            key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage(purposes), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    if server:
        builder = builder.add_extension(x509.SubjectAlternativeName([
            x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
    return key, builder.sign(ca_key, hashes.SHA256())


def paths(root):
    runtime = root / "runtime/d2"
    control = runtime / "control-secrets"
    supervisor = runtime / "supervisor-secrets"
    client = runtime / "client-secrets"
    return runtime, control, supervisor, client


def settings_paths(root):
    runtime, control, supervisor, client = paths(root)
    return {"control": control / "settings.json", "supervisor": supervisor / "settings.json",
        "operator": client / "settings.json", "control_client": control / "dispatch-client.json",
        "unauthorized_client": client / "unauthorized-client.json",
        "manifest": runtime / "profile-preparation.json"}


def prepare(root):
    root = checked(root, exists=True)
    if sys.platform != "win32":
        raise ProfileError("PROFILE_REQUIRES_WINDOWS")
    control_interpreter = checked(root / "env/d2/Scripts/python.exe", exists=True)
    if os.path.normcase(str(control_interpreter)) != os.path.normcase(str(Path(sys.executable).resolve())):
        raise ProfileError("USE_APPROVED_D2_INTERPRETER")
    # Windows venv redirectors introduce a separate launcher PID. The reviewed
    # stdlib-only SUT uses the same prepared base interpreter directly.
    interpreter = checked(Path(sys._base_executable or sys.executable), exists=True)
    script = checked(root / "targets/d1_http/server.py", exists=True)
    d1_config_path = checked(root / "project-configs/d1_http/startup.yaml", exists=True)
    d1_config_raw = d1_config_path.read_bytes()
    d1_config = yaml.safe_load(d1_config_raw)
    try:
        target_ref = d1_config["target_ref"]
        if str(UUID(target_ref)) != target_ref:
            raise ValueError
    except (KeyError, ValueError, TypeError, AttributeError):
        raise ProfileError("D1_TARGET_REF_INVALID") from None
    runtime, control, supervisor, client = paths(root)
    config_directory = root / "project-configs/d2_http"
    settings_files = settings_paths(root)
    candidates = [settings_files["manifest"], *settings_files.values(),
        control / "ca.key.pem", control / "ca.pem", control / "control.key.pem", control / "control.pem",
        control / "grant-private.pem", control / "grant-public.pem", control / "receipt-public.pem",
        supervisor / "ca.pem", supervisor / "supervisor.key.pem", supervisor / "supervisor.pem",
        supervisor / "grant-public.pem", supervisor / "receipt-private.pem",
        client / "ca.pem", client / "operator.key.pem", client / "operator.pem",
        client / "unauthorized.key.pem", client / "unauthorized.pem",
        config_directory / "startup.yaml", config_directory / "business_rules.yaml",
        config_directory / "identity_data.yaml"]
    for path in candidates:
        checked(path)
        if path.exists():
            raise ProfileError("PROFILE_EXISTS_USE_CHECK_NO_OVERWRITE")
    if config_directory.exists() and list(config_directory.iterdir()):
        raise ProfileError("D2_CONFIG_DIRECTORY_NOT_EMPTY")
    now = datetime.now(timezone.utc)
    ca_key, ca_cert = new_ca(now)
    certificates = {role: new_identity(role, ca_key, ca_cert, now,
        server=role in {"control", "supervisor"})
        for role in ("control", "operator", "supervisor", "unauthorized")}
    grant_key = ed25519.Ed25519PrivateKey.generate()
    receipt_key = ed25519.Ed25519PrivateKey.generate()
    cert_fp = {role: cert.fingerprint(hashes.SHA256()).hex() for role, (_, cert) in certificates.items()}
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    outputs = {control / "ca.key.pem": private_bytes(ca_key), control / "ca.pem": ca_pem,
        supervisor / "ca.pem": ca_pem, client / "ca.pem": ca_pem,
        control / "grant-private.pem": private_bytes(grant_key),
        control / "grant-public.pem": public_bytes(grant_key),
        supervisor / "grant-public.pem": public_bytes(grant_key),
        control / "receipt-public.pem": public_bytes(receipt_key),
        supervisor / "receipt-private.pem": private_bytes(receipt_key)}
    for role, directory in (("control", control), ("supervisor", supervisor),
            ("operator", client), ("unauthorized", client)):
        key, cert = certificates[role]
        outputs[directory / (role + ".key.pem")] = private_bytes(key)
        outputs[directory / (role + ".pem")] = cert.public_bytes(serialization.Encoding.PEM)
    recipe = {"interpreter": str(interpreter), "script_path": str(script),
        "script_sha256": sha(script.read_bytes()), "cwd": str(script.parent),
        "host": "127.0.0.1", "port": 18761, "target_ref": target_ref}
    business_rules = {"schema": "business-rules/v1", "profile": PROFILE, "checks": [{
        "key": "controlled_health_observation", "method": "GET", "path": "/health",
        "identity": "anonymous", "expected_source": "reviewed-health-protocol", "expected_status": 200}]}
    identity_data = {"schema": "identity-data/v1", "profile": PROFILE,
        "identity_refs": [{"ref": "anonymous", "credential_source": None}], "data_refs": []}
    configs = {"startup": {"schema": "startup/v1", "profile": PROFILE, "recipe": recipe},
        "business_rules": business_rules, "identity_data": identity_data}
    config_digests = {}
    for name, body in configs.items():
        raw = yaml.safe_dump(body, sort_keys=False, allow_unicode=True).encode("utf-8")
        outputs[config_directory / (name + ".yaml")] = raw
        config_digests[name] = sha(raw)
    control_url, supervisor_url = "https://127.0.0.1:18443", "https://127.0.0.1:18444"
    control_settings = {"profile": PROFILE, "host": "127.0.0.1", "port": 18443,
        "cert": str(control / "control.pem"), "key": str(control / "control.key.pem"),
        "ca": str(control / "ca.pem"), "db_file": str(control / "db.json"),
        "receipt_public_key": str(control / "receipt-public.pem"),
        "grant_private_key": str(control / "grant-private.pem"),
        "grant_public_key": str(control / "grant-public.pem"),
        "project_config": str(config_directory), "recipe": recipe,
        "business_rules": business_rules, "identity_data": identity_data,
        "config_digests": config_digests, "platform_root": str(working_path(root, 'platform')),
        "baseline_path": str(runtime / "baselines/platform-0.2.0.json"),
        "evidence_root": str(runtime / "store"),
        "allowed_fingerprints": [cert_fp["operator"], cert_fp["supervisor"]],
        "operator_fingerprint": cert_fp["operator"], "supervisor_fingerprint": cert_fp["supervisor"],
        "control_url": control_url, "supervisor_url": supervisor_url}
    supervisor_settings = {"profile": PROFILE, "host": "127.0.0.1", "port": 18444,
        "cert": str(supervisor / "supervisor.pem"), "key": str(supervisor / "supervisor.key.pem"),
        "ca": str(supervisor / "ca.pem"), "grant_public_key": str(supervisor / "grant-public.pem"),
        "receipt_private_key": str(supervisor / "receipt-private.pem"),
        "control_url": control_url, "runtime_root": str(runtime / "supervisor"),
        "platform_root": str(working_path(root, 'platform')), "baseline_path": str(runtime / "baselines/platform-0.2.0.json"),
        "allowed_control_fingerprints": [cert_fp["control"]]}
    def caller_settings(role, directory):
        return {"profile": PROFILE, "cert": str(directory / (role + ".pem")),
            "key": str(directory / (role + ".key.pem")), "ca": str(directory / "ca.pem"),
            "control_url": control_url, "supervisor_url": supervisor_url}
    outputs[settings_files["control"]] = json_bytes(control_settings)
    outputs[settings_files["supervisor"]] = json_bytes(supervisor_settings)
    outputs[settings_files["operator"]] = json_bytes(caller_settings("operator", client))
    outputs[settings_files["control_client"]] = json_bytes(caller_settings("control", control))
    outputs[settings_files["unauthorized_client"]] = json_bytes(caller_settings("unauthorized", client))
    manifest = {"schema": "d2-profile-preparation/v1", "profile": PROFILE,
        "prepared_at": now.isoformat(), "services_started": False, "target_started": False,
        "certificate_fingerprints": cert_fp, "ca_fingerprint": ca_cert.fingerprint(hashes.SHA256()).hex(),
        "settings": {key: str(path) for key, path in settings_files.items() if key != "manifest"},
        "config_digests": config_digests, "target_script_sha256": recipe["script_sha256"],
        "d1_config_sha256": sha(d1_config_raw),
        "private_material_boundaries": {"grant_private_key": "control-secrets only",
            "receipt_private_key": "supervisor-secrets only", "ca_private_key": "control-secrets only",
            "control_dispatch_client": "control-secrets/dispatch-client.json; not the operator identity"},
        "files": [{"path": str(path.relative_to(root)), "size_bytes": len(raw),
            "sha256": sha(raw)} for path, raw in outputs.items()
            if not path.name.endswith("key.pem") and "private" not in path.name]}
    outputs[settings_files["manifest"]] = json_bytes(manifest)
    for path, raw in outputs.items():
        parent = checked(path.parent)
        parent.mkdir(parents=True, exist_ok=True)
        checked(parent, exists=True)
        with path.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    return check(root)


def check(root):
    root = checked(root, exists=True)
    runtime, control, supervisor, client = paths(root)
    locators = settings_paths(root)
    manifest = json.loads(checked(locators["manifest"], exists=True).read_text(encoding="utf-8"))
    if manifest.get("profile") != PROFILE:
        raise ProfileError("PROFILE_MANIFEST_INVALID")
    ca_cert = x509.load_pem_x509_certificate((control / "ca.pem").read_bytes())
    ca_key = serialization.load_pem_private_key((control / "ca.key.pem").read_bytes(), password=None)
    if ca_cert.public_key().public_bytes(serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo) != public_bytes(ca_key):
        raise ProfileError("PROFILE_CA_KEY_MISMATCH")
    ca_cert.public_key().verify(ca_cert.signature, ca_cert.tbs_certificate_bytes,
        padding.PKCS1v15(), ca_cert.signature_hash_algorithm)
    now = datetime.now(timezone.utc)
    roles = {"control": control, "operator": client, "supervisor": supervisor, "unauthorized": client}
    fingerprints = {}
    for role, directory in roles.items():
        cert = x509.load_pem_x509_certificate((directory / (role + ".pem")).read_bytes())
        key = serialization.load_pem_private_key((directory / (role + ".key.pem")).read_bytes(), password=None)
        if cert.issuer != ca_cert.subject:
            raise ProfileError("PROFILE_CERTIFICATE_ISSUER_INVALID")
        ca_cert.public_key().verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
        if cert.public_key().public_bytes(serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo) != public_bytes(key):
            raise ProfileError("PROFILE_CERTIFICATE_KEY_MISMATCH")
        if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
            raise ProfileError("PROFILE_CERTIFICATE_TIME_INVALID")
        purposes = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.CLIENT_AUTH not in purposes:
            raise ProfileError("PROFILE_CLIENT_EKU_MISSING")
        if role in {"control", "supervisor"}:
            if ExtendedKeyUsageOID.SERVER_AUTH not in purposes:
                raise ProfileError("PROFILE_SERVER_EKU_MISSING")
            addresses = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            if ipaddress.ip_address("127.0.0.1") not in addresses.get_values_for_type(x509.IPAddress):
                raise ProfileError("PROFILE_SERVER_SAN_MISSING")
        fingerprints[role] = cert.fingerprint(hashes.SHA256()).hex()
    if fingerprints != manifest["certificate_fingerprints"]:
        raise ProfileError("PROFILE_FINGERPRINTS_CHANGED")
    for entry in manifest["files"]:
        path = checked(root / entry["path"], exists=True)
        if not path.is_relative_to(root):
            raise ProfileError("PROFILE_REFERENCE_OUTSIDE_WORKSPACE")
        raw = path.read_bytes()
        if len(raw) != entry["size_bytes"] or sha(raw) != entry["sha256"]:
            raise ProfileError("PROFILE_PREPARATION_BYTES_CHANGED")
    control_settings = json.loads(locators["control"].read_text(encoding="utf-8"))
    supervisor_settings = json.loads(locators["supervisor"].read_text(encoding="utf-8"))
    if set(control_settings["allowed_fingerprints"]) != {fingerprints["operator"], fingerprints["supervisor"]}:
        raise ProfileError("PROFILE_CONTROL_ALLOWLIST_INVALID")
    if supervisor_settings["allowed_control_fingerprints"] != [fingerprints["control"]]:
        raise ProfileError("PROFILE_SUPERVISOR_ALLOWLIST_INVALID")
    if any(key in supervisor_settings for key in ("db", "database", "db_file", "db_password", "grant_private_key")):
        raise ProfileError("PROFILE_SUPERVISOR_FORBIDDEN_MATERIAL")
    if (supervisor / "grant-private.pem").exists() or (control / "receipt-private.pem").exists():
        raise ProfileError("PROFILE_SIGNING_BOUNDARY_INVALID")
    if sha((root / "project-configs/d1_http/startup.yaml").read_bytes()) != manifest["d1_config_sha256"]:
        raise ProfileError("D1_CONFIG_CHANGED")
    if sha((root / "targets/d1_http/server.py").read_bytes()) != manifest["target_script_sha256"]:
        raise ProfileError("D1_TARGET_SOURCE_CHANGED")
    # Exercise signatures without any networking or storing synthetic receipts.
    sample = b"d2-profile-key-boundary-check"
    for private_path, public_path in ((control / "grant-private.pem", supervisor / "grant-public.pem"),
            (supervisor / "receipt-private.pem", control / "receipt-public.pem")):
        private = serialization.load_pem_private_key(private_path.read_bytes(), password=None)
        public = serialization.load_pem_public_key(public_path.read_bytes())
        public.verify(private.sign(sample), sample)
    return {"prepared": True, "checked": True, "services_started": False, "target_started": False,
        "profile": PROFILE, "settings": {key: str(path) for key, path in locators.items()},
        "certificate_fingerprints": fingerprints}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--check", action="store_true", help="Verify existing profile without overwriting files")
    parser.add_argument("--prepare-only", action="store_true", help="Explicit preparation mode; never starts services")
    args = parser.parse_args(argv)
    try:
        result = check(args.root) if args.check else prepare(args.root)
        print(json.dumps(result, ensure_ascii=True))
        return 0
    except Exception as exc:
        print(json.dumps({"prepared": False, "error": getattr(exc, "code", "PROFILE_PREPARATION_FAILED")}, ensure_ascii=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
