"""Prepare D4 operator identities in the already-owned Linux test directory.

No service, source import, dependency installer, target or test is started here.
Private materials are never printed or included in the platform release.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


PROFILE = "d4-linux-private-v1"
SESSION = "6a76cca0b89a"
PROFILE_VERSIONS = {"rc1": "0.4.0rc1", "rc2": "0.4.0rc2", "rc3": "0.4.0rc3", "rc4": "0.4.0rc4", "rc5": "0.4.0rc5", "rc6": "0.4.0rc6", "rc7": "0.4.0rc7", "rc7-gpg-v1": "0.4.0rc7"}


def profile_manifest(root, revision):
    profile_paths(root, revision)
    return Path(root) / ("profile-preparation.json" if revision == "rc1" else "profile-preparation." + revision + ".json")


def profile_paths(root, revision):
    if revision not in PROFILE_VERSIONS:
        raise ValueError("only the explicitly supported fixed D4 profiles are allowed")
    root = Path(root)
    return {name: root / name / revision if revision != "rc1" else root / name
            for name in ("control-secrets", "preparation-secrets", "client-secrets", "supervisor-secrets",
                         "runs", "intake", "supervisor", "store", "docker-config")}


def reused_database_credentials(root, revision="rc2"):
    """Same existing cluster/roles/passwords; only the fresh database changes."""
    root = Path(root)
    if revision not in {"rc2", "rc3", "rc4", "rc5", "rc6", "rc7", "rc7-gpg-v1"}:
        raise ValueError("credential reuse is only for the fixed fresh RC2/RC3/RC4 databases")
    paths = (root / "control-secrets/db.json", root / "preparation-secrets/db-admin.json")
    for path in paths:
        for component in (*reversed(path.parents), path):
            if stat.S_ISLNK(component.lstat().st_mode):
                raise ValueError("original database credential path traverses a link")
        if not path.is_file() or path.stat().st_size > 65536:
            raise ValueError("original bounded database credentials are required")
    control = json.loads(paths[0].read_bytes())["control"]
    admin = json.loads(paths[1].read_bytes())
    for value, user in ((control, "d2_control"), (admin, "d4_admin")):
        if ({key: value.get(key) for key in ("host", "port", "dbname", "user")} != {
                "host": "127.0.0.1", "port": 15442, "dbname": "quality_d4", "user": user}
                or type(value.get("password")) is not str or not value["password"]):
            raise ValueError("the exact existing owned database role credentials are required")
    return ({**control, "dbname": "quality_d4_" + revision.replace("-", "_")}, {**admin, "dbname": "quality_d4_" + revision.replace("-", "_")},
            {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in paths})


def verify_execution_baseline(revision, actual_digest, supplied_digest=None):
    """RC4 is a candidate only; an explicit original frozen digest is required."""
    if revision not in PROFILE_VERSIONS:
        raise ValueError("unsupported explicit D4 profile revision")
    if revision in {"rc4", "rc5", "rc6", "rc7", "rc7-gpg-v1"} and supplied_digest is None:
        raise ValueError("RC4 requires the explicit original frozen baseline SHA256")
    if supplied_digest is not None and (type(supplied_digest) is not str
            or re.fullmatch(r"[0-9a-f]{64}", supplied_digest) is None
            or supplied_digest != actual_digest):
        raise ValueError("selected original frozen baseline SHA256 differs")
    return actual_digest


def raw_json(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + "\n").encode("utf-8")


def private(key):
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def public(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)


def checked_root(root):
    root = Path(root).absolute()
    if root != Path("/srv/quality-platform-d4-" + SESSION):
        raise ValueError("only the already-authorized D4 directory is allowed")
    for path in (*reversed(root.parents), root):
        if stat.S_ISLNK(path.lstat().st_mode):
            raise ValueError("dedicated directory traverses a symlink")
    if json.loads((root / "owner.json").read_text())["session"] != SESSION:
        raise ValueError("D4 directory ownership record differs")
    return root


def identities(names, now):
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "D4 Private Test CA")])
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(minutes=1))
          .not_valid_after(now + timedelta(days=7))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
               key_encipherment=False, data_encipherment=False, key_agreement=False,
               key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    result = {}
    for role in names:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        server = role == "control" or role.startswith("supervisor-")
        builder = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "d4-" + role)]))
            .issuer_name(ca.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH] +
                 ([ExtendedKeyUsageOID.SERVER_AUTH] if server else [])), critical=True))
        if server:
            builder = builder.add_extension(x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        result[role] = (key, builder.sign(ca_key, hashes.SHA256()))
    return ca_key, ca, result


def prepare(args):
    if args.profile_revision != "rc7-gpg-v1":
        raise ValueError("only the fixed independent gpg-v1 profile is accepted")
    if sys.platform != "linux" or sys.version_info[:2] != (3, 12):
        raise ValueError("use the prepared Linux Python 3.12 operator environment")
    root = checked_root(args.root)
    revision = args.profile_revision
    paths = profile_paths(root, revision)
    manifest_path = profile_manifest(root, revision)
    if manifest_path.exists() or manifest_path.is_symlink():
        raise ValueError("the original profile manifest already exists; no overwrite")
    platform = Path(args.platform_root)
    sys.path.insert(0, str(platform / "src"))
    from quality_platform.release import verify_release, regular_path
    from quality_platform import __version__
    verified = verify_release(platform, Path(args.baseline_path))
    if __version__ != PROFILE_VERSIONS[revision]:
        raise ValueError("profile revision and frozen platform version differ")
    verify_execution_baseline(revision, verified["baseline_sha256"],
                              getattr(args, "execution_baseline_sha256", None))
    registry_path = regular_path(Path(args.registry_path))
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    if registry.get("schema") != "d4-registry/v1" or len(registry.get("projects", {})) != 2:
        raise ValueError("the approved D4 registry must contain exactly two projects")
    refs = list(registry["projects"])
    if any(not ref.isascii() or not ref.replace("-", "").replace("_", "").isalnum() for ref in refs):
        raise ValueError("opaque project reference must be a simple safe name")
    now = datetime.now(timezone.utc)
    roles = ["control", "unauthorized"] + [role + "-" + ref for ref in refs
                                               for role in ("operator", "supervisor")]
    ca_key, ca_cert, pairs = identities(roles, now)
    grant = ed25519.Ed25519PrivateKey.generate()
    receipt = ed25519.Ed25519PrivateKey.generate()
    fp = {role: cert.fingerprint(hashes.SHA256()).hex() for role, (_, cert) in pairs.items()}
    control = paths["control-secrets"]
    output = {}
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)

    def certificate(role, directory):
        key, cert = pairs[role]
        output[directory / "service.key.pem"] = private(key)
        output[directory / "service.pem"] = cert.public_bytes(serialization.Encoding.PEM)
        output[directory / "ca.pem"] = ca_pem
        return {"cert": str(directory / "service.pem"), "key": str(directory / "service.key.pem"),
                "ca": str(directory / "ca.pem")}

    control_tls = certificate("control", control)
    output[paths["preparation-secrets"] / "ca.key.pem"] = private(ca_key)
    output[control / "grant-private.pem"] = private(grant)
    output[control / "grant-public.pem"] = public(grant)
    output[control / "receipt-public.pem"] = public(receipt)
    credential_sources = {}
    if revision in {"rc2", "rc3", "rc4", "rc5", "rc6", "rc7", "rc7-gpg-v1"}:
        db_control, db_admin, credential_sources = reused_database_credentials(root, revision)
    else:
        db_control = {"host": "127.0.0.1", "port": 15442, "dbname": "quality_d4", "user": "d2_control", "password": secrets.token_urlsafe(32)}
        db_admin = {"host": "127.0.0.1", "port": 15442, "dbname": "quality_d4", "user": "d4_admin", "password": secrets.token_urlsafe(32)}
    output[control / "db.json"] = raw_json({"profile": PROFILE, "schema": "d2", "control": db_control})
    output[paths["preparation-secrets"] / "db-admin.json"] = raw_json(db_admin)
    common = {"profile": PROFILE, "profile_revision": revision, "platform_root": str(platform),
              "baseline_path": args.baseline_path, "registry_path": str(registry_path),
              "registry_sha256": hashlib.sha256(registry_path.read_bytes()).hexdigest(),
              "control_url": "https://127.0.0.1:18553", "supervisor_url": "https://127.0.0.1:18554"}
    principals = {}
    clients = {}
    for ref in refs:
        scope, ws = str(uuid4()), str(uuid4())
        principals[ref] = {"workspace_id": ws, "scope_id": scope,
                          "operator_fingerprint": fp["operator-" + ref],
                          "supervisor_fingerprint": fp["supervisor-" + ref]}
        supervisor = paths["supervisor-secrets"] / ref
        client = paths["client-secrets"] / ref
        supervisor_tls = certificate("supervisor-" + ref, supervisor)
        client_tls = certificate("operator-" + ref, client)
        output[supervisor / "receipt-private.pem"] = private(receipt)
        output[supervisor / "grant-public.pem"] = public(grant)
        credentials = {}
        config = Path(registry["projects"][ref]["config_dir"])
        from quality_platform.d4_project import load_project_config
        project = load_project_config(config, platform_root=platform)
        for entry in project["identities"].values():
            credentials.setdefault(entry["credential_ref"], {
                "username": "d4_user", "password": secrets.token_urlsafe(32),
                "email": "d4@local.invalid"})
        output[supervisor / "credentials.json"] = raw_json({"schema": "d4-credentials/v1",
                                                               "credentials": credentials})
        supervisor_settings = {**common, **supervisor_tls, "host": "127.0.0.1", "port": 18554,
            "project_ref": ref, "workspace_id": ws, "scope_id": scope,
            "source_root": registry["projects"][ref]["source_root"],
            "grant_public_key": str(supervisor / "grant-public.pem"),
            "receipt_private_key": str(supervisor / "receipt-private.pem"),
            "runtime_root": str(paths["supervisor"] / ref),
            "journal_root": str(paths["supervisor"] / ref), "runs_root": str(paths["runs"] / ref),
            "intake_root": str(paths["intake"]),
            "docker_config_dir": str(paths["docker-config"] / ref),
            "credential_registry_path": str(supervisor / "credentials.json"),
            "allowed_control_fingerprints": [fp["control"]]}
        output[supervisor / "settings.json"] = raw_json(supervisor_settings)
        client_settings = {**common, **client_tls, **principals[ref], "project_ref": ref}
        output[client / "settings.json"] = raw_json(client_settings)
        output[client / "verifier.json"] = raw_json({**client_tls, "url": common["control_url"],
                                                      "project_ref": ref, "scope_id": scope})
        clients[ref] = str(client / "settings.json")
    unauthorized = certificate("unauthorized", paths["client-secrets"] / "unauthorized")
    unauthorized_settings = paths["client-secrets"] / "unauthorized/settings.json"
    output[unauthorized_settings] = raw_json({**common, **unauthorized})
    output[control / "dispatch-client.json"] = raw_json({**common, **control_tls})
    control_settings = {**common, **control_tls, "host": "127.0.0.1", "port": 18553,
        "db_file": str(control / "db.json"), "receipt_public_key": str(control / "receipt-public.pem"),
        "grant_private_key": str(control / "grant-private.pem"),
        "grant_public_key": str(control / "grant-public.pem"),
        "runtime_root": str(root), "evidence_root": str(paths["store"]),
        "intake_root": str(paths["intake"]), "project_principals": principals,
        "client_settings": clients,
        "supervisor_settings": {ref: str(paths["supervisor-secrets"] / ref / "settings.json") for ref in refs},
        "unauthorized_client_settings": str(unauthorized_settings),
        "allowed_fingerprints": [value[k] for value in principals.values()
                                 for k in ("operator_fingerprint", "supervisor_fingerprint")]}
    output[control / "settings.json"] = raw_json(control_settings)
    for path in output:
        if path.exists():
            raise ValueError("profile already exists; preparation never overwrites private materials")
        for component in (*reversed(path.parents), path):
            if component.exists() and component.is_symlink():
                raise ValueError("new private profile path traverses a link")
    if any((paths["docker-config"] / ref).exists() for ref in refs):
        raise ValueError("the original per-project Docker config directory already exists")
    for path, raw in output.items():
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    for ref in refs:
        (paths["docker-config"] / ref).mkdir(mode=0o700, parents=True, exist_ok=False)
    for name in ("runs", "intake", "supervisor", "store"):
        paths[name].mkdir(mode=0o700, parents=True, exist_ok=True)
    manifest = {"schema": "d4-profile-preparation/v1", "profile": PROFILE,
                "profile_revision": revision, "prepared_at": now.isoformat(), "platform": verified,
                "registry_sha256": common["registry_sha256"], "project_principals": principals,
                "clients": clients, "control_fingerprint": fp["control"],
                "database_name": db_control["dbname"], "database_created": False,
                "database_role_credentials_reused_from": credential_sources,
                "services_started": False, "project_executions": 0,
                "private_boundaries": "Control DB/Grant private; Supervisor receipt/private target credentials; Worker only its Run mounts and per-request target auth"}
    with manifest_path.open("xb") as stream:
        stream.write(raw_json(manifest))
    print(json.dumps({"prepared": True, "manifest": str(manifest_path),
                      "services_started": False, "project_executions": 0}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True)
    parser.add_argument("--platform-root", required=True)
    parser.add_argument("--baseline-path", required=True)
    parser.add_argument("--execution-baseline-sha256", help="RC4 requires the selected original frozen baseline SHA256; no inferred latest baseline")
    parser.add_argument("--registry-path", required=True)
    parser.add_argument("--profile-revision", choices=("rc7-gpg-v1",), default="rc7-gpg-v1")
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    if not args.execute:
        print(json.dumps({"prepared_only": True, "side_effects": "none",
                          "requires": "owned Linux directory, frozen platform and two prepared project declarations"}))
        return
    prepare(args)


if __name__ == "__main__":
    main()
