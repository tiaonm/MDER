"""Prepare only the user-approved, single original D4 recovery profile.

Default is no-I/O. This operator helper never connects to PG/Docker or starts a
service. All old inputs are read-only; every generated file is exclusive-create.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

from prepare_d4_profile import checked_root, raw_json

MODE = "d4-created-never-started-management/v1"
RUN = "031c6914-9cf8-48ed-8b1b-de1d427d4156"
OP = "0108da8f-7908-45fb-b21a-4b1845ab1124"
ACTION = "d1a27371-e58d-4187-9ddc-1c9807d4203f"
SCOPE = "43d313cd-19e3-4e62-92c2-2bba88bb284a"
SOURCE_BASELINE = "e176b88268b6e1c62b1abb2c85d74c6b5409735fd89d3a646c4dc019b32b77de"
UNKNOWN = "a66fbc753fc0b7f6c7e31b42db0d5d3f1c7467f398bb03ea3133af31671d0757"
MANIFEST = "956ec53ed1fb79fdeb6081fb464bc71e5ad29a8b7f381daf07c79462852c908e"
SNAPSHOT = "ff854217b0bb1bfa3e2e7053fe56e047a37775e4a9c53f9d1f55f1f3baed1bd4"
APPROVAL = "bc411d9804f3ac2196ae585ba04daa158d12dfac6b638d762e119babedc2b1d4"
PROPOSAL = "6752e7a0e45091bd456e2048e822525aaada10206cbbf6ce8e53dea0cdd92714"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(test, message):
    if not test:
        raise ValueError(message)


def fixed_read(path, expected=None):
    path = Path(path)
    from quality_platform.release import regular_path
    path = regular_path(path)
    raw = path.read_bytes()
    require(len(raw) <= 2 * 1024 * 1024, "bounded fixed preparation input required")
    if expected is not None:
        require(sha(raw) == expected, "original input SHA mismatch: " + path.name)
    return raw


def exclusive(path, raw, *, mode=0o600):
    path = Path(path)
    for component in (*reversed(path.parents), path):
        if component.exists() or component.is_symlink():
            require(not component.is_symlink(), "new profile path traverses a link")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), mode)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def prepare(args):
    require(sys.platform == "linux" and sys.version_info[:2] == (3, 12), "prepared Linux Python 3.12 required")
    root = checked_root(args.root)
    platform = Path(args.platform_root)
    require(platform == root / "releases/platform-0.4.0rc3"
            and Path(args.baseline_path) == root / "baselines/platform-0.4.0rc3.json",
            "only the fixed owned RC3 release paths are allowed")
    from run_d4_checks import bootstrap_release
    bootstrap_release(platform, Path(args.baseline_path))
    sys.path.insert(0, str(platform / "src"))
    from quality_platform import __version__
    from quality_platform.d2_common import canonical
    from quality_platform.release import verify_release
    require(__version__ == "0.4.0rc3", "only the new frozen RC3 management release is allowed")
    management = verify_release(platform, Path(args.baseline_path))
    source = root / "releases/platform-0.4.0rc2"
    source_baseline = root / "baselines/platform-0.4.0rc2.json"
    require(verify_release(source, source_baseline)["baseline_sha256"] == SOURCE_BASELINE,
            "original RC2 full release changed")
    target = root / "management-recovery/rc3-v1"
    require(not (target / "preparation-manifest.json").exists(), "management profile already prepared")
    approval_path = target / "approval/confirmation.json"
    approval = json.loads(fixed_read(approval_path, APPROVAL))
    require(approval["answer"] == "同意本案窄复核补充，继续 D4（推荐）"
            and approval["proposal_original_sha256"] == PROPOSAL
            and approval["run_id"] == RUN and approval["operation_id"] == OP, "approval binding differs")
    fixed_read(target / "approval/approved-proposal.original.md", PROPOSAL)
    snapshot = json.loads(fixed_read(root / "unknown-observations/20261022T183342Z-6b9d1541/output/database-snapshot.json", SNAPSHOT))
    manifest = snapshot["run_input_without_token"]["manifest"]
    require(sha(canonical(manifest)) == MANIFEST and manifest["run_id"] == RUN
            and manifest["scope_id"] == SCOPE and manifest["operation_id"] == OP, "original extracted manifest differs")
    original = root / "supervisor/rc2/inventree" / OP
    originals = {
        "manifest": (target / "inputs/manifest.json", canonical(manifest) + b"\n", MANIFEST),
        "unknown": (original / "receipt.json", fixed_read(original / "receipt.json", "2f7e70db61a857d1c3face6af8a3c3419fc891ca5120e59eb8fa69aeb6022c01"), UNKNOWN),
        "journal": (original / "journal.json", fixed_read(original / "journal.json", "1dfd0d79b31988bb12d60b0a8d21da9198ea4842e03270fb62624337661383ea"), None),
    }
    unknown = json.loads(originals["unknown"][1])
    require(sha(canonical(unknown)) == UNKNOWN, "original unknown canonical digest differs")
    control = json.loads(fixed_read(root / "control-secrets/rc2/settings.ready-v1.json"))
    supervisor = json.loads(fixed_read(root / "supervisor-secrets/rc2/inventree/settings.ready-v1.json"))
    client = json.loads(fixed_read(root / "client-secrets/rc2/inventree/verifier.json"))
    require(client["scope_id"] == SCOPE and supervisor["scope_id"] == SCOPE, "original profile Scope differs")
    original_operator = control["project_principals"]["inventree"]["operator_fingerprint"]
    proof_root, control_proof = target / "supervisor-proof", target / "control-proof"
    case = {
        "schema": "d4-created-never-started-case/v1",
        "approval": {"path": str(approval_path), "sha256": APPROVAL},
        "source_release": {"platform_root": str(source), "baseline_path": str(source_baseline),
                           "baseline_sha256": SOURCE_BASELINE, "version": "0.4.0rc2"},
        "original": {name: {"path": str(path), "sha256": sha(raw), **({"digest": digest} if digest else {})}
                     for name, (path, raw, digest) in originals.items()},
        "original_supervisor": {"runs_root": supervisor["runs_root"], "source_root": supervisor["source_root"]},
        "bindings": {"workspace_id": manifest["workspace_id"], "scope_id": SCOPE, "run_id": RUN,
                     "operation_id": OP, "action_id": ACTION},
        "container": {"container_id": "03c50f51a5fa0eb80e1126b2d3839a0c6e81ac8596d3cbcbeb84c0e084d434f1",
                      "name": "d4-66bbec13e1292680055cb2be25784cee0f4605c1",
                      "created_at": "2026-10-22T18:18:19.602013995Z",
                      "image_id": "sha256:879c27efc1188ee598d2438b9cbfade9847ee0c5eb2d0c674cab7c9c8096b930"},
    }
    case_raw = raw_json(case)
    common = {"mode": MODE, "owned_root": str(root), "platform_root": str(platform),
              "baseline_path": str(args.baseline_path), "case_path": str(target / "case.json"),
              "case_sha256": sha(case_raw), "receipt_public_key": control["receipt_public_key"]}
    management_control = {key: control[key] for key in ("profile", "registry_path", "registry_sha256", "db_file",
                          "receipt_public_key", "grant_public_key", "evidence_root", "intake_root", "cert", "key", "ca")}
    management_control.update(common, host="127.0.0.1", port=18555, allowed_fingerprints=[original_operator],
        source_platform_root=str(source), source_baseline_path=str(source_baseline),
        management_supervisor_url="https://127.0.0.1:18556", supervisor_proof_root=str(proof_root),
        management_proof_root=str(control_proof))
    management_supervisor = {**common, **{key: supervisor[key] for key in ("cert", "key", "ca", "receipt_private_key", "allowed_control_fingerprints")},
        "proof_root": str(proof_root), "docker_config_dir": str(target / "docker-config"),
        "host": "127.0.0.1", "port": 18556, "cli_timeout_seconds": 10}
    # The manager uses the original trusted Control client identity toward the
    # separate Supervisor, never the operator identity as a provider identity.
    management_client = {**client, "url": "https://127.0.0.1:18555"}
    output = {target / "inputs/manifest.json": originals["manifest"][1], target / "case.json": case_raw,
              target / "control-settings.json": raw_json(management_control),
              target / "supervisor-settings.json": raw_json(management_supervisor),
              target / "operator-client.json": raw_json(management_client)}
    require(not any(path.exists() for path in output), "partial or complete profile exists; no overwrite")
    for folder in (proof_root, control_proof, target / "docker-config"):
        require(not folder.exists(), "management runtime directory already exists")
    for path, raw in output.items():
        exclusive(path, raw)
    for folder in (proof_root, control_proof, target / "docker-config"):
        folder.mkdir(mode=0o700)
    result = {"schema": "d4-recovery-profile-preparation/v1", "source_binding": case["source_release"],
              "management_binding": {"version": __version__, **management}, "case_sha256": sha(case_raw),
              "user_confirmation": {"path": str(approval_path), "sha256": APPROVAL},
              "files": {str(path): sha(raw) for path, raw in output.items()}, "services_started": False,
              "database_mutations": 0, "container_actions": 0, "business_actions": 0}
    exclusive(target / "preparation-manifest.json", raw_json(result))
    print(json.dumps({"prepared": True, "manifest": str(target / "preparation-manifest.json"),
                      "services_started": False, "database_mutations": 0, "container_actions": 0}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True)
    parser.add_argument("--platform-root", required=True)
    parser.add_argument("--baseline-path", required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    if not args.execute:
        print(json.dumps({"prepared_only": True, "side_effects": "none", "scope": "approved single original operation profile only"}))
        return
    prepare(args)


if __name__ == "__main__":
    main()
