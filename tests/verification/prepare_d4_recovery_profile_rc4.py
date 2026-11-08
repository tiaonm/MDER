"""Prepare the approved RC4 profile from the exact unissued RC3 attempt.

Inert without --execute. This helper never contacts Docker, PostgreSQL, TLS or
the target. It verifies an independently acquired, pinned daemon observation,
and runs the historical RC3 preflight in a separate trusted Python process.
Every output is new; old intent, proof, receipt and source bytes are preserved.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys

from prepare_d4_profile import checked_root, raw_json
from prepare_d4_recovery_profile import MODE, RUN, OP, SCOPE, SOURCE_BASELINE, fixed_read, exclusive, require, sha
from run_d4_checks import bootstrap_release, canonical, strict_json

REVISION = "rc4-v1"
VERSION = "0.4.0rc4"
RC4_BASELINE = "9bd30e2f7e981ae06c33d2b789362f221705212b99743dfce9f07a5e42b6c390"
RC3_BASELINE = "392bed8ac03e2ae6e40cab78299f5d4a936b8b26776e0b5d8541b6ebe8950722"
RC3_CASE = "7046a76c2eb16f958ae6f64b434c31009005c9694f52adf04967744329032e77"
APPROVAL = "4890690cac0c0af72908a81a8a71a80a1bc9c4492217077a3f70373f346bfe94"
PROPOSAL = "6ff8f3a7c7f236b9a072aadba6aebc3914e25d2357b5998df21ba57464fdb522"
LIVE_RELATIVE = "management-recovery/rc4-prechecks/live-20261023T023406Z-d2d5e40d"
LIVE_SHA = "4ea2b75a56757dedb91fd7eda9666bd7ef70f0402b8b7fd8979157e512f141ec"
LIVE_FILES = {
    "original-id.stdout.json": "8b24bff73baf8518b8a2ace72c548f9109b5a155e31e9d7c0ff8d90f54383628",
    "original-id.execution.json": "cb6af03e59101c61ab1c66a87c1ec68ba7677926d0b96e05fa6815a3a93ce5c2",
    "original-name.stdout.json": "8b24bff73baf8518b8a2ace72c548f9109b5a155e31e9d7c0ff8d90f54383628",
    "original-name.execution.json": "d68c4649b8caa93113758fd69f0660ddbe9fc04096cfcd6f808d61cbc117e590",
    "original-image.stdout.json": "6275cb71adf1d44b44aa491ac79c6cf419540e7dba714b0381a8a6a89b5b9fb7",
    "original-image.execution.json": "8901207d32fdb198c4feebf35c8d15363d2503806c3b943f9278bc85c14bca87",
}


def original_attempt_paths(root):
    previous = root / "management-recovery/rc3-v1"
    return {
        "case_path": previous / "case.json",
        "proof_root": previous / "supervisor-proof" / OP,
        "command_path": previous / "control-proof" / OP / "request.json",
        "public_key": root / "control-secrets/rc2/receipt-public.pem",
        "platform_root": root / "releases/platform-0.4.0rc3",
        "baseline_path": root / "baselines/platform-0.4.0rc3.json",
    }


def verify_previous_attempt(root, *, runner=subprocess.run):
    """Keep historical imports out of the RC4 interpreter's module cache."""
    values = original_attempt_paths(root)
    require(bootstrap_release(values["platform_root"], values["baseline_path"]) == RC3_BASELINE,
            "historical RC3 release differs")
    fixed_read(values["case_path"], RC3_CASE)
    verifier = Path(__file__).with_name("verify_d4_unissued_management_attempt.py")
    verifier_raw = fixed_read(verifier)
    argv = [sys.executable, "-B", str(verifier)]
    for key, value in values.items():
        argv.extend(["--" + key.replace("_", "-"), str(value)])
    argv.append("--execute")
    result = runner(argv, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/nonexistent",
        "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}, capture_output=True, timeout=60, check=False)
    require(result.returncode == 0 and len(result.stdout) <= 262144 and len(result.stderr) <= 262144,
            "historical unissued-attempt preflight failed; no profile prepared")
    checked = strict_json(result.stdout)
    require(checked.get("schema") == "d4-exact-unissued-management-attempt/v1" and checked.get("verified") is True
        and checked.get("run_id") == RUN and checked.get("operation_id") == OP
        and checked.get("case_sha256") == RC3_CASE and checked.get("signed_file_count") == 8
        and checked.get("remove_dispatch_proved_absent") is True
        and checked.get("both_original_inspects_full_spec_verified") is True
        and checked.get("only_mounts_order_differs") is True
        and checked.get("retry_authorized_by_this_tool") is False
        and checked.get("live_container_state_checked_by_this_tool") is False
        and all(checked.get(key) == 0 for key in ("docker_calls", "database_calls", "business_actions")),
        "historical preflight did not prove this exact unissued attempt")
    retained = {"case": {"path": str(values["case_path"]), "sha256": sha(fixed_read(values["case_path"]))},
        "intent": {"path": str(values["command_path"]), "sha256": sha(fixed_read(values["command_path"]))},
        "envelope": {"path": str(values["proof_root"] / "proof-envelope.json"),
            "sha256": sha(fixed_read(values["proof_root"] / "proof-envelope.json"))},
        "signed_files": [{"path": str(values["proof_root"] / item["path"]), "sha256": item["sha256"]}
            for item in checked["signed_files"]]}
    return checked, retained, {"argv": argv, "verifier_sha256": sha(verifier_raw), "returncode": result.returncode,
        "stdout_sha256": sha(result.stdout), "stderr_sha256": sha(result.stderr)}, result.stdout, result.stderr


def verify_live_observation(root, case, manifest, journal, *, read_bound=fixed_read,
                            rebuild=None, verify=None, compare=None):
    """Pin every original daemon byte, then independently verify both full specs."""
    if rebuild is None or verify is None or compare is None:
        from quality_platform.d4_recovery_proof import rebuild_binding, verify_created, same_original_inspect
        rebuild, verify, compare = rebuild_binding, verify_created, same_original_inspect
    folder = root / LIVE_RELATIVE
    precheck_path = folder / "precheck.json"
    raw = read_bound(precheck_path, LIVE_SHA)
    observation = strict_json(raw)
    require(type(observation) is dict and set(observation) == {"schema", "root", "observed_at", "files", "mutations", "new_business_actions"}
        and observation["schema"] == "d4-rc4-original-live-precheck/v1"
        and observation["root"] == str(folder)
        and observation["observed_at"] == "2026-10-23T02:34:06.600994+00:00"
        and observation["mutations"] == 0 and observation["new_business_actions"] == 0,
        "exact independently acquired live observation required")
    expected = [{"path": str(folder / name), "sha256": digest} for name, digest in LIVE_FILES.items()]
    require(observation["files"] == expected, "live observation original file mapping differs")
    original = {name: read_bound(folder / name, digest) for name, digest in LIVE_FILES.items()}
    decoded = {}
    for label, kind, identifier in (("id", "container", case["container"]["container_id"]),
            ("name", "container", case["container"]["name"]), ("image", "image", case["container"]["image_id"])):
        execution = strict_json(original["original-" + label + ".execution.json"])
        # The pinned execution record is parsed below as a complete successful
        # trusted CLI capture, never a caller-supplied "created" boolean.
        verify_live_execution(execution, kind, identifier)
        values = strict_json(original["original-" + label + ".stdout.json"])
        require(type(values) is list and len(values) == 1 and type(values[0]) is dict,
                "exact one-object live daemon inspection required")
        decoded[label] = values[0]
    binding = rebuild(case, manifest, journal, decoded["id"])
    verify(case, binding, decoded["image"], decoded["id"])
    verify(case, binding, decoded["image"], decoded["name"])
    require(compare(decoded["id"], decoded["name"]), "live daemon ID/name full specifications differ")
    return {"path": str(precheck_path), "sha256": sha(raw), "observed_at": observation["observed_at"],
        "files": expected, "both_original_inspects_full_spec_verified": True,
        "only_mounts_order_normalized": True, "new_daemon_calls_by_preparer": 0}


def verify_live_execution(record, kind, identifier):
    """Validate the exact root-acquired CLI record (all bytes are SHA pinned)."""
    require(type(record) is dict and set(record) == {"argv", "exit_code", "observed_at"}
        and record["argv"] == ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock", kind, "inspect", identifier]
        and type(record["exit_code"]) is int and record["exit_code"] == 0
        and type(record["observed_at"]) is str and record["observed_at"].startswith("2026-10-23T02:34:06.")
        and record["observed_at"].endswith("+00:00"), "complete successful fixed live inspect required")


def prepare(args):
    require(sys.platform == "linux" and sys.version_info[:2] == (3, 12), "prepared Linux Python 3.12 required")
    root = checked_root(args.root)
    platform, baseline = Path(args.platform_root), Path(args.baseline_path)
    require(platform == root / "releases/platform-0.4.0rc4" and baseline == root / "baselines/platform-0.4.0rc4.json",
        "only the fixed frozen RC4 release paths are allowed")
    require(bootstrap_release(platform, baseline) == RC4_BASELINE, "the original frozen RC4 baseline differs")
    sys.path.insert(0, str(platform / "src"))
    from quality_platform import __version__
    from quality_platform.release import verify_release
    from quality_platform.d4_recovery_control import load_case
    require(__version__ == VERSION, "the actual imported management release must be frozen RC4")
    management = verify_release(platform, baseline)
    original = original_attempt_paths(root)
    source = root / "releases/platform-0.4.0rc2"
    source_baseline = root / "baselines/platform-0.4.0rc2.json"
    require(verify_release(source, source_baseline)["baseline_sha256"] == SOURCE_BASELINE, "original RC2 release differs")
    target = root / "management-recovery" / REVISION
    require(not target.exists() and not target.is_symlink(), "fresh RC4 profile root required; old files are never overwritten")
    approval_path = root / "approvals/mount-order-unissued-v1/confirmation.json"
    approval = strict_json(fixed_read(approval_path, APPROVAL))
    require(approval.get("schema") == "d4-created-never-started-user-approval/v1"
        and approval.get("answer") == "同意该窄补充，继续完成 D4（推荐）"
        and approval.get("proposal_original_sha256") == PROPOSAL and approval.get("run_id") == RUN
        and approval.get("operation_id") == OP, "new approval binding differs")
    fixed_read(approval_path.with_name("approved-proposal.original.md"), PROPOSAL)
    previous, retained, invocation, preflight_stdout, preflight_stderr = verify_previous_attempt(root)
    old_case = strict_json(fixed_read(original["case_path"], RC3_CASE))
    intent = strict_json(fixed_read(original["command_path"], retained["intent"]["sha256"]))
    command = intent["request"]
    require(sha(canonical(command)) == previous["request_digest"] and set(command) == {"run_id", "unknown_digest", "expected_version", "idempotency_key"},
            "exact original four-field command required")
    originals = {name: fixed_read(value["path"], value["sha256"]) for name, value in old_case["original"].items()}
    live = verify_live_observation(root, old_case, strict_json(originals["manifest"]), strict_json(originals["journal"]))
    case = deepcopy(old_case)
    case["approval"] = {"path": str(approval_path), "sha256": APPROVAL}
    case["original"]["manifest"]["path"] = str(target / "inputs/manifest.json")
    case_raw = raw_json(case)
    control_old = strict_json(fixed_read(root / "management-recovery/rc3-v1/control-settings.json"))
    supervisor_old = strict_json(fixed_read(root / "management-recovery/rc3-v1/supervisor-settings.json"))
    client = strict_json(fixed_read(root / "management-recovery/rc3-v1/operator-client.json"))
    old_preparation = strict_json(fixed_read(root / "management-recovery/rc3-v1/preparation-manifest.json"))
    for name in ("control-settings.json", "supervisor-settings.json", "operator-client.json"):
        path = root / "management-recovery/rc3-v1" / name
        require(sha(fixed_read(path)) == old_preparation["files"][str(path)], "original prepared manager identity input changed")
    require(old_preparation["case_sha256"] == RC3_CASE and client["scope_id"] == SCOPE
        and control_old["allowed_fingerprints"] == ["713d6710e3425988e996fa6550544d07cac7c2840173681624f780159e6e0c77"],
        "original operator Scope or identity differs")
    common = {"mode": MODE, "owned_root": str(root), "platform_root": str(platform), "baseline_path": str(baseline),
        "case_path": str(target / "case.json"), "case_sha256": sha(case_raw), "receipt_public_key": control_old["receipt_public_key"]}
    control = {key: control_old[key] for key in ("profile", "registry_path", "registry_sha256", "db_file", "receipt_public_key",
        "grant_public_key", "evidence_root", "intake_root", "cert", "key", "ca", "allowed_fingerprints", "source_platform_root", "source_baseline_path")}
    control.update(common, host="127.0.0.1", port=18555, management_supervisor_url="https://127.0.0.1:18556",
        supervisor_proof_root=str(target / "supervisor-proof"), management_proof_root=str(target / "control-proof"))
    supervisor = {key: supervisor_old[key] for key in ("cert", "key", "ca", "receipt_private_key", "allowed_control_fingerprints")}
    supervisor.update(common, proof_root=str(target / "supervisor-proof"), docker_config_dir=str(target / "docker-config"),
        host="127.0.0.1", port=18556, cli_timeout_seconds=10)
    # Keep the original command bytes from the signed RC3 proof; no new CAS or
    # idempotency key is invented to make an external-state change pass.
    command_raw = fixed_read(original["proof_root"] / "request.json")
    require(strict_json(command_raw) == command, "original signed command differs from durable intent")
    output = {target / "inputs/manifest.json": originals["manifest"], target / "case.json": case_raw,
        target / "control-settings.json": raw_json(control), target / "supervisor-settings.json": raw_json(supervisor),
        target / "operator-client.json": raw_json(client), target / "original-management-command.json": command_raw,
        target / "preflight/rc3-unissued.stdout.json": preflight_stdout,
        target / "preflight/rc3-unissued.stderr.txt": preflight_stderr,
        target / "preflight/live-full-verification.json": raw_json(live)}
    # All authorization/preflight checks above precede the first output write.
    for path, raw in output.items():
        exclusive(path, raw)
    for name in ("supervisor-proof", "control-proof", "docker-config"):
        (target / name).mkdir(mode=0o700)
    require(load_case(control) == case, "new protected case did not match the prepared original inputs")
    result = {"schema": "d4-recovery-profile-preparation/v1", "revision": REVISION,
        "source_binding": case["source_release"], "management_binding": {"version": VERSION, **management},
        "case_sha256": sha(case_raw), "user_confirmation": {"path": str(approval_path), "sha256": APPROVAL},
        "prior_unissued_attempt": {"verification": previous, "originals": retained, "invocation": invocation},
        "live_precheck": live,
        "original_management_command": {"path": str(target / "original-management-command.json"), "sha256": sha(command_raw),
            "canonical_digest": previous["request_digest"]},
        "files": {str(path): sha(raw) for path, raw in output.items()}, "services_started": False,
        "database_mutations": 0, "container_actions": 0, "business_actions": 0}
    exclusive(target / "preparation-manifest.json", raw_json(result))
    print(json.dumps({"prepared": True, "manifest": str(target / "preparation-manifest.json"),
        "original_management_command": result["original_management_command"], "services_started": False,
        "database_mutations": 0, "container_actions": 0}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "platform-root", "baseline-path"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    if not args.execute:
        print(json.dumps({"prepared_only": True, "side_effects": "none", "revision": REVISION})); return
    prepare(args)


if __name__ == "__main__":
    main()
