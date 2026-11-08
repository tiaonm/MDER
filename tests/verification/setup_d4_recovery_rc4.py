"""Start only the newly approved RC4 single-case management pair.

Inert without --execute. No migration, Run resolution, target start or stop
entry exists. The old five-migration history is checked READ ONLY with the
exact original admin file, which is never mounted into either service.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
import json
import socket
import sys
from uuid import uuid4

from prepare_d4_profile import checked_root
from prepare_d4_recovery_profile_rc4 import (APPROVAL, PROPOSAL, RC3_CASE, RC3_BASELINE, RC4_BASELINE, VERSION, REVISION,
    original_attempt_paths, verify_live_observation)
from setup_d4_linux import process_identity, read, save
from setup_d4_recovery import (RecoverySetup, ROOT, IMAGE, MODE, MIGRATION, private_database,
    migration_plan, require, sha)


def check_preparation(operator, manifest):
    """Recheck every generated and retained source byte before starting services."""
    profile = operator.profile
    expected_outputs = {str(profile / value) for value in ("inputs/manifest.json", "case.json", "control-settings.json",
        "supervisor-settings.json", "operator-client.json", "original-management-command.json",
        "preflight/rc3-unissued.stdout.json", "preflight/rc3-unissued.stderr.txt", "preflight/live-full-verification.json")}
    require(manifest.get("schema") == "d4-recovery-profile-preparation/v1" and manifest.get("revision") == REVISION
        and manifest.get("case_sha256") == operator.control["case_sha256"]
        and set(manifest.get("files", {})) == expected_outputs
        and manifest.get("management_binding", {}).get("version") == VERSION
        and manifest["management_binding"]["baseline_sha256"] == operator.new_release["baseline_sha256"]
        and manifest.get("source_binding") == operator.source,
        "exact RC4 preparation binding required")
    for path, digest in manifest["files"].items():
        require(sha(operator.checked(path).read_bytes()) == digest, "prepared RC4 profile original changed")
    prior = manifest["prior_unissued_attempt"]
    original_paths = original_attempt_paths(operator.root)
    from run_d4_checks import bootstrap_release
    require(bootstrap_release(original_paths["platform_root"], original_paths["baseline_path"]) == RC3_BASELINE,
        "retained historical RC3 archive changed")
    require(prior["originals"]["case"] == {"path": str(original_paths["case_path"]), "sha256": RC3_CASE},
        "historical RC3 case reference differs")
    expected_refs = {"case": original_paths["case_path"], "intent": original_paths["command_path"],
        "envelope": original_paths["proof_root"] / "proof-envelope.json"}
    for name, expected in expected_refs.items():
        item = prior["originals"][name]
        require(item["path"] == str(expected) and sha(operator.checked(expected).read_bytes()) == item["sha256"],
            "retained historical management original changed")
    prior_files = prior["originals"]["signed_files"]
    from verify_d4_unissued_management_attempt import NAMES
    require(type(prior_files) is list and len(prior_files) == 8
        and {item["path"] for item in prior_files} == {str(original_paths["proof_root"] / name) for name in NAMES},
        "retained pre-dispatch eight-file set differs")
    actual = {p.name for p in operator.checked(original_paths["proof_root"], directory=True).iterdir()}
    require(actual == NAMES | {"proof-envelope.json"}, "historical management directory gained a dispatch or another file")
    for item in prior_files:
        require(sha(operator.checked(item["path"]).read_bytes()) == item["sha256"], "retained signed pre-dispatch file changed")
    checked = prior["verification"]
    from run_d4_checks import canonical, strict_json
    require(strict_json(operator.checked(profile / "preflight/rc3-unissued.stdout.json").read_bytes()) == checked,
        "historical verification projection differs from actual verifier output")
    verifier_path = Path(__file__).with_name("verify_d4_unissued_management_attempt.py")
    require(sha(verifier_path.read_bytes()) == prior["invocation"]["verifier_sha256"], "historical verifier tool changed")
    require(checked["verified"] is True and checked["remove_dispatch_proved_absent"] is True
        and checked["both_original_inspects_full_spec_verified"] is True and checked["only_mounts_order_differs"] is True
        and checked["signed_file_count"] == 8 and checked["case_sha256"] == RC3_CASE,
        "mandatory historical unissued-attempt preflight is absent")
    command = manifest["original_management_command"]
    require(command["path"] == str(profile / "original-management-command.json")
        and command["sha256"] == manifest["files"][command["path"]], "original management command source differs")
    raw_command = operator.checked(command["path"]).read_bytes()
    require(sha(canonical(strict_json(raw_command))) == command["canonical_digest"] == checked["request_digest"]
        and raw_command == operator.checked(original_paths["proof_root"] / "request.json").read_bytes(),
        "the original four-field management command changed")
    for path, digest in ((operator.case["approval"]["path"], APPROVAL),
        (Path(operator.case["approval"]["path"]).with_name("approved-proposal.original.md"), PROPOSAL)):
        require(sha(operator.checked(path).read_bytes()) == digest, "RC4 authorization original changed")
    original_case = strict_json(operator.checked(original_paths["case_path"]).read_bytes())
    original_manifest = strict_json(operator.checked(original_case["original"]["manifest"]["path"]).read_bytes())
    original_journal = strict_json(operator.checked(original_case["original"]["journal"]["path"]).read_bytes())
    live = verify_live_observation(operator.root, original_case, original_manifest, original_journal)
    require(live == manifest["live_precheck"], "pinned live full-spec verification differs")


def verify_history(db, expected):
    """Read-only catalog verifier; it never executes migration text."""
    identity = db.execute("SELECT current_database(),current_user,current_setting('transaction_read_only')").fetchone()
    require(identity == ("quality_d4_rc2", "d4_admin", "on"), "history audit requires the original database, exact role and READ ONLY transaction")
    history = dict(db.execute("SELECT name,sha256 FROM public.d4_migration_history ORDER BY name").fetchall())
    require(history == expected, "existing five-migration history differs; no migration or privilege repair is attempted")
    privileges = db.execute("SELECT has_table_privilege('d2_control','d2.d4_resolutions','SELECT'),has_table_privilege('d2_control','d2.d4_resolutions','INSERT'),has_table_privilege('d2_control','d2.d4_resolutions','UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')").fetchone()
    require(privileges == (True, True, False), "management fact runtime privileges differ")
    triggers = db.execute("SELECT count(*) FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid WHERE t.tgrelid='d2.d4_resolutions'::regclass AND NOT t.tgisinternal AND t.tgenabled='O' AND p.proname='immutable_row'").fetchone()[0]
    require(triggers == 1, "management fact immutable trigger missing")
    return history


class RC4RecoverySetup(RecoverySetup):
    """Reuse only the prior exact lifecycle/mount policy, never its RC3 action."""
    def __init__(self, args):
        require(sys.platform == "linux" and sys.version_info[:2] == (3, 12), "prepared Linux Python 3.12 required")
        self.args, self.root = args, checked_root(args.root)
        require(self.root == ROOT and args.service_image == IMAGE and args.action == "start", "only the fixed RC4 start preparation is allowed")
        self.profile = self.root / "management-recovery" / REVISION
        self.control_path, self.supervisor_path = Path(args.control_settings), Path(args.supervisor_settings)
        require(self.control_path == self.profile / "control-settings.json"
            and self.supervisor_path == self.profile / "supervisor-settings.json", "only the prepared RC4 manager pair settings are allowed")
        from run_d4_checks import bootstrap_release
        self.platform = self.root / "releases/platform-0.4.0rc4"
        baseline = self.root / "baselines/platform-0.4.0rc4.json"
        require(bootstrap_release(self.platform, baseline) == RC4_BASELINE, "the original frozen RC4 baseline differs")
        sys.path.insert(0, str(self.platform / "src"))
        from quality_platform import __version__
        from quality_platform.d4_recovery_control import load_case
        from quality_platform.release import regular_path, verify_release
        self.regular_path = regular_path
        require(__version__ == VERSION, "the actual trusted interpreter must import the frozen RC4 release")
        self.control = read(self.checked(self.control_path))
        require(self.control["platform_root"] == str(self.platform) and self.control["baseline_path"] == str(baseline)
            and Path(self.control["case_path"]) == self.profile / "case.json", "fixed frozen RC4 profile paths required")
        self.new_release = verify_release(self.platform, baseline)
        require(self.control["mode"] == MODE and self.control["host"] == "127.0.0.1" and self.control["port"] == 18555,
            "fixed management Control profile required")
        require(not any(name in self.control for name in ("grant_private_key", "receipt_private_key", "credential_registry_path")),
            "Control must not receive Grant, producer or target private credentials")
        self.case = load_case(self.control)
        require(Path(self.case["approval"]["path"]) == self.root / "approvals/mount-order-unissued-v1/confirmation.json"
            and self.case["approval"]["sha256"] == APPROVAL, "new exact approved RC4 case required")
        self.source = self.case["source_release"]
        require(Path(self.source["platform_root"]) == self.root / "releases/platform-0.4.0rc2"
            and Path(self.source["baseline_path"]) == self.root / "baselines/platform-0.4.0rc2.json", "fixed original RC2 release required")
        self.old_release = verify_release(self.checked(self.source["platform_root"], directory=True), self.checked(self.source["baseline_path"]))
        require(self.old_release["baseline_sha256"] == self.source["baseline_sha256"] and self.source["version"] == "0.4.0rc2",
            "original execution release binding differs")
        self.old_migrations, new_sql = migration_plan(self.platform, Path(self.source["platform_root"]))
        self.expected_history = {**self.old_migrations, MIGRATION: sha(new_sql)}
        require(Path(self.control["db_file"]) == self.root / "control-secrets/rc2/db.json"
            and Path(self.control["evidence_root"]) == self.root / "store/rc2"
            and Path(self.control["intake_root"]) == self.root / "intake/rc2", "only original runtime database/store/intake are allowed")
        require(sha(self.checked(self.control["registry_path"]).read_bytes()) == self.control["registry_sha256"], "registered original source changed")
        self.supervisor = read(self.checked(self.supervisor_path))
        require(self.supervisor["mode"] == MODE and self.supervisor["host"] == "127.0.0.1" and self.supervisor["port"] == 18556
            and all(self.supervisor[key] == self.control[key] for key in ("case_path", "case_sha256", "platform_root", "baseline_path", "receipt_public_key")),
            "manager pair and protected proof source differ")
        require(not any(key in self.supervisor for key in ("db_file", "grant_private_key", "grant_public_key", "credential_registry_path")),
            "Supervisor must not receive database, Grant or target credentials")
        check_preparation(self, read(self.checked(self.profile / "preparation-manifest.json")))
        self.history_admin = Path(args.history_admin_file or "")
        require(self.history_admin == self.root / "preparation-secrets/rc2/db-admin.json", "exact original history-only admin file required")
        self.checked(self.history_admin)
        self.events = self.root / "operator-events" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-recovery-rc4-") + uuid4().hex[:8])
        self.events.mkdir(mode=0o700, parents=True, exist_ok=False)
        config = self.events / "docker-config"; config.mkdir(mode=0o700)
        self.env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(config), "LANG": "C.UTF-8",
            "DOCKER_HOST": "unix:///var/run/docker.sock", "DOCKER_CONFIG": str(config)}
        self.sequence, self.plans = 0, {}

    def check_source_history(self):
        import psycopg
        admin = read(self.checked(self.history_admin))
        private_database(admin, "d4_admin")
        try:
            with psycopg.connect(**admin, connect_timeout=5,
                    options="-c lock_timeout=5s -c statement_timeout=10s -c default_transaction_read_only=on") as db:
                db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                history = verify_history(db, self.expected_history)
        finally:
            admin.clear()
        save(self.events / "source-history-read-only.json", {"schema": "d4-rc4-source-history-read-only/v1",
            "database": "quality_d4_rc2", "history": history, "source_release": self.old_release,
            "management_release": self.new_release, "database_mutations": 0, "admin_mounted_into_service": False})

    def start(self):
        self.check_source_history()  # The first daemon call is after this read-only gate.
        plans = [("recovery-rc4-supervisor", True, 18556), ("recovery-rc4-control", False, 18555)]
        for role, supervisor, port in plans:
            if not self.handle_path(role).exists():
                with socket.socket() as probe:
                    probe.bind(("127.0.0.1", port))
            self.service_plan(supervisor)
        self.image(IMAGE)
        services = []
        for role, supervisor, port in plans:
            options, command, mounts = self.service_plan(supervisor)
            require(self.history_admin not in mounts, "history credential cannot enter a persistent service")
            self.plans[role] = (command, mounts)
            handle, actual = self.create_service(role, IMAGE, options, command)
            require(actual["State"]["Running"] is True and actual["State"]["Pid"] > 0,
                "new exact management service did not remain running")
            process = process_identity(actual["State"]["Pid"])
            require(process is not None, "operator needs the exact new service host PID identity")
            services.append({"role": role, "handle": handle, "process": process, "port": port,
                "settings": str(self.supervisor_path if supervisor else self.control_path)})
        save(self.events / "management-start-result.json", {"schema": "d4-recovery-stack-start/v1", "revision": REVISION,
            "case_sha256": self.control["case_sha256"], "services": services,
            "run_resolution_performed": False, "original_services_touched": False, "rc3_services_touched": False})
        print(json.dumps({"started": True, "revision": REVISION, "services": [item["role"] for item in services], "events": str(self.events)}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start",))
    for name in ("root", "control-settings", "supervisor-settings", "service-image"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--history-admin-file")
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    if not args.execute:
        print(json.dumps({"prepared_only": True, "action": "start", "side_effects": "none", "revision": REVISION})); return
    RC4RecoverySetup(args).start()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        reason = str(exc) if type(exc) in {ValueError, RuntimeError} else "controlled RC4 preparation failed; original files and exact handles retained"
        print(json.dumps({"ok": False, "error": getattr(exc, "code", type(exc).__name__), "reason": reason}), file=sys.stderr)
        raise SystemExit(1) from None
