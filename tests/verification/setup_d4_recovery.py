"""External, single-case RC3 management stack preparation; default is no I/O.

Run only from the already prepared trusted Linux Python environment. This tool
adds migration 0005 to the original RC2 database or starts two fixed management
services. It never resolves the Run, starts a target, retires old services, or
receives a private credential in a CLI argument.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import os
import socket
import sys
from uuid import uuid4

from prepare_d4_profile import checked_root, SESSION
from setup_d4_linux import Operator, process_identity, read, save

ROOT = Path("/srv/quality-platform-d4-6a76cca0b89a")
IMAGE = "sha256:aa6165a73333b3bca23dcaf440e3ba98751da2f052ad76df766fae380c716bea"
MODE = "d4-created-never-started-management/v1"
REVISION = "rc3-v1"
MIGRATION = "0005_d4_resolution.sql"


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def private_database(value, role):
    require(type(value) is dict and set(value) == {"host", "port", "dbname", "user", "password"}, "exact private database fields required")
    require({k:value[k] for k in ("host", "port", "dbname", "user")} == {
        "host":"127.0.0.1", "port":15442, "dbname":"quality_d4_rc2", "user":role}, "only the original RC2 database and exact role are allowed")
    require(type(value["password"]) is str and value["password"], "private database credential is not prepared")


def migration_plan(platform, source_platform):
    """New frozen SQL only; old migrations must still match original RC2."""
    original = sorted((source_platform / "migrations").glob("*.sql"))
    require([p.name for p in original] == ["0001_d2.sql", "0002_d2_constraints.sql", "0003_d3.sql", "0004_d4.sql"], "original four-migration set changed")
    old = {}
    for path in original:
        raw = path.read_bytes()
        require((platform / "migrations" / path.name).read_bytes() == raw, "old migration bytes changed in management release")
        old[path.name] = sha(raw)
    path = platform / "migrations" / MIGRATION
    return old, path.read_bytes()


class RecoverySetup(Operator):
    def __init__(self, args):
        require(sys.platform == "linux" and sys.version_info[:2] == (3,12), "prepared Linux Python 3.12 required")
        self.args, self.root = args, checked_root(args.root)
        require(self.root == ROOT and args.service_image == IMAGE, "only the fixed task root and trusted immutable image are allowed")
        self.profile = self.root / "management-recovery" / REVISION
        self.control_path = Path(args.control_settings)
        require(self.control_path == self.profile / "control-settings.json", "only the prepared recovery Control settings are allowed")
        self.control = read(self.control_path)
        self.platform = Path(self.control["platform_root"])
        require(self.platform == self.root / "releases/platform-0.4.0rc3", "only the new RC3 archive is allowed")
        sys.path.insert(0,str(self.platform / "src"))
        from quality_platform import __version__
        from quality_platform.d4_recovery_control import load_case
        from quality_platform.release import regular_path, verify_release
        self.regular_path = regular_path
        require(__version__ == "0.4.0rc3", "the actual trusted interpreter must import the frozen management release")
        self.checked(self.control_path)
        require(Path(self.control["case_path"]) == self.profile / "case.json", "fixed protected management case path required")
        self.new_release = verify_release(self.platform, self.checked(self.control["baseline_path"]))
        require(self.control["mode"] == MODE and self.control["host"] == "127.0.0.1" and self.control["port"] == 18555, "fixed management Control profile required")
        require("grant_private_key" not in self.control and "receipt_private_key" not in self.control, "Control profile must not carry producer or Grant private keys")
        self.case = load_case(self.control)
        self.source = self.case["source_release"]
        require(Path(self.source["platform_root"]) == self.root / "releases/platform-0.4.0rc2"
            and Path(self.source["baseline_path"]) == self.root / "baselines/platform-0.4.0rc2.json", "fixed original release paths required")
        self.old_release = verify_release(self.checked(self.source["platform_root"], directory=True), self.checked(self.source["baseline_path"]))
        require(self.old_release["baseline_sha256"] == self.source["baseline_sha256"] and self.source["version"] == "0.4.0rc2", "source execution release binding differs")
        self.old_migrations, self.new_sql = migration_plan(self.platform, Path(self.source["platform_root"]))
        manifest = read(self.profile / "preparation-manifest.json")
        require(manifest["schema"] == "d4-recovery-profile-preparation/v1" and manifest["case_sha256"] == self.control["case_sha256"]
            and manifest["files"][str(self.control_path)] == sha(self.control_path.read_bytes()), "prepared management profile changed")
        require(Path(self.control["db_file"]) == self.root / "control-secrets/rc2/db.json", "only the exact original runtime DB file is allowed")
        require(Path(self.control["evidence_root"]) == self.root / "store/rc2" and Path(self.control["intake_root"]) == self.root / "intake/rc2", "only the original RC2 evidence and intake directories are allowed")
        require(sha(self.checked(self.control["registry_path"]).read_bytes()) == self.control["registry_sha256"], "original registered source file changed")
        self.supervisor = None
        if args.action == "start":
            self.supervisor_path = Path(args.supervisor_settings or "")
            require(self.supervisor_path == self.profile / "supervisor-settings.json", "only the prepared recovery Supervisor settings are allowed")
            self.supervisor = read(self.checked(self.supervisor_path))
            require(manifest["files"][str(self.supervisor_path)] == sha(self.supervisor_path.read_bytes()), "prepared Supervisor settings changed")
            require(self.supervisor["mode"] == MODE and self.supervisor["host"] == "127.0.0.1" and self.supervisor["port"] == 18556
                and self.supervisor["case_path"] == self.control["case_path"] and self.supervisor["case_sha256"] == self.control["case_sha256"]
                and self.supervisor["platform_root"] == self.control["platform_root"] and self.supervisor["baseline_path"] == self.control["baseline_path"]
                and self.supervisor["receipt_public_key"] == self.control["receipt_public_key"], "manager pair and proof source differ")
            require(not any(k in self.supervisor for k in ("db_file","grant_private_key","grant_public_key","credential_registry_path")), "Supervisor must not receive database, Grant or target credential materials")
        self.events = self.root / "operator-events" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-recovery-") + uuid4().hex[:8])
        self.events.mkdir(mode=0o700,parents=True,exist_ok=False)
        config = self.events / "docker-config"
        config.mkdir(mode=0o700)
        self.env = {"PATH":"/usr/sbin:/usr/bin:/sbin:/bin", "HOME":str(config), "LANG":"C.UTF-8", "DOCKER_HOST":"unix:///var/run/docker.sock", "DOCKER_CONFIG":str(config)}
        self.sequence = 0
        self.plans = {}

    def checked(self, value, *, directory=False):
        path = Path(value)
        require(path.is_absolute() and path != self.root and path.is_relative_to(self.root) and ".." not in path.parts, "management input must be an exact owned child")
        return self.regular_path(path,directory=directory)

    def migrate_source(self):
        import psycopg
        require(self.args.admin_file is not None and Path(self.args.admin_file) == self.root / "preparation-secrets/rc2/db-admin.json", "explicit exact original RC2 admin file required")
        admin_path = self.checked(self.args.admin_file)
        admin = read(admin_path)
        runtime = read(self.checked(self.control["db_file"]))["control"]
        private_database(admin,"d4_admin")
        private_database(runtime,"d2_control")
        digest = sha(self.new_sql)
        with psycopg.connect(**admin,connect_timeout=5,options="-c lock_timeout=5s -c statement_timeout=10s") as db:
            identity = db.execute("SELECT current_database(),current_user").fetchone()
            require(identity == ("quality_d4_rc2","d4_admin"), "migration connected to a different database or role")
            locked = db.execute("SELECT pg_try_advisory_xact_lock(hashtextextended('d4-single-created-never-started-migration',0))").fetchone()[0]
            require(locked is True, "original database migration is busy; no retry")
            history = dict(db.execute("SELECT name,sha256 FROM public.d4_migration_history ORDER BY name").fetchall())
            require(set(history) in (set(self.old_migrations),set(self.old_migrations)|{MIGRATION}), "original migration history contains a missing or unexpected row")
            require(all(history[name] == value for name,value in self.old_migrations.items()), "original migration history digest differs")
            replayed = MIGRATION in history
            if replayed:
                require(history[MIGRATION] == digest,"applied management migration bytes changed")
            else:
                require(db.execute("SELECT to_regclass('d2.d4_resolutions')").fetchone()[0] is None,"unregistered management table already exists")
                db.execute(self.new_sql.decode("utf-8"))
                db.execute("INSERT INTO public.d4_migration_history(name,sha256) VALUES(%s,%s)",(MIGRATION,digest))
            privileges = db.execute("SELECT has_table_privilege('d2_control','d2.d4_resolutions','SELECT'),has_table_privilege('d2_control','d2.d4_resolutions','INSERT'),has_table_privilege('d2_control','d2.d4_resolutions','UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')").fetchone()
            require(privileges == (True,True,False),"management fact table runtime privileges differ")
            triggers = db.execute("SELECT count(*) FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid WHERE t.tgrelid='d2.d4_resolutions'::regclass AND NOT t.tgisinternal AND t.tgenabled='O' AND p.proname='immutable_row'").fetchone()[0]
            require(triggers == 1,"management fact immutable trigger missing")
        admin.clear(); runtime.clear()
        result = {"schema":"d4-recovery-source-migration/v1","database":"quality_d4_rc2","migration":MIGRATION,"sha256":digest,"replayed":replayed,"old_four_not_replayed":self.old_migrations,"source_release":self.old_release,"management_release":self.new_release,"case_sha256":self.control["case_sha256"],"run_closeout_performed":False}
        save(self.events / "migration-result.json",result)
        print(json.dumps({"migrated":True,"migration":MIGRATION,"replayed":replayed,"events":str(self.events)}))

    def service_plan(self, supervisor):
        settings = self.supervisor if supervisor else self.control
        settings_path = self.supervisor_path if supervisor else self.control_path
        mounts = {}
        def mount(value, *, writable=False, directory=False):
            path = self.checked(value,directory=directory)
            require(path not in mounts or mounts[path] == writable,"conflicting exact service mount")
            mounts[path] = writable
        for value in (self.platform,self.source["platform_root"]):mount(value,directory=True)
        for value in (self.control["baseline_path"],self.source["baseline_path"],settings_path,self.control["case_path"],self.case["approval"]["path"],settings["receipt_public_key"],settings["cert"],settings["key"],settings["ca"]):
            mount(value)
        approval = read(self.case["approval"]["path"])
        proposal = Path(self.case["approval"]["path"]).with_name("approved-proposal.original.md")
        require(sha(self.checked(proposal).read_bytes()) == approval["proposal_original_sha256"],"original approved proposal changed")
        mount(proposal)
        for item in self.case["original"].values():mount(item["path"])
        if supervisor:
            require(Path(settings["proof_root"]) == self.profile / "supervisor-proof" and Path(settings["docker_config_dir"]) == self.profile / "docker-config", "fixed Supervisor management writable roots required")
            for value in self.case["original_supervisor"].values():mount(value,directory=True)
            mount(settings["receipt_private_key"])
            mount(settings["proof_root"],writable=True,directory=True)
            mount(settings["docker_config_dir"],writable=True,directory=True)
        else:
            require(Path(settings["management_proof_root"]) == self.profile / "control-proof" and Path(settings["supervisor_proof_root"]) == self.profile / "supervisor-proof", "fixed Control management proof roots required")
            for name in ("db_file","grant_public_key","registry_path"):mount(settings[name])
            for name in ("intake_root","supervisor_proof_root"):mount(settings[name],directory=True)
            for name in ("evidence_root","management_proof_root"):mount(settings[name],writable=True,directory=True)
        options = ["--read-only","--user","0:0","--cap-drop","ALL","--ipc","none","--cgroupns","private","--memory","512m","--pids-limit","128","--cpus","1","--workdir","/","--entrypoint","/usr/local/bin/python3.12","--env","PYTHONPATH="+str(self.platform / "src"),"--env","PYTHONDONTWRITEBYTECODE=1"]
        for path,writable in sorted(mounts.items(),key=lambda item:str(item[0])):
            options.extend(["--mount","type=bind,src="+str(path)+",dst="+str(path)+("" if writable else ",readonly")])
        if supervisor:
            options.extend(["--mount","type=bind,src=/usr/bin/docker,dst=/usr/bin/docker,readonly","--mount","type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock"])
            mounts[Path("/usr/bin/docker")] = False
            mounts[Path("/var/run/docker.sock")] = True
        module = "quality_platform.d4_recovery_proof" if supervisor else "quality_platform.d4_recovery_control"
        command = ["-B","-m",module,"--settings",str(settings_path)]
        return options,command,mounts

    def owned(self, record):
        actual = super().owned(record)
        expected = self.plans.get(record["role"])
        require(expected is not None,"unexpected management role")
        command,mounts = expected
        cfg,host = actual["Config"],actual["HostConfig"]
        require(cfg.get("Cmd") == command and cfg.get("Entrypoint") == ["/usr/local/bin/python3.12"] and cfg.get("User") == "0:0" and cfg.get("WorkingDir") == "/", "management process definition differs")
        require(host.get("ReadonlyRootfs") is True and host.get("NetworkMode") == "host" and host.get("CapDrop") == ["ALL"] and not host.get("CapAdd")
            and host.get("IpcMode") == "none" and host.get("PidMode") in ("",None) and host.get("CgroupnsMode") == "private"
            and host.get("PidsLimit") == 128 and host.get("Memory") == 512*1024*1024 and host.get("NanoCpus") == 1000000000
            and host.get("Privileged") is False and "no-new-privileges" in (host.get("SecurityOpt") or []), "management service isolation differs")
        actual_mounts = {Path(x["Destination"]):(Path(x["Source"]),x["RW"]) for x in actual["Mounts"]}
        require(len(actual_mounts)==len(actual["Mounts"])==len(mounts),"management mount count differs")
        for path,writable in mounts.items():
            require(path in actual_mounts and actual_mounts[path][1] == writable
                and actual_mounts[path][0].resolve() == path.resolve(),"management exact mount differs")
        return actual

    def start(self):
        # Prepared ports must both be unbound before any new create. Existing
        # exact handles are inspected/replayed, never started a second time.
        self.image(IMAGE)
        plans = [("recovery-supervisor",True,18556),("recovery-control",False,18555)]
        for role,is_supervisor,port in plans:
            if not self.handle_path(role).exists():
                with socket.socket() as probe:
                    probe.bind(("127.0.0.1",port))
            self.service_plan(is_supervisor)  # Check all mounts before either create.
        result = []
        for role,is_supervisor,port in plans:
            options,command,mounts = self.service_plan(is_supervisor)
            self.plans[role] = (command,mounts)
            handle,actual = self.create_service(role,IMAGE,options,command)
            require(actual["State"]["Running"] is True and actual["State"]["Pid"] > 0,"new exact management service did not remain running")
            identity = process_identity(actual["State"]["Pid"])
            require(identity is not None,"operator needs a view of the exact new service host PID for lifecycle evidence")
            result.append({"role":role,"handle":handle,"process":identity,"port":port,"settings":self.supervisor_path.as_posix() if is_supervisor else self.control_path.as_posix()})
        save(self.events / "management-start-result.json",{"schema":"d4-recovery-stack-start/v1","case_sha256":self.control["case_sha256"],"services":result,"run_resolution_performed":False,"original_services_touched":False})
        print(json.dumps({"started":True,"services":[x["role"] for x in result],"events":str(self.events)}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("migrate-source","start"))
    parser.add_argument("--root",required=True)
    parser.add_argument("--control-settings",required=True)
    parser.add_argument("--supervisor-settings")
    parser.add_argument("--service-image",required=True)
    parser.add_argument("--admin-file")
    parser.add_argument("--execute",action="store_true")
    args = parser.parse_args()
    if not args.execute:
        print(json.dumps({"prepared_only":True,"action":args.action,"side_effects":"none","scope":"approved original RC2 migration 0005 or fixed RC3 management stack; no Run recovery/stop"}))
        return
    operator = RecoverySetup(args)
    if args.action == "migrate-source":operator.migrate_source()
    else:operator.start()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Never print a driver/credential-object repr from this private loader.
        reason = str(exc) if type(exc) in {ValueError,RuntimeError} else "controlled preparation failed; originals and service handles retained"
        print(json.dumps({"ok":False,"error":getattr(exc,"code",type(exc).__name__),"reason":reason}),file=sys.stderr)
        raise SystemExit(1) from None
