# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Pure preparation-policy checks; no VM, daemon, PostgreSQL or service launch."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import json
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
sys.path.insert(0,str(Path(__file__).resolve().parents[2] / "platform/src"))
import setup_d4_recovery as setup
from quality_platform.release import regular_path


class RecoverySetupTests(unittest.TestCase):
    def fixture(self, root):
        root = Path(root)
        operator = setup.RecoverySetup.__new__(setup.RecoverySetup)
        operator.root = root
        operator.regular_path = regular_path
        operator.profile = root / "management-recovery/rc3-v1"
        operator.platform = root / "releases/new"
        old = root / "releases/old"
        def file(path, value=b"original"):
            path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(value);return str(path)
        def folder(path):path.mkdir(parents=True,exist_ok=True);return str(path)
        folder(operator.platform);folder(old)
        operator.control_path = Path(file(operator.profile / "control-settings.json"))
        operator.supervisor_path = Path(file(operator.profile / "supervisor-settings.json"))
        proposal = b"approved original proposal"
        proposal_path = operator.profile / "approval/approved-proposal.original.md"
        file(proposal_path,proposal)
        approval = file(proposal_path.with_name("confirmation.json"),json.dumps({"proposal_original_sha256":setup.sha(proposal)}).encode())
        shared = {"baseline_path":file(root/"baselines/new.json"),"case_path":file(operator.profile/"case.json"),"receipt_public_key":file(root/"control-private/receipt-public.pem")}
        operator.control = {**shared,"cert":file(root/"control-private/cert.pem"),"key":file(root/"control-private/key.pem"),"ca":file(root/"control-private/ca.pem"),
            "db_file":file(root/"control-private/db.json"),"grant_public_key":file(root/"control-private/grant-public.pem"),"registry_path":file(root/"registry.json"),
            "intake_root":folder(root/"intake"),"evidence_root":folder(root/"store"),"management_proof_root":folder(operator.profile/"control-proof"),"supervisor_proof_root":folder(operator.profile/"supervisor-proof")}
        operator.supervisor = {**shared,"cert":file(root/"supervisor-private/cert.pem"),"key":file(root/"supervisor-private/key.pem"),"ca":file(root/"supervisor-private/ca.pem"),
            "receipt_private_key":file(root/"supervisor-private/receipt-private.pem"),"proof_root":str(operator.profile/"supervisor-proof"),"docker_config_dir":folder(operator.profile/"docker-config")}
        operator.source = {"platform_root":str(old),"baseline_path":file(root/"baselines/old.json")}
        operator.case = {"approval":{"path":approval},"original":{n:{"path":file(root/"original"/(n+".json"))} for n in ("manifest","unknown","journal")},
            "original_supervisor":{"source_root":folder(root/"project-source"),"runs_root":folder(root/"old-runs")}}
        return operator

    def test_default_cli_does_not_construct_operator_or_read_settings(self):
        argv = ["setup_d4_recovery.py","start","--root","/unreadable","--control-settings","/missing.json","--service-image","unprepared"]
        output = StringIO()
        with patch.object(sys,"argv",argv),patch.object(setup,"RecoverySetup",side_effect=AssertionError("no I/O")) as create,redirect_stdout(output):
            setup.main()
        create.assert_not_called()
        self.assertEqual(json.loads(output.getvalue())["side_effects"],"none")

    def test_control_mounts_only_exact_control_material_and_no_docker_or_whole_private_directory(self):
        with tempfile.TemporaryDirectory() as root:
            operator = self.fixture(root)
            options,command,mounts = operator.service_plan(False)
            self.assertIn("quality_platform.d4_recovery_control",command)
            self.assertFalse(any("docker.sock" in str(path) for path in mounts))
            self.assertFalse(any(path.name in {"grant-private.pem","receipt-private.pem","credentials.json"} for path in mounts))
            self.assertNotIn(operator.root,mounts)
            self.assertNotIn(operator.root/"control-private",mounts)
            self.assertEqual({str(p) for p,rw in mounts.items() if rw},{operator.control["evidence_root"],operator.control["management_proof_root"]})
            self.assertFalse(mounts[Path(operator.control["supervisor_proof_root"])])
            self.assertIn("--cap-drop",options)
            self.assertNotIn("--pid",options)
            self.assertNotIn("--cap-add",options)

    def test_supervisor_has_precise_socket_and_own_writes_without_database_grant_or_host_pid(self):
        with tempfile.TemporaryDirectory() as root:
            operator = self.fixture(root)
            options,command,mounts = operator.service_plan(True)
            self.assertIn("quality_platform.d4_recovery_proof",command)
            self.assertNotIn(Path(operator.control["db_file"]),mounts)
            self.assertNotIn(Path(operator.control["grant_public_key"]),mounts)
            self.assertNotIn(Path(operator.control["management_proof_root"]),mounts)
            self.assertNotIn("--pid",options)
            self.assertNotIn("--cap-add",options)
            self.assertEqual({str(p) for p,rw in mounts.items() if rw},{operator.supervisor["proof_root"],operator.supervisor["docker_config_dir"],str(Path("/var/run/docker.sock"))})
            self.assertFalse(mounts[Path("/usr/bin/docker")])

    def test_file_mount_cannot_be_replaced_by_a_directory_or_whole_owned_root(self):
        with tempfile.TemporaryDirectory() as root:
            operator = self.fixture(root)
            operator.control["db_file"] = operator.root
            with self.assertRaises(ValueError):operator.service_plan(False)
            operator.control["db_file"] = operator.root/"control-private"
            from quality_platform.release import ReleaseError
            with self.assertRaises(ReleaseError):operator.service_plan(False)

    def test_changed_approved_proposal_blocks_before_service_creation(self):
        with tempfile.TemporaryDirectory() as root:
            operator = self.fixture(root)
            Path(operator.case["approval"]["path"]).with_name("approved-proposal.original.md").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError,"approved proposal changed"):operator.service_plan(True)

    def test_migration_plan_requires_all_four_original_bytes_and_only_new_fifth_sql(self):
        with tempfile.TemporaryDirectory() as root:
            root=Path(root);old=root/"old";new=root/"new"
            for directory in (old,new):(directory/"migrations").mkdir(parents=True)
            names=("0001_d2.sql","0002_d2_constraints.sql","0003_d3.sql","0004_d4.sql")
            for name in names:
                for directory in (old,new):(directory/"migrations"/name).write_bytes(name.encode())
            sql=b"CREATE TABLE approved_append_only_fact;"
            (new/"migrations"/setup.MIGRATION).write_bytes(sql)
            previous,current=setup.migration_plan(new,old)
            self.assertEqual(set(previous),set(names));self.assertEqual(current,sql)
            (new/"migrations"/names[0]).write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError,"old migration bytes changed"):setup.migration_plan(new,old)

    def test_source_migration_credentials_cannot_select_new_database_or_admin_as_runtime(self):
        correct={"host":"127.0.0.1","port":15442,"dbname":"quality_d4_rc2","user":"d4_admin","password":"component-only"}
        setup.private_database(correct,"d4_admin")
        for update in ({"dbname":"quality_d4_rc3"},{"host":"192.168.199.130"},{"port":5432},{"user":"d2_control"}):
            with self.assertRaises(ValueError):setup.private_database({**correct,**update},"d4_admin")


if __name__=="__main__":unittest.main()
