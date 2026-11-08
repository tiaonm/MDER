# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Finite stop/cleanup contracts using controlled clocks and daemon doubles."""
from copy import deepcopy
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from quality_platform import d4_docker as docker
from quality_platform import d4_supervisor as supervisor
from quality_platform.d2_common import utcnow, verify
from verification import test_d4_docker as docker_fixtures
from verification import test_d4_supervisor as sup_fixtures


class Clock:
    def __init__(self):self.now = 0
    def monotonic(self):return self.now
    def advance(self, seconds):self.now += seconds


class StopDeadlineTests(unittest.TestCase):
    def daemon(self):
        fixture = docker_fixtures.D4DockerTests()
        fixture.setUp();self.addCleanup(fixture.tearDown)
        fixture.backend = fixture.new_backend(cli_timeout=10, stop_timeout=15)
        return fixture

    def operation(self):
        fixture = sup_fixtures.Fixture()
        fixture.setUp();self.addCleanup(fixture.doCleanups)
        return fixture, fixture.operation()

    def test_active_sut_and_helper_get_25_second_stop_rpc_not_ordinary_10(self):
        fixture = self.daemon()
        sut = fixture.create(role="sut");fixture.backend.start(sut)
        helper = fixture.backend.create(**fixture.create_args(role="helper", network_target=sut,
            operation_id=sut["binding"]["operation_id"]))["handle"];fixture.backend.start(helper)
        for handle in (sut, helper):self.assertTrue(fixture.backend.stop_owned(handle)["container_stop_confirmed"])
        stops = [(argv, kwargs) for argv, kwargs in fixture.fake.calls if argv[1:3] == ["container", "stop"]]
        self.assertEqual(len(stops), 2)
        self.assertTrue(all(kwargs["timeout"] == 25 and argv[3:5] == ["--time", "15"] for argv, kwargs in stops))
        self.assertTrue(all(kwargs["timeout"] == 10 for argv, kwargs in fixture.fake.calls if argv[1:3] != ["container", "stop"]))

    def test_stop_uncertainty_records_before_after_and_cli_then_retains_first_failure(self):
        fixture = self.daemon();handle = fixture.create();fixture.backend.start(handle)
        recorded = [];fixture.backend.stop_observer = recorded.append
        fixture.fake.stop_mode = "ack_but_running"
        with self.assertRaisesRegex(docker.DockerUnknown, "STOP_UNCONFIRMED"):
            fixture.backend.stop_owned(handle)
        first = deepcopy(recorded[0])
        self.assertTrue(first["before"]["running"]);self.assertTrue(first["after"]["running"])
        self.assertEqual(first["cli"]["returncode"], 0);self.assertFalse(first["confirmed"])
        fixture.fake.stop_mode = "normal";fixture.backend.stop_owned(handle)
        self.assertEqual(recorded[0], first);self.assertTrue(recorded[1]["confirmed"])
        self.assertNotIn("TARGET_PASSWORD", json.dumps(recorded))

    def test_exhausted_global_deadline_sends_no_stop_or_remove_and_never_resets(self):
        fixture = self.daemon();handle = fixture.create();fixture.backend.start(handle)
        clock = Clock();fixture.backend.set_cleanup_deadline(1)
        before = len(fixture.fake.calls)
        with patch.object(docker.time, "monotonic", side_effect=clock.monotonic):
            clock.now = 1
            with self.assertRaisesRegex(docker.DockerUnknown, "CLEANUP_DEADLINE"):
                fixture.backend.stop_owned(handle)
            with self.assertRaisesRegex(docker.DockerUnknown, "CLEANUP_DEADLINE"):
                fixture.backend.remove_owned(handle)
        self.assertEqual(len(fixture.fake.calls), before)
        with self.assertRaisesRegex(docker.DockerBackendError, "CANNOT_RESET"):
            fixture.backend.set_cleanup_deadline(181)

    def test_remaining_budget_clamps_stop_rpc_and_later_reads(self):
        fixture = self.daemon();handle = fixture.create();fixture.backend.start(handle)
        clock = Clock();fixture.backend.set_cleanup_deadline(20)
        with patch.object(docker.time, "monotonic", side_effect=clock.monotonic):
            fixture.backend.stop_owned(handle)
        stop = next(kwargs for argv, kwargs in fixture.fake.calls if argv[1:3] == ["container", "stop"])
        self.assertEqual(stop["timeout"], 20)
        self.assertTrue(all(kwargs["timeout"] <= 20 for argv, kwargs in fixture.fake.calls[-5:]))

    def test_remaining_shorter_than_daemon_grace_never_dispatches_stop(self):
        fixture = self.daemon();handle = fixture.create();fixture.backend.start(handle)
        clock = Clock();fixture.backend.set_cleanup_deadline(7)
        with patch.object(docker.time, "monotonic", side_effect=clock.monotonic):
            with self.assertRaises(docker.DockerUnknown) as caught:fixture.backend.stop_owned(handle)
        self.assertEqual(fixture.fake.mutations("stop"), 0)
        self.assertIn("DOCKER_STOP_BUDGET_INSUFFICIENT", caught.exception.diagnostic["dispatch_diagnostics"])
        self.assertFalse(caught.exception.diagnostic["stop_dispatched"])

    def test_diagnostic_persistence_failure_forbids_subsequent_mutation(self):
        fixture = self.daemon();handle = fixture.create();fixture.backend.start(handle)
        fixture.backend.stop_observer = Mock(side_effect=OSError("controlled durable log failure"))
        with self.assertRaisesRegex(docker.DockerUnknown, "DIAGNOSTIC_PERSISTENCE_FAILED"):
            fixture.backend.stop_owned(handle)
        with self.assertRaisesRegex(docker.DockerUnknown, "DIAGNOSTIC_PERSISTENCE_FAILED"):
            fixture.backend.remove_owned(handle)
        self.assertEqual(fixture.fake.mutations("stop"), 1)
        self.assertEqual(fixture.fake.mutations("rm"), 0)

    def cli_clock_fixture(self, *, capture_blocks):
        clock = Clock();waits=[];joins=[]
        class Process:
            stdout, stderr = BytesIO(b""), BytesIO(b"")
            returncode = None
            def wait(self, timeout):
                waits.append(timeout)
                if capture_blocks:self.returncode=0;clock.advance(.1);return 0
                clock.advance(timeout);raise subprocess.TimeoutExpired(["owned-cli"], timeout)
            def kill(self):self.returncode=-9
        class Reader:
            def __init__(self, **kwargs):pass
            def start(self):pass
            def join(self, timeout):joins.append(timeout);clock.advance(timeout)
            def is_alive(self):return True
        with patch.object(docker.time, "monotonic", side_effect=clock.monotonic), \
             patch.object(docker.subprocess, "Popen", return_value=Process()), patch.object(docker.threading, "Thread", Reader):
            result = docker.run_cli(["owned-cli"], timeout=10, environment={})
        self.assertTrue(result.timed_out)
        self.assertAlmostEqual(clock.now, 10)
        self.assertTrue(all(value <= 10 for value in waits+joins))
        return waits,joins

    def test_cli_process_timeout_does_not_add_hidden_reap_or_reader_five_seconds(self):
        waits,joins=self.cli_clock_fixture(capture_blocks=False)
        self.assertEqual(waits,[10]);self.assertEqual(joins,[0,0])

    def test_cli_exit_with_unfinished_output_capture_consumes_same_deadline(self):
        waits,joins=self.cli_clock_fixture(capture_blocks=True)
        self.assertEqual(waits,[10]);self.assertAlmostEqual(joins[0],9.9);self.assertEqual(joins[1],0)

    def test_real_owned_stdlib_client_timeout_returns_within_one_budget(self):
        # This is a platform-owned CLI analogue, not a project or daemon. The
        # fixture independently reaps it after timing the runner's return.
        children=[];original=subprocess.Popen
        def spawn(*args,**kwargs):
            process=original(*args,**kwargs);children.append(process);return process
        environment={"PATH":os.defpath}
        if os.name=="nt":environment["SYSTEMROOT"]=os.environ["SYSTEMROOT"]
        try:
            with patch.object(docker.subprocess,"Popen",side_effect=spawn):
                tick=time.monotonic()
                result=docker.run_cli([sys.executable,"-I","-S","-B","-c","import time; time.sleep(5)"],
                                      timeout=.2,environment=environment)
                elapsed=time.monotonic()-tick
            self.assertTrue(result.timed_out)
            self.assertLess(elapsed,1.5)
        finally:
            for child in children:
                if child.poll() is None:child.kill()
                child.wait(timeout=2)

    def test_cleanup_deadline_is_shared_across_resources_and_followup_calls(self):
        fixture,operation=self.operation();first,second=fixture.resource("first"),fixture.resource("second")
        operation.resources=[first,second];clock=Clock()
        def stop(handle):
            operation.backend.events.append(("stop",handle["container_id"]))
            clock.advance(181)
            return {"container_stop_confirmed":True,"facts":{"running":False,"pid":0,"exit_code":0}}
        operation.backend.stop_owned=stop
        with patch.object(supervisor.time,"monotonic",side_effect=clock.monotonic):
            result=operation.cleanup();deadline=operation.cleanup_deadline;again=operation.cleanup()
        self.assertFalse(result["confirmed"]);self.assertFalse(again["confirmed"])
        self.assertEqual(deadline,180);self.assertEqual(operation.cleanup_deadline,deadline)
        self.assertEqual(operation.backend.events,[("stop",second["handle"]["container_id"])])
        self.assertTrue(any(row.get("error")=="SUPERVISOR_CLEANUP_DEADLINE_EXCEEDED" for row in result["attempts"]))

    def test_listener_probe_uses_only_remaining_total_and_no_new_command_after_expiry(self):
        fixture,operation=self.operation();operation.helper=fixture.resource("start-driver")
        (Path(operation.helper["output"])/"commands").mkdir(parents=True)
        operation.env["cleanup_timeout_seconds"]=15;operation.cleanup_deadline=1
        clock=Clock()
        with patch.object(supervisor.time,"monotonic",side_effect=clock.monotonic), \
             patch.object(supervisor.time,"sleep",side_effect=clock.advance):
            with self.assertRaisesRegex(supervisor.SupervisorError,"CLEANUP_DEADLINE"):
                operation.listener_probe()
            sequence=operation.journal["sequence"]
            with self.assertRaisesRegex(supervisor.SupervisorError,"CLEANUP_DEADLINE"):
                operation.listener_probe()
        self.assertAlmostEqual(clock.now,1)
        self.assertEqual(operation.journal["sequence"],sequence)
        self.assertEqual(len(list((Path(operation.helper["output"])/"commands").glob("*.json"))),1)

    def test_os_proof_cannot_start_after_cleanup_deadline(self):
        proof=supervisor.LinuxProof()
        with patch.object(supervisor.time,"monotonic",return_value=2), patch.object(proof,"identity") as identity:
            with self.assertRaisesRegex(supervisor.SupervisorError,"CLEANUP_DEADLINE"):
                proof.ended({"processes":[{"pid":15,"starttime":1}],"cgroup":"not-read"},deadline=1)
        identity.assert_not_called()

    def test_cgroup_traversal_does_not_enumerate_whole_tree_after_deadline(self):
        fixture,operation=self.operation();cgroup=fixture.root/"slow-cgroup"
        cgroup.mkdir();(cgroup/"cgroup.procs").write_text("",encoding="ascii")
        clock=Clock();visited=[]
        def traversal(_path,_pattern):
            for index in range(5000):
                visited.append(index);clock.advance(1)
                yield cgroup
        with patch.object(supervisor.time,"monotonic",side_effect=clock.monotonic), \
             patch.object(Path,"rglob",traversal):
            with self.assertRaisesRegex(supervisor.SupervisorError,"CLEANUP_DEADLINE"):
                supervisor.LinuxProof().cgroup_identities(cgroup,deadline=2)
        self.assertEqual(visited,[0,1])

    def diagnostic(self,operation,resource,*,sequence=1,confirmed=False):
        return {"schema":"d4-stop-attempt/v1","sequence":sequence,
                **{key:operation.m[key] for key in ("workspace_id","scope_id","run_id","operation_id")},
                "container_id":resource["handle"]["container_id"],"created_at":resource["handle"]["created_at"],
                "action_id":resource["action_id"],"finished_at":"2026-10-23T00:00:00Z","confirmed":confirmed,
                "error":None if confirmed else "DOCKER_STOP_UNCONFIRMED"}

    def test_first_failed_stop_is_durable_and_unchanged_after_later_success(self):
        fixture,operation=self.operation();resource=fixture.resource();operation.resources=[resource]
        operation.record_stop_attempt(self.diagnostic(operation,resource))
        first=(operation.folder/"stop-attempt-0001.json").read_bytes()
        operation.record_stop_attempt(self.diagnostic(operation,resource,sequence=2,confirmed=True))
        self.assertEqual((operation.folder/"stop-attempt-0001.json").read_bytes(),first)
        journal=json.loads((operation.folder/"journal.json").read_bytes())
        self.assertEqual(len(journal["stop"]["attempts"]),2)
        self.assertFalse(journal["stop"]["attempts"][0]["observation"]["confirmed"])
        self.assertTrue(journal["stop"]["attempts"][1]["observation"]["confirmed"])

    def test_first_stop_failure_remains_unknown_in_signed_receipt_after_final_cleanup_succeeds(self):
        fixture,operation=self.operation();resource=fixture.resource();operation.resources=[resource]
        operation.journal["started_at"]=utcnow()
        def original_path():
            operation.record_stop_attempt(self.diagnostic(operation,resource))
            raise docker.DockerUnknown("DOCKER_STOP_UNCONFIRMED")
        operation.pytest=original_path
        operation.run()
        body=verify(json.loads((operation.folder/"receipt.json").read_bytes()),fixture.public)
        self.assertEqual(body["status"],"unknown")
        self.assertEqual(body["error"],"DOCKER_STOP_UNCONFIRMED")
        self.assertTrue(body["cleanup"]["confirmed"])
        self.assertEqual(body["cleanup"]["attempts"][0]["source"],"supervisor_stop_diagnostic")
        self.assertFalse(body["cleanup"]["attempts"][0]["observation"]["confirmed"])
        self.assertTrue(body["cleanup"]["attempts"][-1]["confirmed"])
        self.assertTrue((operation.folder/"stop-attempt-0001.json").is_file())

    def test_stop_diagnostic_cross_operation_and_persistence_failures_keep_unknown(self):
        fixture,operation=self.operation();resource=fixture.resource();operation.resources=[resource]
        changed=self.diagnostic(operation,resource);changed["operation_id"]="wrong"
        with self.assertRaisesRegex(supervisor.SupervisorError,"BINDING_INVALID"):
            operation.record_stop_attempt(changed)
        self.assertEqual(list(operation.folder.glob("stop-attempt-*.json")),[])
        with patch.object(operation,"save",side_effect=OSError("controlled durable journal failure")):
            with self.assertRaises(OSError):operation.record_stop_attempt(self.diagnostic(operation,resource))
        self.assertTrue(operation.stop_unknown)
        self.assertTrue((operation.folder/"stop-attempt-0001.json").is_file())

    def test_new_normal_requires_total_budget_and_historical_shape_is_explicit(self):
        new=sup_fixtures.environment();old=deepcopy(new);old.pop("cleanup_total_seconds")
        self.assertEqual(supervisor.validate_environment(new)["cleanup_total_seconds"],180)
        with self.assertRaises(supervisor.SupervisorError):supervisor.validate_environment(old)
        self.assertNotIn("cleanup_total_seconds",supervisor.validate_environment(old,historical=True))
        with self.assertRaises(supervisor.SupervisorError):supervisor.validate_environment(new,historical=True)


if __name__=="__main__":unittest.main(verbosity=2)
