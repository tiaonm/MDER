# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Explicit approved R1/R2 entry; never self-starts, builds, retries or enables tasks."""

from pathlib import Path
import argparse
import hashlib
import json
import os
import sys
import time
import traceback
import unittest
import xml.etree.ElementTree as ET

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from verification.e2b_acceptance_v2.policy import Denied, Ledger, ScriptPolicy, guarded_popen, claim, inside
from verification.e2b_acceptance_v2.receipts import (
    load_run, write_json, read_json, read_ref, identity, save_before, save_after,
    make_bridge_inputs, verify_result_files, identity_probe_commands, utc)
from verification.e2b_acceptance_v2.resources import WindowsJob, DockerSession, directory_size

_NATIVE_SESSION = None
_NATIVE_CONTEXT = None


def named_methods(names, output, *, failfast=True):
    """Exact IDs, actual starts and unrun tail. Never discover or auto retry."""
    output = Path(output)
    if not names or len(set(names)) != len(names):
        raise Denied("nonempty unique method IDs required")
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromNames(names)
    def flatten(value):
        for item in value:
            if isinstance(item, unittest.TestSuite):
                yield from flatten(item)
            else:
                yield item
    loaded = [x.id() for x in flatten(suite)]
    write_json(output / "loaded-methods.json", {"expected": names, "loaded": loaded, "errors": loader.errors})
    if loader.errors or loaded != names:
        raise Denied("exact method loading failed; original loader errors retained")
    rows = []
    class Tracked(unittest.TextTestResult):
        def startTest(self, test):
            super().startTest(test)
            self.begin = time.monotonic()
            with (output / "method-events.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps({"at": utc(), "event": "start", "id": test.id()}) + "\n")
        def record(self, test, status, error=None, reason=None):
            row = {"id": test.id(), "status": status, "seconds": time.monotonic() - self.begin}
            if error is not None:
                row["traceback"] = self._exc_info_to_string(error, test)
            if reason is not None:
                row["reason"] = reason
            rows.append(row)
            with (output / "method-events.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps({"at": utc(), "event": "end", **row}, ensure_ascii=False) + "\n")
            if status != "passed" and failfast:
                self.stop()
        def addSuccess(self, t):
            super().addSuccess(t); self.record(t, "passed")
        def addFailure(self, t, e):
            super().addFailure(t, e); self.record(t, "failure", e)
        def addError(self, t, e):
            super().addError(t, e); self.record(t, "error", e)
        def addSubTest(self, t, sub, error):
            super().addSubTest(t, sub, error)
            if error is not None:
                status = "failure" if issubclass(error[0], t.failureException) else "error"
                self.record(t, status, error, reason=str(sub))
        def addSkip(self, t, why):
            super().addSkip(t, why); self.record(t, "skipped", reason=why)
        def addExpectedFailure(self, t, e):
            super().addExpectedFailure(t, e); self.record(t, "expected_failure", e)
        def addUnexpectedSuccess(self, t):
            super().addUnexpectedSuccess(t); self.record(t, "unexpected_success")
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2, failfast=failfast, resultclass=Tracked).run(suite)
    by_id = {r["id"]: r for r in rows}
    all_rows = [by_id.get(name, {"id": name, "status": "not_run", "seconds": 0}) for name in names]
    value = {"planned": len(names), "started": result.testsRun, "passed": sum(x["status"] == "passed" for x in rows), "methods": all_rows}
    write_json(output / "method-results.json", value)
    first = next((x for x in rows if x["status"] != "passed"), None)
    if first is not None:
        write_json(output / "first-method-failure-original.json", first)
    xml = ET.Element("testsuite", name=output.name, tests=str(len(names)),
        failures=str(sum(x["status"] == "failure" for x in rows)), errors=str(sum(x["status"] == "error" for x in rows)))
    for row in all_rows:
        element = ET.SubElement(xml, "testcase", name=row["id"], time=str(row["seconds"]))
        if row["status"] in ("failure", "error"):
            ET.SubElement(element, row["status"]).text = row.get("traceback", "")
        elif row["status"] != "passed":
            ET.SubElement(element, "skipped", message=row["status"])
    with (output / "junit.xml").open("xb") as f:
        f.write(ET.tostring(xml, encoding="utf-8", xml_declaration=True))
    return result.wasSuccessful() and len(rows) == len(names) and all(x["status"] == "passed" for x in rows)


def _audit(owned):
    def audit(event, args):
        if event.startswith("socket.") and event != "socket.__new__":
            raise Denied("network operation forbidden")
        if event in ("os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.startfile", "os.startfile/2"):
            raise Denied("unapproved process operation")
        if event == "open":
            name, mode, flags = args
            writing = (type(mode) is str and any(c in mode for c in "wax+")) or (type(flags) is int and bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)))
            if writing and not isinstance(name, int):
                inside(os.fsdecode(name), owned)
    sys.addaudithook(audit)


def _script_guard(executable, scripts, *, allowed, maximum=2, commands=(), cwd=None):
    import subprocess
    policy = ScriptPolicy(executable, scripts, allowed=allowed, maximum=maximum, commands=commands, cwd=cwd)
    subprocess.Popen = guarded_popen(subprocess.Popen, policy)
    return policy


def r1_stage(ctx, stage):
    if ctx.phase != "R1" or stage not in ("R1-I", "R1-E", "R1-M"):
        raise Denied("wrong explicit stage")
    if os.name != "nt" or sys.version_info[:3] != (3, 12, 3):
        raise Denied("R1 requires the exact approved Windows CPython3.12.3")
    out = inside(ctx.run / "subjects" / stage, ctx.run)
    claim(ctx.run, "stage-" + stage, {"phase": "R1", "stage": stage})
    os.environ["E2B_STAGE_TMP"] = str(out / "tmp")
    inv = json.loads(read_ref(ctx.root, ctx.spec["case_inventory_ref"]))
    specs = [json.loads(read_ref(ctx.root, ref, maximum=65536)) for ref in ctx.spec["probes"]]
    commands = identity_probe_commands(ctx.root, sys.executable, specs, inv["E_probe_templates"])
    policy = _script_guard(sys.executable, {}, allowed=stage == "R1-E", commands=commands, cwd=ctx.root)
    _audit(out)
    passed = False
    try:
        inv = json.loads(read_ref(ctx.root, ctx.spec["case_inventory_ref"]))
        if stage == "R1-I":
            import subprocess
            import unittest.mock
            import asyncio.windows_utils as wu
            import engine_protocol.semantic_revision1 as ep
            from security_engine.semantics import bridge_versions as bridge
            if not isinstance(subprocess.Popen, type) or not issubclass(wu.Popen, subprocess.Popen):
                raise Denied("Windows Popen class contract lost")
            if (ep.COMPONENT_VERSION, ep.PROTOCOL_VERSION, ep.BASELINE_ID) != ("0.1.1-rc1", "1.1.0-rc1", "B2-D75/1"):
                raise Denied("public component differs")
            if bridge.COMPOSITION != "E2B-D75/1" or bridge.PRODUCTION_ENABLED is not False or bridge.CACHE_ENABLED is not False:
                raise Denied("bridge composition or activation differs")
            write_json(out / "imports.json", {"public": str(Path(ep.__file__).resolve()), "class_contract": True,
                       "python": sys.version, "production_enabled": False})
            passed = True
        else:
            names = inv["R1_E" if stage == "R1-E" else "R1_M"]
            if len(names) != (36 if stage == "R1-E" else 8):
                raise Denied("phase method count differs")
            passed = named_methods(names, out)
        if policy.reserved != (2 if stage == "R1-E" else 0) or policy.creation_errors:
            raise Denied("identity probe count differs")
    except BaseException as error:
        write_json(out / "failure-original.json", {"type": type(error).__name__, "traceback": traceback.format_exc()})
        passed = False
    write_json(out / "stage-result.json", {"status": "passed" if passed else "failed", "stage": stage,
        "probes": {"reserved": policy.reserved, "created": policy.created, "creation_errors": policy.creation_errors}})
    return 0 if passed else 1


def _clean_env(ctx, temp):
    keep = {k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMROOT", "WINDIR", "PATH", "COMSPEC"}}
    keep.update(TEMP=str(temp), TMP=str(temp), E2B_STAGE_TMP=str(temp))
    return keep


def supervise_r1(ctx):
    ledger = Ledger(ctx.run, {"stage": 3}, wall_seconds=180)
    watcher = WindowsJob(ctx.run, write_json)
    rows, native = [], 0
    def tick():
        if directory_size(ctx.run)[0] > 67108864:
            raise Denied("R1 actual directory threshold")
    for spec in ctx.budget["subject_stages"]:
        name = spec["id"]
        out = ctx.run / "subjects" / name
        out.mkdir(parents=True, exist_ok=False); (out / "tmp").mkdir(exist_ok=False)
        argv = [str(ctx.root / ctx.spec["python_executable"]["path"]), "-I", "-X", "utf8", "-B",
                str(Path(__file__).resolve()), "--mode", "stage", "--run", str(ctx.run), "--stage", name]
        ledger.reserve(name, "stage", argv)
        remaining = 180 - (time.monotonic() - ledger.started)
        receipt = watcher.execute(name, argv, timeout=min(spec["seconds"], remaining),
            native_total=min(spec["native_cumulative_stop_threshold"], 20-native),
            env=_clean_env(ctx, out / "tmp"), on_tick=tick)
        tick()
        native += receipt.get("job", {}).get("total_processes", 0)
        result_path = out / "stage-result.json"
        observed = read_json(result_path) if result_path.exists() else None
        ok = (receipt["exit_code"] == 0 and receipt["root_exited"] and receipt["tree_empty"]
              and receipt["handles_closed"] and receipt["stop_reason"] is None
              and observed is not None and observed["status"] == "passed")
        rows.append({"stage": name, "passed": ok, "process": receipt, "method_result": observed})
        if not ok or native > 20:
            break
    return {"phase": "R1", "status": "passed" if len(rows) == 3 and all(x["passed"] for x in rows) else "failed",
            "stages": rows, "native_cumulative_total": native, "native_threshold": 20, "retries": 0,
            "not_run_stages": [x["id"] for x in ctx.budget["subject_stages"] if x["id"] not in {r["stage"] for r in rows}]}


def _case_material(ctx, name):
    row = ctx.spec["cases"].get(name)
    if type(row) is not dict or set(row) != {"bootstrap"}:
        raise Denied("exact approved case material missing: " + name)
    raw = read_ref(ctx.root, row["bootstrap"])
    path = inside(ctx.root / row["bootstrap"]["path"], ctx.run)
    if path.name != "bootstrap.json":
        raise Denied("approved input directory requires bootstrap.json")
    return path.parent, row["bootstrap"]["sha256"], json.loads(raw)


def execute_named_native_case(case):
    if _NATIVE_SESSION is None or _NATIVE_CONTEXT is None:
        raise Denied("native methods only inside the approved R2 supervisor")
    session, ctx = _NATIVE_SESSION, _NATIVE_CONTEXT
    inputs, digest, bootstrap = _case_material(ctx, case)
    fixtures = read_json(Path(__file__).with_name("fixtures") / "supervision_cases.json")
    scenario = next(x for x in fixtures["scenarios"] if x["id"] == case)
    if bootstrap["case"] != case or bootstrap["fault"] != scenario["fault"]:
        raise Denied("native scenario identity differs")
    cancel = read_ref(inputs, bootstrap["cancel_request"], maximum=65536) if bootstrap.get("cancel_request") else b"neutral cancel\n"
    ob = session.run_case(case, inputs, digest, seconds=30,
        cancel_bytes=cancel if case in ("BM010", "BM011", "BM012", "BM013", "BM015") else None,
        fault=scenario["fault"] if case not in ("BM009", "BM014", "BM016") else None)
    collected = ctx.run / "native" / case / "collected"
    if ob["status"] == "observed":
        if case in ("BM009", "BM016"):
            if case == "BM016":
                import shutil
                export = read_json(collected / "m-export.json")
                excluded = {"host-collected-commit.json", "host-verified.json", "host-cleanup.json", "staging-decision.json"}
                positive = collected.parent / "positive-control"
                negative = collected.parent / "negative-control"
                shutil.copytree(collected, positive, ignore=lambda path, names: [x for x in names if x in excluded])
                baseline = verify_result_files(positive, bootstrap, inputs, observation=ob)
                if not baseline.eligible:
                    raise Denied("BM016 positive prerequisite failed; do not count any refusal as integrity success")
                ob["positive_control_verified"] = True
                shutil.copytree(collected, negative, ignore=lambda path, names: [x for x in names if x in excluded])
                collected = negative
                member = next(x["file"] for x in export["artifact_files"] if x["file"]["path"].endswith(".jsonl"))
                path = inside(collected / member["path"], collected)
                original = path.read_bytes()
                with (collected / "negative-original.bin").open("xb") as f:
                    f.write(original)
                path.write_bytes(original + b"\ncorruption-negative\n")
                ob["original_before_corruption_preserved"] = True
            try:
                decision = verify_result_files(collected, bootstrap, inputs, observation=ob)
                ob.update(evidence_verified=True, staging_eligible=decision.eligible)
            except BaseException as error:
                ob.update(evidence_verified=False, staging_eligible=False, verification_failed=True)
                write_json(collected / "host-verification-failure-original.json",
                           {"type": type(error).__name__, "traceback": traceback.format_exc()})
                import engine_protocol.semantic_revision1 as ep
                integrity = ((isinstance(error, Denied) and str(error).startswith("original file identity differs:"))
                             or (isinstance(error, ep.SemanticProtocolError) and error.code == ep.SemanticErrorCode.ARTIFACT_INTEGRITY))
                ob["integrity_rejection"] = integrity
                if case != "BM016" or not integrity:
                    ob["status"] = "failed"
        elif case == "BM010":
            import engine_protocol.semantic_revision1 as ep
            export = read_json(collected / "m-export.json")
            cp = ep.decode("se.semantic_checkpoint/1", read_ref(collected, export["checkpoint"]))
            ob["semantic_checkpoint"] = cp.as_dict()
            ob["staging_eligible"] = False
        else:
            for filename, field in (("neutral-start.json", "neutral_start"), ("neutral-ack.json", "neutral_ack"),
                                    ("eof.marker", "eof_marker"), ("descendant.json", "descendant")):
                if (collected / filename).exists():
                    ob[field] = read_json(collected / filename)
            ob["nonzero_original_preserved"] = (collected / "worker-stderr.bin").is_file()
    write_json(ctx.run / "native" / case / "verdict-inputs.json", ob)
    return ob


def supervise_r2(ctx):
    global _NATIVE_SESSION, _NATIVE_CONTEXT
    n = ctx.spec["native"]
    ledger = Ledger(ctx.run, {"docker": 100}, wall_seconds=1200)
    native = {"docker_executable": str(ctx.root / n["docker_ref"]["path"]), "owner": n["owner"], "image": n["image"]}
    session = DockerSession(ctx.run, native, ledger, write_json)
    session.preflight()
    _NATIVE_SESSION, _NATIVE_CONTEXT = session, ctx
    rows = []
    for item in ctx.budget["functional_batches"]:
        inputs, digest, bootstrap = _case_material(ctx, item["id"])
        ob = session.run_case(item["id"], inputs, digest, seconds=item["seconds"])
        path = ctx.run / "native" / item["id"] / "collected" / "suite-result.json"
        grade = read_json(path) if path.exists() else None
        ok = bool(ob["status"] == "observed" and ob.get("exit_code") == 0
                  and grade is not None and grade["status"] == "passed")
        rows.append({"id": item["id"], "passed": ok, "observation": ob, "suite": grade})
        if not ok:
            break
    if len(rows) == 3 and all(x["passed"] for x in rows):
        out = ctx.run / "native-methods"; out.mkdir(exist_ok=False)
        inv = json.loads(read_ref(ctx.root, ctx.spec["case_inventory_ref"]))
        rows.append({"id": "R2-M", "passed": named_methods(inv["R2_M"], out)})
    empty = session.final_scope()
    return {"phase": "R2", "status": "passed" if len(rows) == 4 and all(x["passed"] for x in rows) and empty else "failed",
            "rows": rows, "Docker_calls": ledger.counts.get("docker", 0), "owned_scope_empty": empty, "retries": 0}


def _export_outcome(inputs, outcome, output):
    """Index typed public outputs; later host verifies original bytes independently."""
    import engine_protocol.semantic_revision1 as ep
    from engine_protocol.semantic.records import canonical
    from dataclasses import asdict
    if outcome.result is None or outcome.checkpoint is None or outcome.population is None:
        raise Denied("worker produced no legal terminal; retain error, no empty success")
    def persist(record, path, kind):
        if type(record) is not ep.SemanticRecord:
            raise Denied("typed output record required")
        raw = canonical(record.as_dict())
        for relative, reference in inputs.sink.references.items():
            if reference["sha256"] == hashlib.sha256(raw).hexdigest() and reference["bytes"] == len(raw):
                return identity(output, relative)
        ref = ep.make_artifact_ref(binding=dict(inputs.material.job["binding"]), kind=kind,
            relative_path=path, data=raw, artifact_schema=record.schema_id, producer=dict(inputs.producer))
        inputs.sink.create(ref, raw)
        return identity(output, path)
    data = {"schema": "e2b.host-export/1", "result": persist(outcome.result, "m/result.json", "result"),
            "checkpoint": persist(outcome.checkpoint, "m/checkpoint.json", "checkpoint"),
            "coverage": persist(outcome.coverage, "m/coverage.json", "coverage"),
            "population": persist(outcome.population.document, "m/population.json", "population"),
            "previous_populations": [persist(x, "m/population-prior-" + str(i) + ".json", "population")
                                      for i, x in enumerate(outcome.population.previous_documents)],
            "population_units": [asdict(x) for x in outcome.population.units],
            "header": None, "directory": None}
    if outcome.bundle is not None:
        data["header"] = persist(outcome.bundle.header, "m/header.json", "header")
        data["directory"] = persist(outcome.bundle.directory, "m/directory.json", "directory")
    data["artifact_files"] = [{"ref": ep.wrap_ref(ref), "file": identity(output, rel)}
                              for rel, ref in sorted(inputs.sink.references.items())]
    aliases = []
    for relative, reference in sorted(inputs.sink.references.items()):
        if relative.endswith(".jsonl"):
            continue
        raw = (Path(output) / relative).read_bytes()
        record = ep.decode(reference["artifact_schema"], raw)
        row = record.as_dict()
        if "binding" not in row:
            raise Denied("new object alias lacks exact attempt binding")
        obj = ep.make_object_ref(record, scope={"kind": "attempt", "binding": row["binding"]},
                                 producer=dict(inputs.producer))
        aliases.append({"ref": ep.wrap_ref(obj), "file": identity(output, relative)})
    data["object_files"] = aliases
    write_json(Path(output) / "m-export.json", data)


def worker_bootstrap(path, expected_sha, case):
    # Fixed image mode, not an alternate way to authorize host commands.
    if sys.platform != "linux" or sys.version_info[:3] != (3, 12, 16):
        raise Denied("exact Linux interpreter required")
    if str(Path(path).resolve()) != "/approved/bootstrap.json":
        raise Denied("fixed readonly bootstrap mount required")
    raw = Path(path).read_bytes()
    if len(raw) > 1048576 or hashlib.sha256(raw).hexdigest() != expected_sha:
        raise Denied("host-approved bootstrap identity differs")
    bootstrap = read_json(path)
    if bootstrap["case"] != case:
        raise Denied("bootstrap case differs")
    sys.path.insert(0, "/opt/vendor")
    output = Path("/evidence")
    # Raw FD capture is installed by M before importing E/native code.
    out = (output / "worker-stdout.bin").open("xb", buffering=0)
    err = (output / "worker-stderr.bin").open("xb", buffering=0)
    os.dup2(out.fileno(), 1); os.dup2(err.fileno(), 2)
    write_json(output / "bootstrap-start.json", {"case": case, "pid": os.getpid(), "at": utc()})
    meminfo = Path("/proc/meminfo").read_bytes()
    if len(meminfo) > 65536:
        raise Denied("kernel meminfo outside bound")
    with (output / "kernel-meminfo-original.bin").open("xb") as f:
        f.write(meminfo)
    memrows = [x.split() for x in meminfo.decode("ascii").splitlines() if x.startswith("MemAvailable:")]
    available = int(memrows[0][1]) * 1024 if len(memrows) == 1 and memrows[0][2] == "kB" else None
    kernel = {"linux_mem_available_bytes": available, "observer": "fixed M bootstrap before E import", "at": utc()}
    for name in ("memory.peak", "memory.current", "memory.max", "pids.current", "pids.peak", "pids.max", "cpu.max"):
        path = Path("/sys/fs/cgroup") / name
        kernel[name] = path.read_text("ascii").strip() if path.is_file() else None
    write_json(output / "kernel-resources.json", kernel)
    until = time.monotonic() + 30
    while not (output / "release.signal").exists() and time.monotonic() < until:
        time.sleep(.02)
    if not (output / "release.signal").exists():
        raise Denied("host startup handshake not released")
    if bootstrap["schema"] == "e2b.suite-bootstrap/1":
        inv = read_json(Path(__file__).with_name("case_inventory.json"))
        key = {"R2-P": "R2_P", "R2-O": "R2_O", "R2-E": "R2_E"}[case]
        if bootstrap["method_ids"] != inv[key]:
            raise Denied("suite names differ from frozen inventory")
        tmp = output / "tmp"; tmp.mkdir(exist_ok=False)
        os.environ.update(TMPDIR=str(tmp), E2B_STAGE_TMP=str(tmp))
        scripts, commands = {}, ()
        if case == "R2-P":
            if bootstrap["probe_scripts"] != inv["R2_P_probe_scripts"]:
                raise Denied("original six import probes differ")
            scripts = {x["id"]: x["sha256"] for x in bootstrap["probe_scripts"]}
        elif case == "R2-E":
            commands = identity_probe_commands(Path("/opt/project"), sys.executable,
                bootstrap["probe_specs"], inv["E_probe_templates"])
        policy = _script_guard(sys.executable, scripts, allowed=case in ("R2-P", "R2-E"),
            maximum=6 if case == "R2-P" else 2, commands=commands, cwd=Path("/opt/project"))
        _audit(output)
        passed = named_methods(bootstrap["method_ids"], output)
        if policy.reserved != {"R2-P": 6, "R2-O": 0, "R2-E": 2}[case] or policy.creation_errors:
            passed = False
        write_json(output / "suite-result.json", {"status": "passed" if passed else "failed", "case": case})
        return 0 if passed else 1
    if bootstrap["schema"] != "e2b.worker-bootstrap/1":
        raise Denied("unknown bootstrap schema")
    if case in ("BM011", "BM012", "BM013", "BM014", "BM015"):
        from verification.e2b_acceptance_v2.fixtures.supervision_worker import run
        return run(bootstrap["fault"], output)
    inputs = make_bridge_inputs(bootstrap, Path("/approved"), output, case=case)
    _script_guard(sys.executable, {}, allowed=False)
    _audit(output)
    from security_engine.semantics.worker import run
    outcome = run(inputs)
    if outcome.original_error is not None:
        write_json(output / "worker-failure-original.json", {"type": type(outcome.original_error).__name__,
            "traceback": "".join(traceback.format_exception(outcome.original_error)), "stop_reason": outcome.stop_reason})
    _export_outcome(inputs, outcome, output)
    return 0 if outcome.original_error is None or outcome.stop_reason in ("cancelled", "job_deadline") else 1


def supervisor(ctx):
    claim(ctx.run, "supervisor-once", {"phase": ctx.phase, "pid": os.getpid(), "at": utc()})
    save_before(ctx)
    begin = time.monotonic()
    try:
        result = supervise_r1(ctx) if ctx.phase == "R1" else supervise_r2(ctx)
    except BaseException as error:
        result = {"phase": ctx.phase, "status": "failed", "type": type(error).__name__,
                  "traceback": traceback.format_exc(), "retries": 0, "cleanup_unknown": True}
        write_json(ctx.run / "failure-original.json", result)
    result["old_inputs_unchanged"] = save_after(ctx)
    if not result["old_inputs_unchanged"]:
        result["status"] = "failed"
    result["seconds"] = time.monotonic() - begin
    result["composition"] = ctx.spec["composition"]
    result["tool_binding_sha256"] = ctx.spec["tool_binding_sha256"]
    result["engine_binding_sha256"] = ctx.spec["engine_binding_sha256"]
    write_json(ctx.run / "result.json", result)
    return 0 if result["status"] == "passed" else 1


def outer(ctx):
    claim(ctx.run, "outer-once", {"phase": ctx.phase, "pid": os.getpid(), "at": utc()})
    argv = [str(ctx.root / ctx.spec["python_executable"]["path"]), "-I", "-X", "utf8", "-B",
            str(Path(__file__).resolve()), "--mode", "supervisor", "--run", str(ctx.run)]
    watchdog = 185 if ctx.phase == "R1" else 1215
    receipt = WindowsJob(ctx.run, write_json).execute("supervisor", argv, timeout=watchdog,
        memory=None, active=None, native_total=None)
    write_json(ctx.run / "outer-exit.json", receipt)
    # Closing the Windows transport does not prove that a Linux container exited.
    if ctx.phase == "R2" and (receipt["stop_reason"] or receipt["exit_code"] != 0):
        write_json(ctx.run / "native-cleanup-responsibility.json", {"owner": ctx.spec["native"]["owner"],
            "status": "unknown_until_owned_container_receipts", "automatic_retry": False})
    return 0 if receipt["exit_code"] == 0 and receipt["root_exited"] and receipt["tree_empty"] and receipt["stop_reason"] is None else 1


def main():
    parser = argparse.ArgumentParser(description="Only explicitly approved E2B phases; no default execution")
    parser.add_argument("--mode", choices=("outer", "supervisor", "stage", "worker-bootstrap"), required=True)
    parser.add_argument("--run")
    parser.add_argument("--stage")
    parser.add_argument("--bootstrap")
    parser.add_argument("--bootstrap-sha")
    parser.add_argument("--case")
    args = parser.parse_args()
    if args.mode == "worker-bootstrap":
        if not args.bootstrap or not args.bootstrap_sha or not args.case or args.run or args.stage:
            raise Denied("explicit worker arguments only")
        try:
            return worker_bootstrap(args.bootstrap, args.bootstrap_sha, args.case)
        finally:
            # SIGKILL/native unresponsiveness may prevent this. Absence stays
            # unknown; container exit/removal must still be observed by host.
            if sys.platform == "linux" and str(Path(args.bootstrap).resolve()) == "/approved/bootstrap.json":
                output = Path("/evidence")
                if output.is_dir():
                    values = {"at": utc(), "pid": os.getpid(), "observer": "fixed M closeout"}
                    for name in ("memory.peak", "memory.current", "pids.current", "pids.peak", "cpu.stat"):
                        file = Path("/sys/fs/cgroup") / name
                        values[name] = file.read_text("ascii").strip() if file.is_file() else None
                    write_json(output / "kernel-exit.json", values)
    if not args.run or args.bootstrap or args.bootstrap_sha or args.case:
        raise Denied("explicit new runtime context required")
    ctx = load_run(args.run)
    if args.mode == "stage":
        return r1_stage(ctx, args.stage)
    if args.stage is not None:
        raise Denied("stage argument outside stage mode")
    return supervisor(ctx) if args.mode == "supervisor" else outer(ctx)


if __name__ == "__main__":
    raise SystemExit(main())
