# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D66 explicit host/worker entry. No actions occur until main() is invoked.

Only standard-library orchestration. Subjects, native grammar and unittest cases
are imported inside the selected, externally approved worker branch.
"""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
import base64
import contextlib
import csv
import ctypes
from datetime import datetime, timezone
from email.parser import BytesParser
import hashlib
import importlib
import io
import json
import os
from pathlib import Path
import platform
import queue
import re
import shutil
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import traceback
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))
from verification.e1_acceptance_v16 import receipts as R
from verification.e1_acceptance_v16 import adapter as A
from verification.e1_acceptance_v16 import namespace_resources as N
from verification.e1_acceptance_v16 import image_identity as I
from verification.e1_acceptance_v16 import public_identity as P
from verification.e1_acceptance_v16 import source_revision as S

INFO_FORMAT = ('{"ID":{{json .ID}},"ServerVersion":{{json .ServerVersion}},'
               '"OSType":{{json .OSType}},"Name":{{json .Name}},'
               '"OperatingSystem":{{json .OperatingSystem}},"DockerRootDir":{{json .DockerRootDir}}}')


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def disk_bound(folder, maximum, members=4096):
    size = count = 0
    for path in folder.rglob("*"):
        if path.is_file():
            count += 1
            size += path.stat().st_size
    R.require(size <= maximum and count <= members, "OUTPUT_BOUND", "owned output limit exceeded")
    return {"bytes": size, "members": count}


class Emitter:
    def __init__(self, run_id, suite):
        self.run_id, self.suite, self.seq = run_id, suite, 0
        self.closed_methods = 0
        self.stream = sys.stdout.buffer

    def emit(self, event, method_id=None, **payload):
        self.seq += 1
        raw = R.canonical({"schema": R.EVENT_SCHEMA, "tool_version": R.VERSION,
                           "run_id": self.run_id, "suite": self.suite, "seq": self.seq,
                           "event": event, "method_id": method_id, "payload": payload}) + b"\n"
        R.require(len(raw) <= 65_536, "EVENT_BOUND", "event too large")
        self.stream.write(raw)
        self.stream.flush()
        if event == "method_end":
            self.closed_methods += 1


def write_junit(folder, suite, rows, failures):
    root = ET.Element("testsuite", name=suite, tests=str(len(rows)),
                      failures=str(sum(r["status"] == "failed" for r in rows)),
                      errors=str(sum(r["status"] in ("error", "expected_failure", "unexpected_success") for r in rows)),
                      skipped=str(sum(r["status"] == "skipped" for r in rows)))
    for row in rows:
        cls, name = row["id"].rsplit(".", 1)
        case = ET.SubElement(root, "testcase", classname=cls, name=name,
                             time=str(row["elapsed_ms"] / 1000))
        state = row["status"]
        if state != "passed":
            tag = "skipped" if state == "skipped" else ("failure" if state == "failed" else "error")
            node = ET.SubElement(case, tag, message=state)
            node.text = "\n".join(x["path"] for x in failures if x["parent_id"] == row["id"])
    R.write_new(folder, "junit.xml", ET.tostring(root, encoding="utf-8", xml_declaration=True), raw=True)


def run_methods(ids, emitter, output):
    import unittest

    class Recording(unittest.TextTestResult):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.rows, self.subcases, self.originals = [], [], []
            self.active = None

        def startTest(self, test):
            super().startTest(test)
            self.active = {"id": test.id(), "status": None, "start": time.monotonic(), "nonpass": False}
            emitter.emit("method_start", test.id())

        def original(self, test, err, kind, parent=None):
            raw = self._exc_info_to_string(err, test).encode("utf-8")
            name = "failures/%03d-%s.txt" % (len(self.originals) + 1, R.sha(test.id().encode())[:12])
            reference = R.write_new(output, name, raw, raw=True)
            self.originals.append({"parent_id": parent or test.id(), "kind": kind, **reference})

        def addSuccess(self, test):
            self.active["status"] = "error" if self.active["nonpass"] else "passed"
            super().addSuccess(test)

        def addFailure(self, test, err):
            self.active["status"] = "failed"
            self.original(test, err, "failed")
            super().addFailure(test, err)
            self.stop()

        def addError(self, test, err):
            self.active["status"] = "error"
            self.original(test, err, "error")
            super().addError(test, err)
            self.stop()

        def addSubTest(self, test, subtest, err):
            state = "passed" if err is None else ("failed" if issubclass(err[0], test.failureException) else "error")
            row = {"id": subtest.id(), "status": state}
            # Retain the independent literal subcase message, not just repr/IDs.
            message = getattr(subtest, "_message", None)
            if type(message) is str:
                row["message"] = message
            self.subcases.append({"parent_id": test.id(), **row})
            emitter.emit("subtest", test.id(), **row)
            if err is not None:
                self.active.update(status=state, nonpass=True)
                self.original(subtest, err, state, test.id())
                self.stop()
            super().addSubTest(test, subtest, err)

        def addSkip(self, test, reason):
            parent = getattr(test, "test_case", test)
            self.active.update(status="skipped", nonpass=True)
            if parent is not test:
                emitter.emit("subtest", parent.id(), id=test.id(), status="skipped", reason=str(reason)[:1024])
            super().addSkip(test, reason)
            self.stop()

        def addExpectedFailure(self, test, err):
            self.active["status"] = "expected_failure"
            self.original(test, err, "expected_failure")
            super().addExpectedFailure(test, err)
            self.stop()

        def addUnexpectedSuccess(self, test):
            self.active["status"] = "unexpected_success"
            super().addUnexpectedSuccess(test)
            self.stop()

        def stopTest(self, test):
            state = self.active["status"] or "error"
            elapsed = R.method_elapsed_ms(self.active["start"], time.monotonic())
            if elapsed > 5000:
                state = "error"
                self.stop()
                raw = ("Acceptance framework deadline observation, not an original assertion failure: "
                       + str(elapsed) + "ms exceeds unchanged5000ms.\n").encode("utf-8")
                name = "failures/deadline-" + R.sha(test.id().encode())[:12] + ".txt"
                reference = R.write_new(output, name, raw, raw=True)
                self.originals.append({"parent_id": test.id(), "kind": "error", **reference})
            emitter.emit("method_result", test.id(), status=state)
            emitter.emit("method_end", test.id(), elapsed_ms=elapsed)
            self.rows.append({"id": test.id(), "status": state, "elapsed_ms": elapsed})
            self.active = None
            super().stopTest(test)

    loader = unittest.TestLoader()
    # No discover(), name prefixes, filesystem enumeration or implicit extra cases.
    suite = loader.loadTestsFromNames(ids)

    def flatten(value):
        for item in value:
            if isinstance(item, unittest.TestSuite):
                yield from flatten(item)
            else:
                yield item.id()

    R.exact_ids(ids, list(flatten(suite)))
    runner = unittest.TextTestRunner(stream=sys.stderr, verbosity=2, resultclass=Recording,
                                     failfast=True, buffer=False)
    with contextlib.redirect_stdout(sys.stderr):
        result = runner.run(suite)
    R.write_new(output, "methods.json", {"schema": "e1-engineering-methods/1", "methods": result.rows})
    R.write_new(output, "subcases.json", {"subcases": result.subcases})
    R.write_new(output, "failure-originals.json", {"failures": result.originals})
    write_junit(output, emitter.suite, result.rows, result.originals)
    good = len(result.rows) == len(ids) and all(x["status"] == "passed" for x in result.rows)
    return good, result.rows


def isolation():
    """Read effective Linux facts; never send traffic or test-write a root path."""
    R.require(sys.platform == "linux" and os.getuid() == 65532 and os.getgid() == 65532,
              "ISOLATION", "non-root exact worker required")
    mounts = Path("/proc/self/mounts").read_text().splitlines()
    root_flags = next((x.split()[3].split(",") for x in mounts if x.split()[1] == "/"), [])
    R.require("ro" in root_flags, "ISOLATION", "effective root must be read-only")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    R.require(int(status["CapEff"].strip(), 16) == 0 and status["NoNewPrivs"].strip() == "1",
              "ISOLATION", "effective capabilities/NoNewPrivs differ")
    cg = Path("/sys/fs/cgroup")
    if (cg / "memory.max").is_file():
        memory = (cg / "memory.max").read_text().strip()
        swap = (cg / "memory.swap.max").read_text().strip()
        quota, period = (cg / "cpu.max").read_text().split()
        pids = (cg / "pids.max").read_text().strip()
        R.require(memory == "1073741824" and swap == "0" and pids == "64"
                  and quota != "max" and int(quota) == 2 * int(period),
                  "ISOLATION", "effective cgroup v2 budget differs")
        version = 2
    else:
        memory = (cg / "memory/memory.limit_in_bytes").read_text().strip()
        memswap = (cg / "memory/memory.memsw.limit_in_bytes").read_text().strip()
        quota = (cg / "cpu/cpu.cfs_quota_us").read_text().strip()
        period = (cg / "cpu/cpu.cfs_period_us").read_text().strip()
        pids = (cg / "pids/pids.max").read_text().strip()
        R.require(memory == memswap == "1073741824" and pids == "64"
                  and int(quota) == 2 * int(period), "ISOLATION", "effective cgroup v1 budget differs")
        swap, version = "0", 1
    return {"uid": os.getuid(), "gid": os.getgid(), "root_readonly": True,
            "CapEff": 0, "NoNewPrivs": 1, "cgroup": version, "memory": int(memory),
            "swap": int(swap), "pids": int(pids), "cpu_quota": int(quota), "cpu_period": int(period)}


def abi_facts(output):
    from importlib import metadata
    installed = sorted((d.metadata["Name"].lower().replace("_", "-"), d.version)
                       for d in metadata.distributions(path=["/opt/vendor"]))
    R.require(installed == [("tree-sitter", "0.25.2"), ("tree-sitter-javascript", "0.25.0")],
              "ABI", "unexpected vendor distributions")
    ts = importlib.import_module("tree_sitter")
    js = importlib.import_module("tree_sitter_javascript")
    for module in (ts, js):
        R.require(Path(module.__file__).resolve().is_relative_to(Path("/opt/vendor")),
                  "ABI", "native import not from pinned vendor")
    language = ts.Language(js.language())
    R.require((ts.MIN_COMPATIBLE_LANGUAGE_VERSION, ts.LANGUAGE_VERSION, language.abi_version) == (13, 15, 15),
              "ABI", "actual loaded ABI differs")
    native = []
    for path in Path("/opt/vendor").rglob("*"):
        if path.is_file():
            native.append(R.file_ref(Path("/opt/vendor"), path.relative_to("/opt/vendor").as_posix()))
    R.write_new(output, "vendor-files.json", {"files": native})
    import sysconfig
    python_notice = Path(sysconfig.get_path("stdlib")) / "LICENSE.txt"
    R.require(python_notice.is_file(), "NOTICE", "installed CPython license original unavailable")
    python_notice_ref = R.write_new(output, "python/LICENSE.txt", python_notice.read_bytes(), raw=True)
    python_binary = Path(sys.executable).resolve()
    runtime_files = [R.file_ref(Path("/"), python_binary.relative_to("/").as_posix())]
    map_raw = Path("/proc/self/maps").read_bytes()
    R.write_new(output, "python/loaded-maps.txt", map_raw, raw=True)
    libraries = sorted({line.split()[-1] for line in map_raw.decode("utf-8").splitlines()
                        if line.split()[-1].startswith(("/usr/lib/", "/usr/local/lib/"))
                        and ".so" in line.split()[-1]})
    R.require(len(libraries) <= 256, "NOTICE", "native file population bound")
    for name in libraries:
        path = Path(name).resolve()
        if path.is_file():
            runtime_files.append(R.file_ref(Path("/"), path.relative_to("/").as_posix()))
    # Evidence is read-only original installed metadata/copyright, never inferred from a label.
    status_file = Path("/var/lib/dpkg/status")
    R.require(status_file.is_file(), "NOTICE", "actual package database unavailable")
    raw = status_file.read_bytes()
    R.write_new(output, "os/dpkg-status.txt", raw, raw=True)
    packages, copyrights, missing = [], [], []
    for paragraph in raw.decode("utf-8").split("\n\n"):
        fields = {}
        for line in paragraph.splitlines():
            if line and not line[0].isspace() and ":" in line:
                key, value = line.split(":", 1)
                fields[key] = value.strip()
        if fields.get("Status") != "install ok installed":
            continue
        name = fields["Package"]
        R.require(re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", name) is not None, "NOTICE", "invalid package name")
        packages.append({k: fields.get(k) for k in ("Package", "Version", "Architecture")})
        path = Path("/usr/share/doc") / name / "copyright"
        if path.is_file():
            copyrights.append({"package": name, **R.write_new(output, "os/copyright/" + name + ".txt",
                                                              path.read_bytes(), raw=True)})
        else:
            missing.append(name)
    R.write_new(output, "component-inventory.json", {
        "schema": "e1-actual-component-inventory/1", "packages": packages,
        "copyrights": copyrights, "missing_copyright_packages": missing,
        "vendor_files_ref": R.file_ref(output, "vendor-files.json"),
        "python_notice": python_notice_ref, "visible_runtime_file_refs": runtime_files,
        "scope": "installed package metadata and visible vendor files; not certified SBOM or full legal review",
        "embedded_core_commit_source": "D58 source metadata, not recovered from native machine code",
        "distribution_approved": False,
    })
    R.require(not missing, "NOTICE", "installed package copyright coverage incomplete")
    return {"accepted": True, "python": list(sys.version_info[:3]), "executable": sys.executable,
            "binding": "0.25.2", "grammar": "0.25.0", "min_abi": 13, "max_abi": 15,
            "grammar_abi": 15, "distributions": installed}


def worker_main(args):
    root, output = Path(args.root).resolve(), Path(args.out).resolve()
    R.require(root == ROOT and (output == Path("/evidence") if args.worker_suite not in ("harness8", "adapter32")
              else output.is_relative_to(root / "runtime/e1_acceptance_v16")),
              "ENTRY", "owned worker root/output required")
    delegation = R.loads((output / "launch.json").read_bytes(), 65_536)
    R.require(delegation == {"run_id": args.run_id, "suite": args.worker_suite,
                            "author_sha256": args.author_sha, "context_sha256": args.context_sha},
              "ENTRY", "matching host-created delegation required")
    R.claim_once(output, {"run_id": args.run_id, "suite": args.worker_suite, "started_utc": utc()})
    author, plan, inventory, profile = R.load_inputs(root, args.author_sha,
        projected=args.worker_suite not in ("harness8", "adapter32"))
    ids = [] if args.worker_suite == "abi" else R.suite_ids(inventory, args.worker_suite)
    emitter = Emitter(args.run_id, args.worker_suite)
    emitter.emit("run_start", expected_count=len(ids), expected_ids_sha256=R.sha(R.canonical(ids)),
                 python=list(sys.version_info[:3]), pid=os.getpid())
    rows = []
    try:
        R.require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
                  "INTERPRETER", "isolated no-site/no-bytecode flags required")
        if args.worker_suite in ("harness8", "adapter32"):
            R.require(os.name == "nt" and tuple(sys.version_info[:3]) == (3, 12, 3)
                      and output.is_relative_to(root / "runtime/e1_acceptance_v16"),
                      "INTERPRETER", "exact existing host engineering environment required")
            temporary = output / "temporary"
            temporary.mkdir(exist_ok=False)
            os.environ["E1_H8_TEMP_ROOT"] = str(temporary)
        else:
            R.require(tuple(sys.version_info[:3]) == (3, 12, 16) and output == Path("/evidence"),
                      "INTERPRETER", "exact frozen worker required")
            digest = R.file_ref(root, "context-manifest.json")["sha256"]
            R.digest_guard(digest, args.context_sha)
            context = R.loads((root / "context-manifest.json").read_bytes())
            R.verify_refs(root, context["files"])
            facts = isolation()
            R.write_new(output, "effective-isolation.json", facts)
            sys.path.insert(0, "/opt/vendor")
            revision = S.load(root)
            S.verify_selected(root, revision, projected=True)
            R.write_new(output, "source-revision-observation.json", {
                "revision": revision, "actual_effective_source": R.file_ref(root, S.TARGET),
                "original_source": R.file_ref(root, S.BASELINE_CONTEXT),
                "effective_sources": [R.file_ref(root,x["path"]) for x in S.effective_refs(revision)],
                "original_sources": [R.file_ref(root,m["baseline_context_path"]) for m in revision["mappings"]],
                "not_original_E0002_byte_grade": True,
                "not_original_D56_implementation_byte_grade": True})
        if args.worker_suite == "abi":
            abi = abi_facts(output)
            emitter.emit("abi_result", **abi)
            good = True
        else:
            if args.worker_suite == "public100":
                ep = importlib.import_module("engine_protocol")
                d56 = R.loads((root / "规划/冻结计划/D56_B1_public_package_binding_v1.json").read_bytes())
                P.verify_public(ep, root, d56)
            good, rows = run_methods(ids, emitter, output)
            if args.worker_suite == "public100" and good:
                subcases = R.loads((output / "subcases.json").read_bytes())["subcases"]
                vectors = R.loads((working_path(root, 'verification/engine_protocol_v2/fixtures/canonical-vectors.json')).read_bytes())
                actual = [x for x in subcases if x["parent_id"].endswith(
                    (".test_literal_positive_vectors", ".test_literal_negative_vectors"))]
                expected = [x["id"] for x in vectors["positive"] + vectors["negative"]]
                spans = [x for x in subcases if x["parent_id"].endswith(".test_literal_unicode_bom_crlf_spans")]
                R.require(len(actual) == 21 and sorted(x.get("message") for x in actual) == sorted(expected)
                          and all(x["status"] == "passed" for x in actual)
                          and len(spans) == 3 and all(x["status"] == "passed" for x in spans),
                          "SUBCASES", "literal byte/position subcase closure incomplete")
        disk_bound(output, 536_870_912)
        R.write_new(output, "subject-result.json", {
            "schema": "e1-subject-result/1", "stage": "child_bytes_only_not_real_exit_or_host_commit",
            "run_id": args.run_id, "suite": args.worker_suite, "status": "passed" if good else "failed",
            "tests_run": len(rows), "author_sha256": args.author_sha,
        })
        emitter.emit("run_result", status="passed" if good else "failed", tests_run=len(rows))
        return 0 if good else 1
    except BaseException:
        raw = traceback.format_exc().encode("utf-8")
        sys.stderr.buffer.write(raw)
        sys.stderr.buffer.flush()
        with contextlib.suppress(Exception):
            R.write_new(output, "fatal-original.txt", raw, raw=True)
        emitter.emit("fatal", error="worker_failed")
        emitter.emit("run_result", status="failed", tests_run=emitter.closed_methods)
        return 1


class ProcessRunner:
    """Bounded raw-byte pipes; no shell, detached windows, or automatic retry."""

    def __init__(self, output, seconds, directory_cap):
        self.output, self.number, self.records = output, 0, []
        self.deadline = time.monotonic() + seconds
        self.directory_cap = directory_cap

    def remaining(self):
        left = self.deadline - time.monotonic()
        R.require(left > 0, "PHASE_DEADLINE", "no phase time remains; closeout only")
        return left

    def run(self, argv, *, seconds=15, ledger=None, stop=None, stdout_limit=8_388_608,
            blob_name=None, closeout=False):
        seconds = min(seconds, 10 if closeout else self.remaining())
        self.number += 1
        stem = "commands/%03d" % self.number
        started = time.monotonic()
        metadata = {"argv": [str(x) for x in argv], "started_utc": utc(),
                    "pid": None, "exit_seen": False, "exit_code": None, "timed_out": False,
                    "stdout_truncated": False, "stderr_truncated": False, "error": None}
        paths = {k: R.owned_path(self.output, stem + "." + k + ".log") for k in ("stdout", "stderr")}
        if blob_name is not None:
            paths["stdout"] = R.owned_path(self.output, blob_name)
        for path in paths.values():
            path.parent.mkdir(parents=True, exist_ok=True)
        proc = None
        captured = {"stdout": bytearray(), "stderr": bytearray()}
        saved_lengths = {"stdout": 0, "stderr": 0}
        observed = {"stdout": 0, "stderr": 0}
        stopped = False
        stop_started = None
        last_disk_check = 0.0
        with paths["stdout"].open("xb") as out, paths["stderr"].open("xb") as err:
            streams = {"stdout": out, "stderr": err}
            messages = queue.Queue(maxsize=16)

            def pump(name, stream):
                try:
                    while chunk := stream.read1(4096):
                        messages.put((name, chunk))
                except BaseException:
                    messages.put((name, None))
                finally:
                    messages.put((name, b""))

            try:
                proc = subprocess.Popen([str(x) for x in argv], stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        shell=False, cwd=str(ROOT),
                                        creationflags=0x08000000 if os.name == "nt" else 0)
                metadata["pid"] = proc.pid
                for name in streams:
                    threading.Thread(target=pump, args=(name, getattr(proc, name)), daemon=True).start()
                ended = set()
                while len(ended) != 2 or proc.poll() is None:
                    try:
                        name, chunk = messages.get(timeout=0.05)
                    except queue.Empty:
                        name, chunk = None, None
                    if name is not None:
                        if chunk == b"":
                            ended.add(name)
                        elif chunk is None:
                            metadata["error"] = metadata["error"] or "pipe_read_failed"
                        else:
                            observed[name] += len(chunk)
                            cap = stdout_limit if name == "stdout" else 1_048_576
                            room = max(0, cap - saved_lengths[name])
                            saved = chunk[:room]
                            saved_lengths[name] += len(saved)
                            if blob_name is None or name != "stdout":
                                captured[name].extend(saved)
                            streams[name].write(saved)
                            streams[name].flush()
                            if len(chunk) > room:
                                metadata[name + "_truncated"] = True
                                metadata["error"] = metadata["error"] or "stream_bound"
                            if ledger is not None and name == "stdout" and metadata["error"] is None:
                                try:
                                    ledger.feed(chunk)
                                except BaseException as error:
                                    metadata["error"] = str(error)
                    now = time.monotonic()
                    if not closeout and metadata["error"] is None and now - last_disk_check >= 0.25:
                        last_disk_check = now
                        try:
                            disk_bound(self.output, self.directory_cap)
                        except BaseException as error:
                            metadata["error"] = str(error)
                    if now - started > seconds and not stopped:
                        metadata.update(timed_out=True, error=metadata["error"] or "wall_deadline")
                    if ledger is not None and metadata["error"] is None:
                        try:
                            ledger.guard_time(now)
                        except BaseException as error:
                            metadata["error"] = str(error)
                            if getattr(error, "code", None) in ("METHOD_DEADLINE", "IDLE_DEADLINE"):
                                metadata["timed_out"] = True
                    if metadata["error"] is not None and not stopped:
                        stopped = True
                        stop_started = now
                        if stop is not None:
                            try:
                                stop()
                            except BaseException as error:
                                metadata["stop_error"] = str(error)
                        if proc.poll() is None:
                            proc.kill()  # This exact owned CLI/host observer only.
                    if stopped and now - stop_started > 10:
                        metadata["error"] = metadata["error"] or "pipe_or_exit_unknown"
                        break
                try:
                    metadata["exit_code"] = proc.wait(timeout=1)
                    metadata["exit_seen"] = True
                except subprocess.TimeoutExpired:
                    metadata["error"] = metadata["error"] or "exit_unknown"
            except BaseException as error:
                metadata["error"] = str(error)
                if proc is not None and proc.poll() is None:
                    proc.kill()
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        metadata["exit_code"] = proc.wait(timeout=1)
                        metadata["exit_seen"] = True
            finally:
                for stream in streams.values():
                    stream.flush()
                    os.fsync(stream.fileno())
        metadata.update(ended_utc=utc(), elapsed_ms=int((time.monotonic() - started) * 1000),
                        stdout_observed_bytes=observed["stdout"], stderr_observed_bytes=observed["stderr"])
        metadata["stdout_ref"] = R.file_ref(self.output, blob_name or stem + ".stdout.log")
        metadata["stderr_ref"] = R.file_ref(self.output, stem + ".stderr.log")
        R.write_new(self.output, stem + ".process.json", metadata)
        self.records.append(metadata)
        return metadata, bytes(captured["stdout"]), bytes(captured["stderr"])


def successful(command):
    metadata, out, err = command
    R.require(metadata["error"] is None and metadata["exit_seen"] and metadata["exit_code"] == 0
              and not metadata["stdout_truncated"] and not metadata["stderr_truncated"],
              "COMMAND_FAILED", "native command failed; original byte logs retained")
    return out


def command_json(command):
    return R.loads(successful(command))


def phase_directory(root, run_id):
    R.require(R.RUN.fullmatch(run_id) is not None, "RUN", "invalid run ID")
    path = R.owned_path(root, "runtime/e1_acceptance_v16/" + run_id)
    path.mkdir(parents=True, exist_ok=False)
    R.claim_once(path, {"run_id": run_id, "started_utc": utc(), "tool_version": R.VERSION})
    return path


def approval(root, args):
    path = Path(args.approval_file).resolve()
    prefix = root / "runtime/e1_acceptance_v16/approvals"
    R.require(path.is_relative_to(prefix) and path.is_file(), "APPROVAL", "external M-controlled approval path required")
    raw = path.read_bytes()
    R.digest_guard(R.sha(raw), args.approval_sha)
    value = R.loads(raw, 1_048_576)
    R.require(set(value) == {"schema", "source_kind", "user_message_sha256", "author_binding_sha256",
                             "d59_sha256", "phases", "run_ids", "materialized_binding_sha256"},
              "APPROVAL", "exact externally recorded approval fields required")
    R.require(value["schema"] == "e1-tool-execution-approval/1"
              and value["source_kind"] == "operator_recorded_explicit_user_message"
              and type(value["user_message_sha256"]) is str
              and R.HEX.fullmatch(value["user_message_sha256"]) is not None,
              "APPROVAL", "real user-message reference required, not approved=true")
    R.require(value["author_binding_sha256"] == args.author_sha and value["d59_sha256"] == R.D59_SHA
              and type(value["phases"]) is list and value["phases"]
              and len(value["phases"]) == len(set(value["phases"]))
              and set(value["phases"]) <= set(R.PHASE_SUITE)
              and args.host_phase in value["phases"]
              and value["run_ids"].get(args.host_phase) == args.run_id,
              "APPROVAL", "selected phase/run not approved against this tool")
    R.require((value["materialized_binding_sha256"] is None if args.host_phase in ("Materialize", "Adapter32") else
               type(value["materialized_binding_sha256"]) is str
               and R.HEX.fullmatch(value["materialized_binding_sha256"]) is not None),
              "APPROVAL", "actual materialized hash required for engineering, null for acquisition")
    return value


class Docker:
    def __init__(self, runner, maximum, selection):
        self.runner = runner
        self.exe = shutil.which("docker.exe") or shutil.which("docker")
        R.require(self.exe is not None, "ENVIRONMENT", "existing Docker CLI required; do not install/start")
        self.selection = A.selection_policy(selection)
        self.budget = R.CallBudget(maximum)
        runner.docker_budget = self.budget

    def run(self, *argv, seconds=15, ledger=None, stop=None, blob_name=None,
            stdout_limit=8_388_608, closeout=False):
        selected = A.native_argv(self.exe, self.selection, list(argv))
        self.budget.take()
        return self.runner.run(selected, seconds=seconds, ledger=ledger, stop=stop,
                               blob_name=blob_name, stdout_limit=stdout_limit, closeout=closeout)

    def inspect(self, cid, *, closeout=False):
        return command_json(self.run("container", "inspect", cid, seconds=1 if closeout else 15,
                                     closeout=closeout))[0]


def host_resources(root, runner, info):
    class Memory(ctypes.Structure):
        _fields_ = [("length", ctypes.c_uint32), ("load", ctypes.c_uint32),
                    ("total_phys", ctypes.c_uint64), ("avail_phys", ctypes.c_uint64),
                    ("total_page", ctypes.c_uint64), ("avail_page", ctypes.c_uint64),
                    ("total_virtual", ctypes.c_uint64), ("avail_virtual", ctypes.c_uint64),
                    ("avail_extended", ctypes.c_uint64)]
    def observe(kind, actual):
        return A.record_resource(kind, actual, lambda row:
            R.write_new(runner.output, "resources/" + kind + ".json", {**row, "observed_utc": utc()}))

    memory = Memory()
    memory.length = ctypes.sizeof(memory)
    R.require(ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)) != 0,
              "RESOURCE", "Windows memory observation failed")
    observe("windows_available_ram", memory.avail_phys)
    wsl = shutil.which("wsl.exe")
    R.require(wsl is not None, "ENVIRONMENT", "existing WSL required; do not install")
    raw = successful(runner.run([wsl, "--list", "--running", "--quiet"]))
    names = raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else
                       ("utf-16-le" if b"\x00" in raw else "utf-8")).replace("\ufeff", "").splitlines()
    R.write_new(runner.output, "resources/running-distributions.json",
                {"names": names, "observed_utc": utc(), "no_distribution_started": True})
    R.require("docker-desktop" in [x.strip() for x in names], "RESOURCE", "do not start a stopped distribution")
    memraw = successful(runner.run([wsl, "--distribution", "docker-desktop", "--exec", "cat", "/proc/meminfo"]))
    linux_mem = A.linux_available(memraw)
    observe("linux_mem_available", linux_mem)
    observe("evidence_free_bytes", shutil.disk_usage(root).free)
    # Docker's filesystem is inside the already running VM, not a guessed C: VHD location.
    R.require(info["DockerRootDir"].startswith("/") and "\x00" not in info["DockerRootDir"],
              "RESOURCE", "invalid actual Docker data path")
    probe = runner.run([wsl, "--distribution", "docker-desktop", "--exec", "sh", "-c", N.SCRIPT])
    raw = successful(probe)
    namespace = N.parse_probe(raw, info["ID"], info["DockerRootDir"])
    R.write_new(runner.output, "resources/docker-root-namespace.json",
                {**namespace, "observed_utc": utc(), "original_command": probe[0]})
    docker_free = namespace["actual_bytes"]
    observe("docker_data_free", docker_free)
    # VHD physical host space needs headroom even when the VM reports virtual free space.
    observe("shared_host_free_bytes", shutil.disk_usage(root).free)
    backing = N.host_backing_volume()
    R.write_new(runner.output, "resources/actual-docker-host-volume.json", {**backing, "observed_utc": utc()})
    # Keep the original project-volume gate and independently check the real
    # VHD backing volume with the same 4GiB minimum, without touching the VHD.
    R.require(backing["actual_host_free_bytes"] >= 4_294_967_296,
              "RESOURCE", "actual Docker backing host volume below original headroom")
    return {"windows_available_ram": memory.avail_phys,
               "linux_mem_available": linux_mem, "docker_data_free": docker_free,
               "observed_utc": utc(), "already_running_distribution_only": True,
               "global_configuration_changes": False}


def host_preflight(root, output, runner, docker):
    R.require(os.name == "nt" and tuple(sys.version_info[:3]) == (3, 12, 3),
              "ENVIRONMENT", "existing Windows CPython3.12.3 host observer only")
    selection = docker.selection
    context = command_json(docker.run("context", "inspect", selection["context_name"],
                                       "--format", A.CONTEXT_FORMAT))
    A.context_projection(context, selection)
    R.write_new(output, "preflight-context.json", context)
    versions = command_json(docker.run("version", "--format", "{{json .}}"))
    info = command_json(docker.run("info", "--format", INFO_FORMAT))
    R.require(info["OSType"] == "linux" and info["Name"] == "docker-desktop"
              and "Docker Desktop" in info["OperatingSystem"],
              "ENVIRONMENT", "this profile requires existing local Desktop Linux engine")
    R.write_new(output, "preflight-engine.json", {"versions": versions, "info": info})
    buildx = successful(docker.run("buildx", "version")).decode("utf-8")
    builder_bytes = successful(docker.run(*A.inspect_args(selection)))
    builder = A.builder_projection(builder_bytes, selection)
    R.write_new(output, "builder-selection.json", {"selection": selection, "observed": builder})
    resources = host_resources(root, runner, info)
    receipt = {"context": context, "versions": versions, "info": info, "buildx": buildx,
               "builder": builder, "selection": selection, **resources}
    R.write_new(output, "preflight.json", receipt)
    return receipt


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise R.ContractError("DOWNLOAD", "redirect not in exact frozen URL")


def acquire_wheel(output, wheel):
    url = wheel["artifact_url"]
    R.require(url.startswith("https://files.pythonhosted.org/"), "DOWNLOAD", "fixed public wheel host only")
    name = "wheels/" + wheel["file"]
    path = R.owned_path(output, name)
    path.parent.mkdir(parents=True, exist_ok=True)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context()), NoRedirect)
    started = time.monotonic()
    with opener.open(urllib.request.Request(url, headers={"User-Agent": "E1-materializer/0.2.11-rc1"}), timeout=10) as response, path.open("xb") as stream:
        R.require(response.status == 200, "DOWNLOAD", "unexpected HTTP result")
        size = 0
        while chunk := response.read(65_536):
            room = max(0, wheel["publisher_bytes"] - size)
            stream.write(chunk[:room])
            size += len(chunk)
            R.require(size <= wheel["publisher_bytes"] and time.monotonic() - started <= 120,
                      "DOWNLOAD", "length/elapsed cap; partial original prefix retained")
        stream.flush()
        os.fsync(stream.fileno())
    ref = R.file_ref(output, name)
    R.require(ref["bytes"] == wheel["publisher_bytes"] and ref["sha256"] == wheel["publisher_sha256"],
              "WHEEL_IDENTITY", "downloaded actual wheel differs")
    return ref


def inspect_wheel(output, wheel):
    reference = R.file_ref(output, "wheels/" + wheel["file"])
    R.require(reference["sha256"] == wheel["publisher_sha256"]
              and reference["bytes"] == wheel["publisher_bytes"], "WHEEL_IDENTITY", "actual wheel mismatch")
    with zipfile.ZipFile(R.owned_path(output, reference["path"])) as archive:
        members = archive.infolist()
        names = [m.filename for m in members if not m.is_dir()]
        R.require(len(names) <= 512 and len(names) == len(set(names))
                  and sum(m.file_size for m in members) <= 67_108_864, "WHEEL_FORMAT", "unsafe archive population")
        for member in members:
            R.relative(member.filename.rstrip("/"))
            R.require((member.external_attr >> 16) & 0o170000 != 0o120000,
                      "WHEEL_FORMAT", "symbolic wheel member")
        metadata_name = next(n for n in names if n.endswith(".dist-info/METADATA"))
        prefix = metadata_name.rsplit("/", 1)[0]
        metadata = BytesParser().parsebytes(archive.read(metadata_name))
        R.require(metadata["Name"].lower().replace("_", "-") == wheel["name"]
                  and metadata["Version"] == wheel["version"], "WHEEL_METADATA", "name/version differs")
        wheel_text = archive.read(prefix + "/WHEEL").decode("utf-8")
        R.require("Root-Is-Purelib: false" in wheel_text, "WHEEL_METADATA", "native wheel required")
        R.require(sorted(metadata.get_all("Requires-Dist", [])) == sorted(wheel["metadata_requires_dist"]),
                  "WHEEL_METADATA", "dependency metadata differs; no automatic resolution")
        records = list(csv.reader(io.StringIO(archive.read(prefix + "/RECORD").decode("utf-8"))))
        R.require(len(records) == len(names) and {r[0] for r in records} == set(names),
                  "WHEEL_RECORD", "RECORD/file closure differs")
        file_rows, notices = [], []
        for member, digest, size in records:
            raw = archive.read(member)
            if member != prefix + "/RECORD":
                expected = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode()
                R.require(digest == expected and size == str(len(raw)), "WHEEL_RECORD", "member bytes differ")
            else:
                R.require(digest == size == "", "WHEEL_RECORD", "self RECORD fields must be empty")
            file_rows.append({"path": member, "bytes": len(raw), "sha256": R.sha(raw)})
            if "/licenses/" in member or member.rsplit("/", 1)[-1].upper() in ("LICENSE", "LICENSE.TXT", "COPYING"):
                notices.append(R.write_new(output, "notices/" + wheel["name"] + "/" + member, raw, raw=True))
        R.require(notices and any(n.endswith(".so") for n in names), "NOTICE", "native/license members missing")
    return {"wheel": reference, "members": file_rows, "notices": notices,
            "source_notice_not_used_to_fabricate_wheel_members": True}


def archive_identity(output, inspection, *, filename="worker.docker.tar", prefix="image", expected_config=None, expected_manifest=None):
    proof = I.verify_archive(output / filename, inspection, expected_config=expected_config,
                             expected_manifest=expected_manifest)
    config = proof.pop("config_raw")
    manifest = proof.pop("docker_manifest_raw")
    oci = proof.pop("oci_manifest_raw")
    proof["archive"] = R.file_ref(output, filename)
    proof["config"] = R.write_new(output, prefix + "/config.json", config, raw=True)
    proof["manifest"] = R.write_new(output, prefix + "/manifest.json", manifest, raw=True)
    proof["OCI_manifest"] = (R.write_new(output, prefix + "/oci-manifest.json", oci, raw=True)
                             if oci is not None else None)
    return proof


def context_inputs(root, output, author, plan, author_sha):
    refs = plan["minimal_input_code_and_fixture_files"] + author["members"] + author["fixed_input_references"]
    preparation = R.loads((root / R.D59_PATH).read_bytes())
    refs += [x for x in preparation["members"] if x["path"] not in ("DEVELOPMENT.md", "规划/路线.md")]
    refs += preparation["fixed_input_references"]
    refs += [R.file_ref(root, R.D59_PATH), R.file_ref(root, R.AUTHOR_PATH)]
    selected = {}
    for ref in refs:
        old = selected.setdefault(ref["path"], ref)
        R.require(old == ref, "IDENTITY", "conflicting context identities")
    R.verify_refs(root, list(selected.values()))
    project = output / "context/project"
    revision = S.load(root)
    S.verify_selected(root, revision, projected=False)
    jobs = S.copy_jobs(list(selected.values()), revision)
    projected = []
    for source_ref, target_ref in jobs:
        target = R.owned_path(project, target_ref["path"])
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream, R.owned_path(root, source_ref["path"]).open("rb") as source:
            shutil.copyfileobj(source, stream, 1_048_576)
        R.require(R.file_ref(project, target_ref["path"]) == target_ref, "IDENTITY", "context changed during copy")
        projected.append(target_ref)
    S.verify_selected(project, revision, projected=True)
    context = {"schema": "e1-materialized-context/1", "author_sha256": author_sha,
               "source_revision": {"artifact_version": revision["artifact_version"], "mapping_ref": R.file_ref(root,S.MAP_PATH)},
               "files": sorted(projected, key=lambda x: x["path"].encode("utf-8"))}
    context_ref = R.write_new(project, "context-manifest.json", context)
    for source, name in (("execution_profiles/e1_engineering_v16/Dockerfile", "Dockerfile"),
                         ("execution_profiles/e1_engineering_v16/requirements.lock", "requirements.lock")):
        R.write_new(output, "context/" + name, R.owned_path(root, source).read_bytes(), raw=True)
    return context_ref


def configured_container(actual, expected, output):
    R.owned_container(expected, actual)
    h, c = actual["HostConfig"], actual["Config"]
    R.require(c["User"] == "65532:65532" and c["WorkingDir"] == "/opt/project"
              and h["Memory"] == h["MemorySwap"] == 1_073_741_824
              and h["NanoCpus"] == 2_000_000_000 and h["PidsLimit"] == 64
              and h["ReadonlyRootfs"] is True and h["NetworkMode"] == "none"
              and h["Privileged"] is False and h["CapDrop"] == ["ALL"]
              and any(s in ("no-new-privileges", "no-new-privileges:true") for s in h["SecurityOpt"])
              and not h.get("PortBindings") and not c.get("ExposedPorts")
              and h["LogConfig"]["Type"] == "none" and h["RestartPolicy"]["Name"] == "no",
              "ISOLATION", "actual created configuration differs")
    mounts = actual["Mounts"]
    R.require(len(mounts) == 1 and mounts[0]["Type"] == "bind"
              and mounts[0]["Destination"] == "/evidence" and mounts[0]["RW"] is True,
              "ISOLATION", "unexpected writable mount")
    local = str(output.resolve()).replace("\\", "/").lower()
    source = mounts[0]["Source"].replace("\\", "/").lower()
    suffix = "/" + local[0] + local[2:] if len(local) > 2 and local[1] == ":" else local
    R.require(source == local or any(source == prefix + suffix for prefix in
              ("/run/desktop/mnt/host", "/host_mnt")), "ISOLATION", "bind source differs")
    tmpfs = h.get("Tmpfs") or {}
    R.require(set(tmpfs) == {"/tmp"} and all(v in tmpfs["/tmp"] for v in
              ("size=134217728", "uid=65532", "gid=65532", "noexec", "nosuid")),
              "ISOLATION", "scratch not bounded")


def container_once(root, parent, docker, image_id, suite, run_id, context_sha, author_sha, inventory, image_proof):
    output = parent / suite
    output.mkdir(exist_ok=False)
    R.write_new(output, "launch.json", {"run_id": run_id, "suite": suite,
                "author_sha256": author_sha, "context_sha256": context_sha})
    labels = {"com.hegua.e1.run": run_id, "com.hegua.e1.suite": suite,
              "com.hegua.e1.author": author_sha}
    options = ["container", "create", "--pull=never", "--restart=no", "--log-driver=none",
               "--read-only", "--network=none", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
               "--user=65532:65532", "--cpus=2", "--memory=1073741824",
               "--memory-swap=1073741824", "--pids-limit=64", "--stop-timeout=2",
               "--tmpfs=/tmp:rw,noexec,nosuid,size=134217728,uid=65532,gid=65532,mode=700",
               "--mount=type=bind,source=" + str(output.resolve()) + ",target=/evidence"]
    for key, value in labels.items():
        options += ["--label", key + "=" + value]
    options += [image_id, "--worker-suite", suite, "--root", "/opt/project", "--out", "/evidence",
                "--run-id", run_id, "--context-sha", context_sha, "--author-sha", author_sha]
    cid = successful(docker.run(*options)).decode("ascii").strip()
    R.require(R.HEX.fullmatch(cid) is not None, "OWNERSHIP", "create did not return original full CID")
    R.require(image_proof["image_id"] == image_id, "IMAGE_IDENTITY", "dispatch proof differs")
    expected = {"cid": cid, "image_id": image_id, "labels": labels,
                "runtime_config_digest": image_proof["config_digest"],
                "manifest_digest": image_proof["manifest_digest"]}
    R.write_new(parent, suite + "-resource.json", expected)
    process = {"exit_seen": False, "container_exited": False, "removed": False,
               "absent_after_remove": False, "configuration_verified": False,
               "limits_verified": False, "exit_code": None, "timed_out": False,
               "exit_observation_within_deadline": False,
               "oom_killed": False, "stdout_truncated": False, "stderr_truncated": False}
    ids = [] if suite == "abi" else R.suite_ids(inventory, suite)
    ledger = R.EventLedger(run_id, suite, ids)
    stop_attempted = False
    exit_window_started = None

    def stop():
        nonlocal stop_attempted, exit_window_started
        R.require(not stop_attempted, "STOP_UNKNOWN", "bounded stop sequence already attempted; no retry")
        stop_attempted = True
        begin = time.monotonic()
        exit_window_started = exit_window_started or begin
        R.owned_container(expected, docker.inspect(cid, closeout=True))
        stopped = docker.run("container", "stop", "--time=2", cid, seconds=2.2, closeout=True)
        if stopped[0]["exit_code"] != 0 or stopped[0]["error"] is not None:
            R.require(time.monotonic() - begin < 5, "STOP_UNKNOWN", "hard-stop window exceeded")
            successful(docker.run("container", "kill", cid, seconds=1.5, closeout=True))
        R.require(time.monotonic() - begin <= 5, "STOP_UNKNOWN", "owned hard-stop window exceeded")

    failure = None
    try:
        configured_container(docker.inspect(cid), expected, output)
        process["configuration_verified"] = True
        seconds = {"abi": 30, "public100": 300, "engine80": 1200}[suite]
        attached = docker.run("container", "start", "--attach", cid, seconds=seconds, ledger=ledger, stop=stop)
        exit_window_started = exit_window_started or time.monotonic()
        process.update({k: attached[0][k] for k in ("timed_out", "stdout_truncated", "stderr_truncated")})
        process["attach_process"] = attached[0]
        wait = successful(docker.run("container", "wait", cid, seconds=10, closeout=True)).decode("ascii").strip()
        R.require(re.fullmatch(r"[0-9]+", wait) is not None, "EXIT_UNKNOWN", "wait lacks an exit code")
        actual = docker.inspect(cid)
        R.owned_container(expected, actual)
        state = actual["State"]
        process.update(exit_seen=True, exit_code=int(wait), container_exited=state["Running"] is False,
                       oom_killed=state["OOMKilled"])
        R.require(state["ExitCode"] == int(wait) and not state["Running"], "EXIT_UNKNOWN", "exit observations differ")
        isolated = R.loads((output / "effective-isolation.json").read_bytes())
        process["limits_verified"] = isolated.get("memory") == 1_073_741_824 and isolated.get("pids") == 64
        R.require(attached[0]["error"] is None and attached[0]["exit_seen"]
                  and attached[0]["exit_code"] == int(wait), "COMMAND_FAILED", "attach or stream failed")
        ledger.finish()
    except BaseException as error:
        failure = error
        R.write_new(parent, suite + "-host-failure.txt", traceback.format_exc().encode("utf-8"), raw=True)
    finally:
        exit_window_started = exit_window_started or time.monotonic()
        try:
            if not process["container_exited"]:
                actual = docker.inspect(cid, closeout=True)
                R.owned_container(expected, actual)
                if actual["State"]["Running"]:
                    stop()
                    actual = docker.inspect(cid, closeout=True)
                R.owned_container(expected, actual)
                process.update(container_exited=actual["State"]["Running"] is False,
                               exit_code=actual["State"]["ExitCode"], exit_seen=not actual["State"]["Running"],
                               oom_killed=actual["State"]["OOMKilled"])
            R.require(process["container_exited"], "EXIT_UNKNOWN", "original resource still running")
            successful(docker.run("container", "rm", cid, closeout=True))
            process["removed"] = True
            absent = docker.run("container", "inspect", cid, closeout=True)
            process["absent_after_remove"] = (absent[0]["error"] is None and absent[0]["exit_seen"]
                                               and not absent[0]["stdout_truncated"] and not absent[0]["stderr_truncated"]
                                               and absent[0]["exit_code"] != 0
                                               and b"No such" in absent[2] and cid.encode() in absent[2])
        except BaseException as error:
            failure = failure or error
            process["closeout_error"] = str(error)
        process["exit_observation_elapsed_ms"] = int((time.monotonic() - exit_window_started) * 1000)
        process["exit_observation_within_deadline"] = process["exit_observation_elapsed_ms"] <= 10_000
        R.write_new(parent, suite + "-process.json", process)
    if failure is not None:
        raise failure
    observation = R.final_acceptance(ledger, process)
    R.write_new(parent, suite + "-observations.json", observation)
    return {"process": R.file_ref(parent, suite + "-process.json"),
            "observations": R.file_ref(parent, suite + "-observations.json"),
            "resource": R.file_ref(parent, suite + "-resource.json")}


def host_suite_once(root, output, runner, author_sha, inventory, suite, seconds):
    target = output / suite
    target.mkdir(exist_ok=False)
    R.write_new(target, "launch.json", {"run_id": output.name, "suite": suite,
                "author_sha256": author_sha, "context_sha256": None})
    ids = R.suite_ids(inventory, suite)
    ledger = R.EventLedger(output.name, suite, ids)
    command = runner.run([sys.executable, "-I", "-S", "-B", "-X", "utf8", str(Path(__file__).resolve()),
                          "--worker-suite", suite, "--root", str(root), "--out", str(target),
                          "--run-id", output.name, "--author-sha", author_sha], seconds=seconds, ledger=ledger)
    successful(command)
    observation = ledger.finish()
    R.require(observation["result"]["status"] == "passed", "HARNESS_FAILED", "host methods not all passed")
    R.write_new(output, suite + "-observations.json", observation)
    return {"stage": "actual_host_process_not_container_lifecycle", "process": command[0],
            "observations": R.file_ref(output, suite + "-observations.json")}


def harness_once(root, output, runner, author_sha, inventory):
    return host_suite_once(root, output, runner, author_sha, inventory, "harness8", 60)


def directory_manifest(output, *, excluding=()):
    names = sorted(p.relative_to(output).as_posix() for p in output.rglob("*") if p.is_file())
    return [R.file_ref(output, name) for name in names if name not in excluding]


def materialize(root, output, runner, author, plan, inventory, profile, args):
    harness = harness_once(root, output, runner, args.author_sha, inventory)
    docker = Docker(runner, 24, profile["docker_selection"])
    preflight = host_preflight(root, output, runner, docker)
    payload_bytes = plan["new_artifact_budgets"]["declared_base_compressed_layer_bytes"]
    wheels = []
    for wheel in plan["dependencies"]:
        runner.remaining()
        acquire_wheel(output, wheel)
        payload_bytes += wheel["publisher_bytes"]
        R.require(payload_bytes <= 134_217_728, "DOWNLOAD_BOUND", "identified input payload budget")
        wheels.append(inspect_wheel(output, wheel))
    R.write_new(output, "wheel-inspection.json", {"wheels": wheels, "identified_payload_bytes": payload_bytes,
                "Docker_transport_bytes_and_internal_retries_not_fully_observable": True})
    base = profile["base_image"]
    present = docker.run("image", "inspect", base)
    if present[0]["exit_code"] != 0:
        R.require(present[0]["error"] is None and present[0]["exit_seen"]
                  and present[0]["exit_code"] == 1 and b"No such" in present[2],
                  "ENVIRONMENT", "base lookup failed, not a cache miss")
        successful(docker.run("image", "pull", "--platform=linux/amd64", base, seconds=300))
        present = docker.run("image", "inspect", base)
    base_image = command_json(present)[0]
    R.write_new(output, "base-image.json", base_image)
    successful(docker.run("image", "save", base, seconds=120,
                          blob_name="base.docker.tar", stdout_limit=1_073_741_824))
    base_proof = archive_identity(output, base_image, filename="base.docker.tar", prefix="base-image",
                                  expected_config=plan["target"]["base"]["base_config_digest"],
                                  expected_manifest=base.rsplit("@", 1)[1])
    R.write_new(output, "base-image-binding.json", base_proof)
    runner.remaining()
    context = context_inputs(root, output, author, plan, args.author_sha)
    for wheel in plan["dependencies"]:
        raw = R.owned_path(output, "wheels/" + wheel["file"]).read_bytes()
        R.write_new(output, "context/wheels/" + wheel["file"], raw, raw=True)
    tag = "hegua-e1-engineering:d66-" + args.run_id
    successful(docker.run(*A.build_args(docker.selection, ["--platform=linux/amd64", "--network=none",
                          "--pull=false", "--provenance=false", "--progress=plain",
                          "--iidfile=" + str(output / "image.iid"),
                          "--metadata-file=" + str(output / "build-metadata.json"),
                          "--tag=" + tag, str(output / "context")]), seconds=300))
    image = command_json(docker.run("image", "inspect", tag))[0]
    R.require(image["Os"] == "linux" and image["Architecture"] == "amd64"
              and re.fullmatch(r"sha256:[0-9a-f]{64}", image["Id"]), "IMAGE_IDENTITY", "actual worker identity missing")
    R.write_new(output, "worker-image.json", image)
    successful(docker.run("image", "save", image["Id"], seconds=120,
                          blob_name="worker.docker.tar", stdout_limit=1_073_741_824))
    identity = archive_identity(output, image)
    metadata = R.loads((output / "build-metadata.json").read_bytes())
    I.verify_build(metadata, (output / "image.iid").read_text("ascii").strip(), identity, image)
    runner.remaining()
    abi = container_once(root, output, docker, image["Id"], "abi", args.run_id,
                         context["sha256"], args.author_sha, inventory, identity)
    disk_bound(output, 2_147_483_648)
    selected = directory_manifest(output)
    binding = {"schema": "e1-materialized-binding/1", "run_id": args.run_id,
               "author_sha256": args.author_sha, "d59_sha256": R.D59_SHA,
               "image_id": image["Id"], "worker_identity": identity, "base_identity": base_proof,
               "engine_source_revision": S.load(root),
               "context_sha256": context["sha256"], "preflight": preflight,
               "harness8": harness, "abi": abi, "docker_calls": docker.budget.used,
               "files": selected, "public100": "not_run", "engine80": "not_run",
               "platform_or_target_started": False, "production_admission": False}
    R.write_new(output, "materialized-binding.json", binding)
    runner.remaining()
    return {"materialized_binding": R.file_ref(output, "materialized-binding.json"),
            "docker_calls": docker.budget.used, "subject_suites": {"public100": "not_run", "engine80": "not_run"}}


def verify_saved_run(parent, suite, run_id, ids, image_id, selection, image_proof):
    """Replay actual retained stdout and Docker facts, never rerun the old suite."""
    process = R.loads((parent / (suite + "-process.json")).read_bytes())
    resource = R.loads((parent / (suite + "-resource.json")).read_bytes())
    R.require(resource["runtime_config_digest"] == image_proof["config_digest"]
              and resource["manifest_digest"] == image_proof["manifest_digest"],
              "PARENT_EVIDENCE", "runtime config/manifest differs from byte-verified worker")
    R.require(resource["image_id"] == image_id and resource["labels"]["com.hegua.e1.run"] == run_id
              and resource["labels"]["com.hegua.e1.suite"] == suite, "PARENT_EVIDENCE", "wrong source resource")
    reference = process["attach_process"]["stdout_ref"]
    R.verify_refs(parent, [reference])
    ledger = R.EventLedger(run_id, suite, ids)
    with R.owned_path(parent, reference["path"]).open("rb") as stream:
        while chunk := stream.read(4096):
            ledger.feed(chunk, now=0)
    R.final_acceptance(ledger, process)
    inspections, absent, removed, waited = [], False, False, False
    for path in sorted((parent / "commands").glob("*.process.json")):
        command = R.loads(path.read_bytes())
        argv = A.command_operation(command["argv"], selection)
        if argv is None or len(argv) < 3 or argv[0] != "container" or argv[-1] != resource["cid"]:
            continue
        R.verify_refs(parent, [command["stdout_ref"], command["stderr_ref"]])
        out = R.owned_path(parent, command["stdout_ref"]["path"]).read_bytes()
        err = R.owned_path(parent, command["stderr_ref"]["path"]).read_bytes()
        R.require(command["exit_seen"] and command["error"] is None
                  and not command["stdout_truncated"] and not command["stderr_truncated"],
                  "PARENT_EVIDENCE", "incomplete original Docker observation")
        if argv[1] == "inspect" and command["exit_code"] == 0:
            observed = R.loads(out)[0]
            R.owned_container(resource, observed)
            inspections.append(observed)
        elif argv[1] == "inspect" and command["exit_code"] == 1:
            absent = b"No such" in err and resource["cid"].encode() in err
        elif argv[1] == "rm":
            removed = command["exit_code"] == 0 and out.decode("ascii").strip() == resource["cid"]
        elif argv[1] == "wait":
            waited = command["exit_code"] == 0 and out.decode("ascii").strip() == str(process["exit_code"])
    R.require(inspections and absent and removed and waited, "PARENT_EVIDENCE", "original exit/removal facts missing")
    configured_container(inspections[0], resource, parent / suite)
    R.require(inspections[-1]["State"]["Running"] is False
              and inspections[-1]["State"]["ExitCode"] == 0 and not inspections[-1]["State"]["OOMKilled"],
              "PARENT_EVIDENCE", "original final state differs")
    return ledger.finish()


def read_materialized(root, args, permission):
    path = Path(args.materialized_binding).resolve()
    R.require(path.is_relative_to(root / "runtime/e1_acceptance_v16") and path.name == "materialized-binding.json",
              "MATERIALIZED", "owned materialized receipt required")
    raw = path.read_bytes()
    R.digest_guard(R.sha(raw), permission["materialized_binding_sha256"])
    value = R.loads(raw)
    R.require(value["schema"] == "e1-materialized-binding/1"
              and value["author_sha256"] == args.author_sha and value["d59_sha256"] == R.D59_SHA,
              "MATERIALIZED", "different tool/source binding")
    R.verify_refs(path.parent, value["files"])
    closeout = R.loads((path.parent / "closeout.json").read_bytes())
    R.require(closeout["phase"] == "Materialize" and closeout["accepted"] is True
              and closeout["result"]["materialized_binding"]["sha256"] == R.sha(raw),
              "MATERIALIZED", "materialized bytes were not actually closed out")
    R.verify_refs(path.parent, closeout["files"])
    verify_saved_run(path.parent, "abi", value["run_id"], [], value["image_id"],
                     R.loads((root / R.PROFILE_PATH).read_bytes())["docker_selection"], value["worker_identity"])
    return path, value


def public_receipt(root, args, permission, materialized):
    path = Path(args.public_receipt).resolve()
    R.require(path.is_relative_to(root / "runtime/e1_acceptance_v16") and path.name == "closeout.json",
              "PUBLIC_PRECONDITION", "actual public closeout required")
    value = R.loads(path.read_bytes())
    R.require(value["phase"] == "Public100" and value["accepted"] is True
              and value["author_sha256"] == args.author_sha
              and value["materialized_binding_sha256"] == permission["materialized_binding_sha256"]
              and value["run_id"] == permission["run_ids"].get("Public100")
              and value["result"]["suite"] == "public100", "PUBLIC_PRECONDITION", "public precondition differs")
    R.verify_refs(path.parent, value["files"])
    inventory = R.loads((root / R.INVENTORY_PATH).read_bytes())
    observation = verify_saved_run(path.parent, "public100", value["run_id"],
                                   R.suite_ids(inventory, "public100"), materialized["image_id"],
                                   R.loads((root / R.PROFILE_PATH).read_bytes())["docker_selection"], materialized["worker_identity"])
    R.require(len(observation["methods"]) == 100 and all(x["status"] == "passed" for x in observation["methods"]),
              "PUBLIC_PRECONDITION", "actual 100 methods not complete")
    return R.file_ref(root, path.relative_to(root).as_posix())


def engineering(root, output, runner, plan, inventory, profile, args, permission):
    path, materialized = read_materialized(root, args, permission)
    prior = None
    if args.host_phase == "Engine80":
        prior = public_receipt(root, args, permission, materialized)
    docker = Docker(runner, 12, profile["docker_selection"])
    # Recheck current local engine identity; versioned preflight originals remain separate.
    context = command_json(docker.run("context", "inspect", docker.selection["context_name"],
                                       "--format", A.CONTEXT_FORMAT))
    A.context_projection(context, docker.selection)
    R.require(materialized["preflight"]["selection"] == docker.selection,
              "MATERIALIZED", "selected engine/builder profile differs from original worker")
    info = command_json(docker.run("info", "--format", INFO_FORMAT))
    old = materialized["preflight"]["info"]
    R.require(info["ID"] == old["ID"] and info["ServerVersion"] == old["ServerVersion"]
              and info["OSType"] == "linux", "ENVIRONMENT", "engine identity/version changed")
    R.write_new(output, "dispatch-resources.json", host_resources(root, runner, info))
    suite = R.PHASE_SUITE[args.host_phase]
    result = container_once(root, output, docker, materialized["image_id"], suite, args.run_id,
                            materialized["context_sha256"], args.author_sha, inventory, materialized["worker_identity"])
    disk_bound(output, 536_870_912)
    return {"suite": suite, "artifacts": result, "public_precondition": prior,
            "materialized_binding": R.file_ref(root, path.relative_to(root).as_posix()),
            "docker_calls": docker.budget.used}


def host_main(args):
    root = Path(args.root).resolve()
    R.require(root == ROOT and Path.cwd().resolve() == root, "ROOT", "exact current project root required")
    R.require(Path(args.plan).resolve() == root / R.PLAN_PATH, "PLAN", "exact D59 plan required")
    author, plan, inventory, profile = R.load_inputs(root, args.author_sha)
    permission = approval(root, args)
    local_app_data = os.environ.get("LOCALAPPDATA", "").replace("\\", "/").lower()
    R.require(local_app_data and "/packages/sandbox." not in local_app_data,
              "ENVIRONMENT", "approved real-user host environment required; no restricted launch fallback")
    output = phase_directory(root, args.run_id)
    R.write_new(output, "scope.json", {"phase": args.host_phase, "run_id": args.run_id,
                "author_sha256": args.author_sha, "d59_sha256": R.D59_SHA,
                "approval_sha256": args.approval_sha, "approval": permission,
                "started_utc": utc(), "wrapper_automatic_retries": 0,
                "platform_target_model_or_special_lifecycle_actions": False})
    cap = profile["limits"]["materialized_directory_bytes" if args.host_phase == "Materialize" else "evidence_bytes"]
    runner = ProcessRunner(output, profile["phase_limits"][args.host_phase]["wall_seconds"], cap)
    good, result = False, None
    try:
        if args.host_phase == "Adapter32":
            result = host_suite_once(root, output, runner, args.author_sha, inventory, "adapter32", 120)
        elif args.host_phase == "Materialize":
            result = materialize(root, output, runner, author, plan, inventory, profile, args)
        else:
            result = engineering(root, output, runner, plan, inventory, profile, args, permission)
        good = True
    except BaseException:
        R.write_new(output, "host-failure-original.txt", traceback.format_exc().encode("utf-8"), raw=True)
    finally:
        files = directory_manifest(output)
        resources = [R.loads(p.read_bytes()) for p in output.glob("*-process.json")]
        unknown = A.cleanup_unknown(runner.records, resources, profile["docker_selection"], args.host_phase)
        docker_calls = getattr(getattr(runner, "docker_budget", None), "used", 0)
        R.write_new(output, "closeout.json", {
            "schema": "e1-engineering-closeout/1", "phase": args.host_phase, "run_id": args.run_id,
            "author_sha256": args.author_sha, "materialized_binding_sha256": permission["materialized_binding_sha256"],
            "accepted": good, "result": result, "files": files, "ended_utc": utc(),
            "execution_or_cleanup_unknown": unknown, "no_automatic_retry": True,
            "docker_calls_attempted": docker_calls, "selection": profile["docker_selection"],
            "only_current_owned_resources": True, "production_or_platform_admission": False,
        })
    print("E1 engineering phase retained at " + str(output) + "; accepted=" + str(good))
    return 0 if good else 1


def main():
    parser = argparse.ArgumentParser(description="D66 explicit engineering entry; no default execution.")
    parser.add_argument("--host-phase", choices=list(R.PHASE_SUITE))
    parser.add_argument("--worker-suite", choices=("adapter32", "harness8", "abi", "public100", "engine80"))
    parser.add_argument("--root", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--author-sha", required=True)
    parser.add_argument("--out")
    parser.add_argument("--context-sha")
    parser.add_argument("--plan")
    parser.add_argument("--approval-file")
    parser.add_argument("--approval-sha")
    parser.add_argument("--materialized-binding")
    parser.add_argument("--public-receipt")
    args = parser.parse_args()
    R.require(bool(args.host_phase) != bool(args.worker_suite), "ENTRY", "select exactly one explicit branch")
    R.require(R.RUN.fullmatch(args.run_id) is not None, "RUN", "invalid run identity")
    if args.worker_suite:
        R.require(args.out is not None, "ENTRY", "owned worker output required")
        return worker_main(args)
    R.require(args.approval_file is not None and args.approval_sha is not None
              and args.plan is not None, "ENTRY", "external phase approval required")
    if args.host_phase not in ("Materialize", "Adapter32"):
        R.require(args.materialized_binding is not None, "ENTRY", "actual materialized binding required")
    if args.host_phase == "Engine80":
        R.require(args.public_receipt is not None, "ENTRY", "actual public receipt required")
    return host_main(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc(file=sys.stderr)
        sys.exit(1)
