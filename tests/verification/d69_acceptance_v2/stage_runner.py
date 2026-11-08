# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D71 exact public-package stages. One invocation per stage, never retries."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

from pathlib import Path
from datetime import datetime, timezone
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
import traceback
import unittest
import xml.etree.ElementTree as ET

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS.parents[1]))
from verification.d69_acceptance_v2.process_policy import load_runtime_context
RUN, PLAN, ROOT = load_runtime_context(sys.argv[1], workspace=TOOLS.parents[1])
STAGE = sys.argv[2]
OUT = RUN / STAGE
OUT.mkdir(exist_ok=False)
sys.path.insert(0, str(ROOT))
ROWS = []


def now():
    return datetime.now(timezone.utc).isoformat()


def save(name, value):
    with (OUT / name).open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=False, sort_keys=True, indent=2)
        stream.write("\n")


def event(value):
    with (OUT / "unit-events.jsonl").open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps({"at": now(), **value}, ensure_ascii=False, sort_keys=True) + "\n")


def audit(kind, args):
    if kind.startswith("socket.") and kind not in ("socket.__new__",):
        raise RuntimeError("D71 network operation forbidden: " + kind)
    if kind in ("os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.startfile", "os.startfile/2"):
        raise RuntimeError("D71 external process operation forbidden: " + kind)
    if kind == "open":
        target, mode, flags = args
        writing = (type(mode) is str and any(c in mode for c in "wax+")) or (type(flags) is int and bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)))
        if writing and not isinstance(target, int):
            path = Path(os.fsdecode(target)).resolve()
            if not path.is_relative_to(RUN):
                raise RuntimeError("D71 write outside owned run forbidden")


from verification.d69_acceptance_v2.process_policy import load_allowlist, PopenPolicy, guarded_popen_class

_allow = PLAN["probe_allowlist"]
_allow_path = ROOT / _allow["path"]
_allow_raw = _allow_path.read_bytes()
if len(_allow_raw) != _allow["bytes"] or hashlib.sha256(_allow_raw).hexdigest() != _allow["sha256"]:
    raise RuntimeError("D71 exact probe material identity changed")
_popen = subprocess.Popen
POLICY = PopenPolicy(root=ROOT, executable=sys.executable, stage=STAGE,
                     approved=load_allowlist(_allow_path, root=ROOT), emit=event)
sys.addaudithook(audit)
subprocess.Popen = guarded_popen_class(_popen, POLICY)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unit(name, function):
    start = time.monotonic()
    event({"event": "start", "id": name})
    row = {"id": name, "status": "passed"}
    try:
        function()
    except BaseException as error:
        row.update(status="failed", exception_type=type(error).__name__, traceback=traceback.format_exc())
        raise
    finally:
        row["seconds"] = time.monotonic() - start
        ROWS.append(row)
        event({"event": "end", **row})


def tool_contracts():
    names = PLAN["tool_contract_method_ids"]
    if len(names) != 4 or len(set(names)) != 4:
        raise AssertionError("D71 exact four tool contracts required")
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromNames(names)
    if loader.errors or suite.countTestCases() != 4:
        save("tool-contract-loading-original.json", {"errors": loader.errors, "names": names})
        raise AssertionError("D71 tool contracts not loaded exactly")
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2, failfast=True).run(suite)
    save("tool-contract-results.json", {"planned": 4, "started": result.testsRun,
         "errors": [(t.id(), text) for t, text in result.errors],
         "failures": [(t.id(), text) for t, text in result.failures],
         "skipped": [(t.id(), reason) for t, reason in result.skipped],
         "simulated_bases_not_OS_processes": True})
    if (result.testsRun != 4 or not result.wasSuccessful() or result.skipped
            or result.expectedFailures or result.unexpectedSuccesses):
        raise AssertionError("D71 tool contracts failed; no public continuation")


def stdlib_class_compatibility():
    if not isinstance(subprocess.Popen, type) or not issubclass(subprocess.Popen, _popen):
        raise AssertionError("Popen class contract lost")
    import unittest.mock
    import asyncio.windows_utils as windows_utils
    if not issubclass(windows_utils.Popen, subprocess.Popen):
        raise AssertionError("Windows stdlib subclass contract differs")
    save("stdlib-compatibility-observation.json", {"guard_is_class": True,
         "guard_subclasses_original": True, "windows_stdlib_subclasses_guard": True,
         "probe_policy": POLICY.snapshot(), "not_preloaded_in_fresh_S04": True})


def s01():
    unit("tool_four_contracts", tool_contracts)
    unit("Windows_stdlib_class_contract", stdlib_class_compatibility)
    def check():
        if list(sys.version_info[:3]) != PLAN["expected_python"]:
            raise AssertionError("exact interpreter differs: " + sys.version)
        import engine_protocol as b1
        import engine_protocol.semantic as public
        if Path(public.__file__).resolve() != (working_path(ROOT, 'engine_protocol/semantic/__init__.py')).resolve():
            raise AssertionError("wrong public package location")
        actual = (public.COMPONENT_VERSION, public.PROTOCOL_VERSION, public.BASELINE_ID)
        if actual != ("0.1.0-rc1", "1.1.0-rc1", "B2-D68/1"):
            raise AssertionError("public identity differs")
        if b1.PROTOCOL_VERSION != "1.0.0-rc1" or b1.__version__ != "0.1.0-rc1":
            raise AssertionError("B1 dependency identity differs")
        save("import-observation.json", {"python": sys.version, "executable": sys.executable,
             "package_file": public.__file__, "component": list(actual), "B1_wire": b1.PROTOCOL_VERSION})
    unit("exact_environment_and_public_import", check)


def s02():
    import engine_protocol.semantic as public
    expected = json.loads((ROOT / PLAN["contract_plan"]["path"]).read_bytes())["records"]
    catalog = public.schema_catalog()
    if tuple(sorted(expected)) != catalog or len(catalog) != 40:
        raise AssertionError("schema catalog is not exact D68 forty roots")
    docs = OUT / "schema-documents"
    docs.mkdir()
    keywords = {"$schema", "$id", "$defs", "$ref", "title", "description", "type", "const", "enum",
                "properties", "required", "additionalProperties", "items", "minItems", "maxItems", "uniqueItems",
                "minimum", "maximum", "minLength", "maxLength", "pattern", "oneOf", "x-set-order", "x-format"}
    foreign = {"urn:se:b1:" + x for x in ("se.object_ref/1", "se.artifact_ref/1", "se.content_ref/1", "se.source_span/1", "se.diagnostic_anchor/1")}
    def token(ref):
        t = ref[8:]
        name = t.replace("~1", "/").replace("~0", "~")
        if name.replace("~", "~0").replace("/", "~1") != t:
            raise AssertionError("noncanonical local JSON pointer")
        return name
    def audit_node(node, definitions):
        if type(node) is not dict or set(node) - keywords:
            raise AssertionError("unknown schema vocabulary")
        if "$ref" in node:
            ref = node["$ref"]
            if ref.startswith("#/$defs/"):
                if token(ref) not in definitions:
                    raise AssertionError("local schema reference absent")
            elif ref not in foreign:
                raise AssertionError("unknown/remote schema reference")
        if "properties" in node:
            if node.get("type") != "object" or node.get("additionalProperties") is not False or set(node.get("required", ())) != set(node["properties"]):
                raise AssertionError("object schema not closed and fully required")
            for child in node["properties"].values():
                audit_node(child, definitions)
        for child in node.get("oneOf", ()):
            audit_node(child, definitions)
        if "items" in node:
            audit_node(node["items"], definitions)
    for sid in catalog:
        def check(sid=sid):
            raw = public.schema_document(sid)
            with (docs / (sid.replace("/", "_") + ".json")).open("xb") as stream:
                stream.write(raw)
            doc = json.loads(raw)
            root = doc["$defs"][token(doc["$ref"])]
            arms = root.get("oneOf", [root])
            wanted = set(expected[sid]["fields"])
            for arm in arms:
                if set(arm.get("required", ())) != wanted or set(arm.get("properties", {})) != wanted:
                    raise AssertionError("root fields differ from frozen D68")
            for definition in doc["$defs"].values():
                audit_node(definition, doc["$defs"])
            event({"event": "schema_bytes", "id": sid, "bytes": len(raw), "sha256": sha(raw)})
        unit(sid, check)


def s03():
    import engine_protocol.semantic as public
    base = working_path(ROOT, 'verification/semantic_protocol_v1/fixtures')
    meta = json.loads((base / "vectors.json").read_bytes())
    if len(meta["positive"]) != 12 or len(meta["negative"]) != 24:
        raise AssertionError("literal vector inventory differs")
    for family, name in (("positive", "wire-positive.jsonl"), ("negative", "wire-negative.bin")):
        raw = (base / name).read_bytes()
        for case in meta[family]:
            def check(case=case, raw=raw, family=family):
                data = raw[case["offset"]:case["offset"] + case["bytes"]]
                if len(data) != case["bytes"] or sha(data) != case["sha256"]:
                    raise AssertionError("literal original identity differs")
                if family == "positive":
                    if not data.endswith(b"\n"):
                        raise AssertionError("positive original missing LF")
                    public.decode(case["schema_id"], data[:-1])
                else:
                    try:
                        public.decode(case["schema_id"], data)
                    except public.SemanticProtocolError as error:
                        event({"event": "negative_code", "id": case["id"], "expected": case["expected_code"], "observed": error.code.value})
                        if error.code.value != case["expected_code"]:
                            raise AssertionError("wrong literal rejection: " + error.code.value)
                    else:
                        raise AssertionError("negative literal accepted")
            unit(case["id"], check)


def s04():
    names = [r["method_id"] for r in json.loads((ROOT / PLAN["case_plan"]["path"]).read_bytes())["methods"]]
    if len(names) != 96 or len(set(names)) != 96:
        raise AssertionError("not exact 96 named methods")
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromNames(names)
    def flatten(s):
        for item in s:
            if isinstance(item, unittest.TestSuite):
                yield from flatten(item)
            else:
                yield item
    ids = [x.id() for x in flatten(suite)]
    save("loaded-methods.json", {"expected": names, "loaded": ids, "loader_errors": loader.errors})
    if loader.errors or ids != names:
        raise AssertionError("named method loading differs; original loader errors preserved")
    class Tracked(unittest.TextTestResult):
        def startTest(self, test):
            super().startTest(test)
            self.started_at = time.monotonic()
            event({"event": "start", "id": test.id()})
        def record(self, test, status, error=None):
            row = {"id": test.id(), "status": status, "seconds": time.monotonic() - self.started_at}
            if error is not None:
                row["traceback"] = self._exc_info_to_string(error, test)
            ROWS.append(row)
            event({"event": "end", **row})
            if status != "passed":
                self.stop()
        def addSuccess(self, test):
            super().addSuccess(test)
            self.record(test, "passed")
        def addFailure(self, test, error):
            super().addFailure(test, error)
            self.record(test, "failed", error)
        def addError(self, test, error):
            super().addError(test, error)
            self.record(test, "error", error)
        def addSkip(self, test, reason):
            super().addSkip(test, reason)
            self.record(test, "skipped")
        def addExpectedFailure(self, test, error):
            super().addExpectedFailure(test, error)
            self.record(test, "expected_failure", error)
        def addUnexpectedSuccess(self, test):
            super().addUnexpectedSuccess(test)
            self.record(test, "unexpected_success")
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2, failfast=True, resultclass=Tracked).run(suite)
    observed = {r["id"]: r for r in ROWS}
    all_rows = [observed.get(name, {"id": name, "status": "not_run", "seconds": 0}) for name in names]
    save("method-results.json", {"planned": 96, "started": result.testsRun,
         "passed": sum(r["status"] == "passed" for r in ROWS), "methods": all_rows})
    if len(ROWS) != 96 or any(r["status"] != "passed" for r in ROWS):
        raise AssertionError("96-method acceptance did not fully pass; fail-fast, no retry")


def junit(rows):
    suite = ET.Element("testsuite", name=STAGE, tests=str(len(rows)),
                       failures=str(sum(r["status"] in ("failed", "error") for r in rows)),
                       skipped=str(sum(r["status"] not in ("passed", "failed", "error") for r in rows)))
    for row in rows:
        node = ET.SubElement(suite, "testcase", name=row["id"], time=str(row.get("seconds", 0)))
        if row["status"] in ("failed", "error"):
            ET.SubElement(node, "failure", message=row["status"]).text = row.get("traceback", "")
        elif row["status"] != "passed":
            ET.SubElement(node, "skipped", message=row["status"])
    with (OUT / "junit.xml").open("xb") as stream:
        stream.write(ET.tostring(suite, encoding="utf-8", xml_declaration=True))


def main():
    start = time.monotonic()
    failure = None
    try:
        {"S01": s01, "S02": s02, "S03": s03, "S04": s04}[STAGE]()
    except BaseException as error:
        failure = {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}
        save("failure-original.json", failure)
        traceback.print_exc()
    all_rows = ROWS
    if STAGE == "S04":
        names = [r["method_id"] for r in json.loads((ROOT / PLAN["case_plan"]["path"]).read_bytes())["methods"]]
        seen = {r["id"]: r for r in ROWS}
        all_rows = [seen.get(n, {"id": n, "status": "not_run", "seconds": 0}) for n in names]
    junit(all_rows)
    result = {"stage": STAGE, "status": "failed" if failure else "passed", "seconds": time.monotonic() - start,
              "started_units": len(ROWS), "passed_units": sum(r["status"] == "passed" for r in ROWS),
              "probe_launches": POLICY.reserved, "probe_policy": POLICY.snapshot(), "rows": all_rows, "failure": failure}
    save("result.json", result)
    print(json.dumps({k: result[k] for k in ("stage", "status", "seconds", "started_units", "passed_units", "probe_launches")}))
    return int(failure is not None)


if __name__ == "__main__":
    raise SystemExit(main())
