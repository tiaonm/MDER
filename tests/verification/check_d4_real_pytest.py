# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Validate the JUnit adapter against real, platform-owned pytest stimuli.

This verifier never imports a real project and never creates a product Run.
Invoke inside the prepared, network-isolated Linux component environment.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform.d4_junit import observe_pytest


CASES = {
    "pass": ("def test_pass(): assert True\n", 0, "观察一致", "observed_consistent", {"records": 1, "passed": 1}),
    "assertion_failure": ("def test_fail(): assert False, 'controlled assertion'\n", 1, "观察不一致", "test_failures", {"failed": 1}),
    "ordinary_call_exception": ("def test_fail(): raise RuntimeError('controlled ordinary call')\n", 1, "观察不一致", "test_failures", {"failed": 1}),
    "setup_error": ("import pytest\n@pytest.fixture\ndef setup(): raise RuntimeError('controlled setup')\ndef test_case(setup): pass\n", 1, "错误", "test_errors", {"errors": 1}),
    "teardown_error": ("import pytest\n@pytest.fixture\ndef setup():\n yield\n raise RuntimeError('controlled teardown')\ndef test_case(setup): pass\n", 1, "错误", "test_errors", {"errors": 1}),
    "call_failure_plus_teardown_error": ("import pytest\n@pytest.fixture\ndef setup():\n yield\n raise RuntimeError('controlled teardown')\ndef test_case(setup): assert False\n", 1, "错误", "test_errors", {"records": 2, "failed": 1, "errors": 1}),
    "all_skip_and_xfail": ("import pytest\n@pytest.mark.skip(reason='controlled skip')\ndef test_skip(): pass\n@pytest.mark.xfail(reason='controlled xfail')\ndef test_xfail(): assert False\n", 0, "未执行", "all_skipped", {"records": 2, "skipped": 2, "xfail": 1}),
    "non_strict_xpass_xml_limitation": ("import pytest\n@pytest.mark.xfail(reason='controlled nonstrict',strict=False)\ndef test_xpass(): pass\n", 0, "观察一致", "observed_consistent", {"records": 1, "passed": 1}),
    "no_collected_tests": ("# controlled empty module\n", 5, "未执行", "no_tests", {"records": 0}),
    "collection_syntax_error": ("def test_broken(\n", 2, "错误", "interrupted", {"errors": 1}),
    "invalid_invocation": ("def test_pass(): pass\n", 4, "错误", "usage_error", {}),
    "internal_error": ("def test_pass(): pass\n", 3, "错误", "internal_error", {}),
}


def now():
    return datetime.now(timezone.utc).isoformat()


def write(path, value):
    with path.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pytest-python", required=True)
    parser.add_argument("--expected-version", required=True, choices=("8.4.2", "9.1.1"))
    parser.add_argument("--output-root", required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    if not args.execute:
        print(json.dumps({"prepared_only": True, "cases": list(CASES), "project_executions": 0}))
        return 0
    interpreter = Path(args.pytest_python)
    if not sys.platform.startswith("linux") or not interpreter.is_file():
        raise ValueError("prepared Linux pytest interpreter required")
    directory = Path(args.output_root) / ("real-pytest-" + args.expected_version + "-" + uuid4().hex[:12])
    directory.mkdir(parents=True, exist_ok=False)
    environment = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(directory),
                   "TMPDIR": str(directory), "LANG": "C.UTF-8", "PYTHONUTF8": "1",
                   "PYTHONDONTWRITEBYTECODE": "1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    version = subprocess.run([str(interpreter), "-I", "-B", "-m", "pytest", "--version"],
                             env=environment, capture_output=True, timeout=15)
    (directory / "version.stdout").write_bytes(version.stdout)
    (directory / "version.stderr").write_bytes(version.stderr)
    if version.returncode != 0 or version.stdout.decode().strip() != "pytest " + args.expected_version:
        raise ValueError("actual pytest version differs from prepared profile")
    started, tick = now(), time.monotonic()
    checks = []
    for name, (source, expected_exit, label, status, counts) in CASES.items():
        case = directory / name
        case.mkdir()
        (case / "test_case.py").write_text(source, encoding="utf-8")
        (case / "pytest.ini").write_text("[pytest]\njunit_family=xunit2\n", encoding="utf-8")
        if name == "internal_error":
            (case / "conftest.py").write_text(
                "def pytest_sessionstart(session): raise RuntimeError('controlled internal error')\n", encoding="utf-8")
        command = [str(interpreter), "-B", "-m", "pytest", "-c", str(case / "pytest.ini"),
                   "-o", "addopts=", "-o", "cache_dir=" + str(case / "cache"),
                   "--junitxml=" + str(case / "junit.xml"), str(case / "test_case.py")]
        if name == "invalid_invocation":
            command.append("--controlled-option-that-does-not-exist")
        case_start, case_tick = now(), time.monotonic()
        outcome = subprocess.run(command, cwd=case, env=environment, capture_output=True, timeout=30)
        (case / "stdout.log").write_bytes(outcome.stdout)
        (case / "stderr.log").write_bytes(outcome.stderr)
        xml = (case / "junit.xml").read_bytes() if (case / "junit.xml").exists() else None
        actual = observe_pytest(outcome.returncode, xml)
        write(case / "observation.json", actual)
        assertions = {"exit_code": outcome.returncode == expected_exit,
                      "observation": actual["observation"] == label,
                      "tool_status": actual["tool_status"] == status,
                      "no_execution_state_authority": "execution_state" not in actual}
        for key, value in counts.items():
            assertions["junit_count_" + key] = bool(actual["junit"] and actual["junit"]["counts"][key] == value)
        if name == "ordinary_call_exception":
            assertions["not_executor_failure"] = not actual["executor_error"]
        if name == "non_strict_xpass_xml_limitation":
            assertions["xpass_limitation_explicit"] = any("XPASS" in item for item in actual["limitations"])
        row = {"name": "pytest_" + args.expected_version + "_" + name, "ok": all(assertions.values()),
               "assertions": assertions, "started_at": case_start, "finished_at": now(),
               "elapsed_seconds": time.monotonic() - case_tick, "actual_exit_code": outcome.returncode,
               "actual_observation": actual["observation"], "actual_tool_status": actual["tool_status"],
               "raw_xml_sha256": hashlib.sha256(xml).hexdigest() if xml else None,
               "xml_present": xml is not None, "argv": command}
        checks.append(row)
        write(case / "check.json", row)
    result = {"schema": "d4-real-pytest-component/v1", "pytest_version": args.expected_version,
              "started_at": started, "finished_at": now(), "elapsed_seconds": time.monotonic() - tick,
              "checks": checks, "successful": all(item["ok"] for item in checks), "project_executions": 0,
              "scope": "real framework outputs from platform-owned controlled stimuli; no third-party project code"}
    write(directory / "result.json", result)
    print(json.dumps({"result": str(directory / "result.json"), "successful": result["successful"],
                      "checks": len(checks), "failed": [x["name"] for x in checks if not x["ok"]]}))
    return 0 if result["successful"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
