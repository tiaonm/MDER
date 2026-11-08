# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Record named D4 component checks; this does not run a project or a service."""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import sys
import time
import unittest
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(working_path(ROOT, 'verification')))
sys.path.insert(0, str(working_path(ROOT, 'platform/src')))
from quality_platform import __version__


def now():
    return datetime.now(timezone.utc).isoformat()


class RecordingResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.checks = []
        self.active = {}

    def startTest(self, test):
        self.active[test.id()] = (now(), time.monotonic())
        super().startTest(test)

    def record(self, test, status, detail=None):
        started, tick = self.active.get(test.id(), (None, time.monotonic()))
        self.checks.append({"name": test.id(), "status": status,
                            "started_at": started, "finished_at": now(),
                            "elapsed_seconds": time.monotonic() - tick,
                            "detail": detail})

    def addSuccess(self, test):
        self.record(test, "passed")
        super().addSuccess(test)

    def addFailure(self, test, err):
        self.record(test, "failed", self._exc_info_to_string(err, test))
        super().addFailure(test, err)

    def addError(self, test, err):
        self.record(test, "error", self._exc_info_to_string(err, test))
        super().addError(test, err)

    def addSkip(self, test, reason):
        self.record(test, "skipped", reason)
        super().addSkip(test, reason)

    def addExpectedFailure(self, test, err):
        self.record(test, "expected_failure", self._exc_info_to_string(err, test))
        super().addExpectedFailure(test, err)

    def addUnexpectedSuccess(self, test):
        self.record(test, "unexpected_success")
        super().addUnexpectedSuccess(test)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--modules", nargs="+", default=[
        "test_d4_junit", "test_d4_openapi", "test_d4_flow",
        "test_d4_evidence", "test_d4_report",
        "test_d4_project", "test_d4_docker", "test_d4_linux_boundary",
        "test_d4_control", "test_d4_supervisor",
        "test_d4_recovery_proof", "test_d4_recovery_control",
        "test_d4_stop_deadlines", "test_d4_worker_lifecycle", "test_d4_stopped_removed_proof", "test_d4_worker_streaming",
        "test_d4_schema_document_limits", "test_d4_schema_evidence_limits", "test_d4_schema_supervisor_limits",
    ])
    args = parser.parse_args(argv)
    allowed = {"test_d4_junit", "test_d4_openapi", "test_d4_flow",
               "test_d4_evidence", "test_d4_report", "test_d4_project",
               "test_d4_docker", "test_d4_linux_boundary",
               "test_d4_control", "test_d4_supervisor",
               "test_d4_recovery_proof", "test_d4_recovery_control",
               "test_d4_stop_deadlines", "test_d4_worker_lifecycle", "test_d4_stopped_removed_proof", "test_d4_worker_streaming",
               "test_d4_schema_document_limits", "test_d4_schema_evidence_limits", "test_d4_schema_supervisor_limits"}
    if len(set(args.modules)) != len(args.modules) or set(args.modules) - allowed:
        parser.error("only registered D4 component modules may be selected once")
    started, tick = now(), time.monotonic()
    output = ROOT / "runtime/d4/components" / (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])
    output.mkdir(parents=True, exist_ok=False)
    stream = io.StringIO()
    suite = unittest.TestLoader().loadTestsFromNames(args.modules)
    result = unittest.TextTestRunner(stream=stream, verbosity=2,
                                     resultclass=RecordingResult).run(suite)
    counts = {status: sum(item["status"] == status for item in result.checks)
              for status in ("passed", "failed", "error", "skipped",
                             "expected_failure", "unexpected_success")}
    body = {"schema": "d4-component-checks/v1", "platform_version": __version__,
            "started_at": started, "finished_at": now(),
            "elapsed_seconds": time.monotonic() - tick,
            "modules": args.modules, "checks": result.checks,
            "tests_run": result.testsRun, "counts": counts,
            "successful": result.wasSuccessful(), "project_executions": 0,
            "services_started": False, "scope": "controlled component fixtures only"}
    (output / "transcript.txt").write_text(stream.getvalue(), encoding="utf-8")
    (output / "result.json").write_text(
        json.dumps(body, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
        encoding="utf-8")
    print(json.dumps({"result": str(output / "result.json"), "counts": counts,
                      "tests_run": result.testsRun, "successful": result.wasSuccessful(),
                      "project_executions": 0}, ensure_ascii=False))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
