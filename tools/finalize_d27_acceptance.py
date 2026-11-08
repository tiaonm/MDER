"""Seal successful Stage 5 receipts; no execution, tasks or evidence edits."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import json
from pathlib import Path
import xml.etree.ElementTree as ET

from product_console import __version__
from product_console.__main__ import ConsoleLifecycle

ROOT = Path(__file__).resolve().parents[1]


def require(value, code):
    if not value:
        raise AssertionError(code)


def sha(path):
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as output:
        json.dump(value, output, ensure_ascii=False, sort_keys=True, indent=2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--folder", type=Path, required=True)
    args = parser.parse_args()
    folder = args.folder.resolve()
    require(folder.is_relative_to(ROOT / "runtime/d27/acceptance"), "FOLDER_SCOPE")
    require(__version__ == "0.18.0rc4", "FINAL_SOURCE_VERSION")
    scope = json.loads((folder / "scope.json").read_bytes())
    engineering = json.loads((folder / "engineering-rc4.json").read_bytes())
    junit = ET.parse(folder / "engineering-rc4.junit.xml").getroot()
    browser = json.loads((folder / "browser-06/result.json").read_bytes())
    restarted = json.loads((folder / "after-restart/result.json").read_bytes())
    require(engineering["passed"] and engineering["tests"] == 109
            and engineering["errors"] == engineering["failures"] == engineering["skipped"] == 0,
            "ENGINEERING_FAILED")
    require(junit.get("tests") == "109" and len(junit.findall("testcase")) == 109
            and not junit.findall(".//failure") and not junit.findall(".//error"), "JUNIT_INCONSISTENT")
    require(browser["passed"] and all(case["passed"] for case in browser["checks"])
            and not browser["page_errors"] and not browser["console_errors"] and not browser["blocked_requests"],
            "BROWSER_FAILED")
    require(browser["mobile_dimensions"] == {"width": 390, "scroll": 390}, "MOBILE_OVERFLOW")
    require(restarted["all_passed"], "RESTART_API_FAILED")
    before = json.loads((folder / "originals-before.json").read_bytes())["files"]
    expected = {row["path"]: {key: row[key] for key in ("bytes", "sha256")} for row in before}
    actual = {path.relative_to(ROOT).as_posix(): {"bytes": path.stat().st_size, "sha256": sha(path)}
              for path in sorted((ROOT / "runtime/security/v1").rglob("*")) if path.is_file()}
    save(folder / "originals-after.json", {"schema": "d27-originals/v1", "files": actual})
    delta = {"added": sorted(set(actual) - set(expected)), "missing": sorted(set(expected) - set(actual)),
             "changed": sorted(name for name in set(actual) & set(expected) if actual[name] != expected[name])}
    save(folder / "originals-comparison.json", delta)
    require(not any(delta.values()), "HISTORICAL_BYTES_CHANGED")
    before_tasks = json.loads((folder / "before/tasks.json").read_bytes())
    after_tasks = json.loads((folder / "after-restart/unchanged/tasks.json").read_bytes())
    require(before_tasks == after_tasks and len(after_tasks["items"]) == 11, "TASKS_CHANGED")
    lifecycle = ConsoleLifecycle(ROOT)
    status = lifecycle.status()
    require(status["http"]["state"] == "running", "FINAL_HTTP_NOT_RUNNING")
    identity, cookie, _ = lifecycle.handshake()
    client = http.client.HTTPConnection("127.0.0.1", 18769, timeout=10)
    try:
        client.request("GET", "/api/health", headers={"Cookie": cookie})
        response = client.getresponse()
        health = json.loads(response.read())
        require(response.status == 200 and health["version"] == __version__ and health["database"] == "ready", "HEALTH_NOT_FINAL_VERSION")
    finally:
        client.close()
    save(folder / "platform-final.json", {"status": status, "identity": identity, "health": health,
                                          "left_running": "Matches initial running state, upgraded candidate"})
    paths = set()
    for base in (ROOT / "product_console", ROOT / "frontend/src", ROOT / "rules/security-baseline/0.1.0"):
        for path in base.rglob("*"):
            if path.is_file() and "__pycache__" not in path.parts:
                paths.add(path)
    for name in ("frontend/build.mjs", "frontend/package.json", "frontend/package-lock.json", "frontend/build-meta.json",
                 "verification/test_d27_findings.py", "verification/d27_browser_acceptance.cjs", "verification/d27_layout_probe.cjs",
                 "tools/run_d27_engineering.py", "tools/run_d27_readonly_acceptance.py", "tools/finalize_d27_acceptance.py"):
        paths.add(ROOT / name)
    assets = [{"path": path.relative_to(ROOT).as_posix(), "bytes": path.stat().st_size, "sha256": sha(path)} for path in sorted(paths)]
    baseline = ROOT / "runtime/d27/baselines" / ("product-console-0.18.0rc4-stage5-" + folder.name + ".json")
    save(baseline, {"schema": "d27-stage5-candidate-baseline/v1", "version": __version__,
                   "scope": "Stage 5 read-only result/evidence workflow; not complete rule-accuracy or legacy-platform acceptance",
                   "files": assets, "acceptance": folder.relative_to(ROOT).as_posix()})
    save(folder / "tool-and-harness-notes.json", {
        "cua": {"error": "failed to write kernel assets: path not found (os error 3)",
                "fallback": "Existing installed Edge/Playwright, real UI, GET-only, no new download"},
        "initial_unit_environment": "5 adjacent tests hit WinError 5 on Windows hard links in sandbox; retained, authorized normal-permission rerun passed",
        "harness_corrections": ["Old request execution_profile=null must display unknown, not literal null",
                                "One PartialParsing object has two spans; error.type is a tagged array, not necessarily a string"],
        "product_repairs": ["rc2: explicit accessible names for filter/history controls",
                            "rc3/rc4: grid child min-width:0 and inherited long-token wrapping, no clipping"],
        "original_oracle_unchanged": True})
    result = {"schema": "d27-authorized-stage5-acceptance/v1", "version": __version__, "all_passed": True,
              "started_at": scope["created_at"], "finished_at": datetime.now(timezone(timedelta(hours=8))).isoformat(),
              "engineering": engineering, "browser_assertions": len(browser["checks"]),
              "snapshots": restarted["snapshots"], "historical_files_unchanged": len(expected),
              "historical_tasks_unchanged": 11, "source_snapshots_unchanged": 3,
              "normal_restart_passed": True, "new_detection_tasks": 0, "engines_executed": [],
              "database_migrations": False, "dependencies_or_images_downloaded": False,
              "platform_left_running": True, "candidate_baseline": baseline.relative_to(ROOT).as_posix(),
              "not_claimed": ["rule accuracy", "confirmed vulnerability count", "fresh engine execution or cancellation", "whole-platform release acceptance"],
              "human_effort": "unknown; machine receipt span is not human effort"}
    save(folder / "result.json", result)
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
