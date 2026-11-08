"""Derive a common cleanup view without editing or rerunning historical evidence."""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path

from run_d1_checks import ROOT, cleanup_summary, now, write


def normalized_report(report, source, followup=None):
    body = deepcopy(report)
    body.pop("cleanup_confirmed", None)
    body.pop("cleanup_observation", None)
    attempts = []

    def append(action, at, confirmed, reference, observation):
        attempts.append({"resource": "target", "action": action, "at": at,
            "source": reference, "confirmed": confirmed is True, "observation": observation})

    structured = isinstance(report.get("cleanup"), dict) and isinstance(report["cleanup"].get("attempts"), list)
    if structured:
        attempts.extend(deepcopy(report["cleanup"]["attempts"]))
    else:
        for event in report.get("cli_observations", []):
            response = event.get("response", {})
            if event.get("action") == "stop" and response.get("original_process_absent") is True:
                append("stop_and_verify", event.get("at"), event.get("exit_code") == 0
                    and response.get("original_listener_absent") is True, source, event)

        observed = report.get("cleanup_observation")
        if isinstance(observed, dict):
            append("verify_owned_process_absent", report.get("finished_at"),
                observed.get("confirmed") is True and observed.get("original_alive_after_cleanup") is False
                and observed.get("original_listeners_after_cleanup") == [], source, observed)
        else:
            # A legacy boolean cannot prove that the successfully launched child
            # was discovered. Preserve the claim, never call it an observation.
            append("legacy_cleanup_claim", report.get("finished_at"), False, source,
                {"legacy_claim": report.get("cleanup_confirmed"),
                 "reason": "LEGACY_CLEANUP_BOOLEAN_WITHOUT_OBSERVATION"})

    if followup is not None:
        reference, detail = followup
        stop = detail.get("stop_observation", {})
        append("owned_instance_stop_followup", detail.get("stopped_at") or detail.get("recorded_at"),
            stop.get("original_process_absent") is True
            and stop.get("original_listener_absent") is True
            and stop.get("all_port_listeners_absent") is True, reference, stop)

    body["cleanup"] = cleanup_summary(attempts)
    body["normalization"] = {"recorded_at": now(), "source": source,
        "execution_rerun": False, "scope": "Existing cleanup observations only; no new process facts collected"}
    # Later cleanup does not turn a failed acceptance run into a passing run.
    body["passed"] = report.get("passed") is True and body["cleanup"]["confirmed"]
    return body


def source_reference(path):
    return {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-root", type=Path, default=ROOT / "runtime/d1")
    args = parser.parse_args(argv)
    runtime = args.runtime_root.resolve()
    reports = []
    for path in sorted((runtime / "checks").glob("*/result.json")):
        original = json.loads(path.read_text(encoding="utf-8"))
        if original.get("kind") != "d1_controlled_local_acceptance":
            raise ValueError("D1_REPORT_KIND_REQUIRED")
        followup_path = path.with_name("cleanup_followup.json")
        followup = None
        if followup_path.exists():
            followup = (source_reference(followup_path), json.loads(followup_path.read_text(encoding="utf-8")))
        derived = normalized_report(original, source_reference(path), followup)
        destination = path.with_name("result.normalized.json")
        write(destination, derived)
        reports.append((path, destination, derived))
    if not reports:
        raise ValueError("D1_REPORT_NOT_FOUND")
    latest = json.loads((runtime / "d1_acceptance_latest.json").read_text(encoding="utf-8"))
    matching = [item for item in reports if item[2].get("evidence_directory") == latest.get("evidence_directory")]
    if len(matching) != 1:
        raise ValueError("D1_LATEST_REPORT_NOT_UNIQUE")
    write(runtime / "d1_acceptance_latest.normalized.json", matching[0][2])
    print(json.dumps({"normalized_reports": len(reports), "execution_rerun": False,
        "original_sources": [item[2]["normalization"]["source"] for item in reports]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
