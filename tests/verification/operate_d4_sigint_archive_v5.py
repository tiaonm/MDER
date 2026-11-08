"""Fixed, unissued RC4 Supervisor SIGINT continuation; default is inert.

The used v4 wrapper and its failures stay unchanged. This adapter admits only
the registered RC4 Supervisor or the same v5 job's host-only archive resume.
"""
from __future__ import annotations

import argparse
import ast
import json
import re

import operate_d4_sigint_archive as v4
from d4_remote import run_python

ROOT = v4.ROOT
TOOLS = "operator/sigint-archive-v5"
PINS = {
    "continue_d4_sigint_archive_v5.py": "f75ae8c24567bd5f8c600cc451b09d4afdc040ab158ccf80e3979112699baae9",
    "finalize_d4_sigint_archive_v5.py": "1a2965631f11f4e152628eb862c10cfb5e80600cc96cca0948650259f776854b",
}
NAMES = {"continue_d4_sigint_archive.py": "continue_d4_sigint_archive_v5.py",
         "finalize_d4_sigint_archive.py": "finalize_d4_sigint_archive_v5.py"}
OLD_EVENT = "operator-events/20261023T045337Z-sigint-archive-bb2852f7"
OLD_JOB = "operator-jobs/sigint-archive-v4-20261023T045337Z-e4642385"
OLD_JOB_FILES = ("handle.json", "original-process.json", "plan.json", "result.json",
                 "runtime/stdout", "runtime/stderr", "runtime/worker-result.json")
JOB_PATTERN = r"sigint-archive-v5-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}"


def checked_pins(pins=None):
    pins = PINS if pins is None else pins
    v4.require(type(pins) is dict and set(pins) == set(PINS)
               and all(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) for value in pins.values()),
               "FINAL_V5_TOOL_SHA256_REQUIRED_BEFORE_IO")
    return pins


def adapt(source):
    source = source.replace("sigint-archive-v4", "sigint-archive-v5")
    for old, new in NAMES.items():source = source.replace(old, new)
    ast.parse(source)
    return source


def build_producer(start_result, *, pins=None):
    pins = checked_pins(pins)
    source = v4.build_producer("rc4-supervisor", start_result, pins={old: pins[new] for old, new in NAMES.items()})
    source = adapt(source)
    insertion = "mount(archive_tools)\n"
    exact_old = "mount(root/" + repr(OLD_EVENT) + ")\n"
    exact_old += "".join("mount(root/" + repr(OLD_JOB + "/" + relative) + ")\n" for relative in OLD_JOB_FILES)
    source = v4.previous.replace_once(source, insertion, insertion + exact_old)
    ast.parse(source)
    return source


def build_resume(name, *, pins=None):
    pins = checked_pins(pins)
    v4.require(type(name) is str and re.fullmatch(JOB_PATTERN, name), "EXACT_ORIGINAL_V5_JOB_REQUIRED")
    return adapt(v4.build_resume(name.replace("sigint-archive-v5", "sigint-archive-v4", 1),
                                pins={old: pins[new] for old, new in NAMES.items()}))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("rc4-supervisor", "resume"))
    parser.add_argument("--rc4-start-result")
    parser.add_argument("--job")
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({"prepared_only": True, "phase": args.phase, "task_reads": 0, "task_writes": 0,
                          "network_requests": 0, "signals_sent": 0, "v4_sources_unchanged": True}));return 0
    if args.phase == "resume":
        v4.require(args.rc4_start_result is None, "RESUME_ACCEPTS_ONLY_ORIGINAL_JOB")
        source = build_resume(args.job)
    else:
        v4.require(args.job is None, "NO_CALLER_JOB_REPLACEMENT")
        source = build_producer(args.rc4_start_result)
    result = run_python(source, label="sigint-archive-v5-" + args.phase, timeout_seconds=30)
    print(json.dumps({"dispatch_only": True, "phase_completed": False, "exit_code": result["exit_code"],
                      "timed_out": result["timed_out"], "diagnostics": result["diagnostics"],
                      "launch": json.loads(result["stdout"]) if result["exit_code"] == 0 and not result["timed_out"] else None}, ensure_ascii=False))
    return 0 if result["exit_code"] == 0 and not result["timed_out"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
