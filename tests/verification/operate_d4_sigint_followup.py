"""Exact named SIGINT follow-up operator; default performs no task I/O.

This is an external wrapper for two approved fixed phases, never a general
container/PID/signal interface. It preserves the already-used wrappers/tools.
The follow-up module owns the signed-case, quiescence and physical-stop gates.
"""
from __future__ import annotations

import argparse
import ast
import json
from pathlib import PurePosixPath
import re

from operate_d4_recovery import GUEST
from operate_d4_recovery_rc4 import PREFIX
from d4_remote import run_python


ROOT = "/srv/quality-platform-d4-6a76cca0b89a"
TOOLS = "operator/sigint-followup-v3"
PHASES = ("old-managers", "rc4-supervisor")
OPERATION = "0108da8f-7908-45fb-b21a-4b1845ab1124"
SCOPE = "43d313cd-19e3-4e62-92c2-2bba88bb284a"
RUN = "031c6914-9cf8-48ed-8b1b-de1d427d4156"
START = "operator-events/20261022T191216Z-recovery-2d6a69d9"
FAILURE = "operator-events/20261023T024539Z-rc3-manager-retirement-a1466a6f"
FAILURE_JOB_RESULT = "operator-jobs/recovery-rc4-retire-rc3-20261023T024538Z-5203820f/result.json"
TOOL_PINS = {
    "followup_d4_temporary_sigint.py": "dc32bbb32632816ea617a2a996eb3e1abcd7300c0f3aea5b0d029c7f667db247",
    "d4_management_quiescence.py": "5aaf2e52becb52e1bd59e089d6458255b5564e3be2c03888cc24d1018f6c6c0f",
}


def require(value, code):
    if not value:
        raise ValueError(code)


def fixed_start_result(phase, value):
    require(phase in PHASES, "EXACT_FOLLOWUP_PHASE_REQUIRED")
    if phase == "old-managers":
        require(value is None, "OLD_MANAGER_PHASE_ACCEPTS_NO_REPLACEMENT_START")
        return None
    require(type(value) is str, "ACTUAL_RC4_START_RESULT_REQUIRED")
    path = PurePosixPath(value)
    require(path.is_absolute() and ".." not in path.parts and str(path) == value
            and path.name == "management-start-result.json"
            and path.parent.parent == PurePosixPath(ROOT) / "operator-events"
            and re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-recovery-rc4-[0-9a-f]{8}", path.parent.name),
            "ONLY_FIXED_RC4_START_REGISTRATION_ALLOWED")
    return str(path)


def static_mounts(phase, start_result=None):
    start_result = fixed_start_result(phase, start_result)
    # Writable task directories are installed before their protected RO children.
    rows = [("operator-events", True), ("service-handles", True)]
    readonly = ["owner.json", "operator/runtime-rc4", TOOLS,
        "releases/platform-0.4.0rc2", "baselines/platform-0.4.0rc2.json",
        "releases/platform-0.4.0rc3", "baselines/platform-0.4.0rc3.json",
        "releases/platform-0.4.0rc4", "baselines/platform-0.4.0rc4.json",
        "approvals/mount-order-unissued-v1", "approvals/temporary-pid1-sigint-v1",
        "management-recovery/rc3-v1", "control-secrets/rc2/receipt-public.pem",
        "preparation-secrets/rc2/db-admin.json", START, FAILURE, FAILURE_JOB_RESULT,
        "supervisor/rc2/inventree/" + OPERATION,
        "intake/rc2/" + SCOPE + "/" + RUN + "/" + OPERATION,
        "store/rc2/staging", "store/rc2/evidence"]
    if phase == "rc4-supervisor":
        readonly += ["management-recovery/rc4-v1", str(PurePosixPath(start_result).parent.relative_to(ROOT))]
    rows += [(path, False) for path in readonly]
    require(len({path for path, _ in rows}) == len(rows), "DUPLICATE_MOUNT_DESTINATION")
    require(all(path and not PurePosixPath(path).is_absolute() and ".." not in PurePosixPath(path).parts for path, _ in rows),
            "EXACT_OWN_CHILD_MOUNTS_REQUIRED")
    return rows


def replace_once(source, before, after):
    require(source.count(before) == 1, "PRESERVED_WRAPPER_TEMPLATE_CHANGED")
    return source.replace(before, after, 1)


def build_script(phase, start_result=None, *, pins=None):
    start_result = fixed_start_result(phase, start_result)
    pins = TOOL_PINS if pins is None else pins
    require(type(pins) is dict and set(pins) == set(TOOL_PINS)
            and all(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) for value in pins.values()),
            "FINAL_V3_TOOL_SHA256_REQUIRED_BEFORE_TASK_IO")
    marker = "\nfor p in (root/'owner.json'"
    require(PREFIX.count(marker) == 1, "PRESERVED_PREFIX_TEMPLATE_CHANGED")
    common = PREFIX.split(marker, 1)[0] + "\n"
    common = replace_once(common, "'recovery-rc4-'+phase+", "'sigint-followup-v3-'+phase+")
    common = common.replace("PHASE", repr(phase))
    setup = r'''import hashlib
newtools=root/NEW_TOOLS
pins=TOOL_SHA256
for filename,expected in pins.items():
 path=newtools/filename
 assert path.is_file() and not path.is_symlink() and path.stat().st_size<=131072
 assert hashlib.sha256(path.read_bytes()).hexdigest()==expected
pythonpath=str(newtools)+':'+str(tools)+':'+str(release/'src')
network='host'
for relative,writable in EXACT_MOUNTS:mount(root/relative,writable)
assert hashlib.sha256(baseline.read_bytes()).hexdigest()=='9bd30e2f7e981ae06c33d2b789362f221705212b99743dfce9f07a5e42b6c390'
mount('/usr/bin/docker');mount('/var/run/docker.sock',True)
command=['/usr/local/bin/python3.12','-B',str(newtools/'followup_d4_temporary_sigint.py'),'--root',str(root),'--phase',phase,'--execute']
if phase=='rc4-supervisor':
 start=pathlib.Path(START_RESULT)
 assert start.name=='management-start-result.json' and start.parent.parent==root/'operator-events'
 client_path=profile/'operator-client.json';client=json.loads(client_path.read_bytes())
 assert set(client)=={'url','cert','key','ca','project_ref','scope_id'}
 assert client['url']=='https://127.0.0.1:18555' and client['project_ref']=='inventree' and client['scope_id']=='43d313cd-19e3-4e62-92c2-2bba88bb284a'
 expected=root/'client-secrets/rc2/inventree'
 for key,filename in {'cert':'service.pem','key':'service.key.pem','ca':'ca.pem'}.items():
  assert pathlib.Path(client[key])==expected/filename
  mount(client[key])
 command+=['--rc4-start-result',str(start),'--management-profile',str(profile/'control-settings.json'),'--management-client-settings',str(client_path)]
'''
    setup = setup.replace("NEW_TOOLS", repr(TOOLS)).replace("TOOL_SHA256", repr(pins))
    setup = setup.replace("EXACT_MOUNTS", repr(static_mounts(phase, start_result))).replace("START_RESULT", repr(start_result))
    token = "nonce=uuid.uuid4().hex\n"
    require(GUEST.count(token) == 1, "PRESERVED_NONCE_WRAPPER_CHANGED")
    suffix = token + GUEST.split(token, 1)[1]
    suffix = replace_once(suffix, "'image':image,'nonce':nonce}", "'image':image,'nonce':nonce,'pythonpath':pythonpath,'tool_sha256':pins}")
    suffix = replace_once(suffix, "if plan['phase']=='start':", "if plan['phase'] in ('old-managers','rc4-supervisor'):")
    old_mount = "for p,rw in plan['mounts'].items():argv+=['--mount','type=bind,src='+p+',dst='+p+('' if rw else ',readonly')]"
    new_mount = "argv+=['--env','PYTHONPATH='+plan['pythonpath']]\n for p,record in plan['mounts'].items():\n  source,rw=record;argv+=['--mount','type=bind,src='+source+',dst='+p+('' if rw else ',readonly')]"
    suffix = replace_once(suffix, old_mount, new_mount)
    # New DB/filesystem gates may each use their own 15-second budget; this is
    # only the wrapper bound, never an extension to a service's SIGINT window.
    suffix = replace_once(suffix, "timeout=150", "timeout=300")
    suffix = replace_once(suffix, "time.monotonic()+160", "time.monotonic()+310")
    script = common + setup + suffix
    ast.parse(script)
    return script


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=PHASES)
    parser.add_argument("--rc4-start-result")
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    if not args.execute:
        print(json.dumps({"prepared_only": True, "phase": args.phase, "task_reads": 0, "task_writes": 0,
            "network_requests": 0, "signals_sent": 0, "old_tools_overwritten": False})); return 0
    script = build_script(args.phase, args.rc4_start_result)
    result = run_python(script, label="sigint-followup-v3-" + args.phase, timeout_seconds=30)
    print(json.dumps({"dispatch_only": True, "phase_completed": False, "exit_code": result["exit_code"],
        "timed_out": result["timed_out"], "diagnostics": result["diagnostics"],
        "launch": json.loads(result["stdout"]) if result["exit_code"] == 0 and not result["timed_out"] else None}, ensure_ascii=False))
    return 0 if result["exit_code"] == 0 and not result["timed_out"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
