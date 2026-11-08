"""Raw-byte log capture for exactly one D71 supervisor invocation."""

from pathlib import Path
from datetime import datetime, timezone
import json
import subprocess
import sys
import time

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS.parents[1]))
from verification.d69_acceptance_v2.process_policy import load_runtime_context
RUN, PLAN, ROOT = load_runtime_context(sys.argv[1], workspace=TOOLS.parents[1])


def put(name, value):
    with (RUN / name).open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=False, sort_keys=True, indent=2)
        stream.write("\n")


def main():
    command = [sys.executable, "-I", "-X", "utf8", "-B", str(TOOLS / "supervisor.py"), str(RUN)]
    put("launch-start.json", {"command": command, "at": datetime.now(timezone.utc).isoformat(), "attempt": 1})
    start = time.monotonic()
    with (RUN / "supervisor-stdout.bin").open("xb") as out, (RUN / "supervisor-stderr.bin").open("xb") as err:
        child = subprocess.Popen(command, cwd=str(ROOT), stdout=out, stderr=err)
        put("supervisor-pid.json", {"pid": child.pid})
        watchdog = False
        try:
            code = child.wait(timeout=305)
        except subprocess.TimeoutExpired:
            watchdog = True
            child.kill()
            code = child.wait(timeout=5)
    put("supervisor-exit.json", {"exit_code": code, "watchdog": watchdog, "seconds": time.monotonic() - start,
         "watchdog_cleanup_status": "unknown_retain_responsibility" if watchdog else "read_owned_job_receipts", "retries": 0})
    print(json.dumps({"supervisor_exit": code, "watchdog": watchdog, "seconds": time.monotonic() - start, "run_root": str(RUN)}))
    return 1 if watchdog else code


if __name__ == "__main__":
    raise SystemExit(main())
