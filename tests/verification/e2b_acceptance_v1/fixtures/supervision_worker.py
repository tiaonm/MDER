"""Neutral, explicitly selected lifecycle faults; never a target application."""

from pathlib import Path
import json
import os
import sys
import time


def write(path, value):
    with Path(path).open("x", encoding="utf-8") as f:
        json.dump(value, f, sort_keys=True); f.write("\n")


def run(mode, output):
    output = Path(output).resolve()
    write(output / "neutral-start.json", {"mode": mode, "pid": os.getpid(), "is_actual_engine": False})
    if mode == "nonzero_exit":
        sys.stderr.buffer.write(b"frozen neutral nonzero exit\n")
        sys.stderr.buffer.flush()
        return 7
    if mode == "native_no_poll":
        # Benign native blocking, not a busy-loop/stress test or a target action.
        import ctypes
        libc = ctypes.CDLL(None)
        libc.sleep.argtypes = [ctypes.c_uint]
        libc.sleep.restype = ctypes.c_uint
        libc.sleep(60)
        return 0
    if mode == "eof_without_exit":
        write(output / "eof.marker", {"pid": os.getpid(), "exit_not_observed": True})
        os.close(1)
        time.sleep(60)
        return 0
    if mode == "owned_descendant":
        import subprocess
        child = subprocess.Popen([sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                                  "--linger-child", str(output)])
        write(output / "descendant.json", {"pid": child.pid, "parent": os.getpid()})
        # Keep PID1 alive so the supervisor must observe/terminate the owner tree.
        time.sleep(60)
        return 0
    if mode == "ack_without_exit":
        end = time.monotonic() + 10
        while not (output / "cancel.request").exists() and time.monotonic() < end:
            time.sleep(.02)
        if not (output / "cancel.request").exists():
            raise RuntimeError("approved cancellation signal was not delivered")
        write(output / "neutral-ack.json", {"ack": True, "still_running": True, "pid": os.getpid()})
        time.sleep(60)
        return 0
    raise ValueError("unknown frozen neutral scenario")


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--linger-child":
        time.sleep(60)
        return 0
    raise RuntimeError("neutral worker is only called by the approved M bootstrap")


if __name__ == "__main__":
    raise SystemExit(main())
