"""Explicit once-only command budgets. No actions occur at import."""

from dataclasses import dataclass
from pathlib import Path
import hashlib
import json
import re
import time


class Denied(RuntimeError):
    pass


def inside(path, root):
    path, root = Path(path).resolve(), Path(root).resolve()
    if not path.is_relative_to(root):
        raise Denied("path outside owned root")
    return path


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def integer(value, lo, hi):
    if type(value) is not int or not lo <= value <= hi:
        raise Denied("exact integer bound required")
    return value


def sha256(value):
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise Denied("exact SHA256 required")
    return value


def claim(root, name, record):
    if re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", name) is None:
        raise Denied("invalid claim name")
    root = Path(root).resolve()
    path = inside(root / (name + ".json"), root)
    # Exclusive creation is the durable no-replay gate, not just a boolean.
    with path.open("x", encoding="utf-8", newline="\n") as f:
        json.dump(record, f, ensure_ascii=False, sort_keys=True)
        f.write("\n")
        f.flush()
        import os
        os.fsync(f.fileno())
    return path


@dataclass(frozen=True)
class Reservation:
    ordinal: int
    key: str
    kind: str
    argv: tuple[str, ...]


class Ledger:
    """Single supervisor writer; reservations survive exceptions/restarts."""

    def __init__(self, root, limits, *, clock=time.monotonic, wall_seconds=180):
        self.root = Path(root).resolve()
        self.path = inside(self.root / "command-ledger.jsonl", self.root)
        self.limits = {k: integer(v, 0, 10000) for k, v in limits.items()}
        self.clock, self.started, self.wall = clock, clock(), wall_seconds
        self.counts, self.used, self.rows = {}, set(), []
        if self.path.exists():
            raw = self.path.read_bytes()
            if raw and not raw.endswith(b"\n"):
                raise Denied("incomplete ledger: retain original, never repair/retry")
            for line in raw.splitlines():
                row = json.loads(line)
                if row["key"] in self.used or row["ordinal"] != len(self.rows) + 1:
                    raise Denied("duplicate or nonmonotonic ledger")
                self.used.add(row["key"])
                self.counts[row["kind"]] = self.counts.get(row["kind"], 0) + 1
                self.rows.append(row)

    def reserve(self, key, kind, argv, *, cleanup=False):
        if type(key) is not str or not key or key in self.used:
            raise Denied("duplicate command/attempt: no retry")
        if kind not in self.limits or self.counts.get(kind, 0) >= self.limits[kind]:
            raise Denied("command quota exhausted")
        if not cleanup and self.clock() - self.started >= self.wall:
            raise Denied("phase deadline exceeded")
        if type(argv) not in (tuple, list) or not argv or any(type(x) is not str or "\x00" in x for x in argv):
            raise Denied("exact argv required")
        row = {"ordinal": len(self.rows) + 1, "key": key, "kind": kind,
               "argv": list(argv), "cleanup": cleanup}
        with self.path.open("a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
            f.flush()
            import os
            os.fsync(f.fileno())
        self.rows.append(row)
        self.used.add(key)
        self.counts[kind] = self.counts.get(kind, 0) + 1
        return Reservation(row["ordinal"], key, kind, tuple(argv))


class ScriptPolicy:
    def __init__(self, executable, scripts, *, allowed, maximum=2, commands=(), cwd=None):
        self.executable = Path(executable).resolve()
        self.scripts = {key: sha256(value) for key, value in scripts.items()}
        integer(maximum, 0, 6)
        self.commands = {tuple(x) for x in commands}
        if len(self.scripts) + len(self.commands) > maximum or len(set(self.scripts.values())) != len(self.scripts):
            raise Denied("distinct frozen script inventory exceeds this suite cap")
        if any(not x or Path(x[0]).resolve() != self.executable or "-I" not in x for x in self.commands):
            raise Denied("exact isolated interpreter command required")
        self.cwd = None if cwd is None else Path(cwd).resolve()
        self.allowed = allowed
        self.maximum = maximum
        self.used = set()
        self.reserved = self.created = self.creation_errors = 0

    def reserve(self, argv, positional, kwargs):
        if not self.allowed or positional or type(argv) not in (list, tuple) or not argv:
            raise Denied("only exact approved R1-E identity probes")
        if any(type(x) is not str for x in argv):
            raise Denied("probe argv strings required")
        if Path(argv[0]).resolve() != self.executable:
            raise Denied("probe interpreter/flags differ")
        unknown = set(kwargs) - {"stdin", "stdout", "stderr", "text", "encoding", "errors", "timeout", "bufsize", "close_fds", "shell", "cwd"}
        if unknown or kwargs.get("shell", False) is not False:
            raise Denied("environment/cwd/executable/window override forbidden")
        if any(kwargs.get(k) not in (None, -1) for k in ("stdin", "stdout", "stderr")):
            raise Denied("only inherited streams or PIPE allowed")
        if kwargs.get("cwd") is not None and (self.cwd is None or Path(kwargs["cwd"]).resolve() != self.cwd):
            raise Denied("unapproved cwd")
        normalized = (str(self.executable), *argv[1:])
        normalized_commands = {(str(self.executable), *x[1:]) for x in self.commands}
        if normalized in normalized_commands:
            value = "file:" + digest("\x00".join(normalized).encode("utf-8"))
        elif len(argv) == 7 and list(argv[1:6]) == ["-I", "-X", "utf8", "-B", "-c"] and digest(argv[6].encode("utf-8")) in self.scripts.values():
            value = "inline:" + digest(argv[6].encode("utf-8"))
        else:
            raise Denied("unknown exact frozen probe command")
        if value in self.used or self.reserved >= self.maximum:
            raise Denied("unknown/replayed probe")
        self.used.add(value)
        self.reserved += 1
        return value


def guarded_popen(base, policy):
    if not isinstance(base, type):
        raise TypeError("Popen must stay a class")

    class GuardedPopen(base):
        def __init__(self, argv, *args, **kwargs):
            policy.reserve(argv, args, kwargs)
            try:
                super().__init__(argv, *args, **kwargs)
            except BaseException:
                policy.creation_errors += 1
                raise
            policy.created += 1

    return GuardedPopen


class DockerPolicy:
    """Vectors are built here, never accepted as arbitrary worker commands."""

    def __init__(self, executable, owner, *, context="desktop-linux"):
        if context != "desktop-linux" or re.fullmatch(r"e2b-[a-z0-9-]{8,64}", owner) is None:
            raise Denied("fixed context and owned run label required")
        self.prefix = (str(Path(executable).resolve()), "--context", context)
        self.owner = owner
        self.identities = {}

    def bind(self, case, container_id):
        self.container(case)
        if re.fullmatch(r"[0-9a-f]{64}", container_id) is None or case in self.identities:
            raise Denied("exact once-bound container ID required")
        self.identities[case] = container_id

    def preflight(self, name, *, image):
        sha256(image.removeprefix("sha256:"))
        args = {"version": ("version", "--format", "{{json .}}"),
                "info": ("info", "--format", "{{json .}}"),
                "context": ("context", "inspect", "desktop-linux"),
                "image": ("image", "inspect", image)}
        if name not in args:
            raise Denied("unknown preflight")
        return self.prefix + args[name]

    def container(self, case):
        if re.fullmatch(r"(?:R2-[POE]|BM0(?:09|1[0-6]))", case) is None:
            raise Denied("unknown native case")
        return self.owner + "-" + case.lower()

    def action(self, action, case, *, destination=None):
        self.container(case)
        if case not in self.identities:
            raise Denied("lifecycle operations require the once-bound original container ID")
        name = self.identities[case]
        table = {"start": ("start", name), "wait": ("wait", name),
                 "inspect": ("inspect", name), "stats": ("stats", "--no-stream", "--format", "{{json .}}", name),
                 "stop": ("stop", "--time", "2", name), "kill": ("kill", name),
                 "remove": ("rm", name)}
        if action == "collect":
            if destination is None:
                raise Denied("owned collection destination required")
            return self.prefix + ("cp", name + ":/evidence/.", str(destination))
        if action not in table:
            raise Denied("unknown lifecycle operation")
        return self.prefix + table[action]

    def create(self, case, *, image, inputs, output, bootstrap_sha):
        sha256(image.removeprefix("sha256:"))
        sha256(bootstrap_sha)
        paths = (str(Path(inputs).resolve()), str(Path(output).resolve()))
        if any("," in x or "\x00" in x for x in paths):
            raise Denied("unsafe mount path")
        return self.prefix + ("create", "--pull", "never", "--name", self.container(case),
            "--label", "e2b.owner=" + self.owner, "--label", "e2b.case=" + case,
            "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", "10001:10001", "--memory", "1073741824", "--memory-swap", "1073741824",
            "--cpus", "2", "--pids-limit", "64", "--tmpfs", "/scratch:rw,noexec,nosuid,size=134217728,uid=10001,gid=10001",
            "--mount", "type=bind,source=" + paths[0] + ",target=/approved,readonly",
            "--mount", "type=bind,source=" + paths[1] + ",target=/evidence", image,
            "--mode", "worker-bootstrap", "--bootstrap", "/approved/bootstrap.json",
            "--bootstrap-sha", bootstrap_sha, "--case", case)

    def scope_observation(self):
        return self.prefix + ("ps", "--all", "--filter", "label=e2b.owner=" + self.owner,
                              "--format", "{{json .}}")
