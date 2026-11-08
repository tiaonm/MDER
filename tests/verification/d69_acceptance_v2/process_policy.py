"""Keep Popen a class while restricting the six exact approved import probes."""

from pathlib import Path
import hashlib
import json


class ProcessDenied(RuntimeError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__("D71 process policy: " + reason)


def load_runtime_context(run_path, *, workspace):
    """M-materialized new approval record; never creates or upgrades approval."""
    root = Path(workspace).resolve()
    run = Path(run_path).resolve()
    if not run.is_relative_to(root / "runtime"):
        raise ProcessDenied("runtime root outside workspace runtime")
    plan = json.loads((run / "plan.json").read_bytes())
    if (plan.get("version") != "d69-acceptance/0.2.0-rc1" or plan.get("execution_authorized") is not True
            or Path(plan.get("work_root", "")).resolve() != root):
        raise ProcessDenied("new authorized runtime context required")
    ref = plan.get("approval_record_ref", {})
    if set(ref) != {"relative_path", "bytes", "sha256"}:
        raise ProcessDenied("approval original reference missing")
    original = (run / ref["relative_path"]).resolve()
    if not original.is_relative_to(run) or type(ref["bytes"]) is not int or not 1 <= ref["bytes"] <= 16_384:
        raise ProcessDenied("approval original path/size invalid")
    with original.open("rb") as stream:
        raw = stream.read(16_385)
    if len(raw) != ref["bytes"] or hashlib.sha256(raw).hexdigest() != ref["sha256"]:
        raise ProcessDenied("approval original byte identity differs")
    approval = json.loads(raw)
    if (approval.get("schema") != "m-runtime-operator-approval/1"
            or approval.get("tool_component") != "d69-acceptance/0.2.0-rc1"
            or approval.get("decision") != "approve_single_run"
            or not approval.get("user_request_text")
            or approval.get("D69_full41_binding") != "b08f94ba1f78a6415cfb0f231a3d59e3a10c8850b9fe56b92dc63e39329efa0e"
            or approval.get("tool_binding_sha256") != plan.get("approved_tool_binding_sha256")
            or approval.get("budget_plan_sha256") != plan.get("approved_budget_plan_sha256")):
        raise ProcessDenied("approval scope/version/identity differs")
    for key in ("approved_tool_binding_sha256", "approved_budget_plan_sha256"):
        value = plan.get(key)
        if type(value) is not str or len(value) != 64 or set(value) - set("0123456789abcdef"):
            raise ProcessDenied("approved binding digest invalid")
    return run, plan, root


def load_allowlist(path, *, root):
    """Explicit local material read, not executable plugin/source evaluation."""
    data = json.loads(Path(path).read_bytes())
    if (data.get("format") != "d71-exact-import-probes/1"
            or data.get("work_root") != str(Path(root).resolve())
            or data.get("D69_binding") != "b08f94ba1f78a6415cfb0f231a3d59e3a10c8850b9fe56b92dc63e39329efa0e"
            or len(data.get("probes", ())) != 6):
        raise ProcessDenied("allowlist identity/shape differs")
    approved = {}
    for item in data["probes"]:
        script = bytes.fromhex(item["script_utf8_hex"])
        if hashlib.sha256(script).hexdigest() != item["script_sha256"]:
            raise ProcessDenied("allowlist script bytes differ")
        name = item["method_id"]
        if name in approved:
            raise ProcessDenied("duplicate probe identity")
        approved[name] = item["script_sha256"]
    return approved


class PopenPolicy:
    def __init__(self, *, root, executable, stage, approved, emit=None):
        if stage not in ("S01", "S02", "S03", "S04") or len(approved) != 6 or len(set(approved.values())) != 6:
            raise ProcessDenied("stage or exact six-probe inventory differs")
        for value in approved.values():
            if type(value) is not str or len(value) != 64 or set(value) - set("0123456789abcdef"):
                raise ProcessDenied("invalid probe digest")
        self.root = Path(root).resolve()
        self.executable = Path(executable).resolve()
        self.stage = stage
        self.approved = dict(approved)
        self.emit = emit
        self.reserved = 0
        self.created = 0
        self.creation_errors = 0
        self.used = set()

    def _event(self, **fields):
        if self.emit is not None:
            self.emit(fields)

    def deny(self, reason):
        self._event(event="probe_denied", reason=reason)
        raise ProcessDenied(reason)

    def reserve(self, command, positional, kwargs):
        if self.stage != "S04":
            self.deny("processes forbidden outside S04")
        if positional or type(command) not in (list, tuple) or len(command) != 7 or any(type(x) is not str for x in command):
            self.deny("not exact probe argv")
        if (Path(command[0]).resolve() != self.executable
                or list(command[1:6]) != ["-I", "-X", "utf8", "-B", "-c"]
                or not command[6].startswith("import sys\nsys.path.insert(0,")):
            self.deny("executable/flags/root prelude differs")
        if (kwargs.get("shell", False) is not False or kwargs.get("executable") is not None
                or kwargs.get("env") is not None or kwargs.get("startupinfo") is not None
                or kwargs.get("creationflags", 0) != 0):
            self.deny("shell/environment/executable/window override forbidden")
        if kwargs.get("cwd") is not None and Path(kwargs["cwd"]).resolve() != self.root:
            self.deny("cwd outside approved root")
        if any(kwargs.get(key) not in (None, -1) for key in ("stdin", "stdout", "stderr")):
            self.deny("only default streams or PIPE allowed")
        script_sha = hashlib.sha256(command[6].encode("utf-8")).hexdigest()
        names = [name for name, value in self.approved.items() if value == script_sha]
        if len(names) != 1:
            self.deny("script not one of frozen six")
        if self.reserved >= 6 or script_sha in self.used:
            self.deny("probe quota or no-retry rule")
        # Failed native creation consumes the reservation. Never refund and retry.
        self.reserved += 1
        self.used.add(script_sha)
        ticket = {"ordinal": self.reserved, "method_id": names[0], "script_sha256": script_sha}
        self._event(event="probe_reserved", **ticket)
        return ticket

    def success(self, ticket):
        self.created += 1
        self._event(event="probe_created", **ticket)

    def error(self, ticket, error):
        self.creation_errors += 1
        try:
            self._event(event="probe_creation_error", exception_type=type(error).__name__, **ticket)
        except BaseException as log_error:
            error.add_note("D71 probe failure event also failed: " + type(log_error).__name__)

    def snapshot(self):
        return {"reserved": self.reserved, "created": self.created,
                "creation_errors": self.creation_errors, "unique_scripts_consumed": len(self.used)}


def guarded_popen_class(base, policy):
    if not isinstance(base, type):
        raise TypeError("Popen base must remain a class")

    class GuardedPopen(base):
        """Constructor guard; poll/wait/communicate/context APIs stay inherited."""

        def __init__(self, command, *args, **kwargs):
            ticket = policy.reserve(command, args, kwargs)
            try:
                super().__init__(command, *args, **kwargs)
            except BaseException as error:
                policy.error(ticket, error)
                raise
            policy.success(ticket)

    return GuardedPopen
