"""Pure engineering receipts, not B1 wire, approvals, or production commits."""

from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import time

VERSION = "0.2.12-rc1"
D59_PATH = "规划/冻结计划/D59_E1_preparation_binding_v1.json"
D59_SHA = "432b459ea21279d937c9d914f4476fb56ace1be3bb2e41124ff831e91c717b70"
PLAN_PATH = "规划/冻结计划/D59_E1_environment_acceptance_plan_v1.json"
INVENTORY_PATH = "规划/冻结计划/D59_E1_acceptance_inventory_v1.json"
AUTHOR_PATH = "规划/冻结计划/D90_E1_runtimeperf_ENV_binding_v1.json"
TOOL_INVENTORY_PATH = "verification/e1_acceptance_v18/case_inventory.json"
PROFILE_PATH = "execution_profiles/e1_engineering_v18/profile.json"
EVENT_SCHEMA = "e1-engineering-event/1"
HEX = re.compile(r"^[0-9a-f]{64}$")
RUN = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
PHASE_SUITE = {"Adapter32": "adapter32", "Materialize": "harness8", "Public100": "public100", "Engine80": "engine80"}


class ContractError(ValueError):
    def __init__(self, code, detail):
        self.code = code
        super().__init__(code + ": " + detail)


def require(ok, code, detail):
    if not ok:
        raise ContractError(code, detail)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _object(pairs):
    value = {}
    for key, child in pairs:
        require(key not in value, "JSON_DUPLICATE", "duplicate member")
        value[key] = child
    return value


def loads(raw, limit=16_777_216):
    require(type(raw) is bytes and len(raw) <= limit, "JSON_BOUND", "bounded bytes required")
    require(not raw.startswith(b"\xef\xbb\xbf"), "JSON_ENCODING", "BOM forbidden")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                           parse_constant=lambda _x: (_ for _ in ()).throw(ValueError("nonfinite")))
        canonical(value)
        return value
    except (UnicodeError, ValueError, TypeError, OverflowError) as error:
        if isinstance(error, ContractError):
            raise
        raise ContractError("JSON_INVALID", "strict UTF-8 JSON required") from error


def relative(value):
    require(type(value) is str and value and "\\" not in value and ":" not in value
            and not value.startswith("/") and all(ord(c) >= 32 for c in value),
            "PATH", "relative POSIX member required")
    require(all(x not in ("", ".", "..") for x in value.split("/")), "PATH", "unsafe component")
    require(str(PurePosixPath(value)) == value, "PATH", "noncanonical member")
    return value


def owned_path(root, name):
    root = Path(root).resolve()
    path = root.joinpath(*relative(name).split("/"))
    require(path.resolve().is_relative_to(root), "PATH", "outside owned root")
    for item in [path, *path.parents]:
        if item == root:
            break
        require(not item.is_symlink() and not getattr(item, "is_junction", lambda: False)(),
                "PATH", "link/junction not permitted")
    return path


def file_ref(root, name):
    path = owned_path(root, name)
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1_048_576):
            size += len(chunk)
            h.update(chunk)
    return {"path": name, "bytes": size, "sha256": h.hexdigest()}


def digest_guard(actual, expected):
    require(type(expected) is str and HEX.fullmatch(expected) is not None and actual == expected,
            "IDENTITY", "actual bytes differ from externally selected binding")


def verify_refs(root, refs):
    seen = set()
    for ref in refs:
        require(type(ref) is dict and set(ref) == {"path", "bytes", "sha256"},
                "IDENTITY", "exact file identity required")
        require(ref["path"] not in seen and type(ref["bytes"]) is int and ref["bytes"] >= 0,
                "IDENTITY", "duplicate path or invalid size")
        seen.add(ref["path"])
        require(file_ref(root, ref["path"]) == ref, "IDENTITY", "member differs: " + ref["path"])


def write_new(root, name, value, *, raw=False):
    path = owned_path(root, name)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = value if raw else canonical(value) + b"\n"
    require(type(data) is bytes, "OUTPUT", "bytes required")
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    return file_ref(root, name)


def claim_once(root, scope):
    """The marker is intentionally never removed, including on failure."""
    return write_new(root, "started.once.json", scope)


def load_author(root, expected_sha):
    raw = owned_path(root, AUTHOR_PATH).read_bytes()
    digest_guard(sha(raw), expected_sha)  # D66 selects actual raw JSON bytes, not the D60 MD block.
    binding = loads(raw)
    require(binding.get("schema") == "d66-e1-authored-tools/1" and binding.get("tool_version") == VERSION,
            "AUTHOR_BINDING", "wrong independent tool version/binding")
    verify_refs(root, binding["members"])
    verify_refs(root, binding["fixed_input_references"])
    return binding


def load_inputs(root, author_sha, *, projected=False):
    author = load_author(root, author_sha)
    from verification.e1_acceptance_v18 import source_revision as S
    digest_guard(file_ref(root, D59_PATH)["sha256"], D59_SHA)
    preparation = loads(owned_path(root, D59_PATH).read_bytes())
    S.verify_baseline_refs(root, [x for x in preparation["members"]
                      if x["path"] not in ("DEVELOPMENT.md", "规划/路线.md")], projected=projected)
    S.verify_baseline_refs(root, preparation["fixed_input_references"], projected=projected)
    plan = loads(owned_path(root, PLAN_PATH).read_bytes())
    inventory = loads(owned_path(root, INVENTORY_PATH).read_bytes())
    S.verify_baseline_refs(root, plan["minimal_input_code_and_fixture_files"], projected=projected)
    own = loads(owned_path(root, TOOL_INVENTORY_PATH).read_bytes())
    require(own["schema"] == "d66-tool-case-inventory/1" and own["tool_version"] == VERSION
            and own["unchanged_suites"] == {"public100": 100, "engine80": 80},
            "INVENTORY", "versioned host inventory differs")
    verify_refs(root, [own["legacy_inventory"]])
    require(own["legacy_inventory"]["path"] == INVENTORY_PATH,
            "INVENTORY", "exact original public/engine method source required")
    old_ids = [x["method_id"] for x in inventory["harness8_proposed"]["methods"]]
    derived = [x.replace("verification.e1_acceptance_v1.", "verification.e1_acceptance_v18.", 1)
               for x in old_ids]
    exact_ids(derived, [x["method_id"] for x in own["harness8_proposed"]["methods"]])
    for name, count in (("harness8_proposed", 8), ("adapter32", 32)):
        group = own[name]
        ids = [x["method_id"] for x in group["methods"]]
        exact_ids(ids, ids)
        require(type(group["count"]) is int and group["count"] == count == len(ids),
                "INVENTORY", "exact versioned method count required")
        inventory[name] = group
    profile = loads(owned_path(root, PROFILE_PATH).read_bytes())
    require(profile.get("schema") == "e1-engineering-profile/2" and profile.get("version") == VERSION,
            "PROFILE", "independent profile version differs")
    from verification.e1_acceptance_v18.adapter import selection_policy
    selection_policy(profile["docker_selection"])
    return author, plan, inventory, profile


def exact_ids(expected, actual):
    require(type(expected) is list and expected and len(expected) == len(set(expected)),
            "INVENTORY", "nonempty unique expected methods required")
    require(type(actual) is list and actual == expected and len(actual) == len(set(actual)),
            "INVENTORY", "exact order/identity/count required; no replacement discovery")


def suite_ids(inventory, suite):
    key = {"adapter32": "adapter32", "harness8": "harness8_proposed", "public100": "public100", "engine80": "engine80"}.get(suite)
    require(key is not None, "SUITE", "suite not enabled")
    ids = [x["method_id"] for x in inventory[key]["methods"]]
    exact_ids(ids, ids)
    require(len(ids) == inventory[key]["count"], "INVENTORY", "declared count differs")
    return ids


def method_elapsed_ms(start, end):
    require(type(start) in (int, float) and type(end) in (int, float)
            and math.isfinite(start) and math.isfinite(end) and end >= start,
            "EVENT", "finite monotonic method timestamps required")
    # Never truncate 5.000001 seconds to a falsely admissible 5000ms.
    return math.ceil((end - start) * 1000)


class EventLedger:
    """Incremental strict JSONL, exact method order, sticky failures and real-clock guards."""

    def __init__(self, run_id, suite, expected):
        require(RUN.fullmatch(run_id) is not None, "RUN", "invalid run identity")
        require(suite in ("adapter32", "harness8", "abi", "public100", "engine80"), "SUITE", "unknown suite")
        if suite != "abi":
            exact_ids(expected, expected)
        else:
            require(expected == [], "INVENTORY", "ABI has no test methods")
        self.run_id, self.suite, self.expected = run_id, suite, expected
        self.buffer = b""
        self.total = self.offset = self.seq = 0
        self.started = self.terminal = self.fatal = False
        self.deadline_failed = False
        self.abi = None
        self.active = None
        self.rows, self.subcases, self.lines = [], [], []
        self.active_since = None
        self.boundary_at = time.monotonic()
        self.result = None

    def feed(self, data, now=None):
        require(type(data) is bytes, "FRAMING", "byte stream required")
        self.total += len(data)
        require(self.total <= 8_388_608, "STREAM_BOUND", "control stream limit")
        self.buffer += data
        while b"\n" in self.buffer:
            line, self.buffer = self.buffer.split(b"\n", 1)
            wire = line + b"\n"
            require(1 < len(wire) <= 65_536 and not line.endswith(b"\r"),
                    "FRAMING", "one bounded JSON/LF record required")
            value = loads(line, 65_535)
            self.accept(value, time.monotonic() if now is None else now)
            self.lines.append({"offset": self.offset, "bytes": len(wire), "sha256": sha(wire)})
            self.offset += len(wire)
        require(len(self.buffer) < 65_536, "FRAMING", "unterminated oversized record")

    def accept(self, value, now):
        require(not self.deadline_failed, "METHOD_DEADLINE", "method deadline failure is latched")
        require(type(value) is dict and set(value) == {
            "schema", "tool_version", "run_id", "suite", "seq", "event", "method_id", "payload"
        }, "EVENT", "exact engineering event fields required")
        require(not self.terminal, "EVENT", "event after terminal")
        require(value["schema"] == EVENT_SCHEMA and value["tool_version"] == VERSION
                and value["run_id"] == self.run_id and value["suite"] == self.suite,
                "EVENT", "wrong producer/run/suite")
        require(type(value["seq"]) is int and value["seq"] == self.seq + 1,
                "EVENT", "nonmonotonic event")
        self.seq += 1
        kind, mid, payload = value["event"], value["method_id"], value["payload"]
        require(type(payload) is dict, "EVENT", "object payload required")
        if self.active is not None and kind in ("subtest", "method_result", "method_end"):
            self._guard_method(now)
        if kind == "run_start":
            require(not self.started and self.seq == 1 and mid is None, "EVENT", "duplicate/missing start")
            require(type(payload.get("expected_count")) is int and payload["expected_count"] == len(self.expected)
                    and payload.get("expected_ids_sha256") == sha(canonical(self.expected)),
                    "INVENTORY", "run declared different method set")
            self.started = True
            self.boundary_at = now
            return
        require(self.started, "EVENT", "start missing")
        if kind == "method_start":
            require(self.suite != "abi" and self.active is None and not self.fatal
                    and len(self.rows) < len(self.expected)
                    and mid == self.expected[len(self.rows)], "INVENTORY", "unexpected method/start order")
            self.active = {"id": mid, "status": "running", "subcase_nonpass": False, "result_seen": False}
            self.active_since = now
        elif kind == "subtest":
            require(self.active is not None and mid == self.active["id"], "EVENT", "subtest outside method")
            state = payload.get("status")
            require(state in ("passed", "failed", "error", "skipped"), "EVENT", "invalid subtest state")
            self.subcases.append({"parent_id": mid, **payload})
            if state != "passed":
                self.active["subcase_nonpass"] = True
        elif kind == "method_result":
            require(self.active is not None and mid == self.active["id"]
                    and not self.active["result_seen"], "EVENT", "duplicate/outside method result")
            state = payload.get("status")
            require(state in ("passed", "failed", "error", "skipped", "expected_failure", "unexpected_success"),
                    "EVENT", "invalid method state")
            require(not (self.active["subcase_nonpass"] and state == "passed"),
                    "STATUS_REWRITE", "subtest nonpass cannot become parent success")
            self.active.update(status=state, result_seen=True)
        elif kind == "method_end":
            require(self.active is not None and mid == self.active["id"] and self.active["result_seen"],
                    "EVENT", "method not closed by a real result")
            elapsed = payload.get("elapsed_ms")
            require(type(elapsed) is int and elapsed >= 0, "EVENT", "invalid elapsed time")
            if elapsed > 5000:
                self._deadline("producer method duration exceeds original5s")
            self.rows.append({"id": mid, "status": self.active["status"], "elapsed_ms": elapsed})
            self.active = self.active_since = None
            self.boundary_at = now
        elif kind == "abi_result":
            require(self.suite == "abi" and self.abi is None and mid is None,
                    "EVENT", "unexpected ABI receipt")
            require(payload.get("accepted") is True, "ABI", "ABI/isolation facts not accepted")
            self.abi = payload
        elif kind == "fatal":
            require(mid is None and self.active is None, "EVENT", "unclosed method on fatal")
            self.fatal = True
        elif kind == "run_result":
            require(mid is None and self.active is None, "EVENT", "unclosed method at terminal")
            good = self.abi is not None if self.suite == "abi" else (
                [r["id"] for r in self.rows] == self.expected
                and all(r["status"] == "passed" for r in self.rows))
            good = good and not self.fatal
            require(payload.get("status") == ("passed" if good else "failed")
                    and type(payload.get("tests_run")) is int
                    and payload["tests_run"] == len(self.rows), "RESULT", "terminal contradicts observed methods")
            self.result = payload
            self.terminal = True
            self.boundary_at = now
        else:
            raise ContractError("EVENT", "unknown event")

    def _deadline(self, detail):
        self.fatal = self.deadline_failed = True
        raise ContractError("METHOD_DEADLINE", detail)

    def _guard_method(self, now):
        require(type(now) in (int, float) and math.isfinite(now)
                and now >= self.active_since, "EVENT", "finite monotonic receiver clock required")
        if now - self.active_since > 5.0:
            self._deadline("external method deadline")

    def guard_time(self, now):
        require(not self.deadline_failed, "METHOD_DEADLINE", "method deadline failure is latched")
        if self.active_since is not None:
            self._guard_method(now)
        else:
            require(now - self.boundary_at <= 15.0, "IDLE_DEADLINE", "import/finalize deadline")

    def finish(self):
        require(not self.deadline_failed, "METHOD_DEADLINE", "method deadline failure is latched")
        require(self.buffer == b"" and self.terminal, "INCOMPLETE", "truncated stream or missing terminal")
        return {"methods": self.rows, "subcases": self.subcases, "lines": self.lines,
                "result": self.result, "abi": self.abi}


def owned_container(expected, actual):
    require(type(expected.get("cid")) is str and HEX.fullmatch(expected["cid"]) is not None,
            "OWNERSHIP", "full original CID required")
    runtime_config = expected.get("runtime_config_digest", expected["image_id"])
    require(type(runtime_config) is str and re.fullmatch(r"sha256:[0-9a-f]{64}", runtime_config),
            "OWNERSHIP", "verified runtime config digest missing")
    require(actual.get("Id") == expected["cid"]
            and actual.get("Image") in {expected["image_id"], runtime_config},
            "OWNERSHIP", "original CID/verified image association differ")
    if "runtime_config_digest" in expected:
        require(actual.get("Config", {}).get("Image") == expected["image_id"],
                "OWNERSHIP", "container was not created from the exact selected target")
        descriptor = actual.get("ImageManifestDescriptor")
        if descriptor is not None:
            require(type(descriptor) is dict and descriptor.get("digest") == expected["manifest_digest"],
                    "OWNERSHIP", "container manifest differs from verified image")
    labels = actual.get("Config", {}).get("Labels") or {}
    require(all(labels.get(k) == v for k, v in expected["labels"].items()),
            "OWNERSHIP", "owner labels differ")
    return actual


def final_acceptance(ledger, process):
    observation = ledger.finish()
    required = ("exit_seen", "container_exited", "removed", "absent_after_remove",
                "configuration_verified", "limits_verified", "exit_observation_within_deadline")
    require(all(process.get(x) is True for x in required), "EXIT_UNCONFIRMED", "real owned exit/limits/removal required")
    require(process.get("exit_code") == 0 and type(process.get("exit_code")) is int
            and all(process.get(x) is False for x in ("timed_out", "oom_killed", "stdout_truncated", "stderr_truncated")),
            "PROCESS_FAILED", "nonzero/unknown/resource-limited process")
    require(observation["result"]["status"] == "passed", "SUBJECT_FAILED", "not all exact methods passed")
    return observation


@dataclass
class CallBudget:
    maximum: int
    used: int = 0

    def take(self):
        require(self.used < self.maximum, "CALL_BUDGET", "no remaining Docker calls")
        self.used += 1
