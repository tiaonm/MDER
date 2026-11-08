# D4可信控制端：注册源／环境与固定三入口绑定，动作先准入记账，观察和运行终态不混为一谈。
"""D4 trusted coordinator: registered inputs, existing core contracts and bytes.

The public API never accepts an executable, mount, intake directory, credential,
state verdict, or caller-asserted authorization. Registration resolves the
operator-owned registry; every action resolves persisted Scope, capability,
Grant, Lease, identity, generation, quota and five budget levels. Signed
Supervisor facts, rather than test outcomes, drive execution closeout. Unknown
operations retain their lock/budget and have no new D4 recovery endpoint.
"""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import threading

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from psycopg.types.json import Jsonb

from . import __version__
from .d2_common import D2Error, canonical, mtls_post, serve_mtls, sha, sign, utcnow, verify
from .d2_contract import uid, valid_uuid
from .d2_control import Repository, digest
from .d3_control import D3Repository, aware
from .d4_evidence import D4EvidenceStore, EvidenceError, UUID_FIELDS, _entries, _read, _subject, evidence_file_limit
from .d4_project import load_project_config, verify_source_files
from .d4_report import render_report
from .release import regular_path, release_files, verify_release


PROFILE = "d4-linux-private-v1"
ENTRIES = frozenset({"pytest", "openapi", "flow"})
TERMINALS = frozenset({"completed", "error", "cancelled"})
BINDINGS = ("workspace_id", "scope_id", "run_id", "task_id", "attempt_id", "operation_id",
            "target_snapshot_id", "instance_id", "target_ref", "driver_revision", "provenance_ref",
            "source_assurance_ref", "identity_ref", "generation")
FROZEN = ("profile", "project_ref", "entry", "deadline_at", "execution_platform_version", "execution_baseline_sha256")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_REF = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}\Z")
_ACTION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_ERROR = re.compile(r"[A-Z][A-Z0-9_]{0,127}\Z")
REVISION_KINDS = ("policy", "driver", "check", "observation_schema", "retention")


def fields(value, required):
    if type(value) is not dict or set(value) != set(required):
        raise D2Error("D4_FIELDS_INVALID")


def strict_json(raw, *, maximum=2 * 1024 * 1024):
    if type(raw) is not bytes or len(raw) > maximum:
        raise D2Error("D4_JSON_LIMIT")
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError
            result[key] = value
        return result
    def constant(value):
        raise ValueError
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
        if type(value) is not dict:
            raise ValueError
        canonical(value)  # Also rejects overflows parsed as nonfinite floats.
        return value
    except (ValueError, UnicodeError, TypeError, RecursionError):
        raise D2Error("D4_JSON_INVALID") from None


# 注册表须匹配固定摘要和闭合字段；其中prepared仍是受信准备登记，不由API临时指定执行环境。
def load_registry(settings):
    if settings.get("profile") != PROFILE:
        raise D2Error("D4_PROFILE_DENIED")
    path = regular_path(Path(settings["registry_path"]))
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != settings.get("registry_sha256"):
        raise D2Error("D4_REGISTRY_CHANGED")
    registry = strict_json(raw, maximum=256 * 1024)
    fields(registry, {"schema", "generation", "projects"})
    if registry["schema"] != "d4-registry/v1" or type(registry["generation"]) is not int or registry["generation"] < 1:
        raise D2Error("D4_REGISTRY_INVALID")
    if type(registry["projects"]) is not dict or not 1 <= len(registry["projects"]) <= 16:
        raise D2Error("D4_REGISTRY_INVALID")
    for ref, item in registry["projects"].items():
        if type(ref) is not str or not _REF.fullmatch(ref):
            raise D2Error("D4_PROJECT_REFERENCE_INVALID")
        fields(item, {"config_dir", "config_sha256", "source_root", "source_tree_sha256", "snapshot_at", "environment", "prepared"})
        if any(type(item[key]) is not str or not Path(item[key]).is_absolute() for key in ("config_dir", "source_root")):
            raise D2Error("D4_REGISTRY_ABSOLUTE_ROOT_REQUIRED")
        if type(item["prepared"]) is not bool or type(item["environment"]) is not dict:
            raise D2Error("D4_ENVIRONMENT_REGISTRATION_INVALID")
        if type(item["source_tree_sha256"]) is not str or not _HASH.fullmatch(item["source_tree_sha256"]):
            raise D2Error("D4_SOURCE_DIGEST_INVALID")
        aware(item["snapshot_at"])
        expected_names = {"startup.yaml", "business_rules.yaml", "identity_data.yaml"}
        if (type(item["config_sha256"]) is not dict or set(item["config_sha256"]) != expected_names
                or any(type(value) is not str or not _HASH.fullmatch(value) for value in item["config_sha256"].values())):
            raise D2Error("D4_CONFIG_DIGEST_SET_INVALID")
    return registry


# 由冻结项目与入口导出具名动作依赖图及计费单位，不能通过接口任意添加动作。
def build_actions(project, entry):
    if entry not in ENTRIES:
        raise D2Error("D4_ENTRY_DENIED")
    result = []
    def add(key, kind, unit, ordinal, requires):
        if not _ACTION.fullmatch(key):
            raise D2Error("D4_ACTION_KEY_INVALID")
        result.append({"key": key, "kind": kind, "unit": unit, "ordinal": ordinal, "requires": list(requires)})
    if entry == "pytest":
        add("pytest", "pytest", "start_unit", 1, [])
        return result
    previous = []
    for index, command in enumerate(project["startup"]["initialize"], 1):
        key = f"init-{index:02d}"
        add(key, "initialize", "start_unit", index, previous)
        previous = [key]
    add("start-sut", "start", "start_unit", 1, previous)
    add("start-driver", "helper", "start_unit", 1, ["start-sut"])
    previous = ["start-driver"]
    for index in range(1, project["startup"]["readiness"]["attempts"] + 1):
        key = f"readiness-{index:02d}"
        add(key, "readiness", "http_request_unit", index, previous)
        previous = [key]
    previous = ["start-driver", "readiness-01"]
    if entry == "openapi":
        add("schema", "schema", "http_request_unit", 1, previous)
        add("contract", "contract", "http_request_unit", 1, ["schema"])
    else:
        for index, step in enumerate(project["compiled_flow"]["steps"], 1):
            key = "step-" + step["step_id"]
            add(key, "step", "http_request_unit", index, previous)
            previous = [key]
    return result


def evidence_subject(body):
    return _subject({**{key: body[key] for key in UUID_FIELDS},
                     "driver_revision": body["driver_revision"], "received_at": body["received_at"],
                     "execution_platform_version": body["execution_platform_version"]})


# 实际已核完整发布摘要与版本共同构成平台绑定，不接受profile名称占位。
def frozen_platform_binding(release, platform_version):
    """An actual verified complete release, never a profile-name placeholder."""
    value = release.get("baseline_sha256") if type(release) is dict else None
    if (type(value) is not str or not _HASH.fullmatch(value)
            or type(platform_version) is not str or not platform_version.strip()):
        raise D2Error("D4_PLATFORM_BINDING_INVALID")
    return {"execution_baseline_sha256": value, "execution_platform_version": platform_version}


def require_platform_binding(foundation, binding):
    if foundation.get("platform_binding") != binding:
        raise D2Error("D4_FOUNDATION_RELEASE_CHANGED_NEW_FOUNDATION_REQUIRED")


def revision_definition(name, binding):
    if name not in REVISION_KINDS:
        raise D2Error("D4_REVISION_KIND_INVALID")
    return {"profile": PROFILE, "type": name, **binding}


# 只将既存报告字段映射到新版展示，不重算原执行或改写事实；未展开记录不称已覆盖。
def report_projection(payload):
    """Translate stored observation fields for v3 without modifying the facts."""
    if type(payload) is not dict:
        raise D2Error("D4_REPORT_OBSERVATION_INVALID")
    original = payload.get("gaps", [])
    if type(original) is list and all(type(item) is str and item for item in original):
        not_covered = list(original)
        unexecuted = []
    elif type(original) is dict:
        if (set(original) - {"unexecuted", "not_covered"}
                or any(type(original.get(key, [])) is not list
                    or any(type(item) is not str or not item for item in original.get(key, []))
                    for key in ("unexecuted", "not_covered"))):
            raise D2Error("D4_REPORT_GAPS_INVALID")
        not_covered, unexecuted = list(original.get("not_covered", [])), list(original.get("unexecuted", []))
    else:
        raise D2Error("D4_REPORT_GAPS_INVALID")
    checks = payload.get("checks", [])
    if type(checks) is not list:
        raise D2Error("D4_REPORT_CHECKS_INVALID")
    for check in checks:
        if type(check) is dict and (check.get("started") is False or check.get("observation") == "未执行"):
            name = check.get("name") or "未具名检查"
            actual = check.get("actual")
            detail = actual if type(actual) is str else json.dumps(actual, ensure_ascii=False, sort_keys=True)
            unexecuted.append(str(name) + "：" + detail)
    # This statement concerns only the expanded report, never all raw JUnit
    # records, collection counts or other unselected platform capabilities.
    if not unexecuted and checks and all(type(item) is dict and item.get("started") is True for item in checks):
        unexecuted = ["已展开检查明细中无标为未执行的条目；未展开记录及覆盖边界仍以原始证据为准"]
    bodies = payload.get("response_bodies", [])
    if type(bodies) is not list:
        raise D2Error("D4_REPORT_BODY_DIGESTS_INVALID")
    projected = []
    for item in bodies:
        if type(item) is not dict:
            raise D2Error("D4_REPORT_BODY_DIGESTS_INVALID")
        projected.append({"check_ref": item.get("step_id"), "sha256": item.get("body_sha256"),
                          "body_complete": item.get("body_complete")})
    return {"gaps": {"unexecuted": unexecuted, "not_covered": not_covered}, "response_bodies": projected}


# 运行事实可来自原unknown但仍保持责任；投影不提交Observation或核清未知。
def report_runtime_facts(body, *, receipt_fact_source=None):
    """Expose existing signed runtime facts, without evidence/Observation authority.

    Caller must verify the original envelope and all manifest bindings first.
    A d4_unknowns fact always retains responsibility regardless of a partially
    successful cleanup attempt. This projection neither commits nor resolves it.
    """
    if receipt_fact_source not in {None, "receipts", "d4_unknowns"} or (body is None) != (receipt_fact_source is None):
        raise D2Error("D4_REPORT_RUNTIME_SOURCE_INVALID")
    return {"started_at": body["started_at"] if body else None,
            "finished_at": body["finished_at"] if body else None,
            "cleanup": deepcopy(body["cleanup"]) if body else {"attempts": [], "confirmed": False},
            "execution_error": body["error"] if body else None,
            "responsibility_retained": receipt_fact_source == "d4_unknowns",
            "receipt_fact_source": receipt_fact_source}


# ACK只核命令接收绑定；无ACK允许保留取消晚到事实，收尾仍须原资源停止证明。
def validate_cancellation_ack(body, cancellation):
    """ACK identifies receipt of a command; it is not proof of stopping.

    A cancellation can be latched after the Supervisor's last poll and before
    its signed final fact is received. Preserve that unacknowledged fact. The
    caller still requires original-resource stop proofs and uses committed
    Control event order for the final core outcome, never an inferred ACK.
    """
    identifier, sequence = body["cancel_id"], body["cancellation_seq"]
    if identifier is None and sequence is None:
        return False
    if (not cancellation or cancellation["completion_first"] or not valid_uuid(identifier)
            or type(sequence) is not int or sequence < 1
            or identifier != str(cancellation["cancel_id"]) or sequence != cancellation["seq"]):
        raise D2Error("D4_RECEIPT_CANCEL_BINDING_INVALID")
    return True


# 按单位／名称／期望来源／标签比较多重集，重复JUnit阶段不去重，变化不直接解释为修复改善。
def compare_observations(baseline, current):
    """Compare registered observation records, without inventing case identity.

    Unit/name/expected-source plus the recorded label form a multiset. Duplicate
    JUnit phase records remain duplicate records. Dynamic IDs and run-specific
    values are not interpreted as business improvement or regression.
    """
    def records(value):
        if type(value) is not dict or type(value.get("checks")) is not list:
            raise D2Error("D4_RETEST_RECORDS_REQUIRED")
        result = Counter()
        for check in value["checks"]:
            if type(check) is not dict or type(check.get("source")) is not dict:
                raise D2Error("D4_RETEST_RECORDS_INVALID")
            source = check["source"]
            key = tuple(check.get(name) for name in ("unit", "name")) + tuple(source.get(name) for name in ("ref", "sha256", "locator")) + (check.get("observation"),)
            if any(type(item) is not str or not item for item in key):
                raise D2Error("D4_RETEST_RECORDS_INVALID")
            result[key] += 1
        return result
    before, after = records(baseline), records(current)
    return {"baseline_records": sum(before.values()), "current_records": sum(after.values()),
            "unchanged_observation_records": sum((before & after).values()),
            "removed_or_changed_observation_records": sum((before - after).values()),
            "added_or_changed_observation_records": sum((after - before).values()),
            "meaning": "按相同单位、名称、期望来源与观察标签比较记录多重集；JUnit记录不等于唯一用例，变化不构成业务改善或质量/安全判定。"}


def budget_accounts(manifest, run):
    return {"Task": manifest["task_id"], "Run": manifest["run_id"], "Assessment": run["assessment_id"],
            "Scope": manifest["scope_id"], "Workspace": manifest["workspace_id"]}


# 逐层核真实父账户、工作区、Scope、Run和单位集合，不把刚好五行当五层预算闭合。
def check_reservations(rows, manifest, run, *, unit=None):
    """Resolve all five account parents; merely counting five rows is unsafe."""
    accounts = budget_accounts(manifest, run)
    units = (unit,) if unit else ("start_unit", "http_request_unit")
    expected = {(level, item) for level in accounts for item in units}
    actual = set()
    for row in rows:
        pair = (row["level"], row["unit"])
        if (pair not in expected or pair in actual or str(row["account_id"]) != accounts[row["level"]]
                or str(row["workspace_id"]) != manifest["workspace_id"] or str(row["scope_id"]) != manifest["scope_id"]
                or str(row["run_id"]) != manifest["run_id"] or row["settled"]
                or row["amount"] != sum(action["unit"] == row["unit"] for action in manifest["actions"])):
            raise D2Error("D4_FIVE_LEVEL_RESERVATION_BINDING_INVALID")
        actual.add(pair)
    if actual != expected:
        raise D2Error("D4_FIVE_LEVEL_RESERVATION_BINDING_INVALID")


# 动作ID绑定原容器与PID/starttime；resolved要求原进程全无活动及监听缺席，非标签自报成功。
def validate_resources(resources, actions, manifest, *, resolved):
    if type(resources) is not list or len(resources) > 16:
        raise D2Error("D4_RESOURCE_FACT_LIMIT")
    by_key = {item["key"]: item for item in actions}
    definitions = {item["key"]: item for item in manifest["actions"]}
    seen, containers = set(), set()
    for item in resources:
        fields(item, {"action_key", "action_id", "container_id", "created_at", "image_id", "initial", "final"})
        key = item["action_key"]
        if (key not in by_key or key in seen or item["action_id"] != by_key[key]["action_id"]
                or definitions[key]["unit"] != "start_unit"):
            raise D2Error("D4_RESOURCE_ACTION_BINDING_INVALID")
        seen.add(key)
        if (type(item["container_id"]) is not str or not _HASH.fullmatch(item["container_id"])
                or item["container_id"] in containers):
            raise D2Error("D4_CONTAINER_IDENTITY_INVALID")
        containers.add(item["container_id"])
        aware(item["created_at"])
        if item["image_id"] != manifest["environment"]["image_digest"]:
            raise D2Error("D4_RESOURCE_IMAGE_BINDING_INVALID")
        initial = item["initial"]
        fields(initial, {"host_pid", "processes", "listener"})
        if type(initial["host_pid"]) is not int or initial["host_pid"] < 0 or type(initial["processes"]) is not list:
            raise D2Error("D4_ORIGINAL_PROCESS_FACT_INVALID")
        identities = set()
        for process in initial["processes"]:
            fields(process, {"pid", "starttime"})
            if any(type(process[key]) is not int or process[key] < 1 for key in ("pid", "starttime")):
                raise D2Error("D4_ORIGINAL_PROCESS_FACT_INVALID")
            identity = (process["pid"], process["starttime"])
            if identity in identities:
                raise D2Error("D4_ORIGINAL_PROCESS_FACT_INVALID")
            identities.add(identity)
        listener = initial["listener"]
        if listener is not None:
            fields(listener, {"host", "port"})
            if listener != {"host": "127.0.0.1", "port": manifest["environment"]["port"]} or key != "start-sut":
                raise D2Error("D4_LISTENER_BINDING_INVALID")
        final = item["final"]
        if not resolved and final is None:
            continue
        fields(final, {"running", "pid", "status", "exit_code", "original_processes", "listener_absent", "observed_at"})
        aware(final["observed_at"])
        if type(final["original_processes"]) is not list:
            raise D2Error("D4_STOP_PROOF_INVALID")
        ended = set()
        for process in final["original_processes"]:
            fields(process, {"pid", "starttime", "end", "active"})
            if any(type(process[key]) is not int or process[key] < 1 for key in ("pid", "starttime")):
                raise D2Error("D4_STOP_PROOF_INVALID")
            identity = (process["pid"], process["starttime"])
            if (identity not in identities or identity in ended or process["end"] not in {"gone", "reused", "zombie", "dead"}
                    or process["active"] is not False):
                raise D2Error("D4_STOP_PROOF_INVALID")
            ended.add(identity)
        if resolved and (final["running"] is not False or type(final["pid"]) is not int or final["pid"] != 0
                or final["status"] not in {"exited", "created", "removed"}
                or final["exit_code"] is not None and type(final["exit_code"]) is not int
                or ended != identities or not identities or initial["host_pid"] not in {pid for pid, _ in identities}
                or final["listener_absent"] is not True):
            raise D2Error("D4_REAL_STOP_CONFIRMATION_REQUIRED")
    return seen


class D4Repository(D3Repository):
    def __init__(self, settings):
        self.settings = settings
        self.db = strict_json(regular_path(Path(settings["db_file"])).read_bytes())["control"]
        self.store = D4EvidenceStore(Path(settings["evidence_root"]))
        self.intake_root = regular_path(Path(settings["intake_root"]), directory=True)

    def meta(self, c, key):
        return Repository.meta(self, c, {"generation": "d4_generation"}.get(key, key))

    def config(self):
        return load_registry(self.settings)

    def platform_binding(self):
        release = verify_release(Path(self.settings["platform_root"]), Path(self.settings["baseline_path"]))
        return frozen_platform_binding(release, __version__)

    def validate_foundation(self, c, foundation, binding):
        require_platform_binding(foundation, binding)
        ws, scope = foundation["workspace_id"], foundation["scope_id"]
        for name in REVISION_KINDS:
            expected = foundation["revisions"][name]
            revision = self.get(c, "RegisteredRevisionKey", expected["id"], ws, scope)
            if (revision.get("definition_kind") != name or revision.get("namespace") != "d4/v1"
                    or revision.get("definition") != revision_definition(name, binding)
                    or revision.get("digest") != expected["digest"]):
                raise D2Error("D4_REVISION_RELEASE_BINDING_INVALID")

    def validate_plans(self, c, registration, binding):
        self.validate_foundation(c, registration, binding)
        ws, scope = registration["workspace_id"], registration["scope_id"]
        for name in sorted(ENTRIES):
            definition = registration["plans"][name]
            plan = self.get(c, "PlanSpec", definition["plan_spec_id"], ws, scope)
            check = self.get(c, "CheckSpec", definition["check_spec_id"], ws, scope)
            expected = {"entry": name, "project_digest": digest(registration["project"]), "platform_binding": binding}
            if (plan["spec_body"] != {**expected, "actions": definition["actions"]}
                    or plan["policy_revision_ref"] != registration["revisions"]["policy"]["id"]
                    or check["check_body"] != expected or check["plan_spec_id"] != plan["plan_spec_id"]
                    or check["check_definition_ref"] != registration["revisions"]["check"]["id"]
                    or check["driver_revision_ref"] != registration["revisions"]["driver"]["id"]):
                raise D2Error("D4_PLAN_RELEASE_BINDING_INVALID")

    # 为具名项目分别建Scope与证书绑定，旧基础和修订必须仍绑定同一冻结平台。
    def bootstrap(self):
        registry = self.config()
        binding = self.platform_binding()
        principals = self.settings["project_principals"]
        if type(principals) is not dict or set(principals) != set(registry["projects"]):
            raise D2Error("D4_PROJECT_PRINCIPALS_REQUIRED")
        fingerprints = []
        for values in principals.values():
            fields(values, {"operator_fingerprint", "supervisor_fingerprint", "workspace_id", "scope_id"})
            if not all(valid_uuid(values[key]) for key in ("workspace_id", "scope_id")):
                raise D2Error("D4_SCOPE_UUID_INVALID")
            for key in ("operator_fingerprint", "supervisor_fingerprint"):
                if type(values[key]) is not str or not _HASH.fullmatch(values[key]):
                    raise D2Error("D4_PRINCIPAL_FINGERPRINT_INVALID")
                fingerprints.append(values[key])
        if len(set(fingerprints)) != len(fingerprints):
            raise D2Error("D4_PRINCIPAL_MUST_HAVE_ONE_SCOPE")
        result = {}
        with self.connect() as c:
            old_generation = c.execute("SELECT value FROM d2.meta WHERE key='d4_generation'").fetchone()
            if old_generation and old_generation["value"] != registry["generation"]:
                raise D2Error("D4_GENERATION_CHANGED")
            c.execute("INSERT INTO d2.meta VALUES('d4_generation',%s) ON CONFLICT DO NOTHING", (Jsonb(registry["generation"]),))
            for ref, values in principals.items():
                key = "d4_scope:" + ref
                old = c.execute("SELECT value FROM d2.meta WHERE key=%s", (key,)).fetchone()
                if old:
                    if old["value"]["principals"] != values:
                        raise D2Error("D4_REGISTERED_PRINCIPALS_CHANGED")
                    self.validate_foundation(c, old["value"], binding)
                    result[ref] = old["value"]
                    continue
                ws, scope = values["workspace_id"], values["scope_id"]
                self.support(c, "WorkspaceKey", ws, scope, {"name": "D4 registered private workspace"}, id=ws, owner="scope_service")
                project_id = self.support(c, "ProjectKey", ws, scope, {"project_ref": ref}, owner="scope_service")
                revisions = {}
                for name in REVISION_KINDS:
                    identifier = self.support(c, "RegisteredRevisionKey", ws, scope,
                        {"definition_kind": name, "namespace": "d4/v1", "definition": revision_definition(name, binding)}, owner="revision_registry")
                    revisions[name] = {"id": identifier, "digest": self.get(c, "RegisteredRevisionKey", identifier, ws, scope)["digest"]}
                self.insert(c, "Scope", "scope_service", ws, scope, scope_id=scope, scope_kind="project",
                            project_id=project_id, policy_revision_ref=revisions["policy"]["id"])
                supervisor = self.support(c, "PrincipalRef", ws, scope, {"fingerprint": values["supervisor_fingerprint"], "role": "supervisor"}, owner="identity_service")
                for role in ("operator", "supervisor"):
                    fp = values[role + "_fingerprint"]
                    old = c.execute("SELECT * FROM d2.principals WHERE fingerprint=%s", (fp,)).fetchone()
                    if old:
                        raise D2Error("D4_PRINCIPAL_ALREADY_REGISTERED")
                    c.execute("INSERT INTO d2.principals VALUES(%s,%s,%s,%s,true)", (fp, role, ws, scope))
                foundation = {"workspace_id": ws, "scope_id": scope, "project_ref": ref, "principals": values,
                              "supervisor_id": supervisor, "revisions": revisions, "platform_binding": binding}
                c.execute("INSERT INTO d2.meta VALUES(%s,%s)", (key, Jsonb(foundation)))
                result[ref] = foundation
        return {"projects": result, "generation": registry["generation"]}

    def foundation(self, c, ref):
        return self.meta(c, "d4_scope:" + ref)

    # 重读三YAML、完整源码树及具名原脚本，再核准备镜像登记；不会自动补依赖或换环境。
    def project_input(self, ref):
        registry = self.config()
        if ref not in registry["projects"]:
            raise D2Error("D4_PROJECT_NOT_REGISTERED")
        entry = registry["projects"][ref]
        if entry["prepared"] is not True:
            raise D2Error("D4_PREPARED_ENVIRONMENT_REQUIRED")
        project = load_project_config(entry["config_dir"], platform_root=self.settings["platform_root"])
        if project["input_sha256"] != entry["config_sha256"]:
            raise D2Error("FROZEN_PROJECT_CONFIG_CHANGED")
        if project["startup"]["snapshot"]["tree_sha256"] != entry["source_tree_sha256"]:
            raise D2Error("D4_SOURCE_SNAPSHOT_MISMATCH")
        source_root = regular_path(Path(entry["source_root"]), directory=True)
        if digest(release_files(source_root)) != entry["source_tree_sha256"]:
            raise D2Error("D4_FULL_SOURCE_TREE_CHANGED")
        verify_source_files(source_root, project)
        environment = entry["environment"]
        if (environment.get("schema") != "d4-docker-environment/v1" or not re.fullmatch(r"sha256:[0-9a-f]{64}", environment.get("image_digest", ""))
                or type(environment.get("port")) is not int or not 1024 <= environment["port"] <= 65535):
            raise D2Error("D4_PREPARED_ENVIRONMENT_INVALID")
        return project, entry

    # 固定接入、环境和快照输入后生成三入口Plan/Check；旧注册不同字节拒绝覆盖。
    def register_project(self, fp, payload):
        fields(payload, {"project_ref"})
        ref = payload["project_ref"]
        if type(ref) is not str or not _REF.fullmatch(ref):
            raise D2Error("D4_PROJECT_REFERENCE_INVALID")
        with self.connect() as c:
            ws, scope = self.principal(c, fp, "operator")
            foundation = self.foundation(c, ref)
            if (ws, scope) != (foundation["workspace_id"], foundation["scope_id"]):
                raise D2Error("IDENTITY_OR_SCOPE_DENIED")
        binding = self.platform_binding()
        project, entry = self.project_input(ref)
        input_digest = digest({"project": project, "environment": entry["environment"], "source_root": entry["source_root"],
                               "snapshot_at": entry["snapshot_at"]})
        with self.connect() as c:
            self.principal(c, fp, "operator", scope=scope)
            self.validate_foundation(c, foundation, binding)
            c.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", ("d4-project:" + ref,))
            old = c.execute("SELECT * FROM d2.d4_projects WHERE project_ref=%s", (ref,)).fetchone()
            if old:
                if old["registration"]["input_digest"] != input_digest:
                    raise D2Error("D4_REGISTERED_PROJECT_CHANGED")
                self.validate_plans(c, old["registration"], binding)
                return old["registration"]
            f = deepcopy(foundation)
            provenance = self.support(c, "ProvenanceKey", ws, scope, {"origin": "signed_private_supervisor_intake",
                "receipt_public_key_sha256": sha(self.settings["receipt_public_key"])}, owner="evidence_service")
            assurance = self.support(c, "SourceAssuranceKey", ws, scope, {"profile": PROFILE,
                "limitations": ["single controlled private Linux VM", "no independent reviewer", "not malicious multi-tenant certification"]}, owner="evidence_service")
            intake = self.support(c, "IntakeRecordKey", ws, scope, {"config_digests": project["input_sha256"],
                "source_ref": project["startup"]["snapshot"]["source_ref"], "revision": project["startup"]["snapshot"]["revision"],
                "source_tree_sha256": entry["source_tree_sha256"]}, owner="intake_service")
            resource_key = "d4-instance:" + project["startup"]["instance_ref"]
            target = self.support(c, "TargetKey", ws, scope, {"target_ref": project["startup"]["target_ref"],
                "resource_key": resource_key, "instance_ref": project["startup"]["instance_ref"]}, owner="target_service")
            snapshot = self.insert(c, "TargetSnapshot", "target_service", ws, scope, target_id=target, snapshot_kind="registered_source",
                source_ref=intake, snapshot_body={"project": project, "source_tree_sha256": entry["source_tree_sha256"],
                "snapshot_at": entry["snapshot_at"]}, provenance_ref=provenance)
            target_set = self.support(c, "TargetSetKey", ws, scope, {"snapshot_ids": [snapshot["target_snapshot_id"]]}, owner="target_service")
            assessment = self.insert(c, "Assessment", "assessment_service", ws, scope, assessment_kind="quality",
                purpose="D4 bounded registered entry observations", initial_target_set_ref=target_set, idempotency_key="D4-assessment:" + ref)
            plans = {}
            for name in sorted(ENTRIES):
                actions = build_actions(project, name)
                units = {unit: sum(item["unit"] == unit for item in actions) for unit in ("start_unit", "http_request_unit")}
                budget = self.support(c, "BudgetEnvelopeKey", ws, scope, {"units": units, "levels": ["Task", "Run", "Assessment", "Scope", "Workspace"]}, owner="budget_service")
                plan = self.insert(c, "PlanSpec", "plan_service", ws, scope, assessment_id=assessment["assessment_id"], kind="quality",
                    spec_body={"entry": name, "project_digest": digest(project), "actions": actions, "platform_binding": binding}, policy_revision_ref=f["revisions"]["policy"]["id"],
                    budget_envelope_ref=budget, idempotency_key="D4-plan:" + ref + ":" + name)
                requirement = self.support(c, "EvidenceRequirementKey", ws, scope, {"namespace": "d4/v1", "kind": name,
                    "manifest": "d4-evidence-manifest/v1", "signed_receipt": True}, owner="evidence_service")
                expected = self.support(c, "ExpectedSourceKey", ws, scope, {"source_ref": intake, "sha256": entry["source_tree_sha256"],
                    "meaning": "frozen original tests, original contract and declared sourced rules; observation only"}, owner="plan_service")
                check = self.insert(c, "CheckSpec", "plan_service", ws, scope, plan_spec_id=plan["plan_spec_id"], check_key="d4-" + name,
                    check_definition_ref=f["revisions"]["check"]["id"], evidence_profile_ref=requirement, expected_source_ref=expected,
                    driver_revision_ref=f["revisions"]["driver"]["id"], check_body={"entry": name, "project_digest": digest(project), "platform_binding": binding})
                plans[name] = {"plan_spec_id": plan["plan_spec_id"], "check_spec_id": check["check_spec_id"], "actions": actions, "units": units}
            f.update(assessment_id=assessment["assessment_id"], target_snapshot_id=snapshot["target_snapshot_id"],
                target_ref=project["startup"]["target_ref"], provenance_ref=provenance, source_assurance_ref=assurance,
                resource_key=resource_key, input_digest=input_digest, project=project, environment=entry["environment"],
                source_root=entry["source_root"], source_tree_sha256=entry["source_tree_sha256"], snapshot_at=entry["snapshot_at"], plans=plans)
            c.execute("INSERT INTO d2.d4_projects(project_ref,workspace_id,scope_id,registration,digest) VALUES(%s,%s,%s,%s,%s)",
                      (ref, ws, scope, Jsonb(f), digest(f)))
            return f

    def registered(self, c, ref, ws, scope):
        row = c.execute("SELECT * FROM d2.d4_projects WHERE project_ref=%s AND workspace_id=%s AND scope_id=%s", (ref, ws, scope)).fetchone()
        if not row or digest(row["registration"]) != row["digest"]:
            raise D2Error("D4_REGISTERED_PROJECT_REQUIRED")
        return row["registration"]

    # 重核输入与发布、幂等命令和原资源锁，事务内创建执行对象及五层预留，最后写outbox。
    def admit(self, fp, payload):
        fields(payload, {"project_ref", "entry", "scope_id", "idempotency_key", "baseline_run_id"})
        if (payload["entry"] not in ENTRIES or type(payload["idempotency_key"]) is not str or not 1 <= len(payload["idempotency_key"]) <= 128
                or payload["baseline_run_id"] is not None and not valid_uuid(payload["baseline_run_id"])):
            raise D2Error("D4_RUN_COMMAND_INVALID")
        with self.connect() as c:
            ws, scope = self.principal(c, fp, "operator", scope=payload["scope_id"])
            f = self.registered(c, payload["project_ref"], ws, scope)
            old = c.execute("SELECT * FROM d2.commands WHERE fingerprint=%s AND idempotency_key=%s", (fp, payload["idempotency_key"])).fetchone()
            if old:
                if old["digest"] != digest(payload):
                    raise D2Error("IDEMPOTENCY_PAYLOAD_MISMATCH")
                return old["result"]
        project, entry = self.project_input(payload["project_ref"])
        if digest({"project": project, "environment": entry["environment"], "source_root": entry["source_root"], "snapshot_at": entry["snapshot_at"]}) != f["input_digest"]:
            raise D2Error("D4_REGISTERED_PROJECT_CHANGED")
        release = verify_release(Path(self.settings["platform_root"]), Path(self.settings["baseline_path"]))
        binding = frozen_platform_binding(release, __version__)
        with self.connect() as c:
            self.principal(c, fp, "operator", scope=scope)
            c.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", ("d4-command:" + fp + ":" + payload["idempotency_key"],))
            old = c.execute("SELECT * FROM d2.commands WHERE fingerprint=%s AND idempotency_key=%s", (fp, payload["idempotency_key"])).fetchone()
            if old:
                if old["digest"] != digest(payload):
                    raise D2Error("IDEMPOTENCY_PAYLOAD_MISMATCH")
                return old["result"]
            scope_body = self.get(c, "Scope", scope, ws, scope)
            self.validate_plans(c, f, binding)
            if scope_body["disabled_at"] is not None:
                raise D2Error("SCOPE_DISABLED")
            if payload["baseline_run_id"] is not None:
                _, baseline = self.locked_run(c, payload["baseline_run_id"], ws, scope)
                if (baseline["project_ref"] != payload["project_ref"] or baseline["entry"] != payload["entry"]
                        or baseline["execution_baseline_sha256"] != release["baseline_sha256"]
                        or not c.execute("SELECT 1 FROM d2.observation_index WHERE run_id=%s", (payload["baseline_run_id"],)).fetchone()):
                    raise D2Error("D4_RETEST_BASELINE_INVALID")
            c.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (f["resource_key"],))
            if c.execute("SELECT 1 FROM d2.target_locks WHERE resource_key=%s", (f["resource_key"],)).fetchone():
                raise D2Error("TARGET_CONFLICT")
            definition = f["plans"][payload["entry"]]
            plan = self.get(c, "PlanSpec", definition["plan_spec_id"], ws, scope)
            self.get(c, "CheckSpec", definition["check_spec_id"], ws, scope)
            run_id, task_id, attempt_id, operation_id = uid(), uid(), uid(), uid()
            current = datetime.now(timezone.utc)
            deadline = (current + timedelta(seconds=project["startup"]["timeouts"]["run_seconds"])).isoformat()
            generation = self.meta(c, "generation")
            identity = self.support(c, "IdentityBindingKey", ws, scope, {"identity": "registered_project_identities",
                "target_snapshot_id": f["target_snapshot_id"], "identities": project["identities"],
                "auth_context": {"state": "active", "expires_at": deadline, "environment_digest": digest(f["environment"])}}, owner="grant_service")
            environment = self.support(c, "EnvironmentBindingKey", ws, scope, {"profile": PROFILE, "environment_ref": project["startup"]["environment_ref"],
                "definition_digest": digest(f["environment"]), "input_sha256": project["input_sha256"]}, owner="supervisor")
            backend = self.support(c, "ExecutionBackendKey", ws, scope, {"profile": PROFILE, "holder_ref": f["supervisor_id"]}, owner="supervisor")
            compiled = self.support(c, "CompiledPlanKey", ws, scope, {"plan_spec_id": plan["plan_spec_id"], "plan_digest": plan["content_digest"],
                "nodes": [{"key": payload["entry"], "check_spec_id": definition["check_spec_id"]}], "edges": []}, owner="compiler")
            binding = self.support(c, "RunBindingSetKey", ws, scope, {"plan_spec_id": plan["plan_spec_id"], "compiled_plan_ref": compiled,
                "target_snapshot_id": f["target_snapshot_id"], "identity_ref": identity, "environment_ref": environment, "data_refs": []}, owner="orchestrator")
            run = self.insert(c, "Run", "orchestrator", ws, scope, run_id=run_id, assessment_id=f["assessment_id"], plan_spec_id=plan["plan_spec_id"],
                compiled_plan_ref=compiled, binding_set_ref=binding, idempotency_key=payload["idempotency_key"], deadline_at=deadline)
            task = self.insert(c, "Task", "orchestrator", ws, scope, task_id=task_id, run_id=run_id, plan_spec_id=plan["plan_spec_id"],
                check_spec_id=definition["check_spec_id"], graph_node_key=payload["entry"], deadline_at=deadline)
            attempt = self.insert(c, "Attempt", "orchestrator", ws, scope, attempt_id=attempt_id, task_id=task_id, attempt_no=1,
                operation_id=operation_id, deadline_at=deadline)
            m = {key: f[key] for key in ("workspace_id", "scope_id", "target_snapshot_id", "target_ref", "provenance_ref", "source_assurance_ref")}
            m.update(profile=PROFILE, project_ref=payload["project_ref"], entry=payload["entry"], deadline_at=deadline,
                execution_platform_version=__version__, execution_baseline_sha256=release["baseline_sha256"],
                run_id=run_id, task_id=task_id, attempt_id=attempt_id, operation_id=operation_id, instance_id=project["startup"]["instance_ref"],
                generation=generation, driver_revision=f["revisions"]["driver"]["id"], identity_ref=identity,
                compiled_plan_ref=compiled, binding_set_ref=binding, backend_binding_ref=backend, project=project,
                environment=f["environment"], source_root=f["source_root"], source_tree_sha256=f["source_tree_sha256"],
                config_digests=project["input_sha256"], actions=definition["actions"], baseline_run_id=payload["baseline_run_id"])
            manifest_ref = self.support(c, "ExecutionManifestKey", ws, scope, {"manifest": m, "manifest_digest": digest(m)}, owner="compiler")
            proxy = self.support(c, "ProxyPolicyBindingKey", ws, scope, {"manifest_ref": manifest_ref, "host": "127.0.0.1",
                "port": f["environment"]["port"], "actions_digest": digest(m["actions"]), "redirects": False}, owner="compiler")
            quota = self.support(c, "QuotaKey", ws, scope, {"attempt_id": attempt_id, "actions_digest": digest(m["actions"]), "units": definition["units"]}, owner="grant_service")
            reservation = self.support(c, "BudgetReservationKey", ws, scope, {"run_id": run_id, "units": definition["units"]}, owner="budget_service")
            lease = self.support(c, "JobLeaseKey", ws, scope, {"attempt_id": attempt_id, "holder_ref": f["supervisor_id"], "generation": generation,
                "expires_at": (current + timedelta(seconds=project["startup"]["timeouts"]["run_seconds"] + 30)).isoformat(), "state": "active"}, owner="orchestrator")
            grant = self.insert(c, "ExecutionGrant", "grant_service", ws, scope, attempt_id=attempt_id, manifest_ref=manifest_ref, manifest_digest=digest(m),
                proxy_policy_binding_id=proxy, holder_ref=f["supervisor_id"], control_generation=generation, not_before=current.isoformat(), expires_at=deadline,
                quota_ref=quota, budget_reservation_ref=reservation, idempotency_key=operation_id)
            token_body = {key: m[key] for key in ("workspace_id", "scope_id", "run_id", "attempt_id", "operation_id", "generation")}
            token_body.update(grant_id=grant["grant_id"], manifest_digest=digest(m), holder_fingerprint=f["principals"]["supervisor_fingerprint"],
                audience="d4-supervisor", not_before=grant["not_before"], expires_at=grant["expires_at"])
            token = sign(token_body, self.settings["grant_private_key"])
            c.execute("INSERT INTO d2.runs(run_id,workspace_id,scope_id,manifest,token,resource_key) VALUES(%s,%s,%s,%s,%s,%s)",
                (run_id, ws, scope, Jsonb(m), Jsonb(token), f["resource_key"]))
            c.execute("INSERT INTO d2.target_locks VALUES(%s,%s,false)", (f["resource_key"], run_id))
            for level, account in sorted([("Task", task_id), ("Run", run_id), ("Assessment", f["assessment_id"]), ("Scope", scope), ("Workspace", ws)]):
                for unit, amount in sorted(definition["units"].items()):
                    ceiling = amount if level in {"Task", "Run"} else 100_000
                    c.execute("INSERT INTO d2.accounts(workspace_id,scope_id,level,account_id,unit,ceiling) VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                        (ws, scope, level, account, unit, ceiling))
                    row = c.execute("SELECT * FROM d2.accounts WHERE workspace_id=%s AND scope_id=%s AND level=%s AND account_id=%s AND unit=%s FOR UPDATE", (ws, scope, level, account, unit)).fetchone()
                    if row["reserved"] + row["consumed"] + amount > row["ceiling"]:
                        raise D2Error("BUDGET_EXHAUSTED:" + level + ":" + unit)
                    c.execute("UPDATE d2.accounts SET reserved=reserved+%s WHERE workspace_id=%s AND scope_id=%s AND level=%s AND account_id=%s AND unit=%s", (amount, ws, scope, level, account, unit))
                    c.execute("INSERT INTO d2.reservations(run_id,workspace_id,scope_id,level,account_id,unit,amount) VALUES(%s,%s,%s,%s,%s,%s,%s)", (run_id, ws, scope, level, account, unit, amount))
            attempt = self.update(c, "Attempt", attempt, "EXQ_preparing", {"grant_id": grant["grant_id"], "lease_ref": lease}, execution_state="preparing", active_grant_id=grant["grant_id"], job_lease_ref=lease)
            task = self.update(c, "Task", task, "EXQ_preparing", {"active_attempt_id": attempt_id}, execution_state="preparing", active_attempt_id=attempt_id)
            run = self.update(c, "Run", run, "EXRUN_preparing", {"unique_task_ids": [task_id]}, execution_state="preparing")
            for kind, obj in (("Attempt", attempt), ("Task", task), ("Run", run)):
                self.update(c, kind, obj, "CL_need", {"resource_manifest": manifest_ref}, cleanup_state="pending")
            for kind, identifier, field, targetkind, target in (("Attempt", attempt_id, "active_grant_id", "ExecutionGrant", grant["grant_id"]), ("Attempt", attempt_id, "job_lease_ref", "JobLeaseKey", lease), ("Task", task_id, "active_attempt_id", "Attempt", attempt_id)):
                c.execute("INSERT INTO d2.entity_links VALUES(%s,%s,%s,%s,%s,%s,%s)", (kind, identifier, field, targetkind, target, ws, scope))
            c.execute("INSERT INTO d2.operations(operation_id,run_id,attempt_id,manifest_digest,claimed) VALUES(%s,%s,%s,%s,false)", (operation_id, run_id, attempt_id, digest(m)))
            self.insert(c, "ExecutionOperation", "supervisor", ws, scope, operation_id=operation_id, attempt_id=attempt_id,
                backend_binding_ref=backend, manifest_ref=manifest_ref, manifest_digest=digest(m), execution_state="preparing", start_requested_at=utcnow())
            event_id = uid()
            c.execute("INSERT INTO d2.outbox(event_id,run_id,payload) VALUES(%s,%s,%s)", (event_id, run_id, Jsonb({"manifest": m, "token": token})))
            result = {"ok": True, "run_id": run_id, "task_id": task_id, "attempt_id": attempt_id, "operation_id": operation_id, "event_id": event_id}
            c.execute("INSERT INTO d2.commands VALUES(%s,%s,%s,%s)", (fp, payload["idempotency_key"], digest(payload), Jsonb(result)))
            return result

    def locked_run(self, c, run_id, ws, scope):
        self.get(c, "Run", run_id, ws, scope)
        row = c.execute("SELECT * FROM d2.runs WHERE run_id=%s AND workspace_id=%s AND scope_id=%s FOR UPDATE", (run_id, ws, scope)).fetchone()
        if not row or row["manifest"].get("profile") != PROFILE:
            raise D2Error("RUN_SCOPE_DENIED")
        return row, row["manifest"]

    # 父引用／Grant／Lease／manifest绑定总需核；新动作再核活动期限、持有者、identity、配额、锁与generation。
    def authorized_operation(self, c, fp, token, operation_id, *, active=True):
        ws, scope = self.principal(c, fp, "supervisor")
        body = verify(token, self.settings["grant_public_key"])
        if body.get("holder_fingerprint") != fp or body.get("audience") != "d4-supervisor" or body.get("operation_id") != operation_id:
            raise D2Error("TOKEN_HOLDER_OR_BINDING_INVALID")
        row, m = self.locked_run(c, body.get("run_id"), ws, scope)
        if row["token"] != token or any(body.get(key) != m[key] for key in ("workspace_id", "scope_id", "run_id", "attempt_id", "operation_id", "generation")):
            raise D2Error("TOKEN_BINDING_INVALID")
        if body.get("manifest_digest") != digest(m):
            raise D2Error("MANIFEST_DIGEST_MISMATCH")
        attempt = self.get(c, "Attempt", m["attempt_id"], ws, scope)
        task = self.get(c, "Task", m["task_id"], ws, scope)
        run = self.get(c, "Run", m["run_id"], ws, scope)
        if (attempt["task_id"] != m["task_id"] or attempt["operation_id"] != m["operation_id"]
                or task["run_id"] != m["run_id"] or task["active_attempt_id"] != m["attempt_id"]
                or task["plan_spec_id"] != run["plan_spec_id"] or run["compiled_plan_ref"] != m["compiled_plan_ref"]
                or run["binding_set_ref"] != m["binding_set_ref"]):
            raise D2Error("D4_EXECUTION_PARENT_BINDING_INVALID")
        grant = self.get(c, "ExecutionGrant", body.get("grant_id"), ws, scope)
        lease = self.get(c, "JobLeaseKey", attempt["job_lease_ref"], ws, scope)
        if (grant["attempt_id"] != m["attempt_id"] or grant["grant_id"] != attempt["active_grant_id"] or lease["attempt_id"] != m["attempt_id"]
                or grant["manifest_digest"] != digest(m) or grant["control_generation"] != m["generation"]):
            raise D2Error("GRANT_LEASE_PARENT_MISMATCH")
        fixed_manifest = self.get(c, "ExecutionManifestKey", grant["manifest_ref"], ws, scope)
        if fixed_manifest.get("manifest") != m or fixed_manifest.get("manifest_digest") != digest(m):
            raise D2Error("D4_IMMUTABLE_MANIFEST_BINDING_INVALID")
        binding = self.get(c, "RunBindingSetKey", m["binding_set_ref"], ws, scope)
        if (binding.get("target_snapshot_id") != m["target_snapshot_id"] or binding.get("identity_ref") != m["identity_ref"]
                or binding.get("compiled_plan_ref") != m["compiled_plan_ref"] or binding.get("plan_spec_id") != run["plan_spec_id"]):
            raise D2Error("D4_BINDING_SET_PARENT_INVALID")
        if active:
            release = verify_release(Path(self.settings["platform_root"]), Path(self.settings["baseline_path"]))
            if release["baseline_sha256"] != m["execution_baseline_sha256"] or __version__ != m["execution_platform_version"]:
                raise D2Error("D4_EXECUTION_RELEASE_CHANGED")
            current = datetime.now(timezone.utc)
            scope_body = self.get(c, "Scope", scope, ws, scope)
            if scope_body["disabled_at"] is not None:
                raise D2Error("SCOPE_DISABLED")
            if grant["grant_state"] != "active" or not aware(grant["not_before"]) <= current < aware(grant["expires_at"]):
                raise D2Error("GRANT_INACTIVE")
            if lease["state"] != "active" or current >= aware(lease["expires_at"]) or lease["generation"] != m["generation"]:
                raise D2Error("LEASE_INACTIVE")
            holder = self.get(c, "PrincipalRef", grant["holder_ref"], ws, scope)
            if holder.get("fingerprint") != fp or holder.get("role") != "supervisor" or lease.get("holder_ref") != grant["holder_ref"]:
                raise D2Error("GRANT_LEASE_HOLDER_MISMATCH")
            identity = self.get(c, "IdentityBindingKey", m["identity_ref"], ws, scope)
            auth = identity.get("auth_context", {})
            if (identity.get("identity") != "registered_project_identities" or identity.get("target_snapshot_id") != m["target_snapshot_id"]
                    or identity.get("identities") != m["project"]["identities"] or auth.get("state") != "active"
                    or current >= aware(auth.get("expires_at")) or auth.get("environment_digest") != digest(m["environment"])):
                raise D2Error("AUTH_CONTEXT_INACTIVE")
            quota = self.get(c, "QuotaKey", grant["quota_ref"], ws, scope)
            expected_units = {unit: sum(action["unit"] == unit for action in m["actions"]) for unit in ("start_unit", "http_request_unit")}
            if quota.get("attempt_id") != m["attempt_id"] or quota.get("actions_digest") != digest(m["actions"]) or quota.get("units") != expected_units:
                raise D2Error("QUOTA_BINDING_INVALID")
            reservation = self.get(c, "BudgetReservationKey", grant["budget_reservation_ref"], ws, scope)
            if reservation.get("run_id") != m["run_id"] or reservation.get("units") != expected_units:
                raise D2Error("BUDGET_RESERVATION_BINDING_INVALID")
            proxy = self.get(c, "ProxyPolicyBindingKey", grant["proxy_policy_binding_id"], ws, scope)
            if (proxy.get("manifest_ref") != grant["manifest_ref"] or proxy.get("actions_digest") != digest(m["actions"])
                    or proxy.get("host") != "127.0.0.1" or proxy.get("port") != m["environment"]["port"] or proxy.get("redirects") is not False):
                raise D2Error("D4_PROXY_POLICY_BINDING_INVALID")
            target_lock = c.execute("SELECT * FROM d2.target_locks WHERE resource_key=%s", ("d4-instance:" + m["instance_id"],)).fetchone()
            if not target_lock or str(target_lock["run_id"]) != m["run_id"] or target_lock["quarantined"]:
                raise D2Error("D4_TARGET_LOCK_NOT_ACTIVE")
            if self.meta(c, "generation") != m["generation"]:
                raise D2Error("CONTROL_GENERATION_MISMATCH")
            if (c.execute("SELECT 1 FROM d2.receipts WHERE operation_id=%s", (operation_id,)).fetchone()
                    or c.execute("SELECT 1 FROM d2.d4_unknowns WHERE operation_id=%s", (operation_id,)).fetchone()
                    or c.execute("SELECT 1 FROM d2.d3_progress WHERE operation_id=%s AND kind='ended'", (operation_id,)).fetchone()):
                raise D2Error("OPERATION_ALREADY_ENDED")
            if c.execute("SELECT 1 FROM d2.d3_cancellations WHERE operation_id=%s", (operation_id,)).fetchone():
                raise D2Error("CANCELLATION_LATCHED")
            if current >= aware(m["deadline_at"]):
                raise D2Error("RUN_DEADLINE_EXCEEDED")
            if attempt["execution_state"] not in {"preparing", "running"}:
                raise D2Error("ATTEMPT_NOT_EXECUTABLE")
        return row, m, attempt, grant

    # 同operation首次领取才有执行权；已领取只返回原回执或unknown，不续发新业务。
    def register(self, fp, payload):
        fields(payload, {"manifest", "token"})
        with self.connect() as c:
            row, m, attempt, grant = self.authorized_operation(c, fp, payload["token"], payload["manifest"].get("operation_id"), active=False)
            if payload["manifest"] != m:
                raise D2Error("MANIFEST_PAYLOAD_MISMATCH")
            operation = c.execute("SELECT * FROM d2.operations WHERE operation_id=%s FOR UPDATE", (m["operation_id"],)).fetchone()
            if not operation or operation["manifest_digest"] != digest(m):
                raise D2Error("STABLE_OPERATION_REQUIRED")
            if operation["claimed"]:
                receipt = c.execute("SELECT envelope FROM d2.receipts WHERE operation_id=%s", (m["operation_id"],)).fetchone()
                unknown = c.execute("SELECT envelope FROM d2.d4_unknowns WHERE operation_id=%s", (m["operation_id"],)).fetchone()
                return {"operation_id": m["operation_id"], "claim": False,
                        "receipt": (receipt or unknown or {}).get("envelope"), "execution_state": attempt["execution_state"]}
            self.authorized_operation(c, fp, payload["token"], m["operation_id"])
            c.execute("UPDATE d2.operations SET claimed=true WHERE operation_id=%s AND claimed=false", (m["operation_id"],))
            return {"operation_id": m["operation_id"], "claim": True}

    # 冻结依赖满足才扣全部五层预算并追加动作；重放返回execute=false，旧凭据不能授权重复发送。
    def action(self, fp, payload):
        fields(payload, {"operation_id", "token", "kind", "action_key"})
        with self.connect() as c:
            row, m, attempt, grant = self.authorized_operation(c, fp, payload["token"], payload["operation_id"])
            prefix = m["operation_id"] + ":"
            if type(payload["action_key"]) is not str or not payload["action_key"].startswith(prefix):
                raise D2Error("ACTION_NOT_IN_MANIFEST")
            key = payload["action_key"][len(prefix):]
            selected = [item for item in m["actions"] if item["key"] == key and item["kind"] == payload["kind"]]
            if len(selected) != 1:
                raise D2Error("ACTION_NOT_IN_MANIFEST")
            definition = selected[0]
            operation = c.execute("SELECT * FROM d2.operations WHERE operation_id=%s FOR UPDATE", (m["operation_id"],)).fetchone()
            if not operation or not operation["claimed"]:
                raise D2Error("OPERATION_NOT_CLAIMED")
            old = c.execute("SELECT * FROM d2.d4_actions WHERE operation_id=%s AND action_key=%s", (m["operation_id"], key)).fetchone()
            if old:
                return {"allowed": True, "execute": False, "action_id": str(old["action_id"])}
            prior = c.execute("SELECT action_key,unit FROM d2.d4_actions WHERE operation_id=%s", (m["operation_id"],)).fetchall()
            if not set(definition["requires"]) <= {item["action_key"] for item in prior}:
                raise D2Error("ACTION_ORDER_INVALID")
            unit = definition["unit"]
            reservations = c.execute("SELECT * FROM d2.reservations WHERE run_id=%s AND unit=%s ORDER BY level FOR UPDATE", (m["run_id"], unit)).fetchall()
            run = self.get(c, "Run", m["run_id"], m["workspace_id"], m["scope_id"])
            check_reservations(reservations, m, run, unit=unit)
            used = sum(item["unit"] == unit for item in prior)
            if any(item["used"] != used or item["used"] >= item["amount"] for item in reservations):
                raise D2Error("ACTION_BUDGET_UNAVAILABLE")
            for item in reservations:
                c.execute("UPDATE d2.accounts SET reserved=reserved-1,consumed=consumed+1 WHERE workspace_id=%s AND scope_id=%s AND level=%s AND account_id=%s AND unit=%s",
                    (item["workspace_id"], item["scope_id"], item["level"], item["account_id"], unit))
            c.execute("UPDATE d2.reservations SET used=used+1 WHERE run_id=%s AND unit=%s", (m["run_id"], unit))
            action_id = uid()
            c.execute("INSERT INTO d2.d4_actions(operation_id,action_key,kind,unit,action_id) VALUES(%s,%s,%s,%s,%s)", (m["operation_id"], key, definition["kind"], unit, action_id))
            return {"allowed": True, "execute": True, "action_id": action_id}

    def expire_due(self):
        with self.connect() as c:
            rows = c.execute("""SELECT r.run_id FROM d2.runs r JOIN d2.entities e ON e.kind='Run' AND e.id=r.run_id
                WHERE r.manifest->>'profile'=%s AND e.body->>'execution_state' NOT IN ('completed','error','cancelled')
                AND (r.manifest->>'deadline_at')::timestamptz<=clock_timestamp()
                AND NOT EXISTS(SELECT 1 FROM d2.d3_cancellations c WHERE c.operation_id=(r.manifest->>'operation_id')::uuid)
                AND NOT EXISTS(SELECT 1 FROM d2.d3_progress p WHERE p.operation_id=(r.manifest->>'operation_id')::uuid AND p.kind='ended')""", (PROFILE,)).fetchall()
        for item in rows:
            with self.connect() as c:
                row = c.execute("SELECT * FROM d2.runs WHERE run_id=%s FOR UPDATE", (item["run_id"],)).fetchone()
                m = row["manifest"]
                run = self.get(c, "Run", m["run_id"], m["workspace_id"], m["scope_id"])
                if run["execution_state"] in TERMINALS:
                    continue
                if c.execute("SELECT 1 FROM d2.d3_cancellations WHERE operation_id=%s", (m["operation_id"],)).fetchone():
                    continue
                if c.execute("SELECT 1 FROM d2.d3_progress WHERE operation_id=%s AND kind='ended'", (m["operation_id"],)).fetchone():
                    continue
                self.latch(c, m, "control_service_deadline", run["row_version"], "deadline_exceeded")

    def bound_body(self, body, m):
        if any(body.get(key) != m[key] for key in BINDINGS + FROZEN) or body.get("manifest_digest") != digest(m):
            raise D2Error("RECEIPT_PARENT_OR_SOURCE_MISMATCH")

    # running要求动作及真实原容器／进程事实，stop_accepted只推进取消pending，不释放资源。
    def progress(self, fp, envelope):
        body = verify(envelope, self.settings["receipt_public_key"])
        if body.get("kind") not in {"running", "stop_accepted"}:
            raise D2Error("PROGRESS_KIND_DENIED")
        with self.connect() as c:
            ws, scope = self.principal(c, fp, "supervisor")
            row, m = self.locked_run(c, body.get("run_id"), ws, scope)
            self.bound_body(body, m)
            old = c.execute("SELECT * FROM d2.d3_progress WHERE operation_id=%s AND kind=%s", (m["operation_id"], body["kind"])).fetchone()
            if old:
                if old["digest"] != digest(envelope):
                    raise D2Error("PROGRESS_REPLAY_PAYLOAD_MISMATCH")
                return {"accepted": True, "replayed": True, "seq": old["seq"]}
            if (c.execute("SELECT 1 FROM d2.receipts WHERE operation_id=%s", (m["operation_id"],)).fetchone()
                    or c.execute("SELECT 1 FROM d2.d4_unknowns WHERE operation_id=%s", (m["operation_id"],)).fetchone()):
                raise D2Error("OPERATION_ALREADY_ENDED")
            if (body.get("started_at") is None and body["kind"] == "running"
                    or body.get("started_at") is not None and aware(body["started_at"]) > datetime.now(timezone.utc) + timedelta(seconds=2)):
                raise D2Error("D4_TRUSTED_TIME_INVALID")
            if body["kind"] == "running":
                resource = body.get("resource")
                fields(resource, {"action_key", "action_id", "container_id", "created_at", "image_id", "host_pid", "processes"})
                action = c.execute("SELECT * FROM d2.d4_actions WHERE operation_id=%s AND action_key=%s", (m["operation_id"], resource["action_key"])).fetchone()
                if (not action or action["unit"] != "start_unit" or str(action["action_id"]) != resource["action_id"]
                        or type(resource["host_pid"]) is not int or resource["host_pid"] < 1 or not resource["processes"]
                        or aware(body["started_at"]) < action["recorded_at"]):
                    raise D2Error("D4_TRUSTED_START_ACTION_REQUIRED")
                if type(resource["container_id"]) is not str or not _HASH.fullmatch(resource["container_id"]):
                    raise D2Error("D4_CONTAINER_IDENTITY_INVALID")
                if resource["image_id"] != m["environment"]["image_digest"]:
                    raise D2Error("D4_RESOURCE_IMAGE_BINDING_INVALID")
                aware(resource["created_at"])
                for process in resource["processes"]:
                    fields(process, {"pid", "starttime"})
                    if any(type(process[key]) is not int or process[key] < 1 for key in ("pid", "starttime")):
                        raise D2Error("D4_ORIGINAL_PROCESS_FACT_INVALID")
                if resource["host_pid"] not in {item["pid"] for item in resource["processes"]}:
                    raise D2Error("D4_ORIGINAL_PROCESS_FACT_INVALID")
            else:
                cancellation = c.execute("SELECT * FROM d2.d3_cancellations WHERE operation_id=%s", (m["operation_id"],)).fetchone()
                if (not cancellation or str(cancellation["cancel_id"]) != body.get("cancel_id")
                        or cancellation["seq"] != body.get("cancellation_seq") or cancellation["completion_first"]):
                    raise D2Error("STOP_COMMAND_BINDING_INVALID")
            recorded = c.execute("INSERT INTO d2.d3_progress(operation_id,kind,envelope,digest) VALUES(%s,%s,%s,%s) RETURNING *", (m["operation_id"], body["kind"], Jsonb(envelope), digest(envelope))).fetchone()
            fact = {"progress_digest": digest(envelope), "progress_seq": recorded["seq"], "source": "signed_registered_supervisor"}
            run = self.get(c, "Run", m["run_id"], ws, scope)
            if body["kind"] == "running" and run["execution_state"] == "preparing":
                for kind, obj in self.subjects(c, m):
                    if kind == "Run":
                        self.assert_children(c, m, "running")
                    self.update(c, kind, obj, "EXRUN_running" if kind == "Run" else "EXP_running", fact,
                        execution_state="running", **({"started_at": body["started_at"]} if kind == "Attempt" else {}))
                self.mirror(c, m, fact, run_handle=body["resource"]["container_id"], start_acknowledged_at=body["started_at"])
            elif body["kind"] == "stop_accepted" and run["execution_state"] == "cancel_requested":
                self.move(c, m, "EX_cancel_sent", "cancel_pending", {**fact, "cancel_id": body["cancel_id"]})
            return {"accepted": True, "replayed": False, "seq": recorded["seq"]}

    # 签名外再核封闭回执、动作集合、资源终止及证据清单；方法用例结果不决定执行是否停止。
    def validate_final(self, c, body, m):
        self.bound_body(body, m)
        required = set(BINDINGS + FROZEN) | {"schema", "manifest_digest", "status", "started_at", "finished_at", "received_at", "error",
            "actions", "resources", "cleanup", "intake", "cancel_id", "cancellation_seq"}
        fields(body, required)
        if body["schema"] != "d4-supervisor-receipt/v1" or body["status"] not in {"finished", "failed", "unknown"}:
            raise D2Error("D4_RECEIPT_STATUS_INVALID")
        if ((body["status"] == "finished" and body["error"] is not None)
                or body["status"] != "finished" and (type(body["error"]) is not str or not _ERROR.fullmatch(body["error"]))):
            raise D2Error("D4_RECEIPT_ERROR_INVALID")
        finished = aware(body["finished_at"])
        if (finished > datetime.now(timezone.utc) + timedelta(seconds=2) or aware(body["received_at"]) != finished
                or body["started_at"] is not None and aware(body["started_at"]) > finished):
            raise D2Error("D4_TRUSTED_TIME_INVALID")
        recorded = c.execute("SELECT * FROM d2.d4_actions WHERE operation_id=%s", (m["operation_id"],)).fetchall()
        if type(body["actions"]) is not list:
            raise D2Error("D4_RECEIPT_ACTIONS_INVALID")
        for item in body["actions"]:
            fields(item, {"key", "kind", "action_id"})
            if any(type(item[key]) is not str for key in ("key", "kind", "action_id")):
                raise D2Error("D4_RECEIPT_ACTIONS_INVALID")
        expected = {(item["action_key"], item["kind"], str(item["action_id"])) for item in recorded}
        actual = {(item["key"], item["kind"], item["action_id"]) for item in body["actions"]}
        if actual != expected or len(actual) != len(body["actions"]):
            raise D2Error("D4_RECEIPT_ACTIONS_INVALID")
        cancellation = c.execute("SELECT * FROM d2.d3_cancellations WHERE operation_id=%s", (m["operation_id"],)).fetchone()
        validate_cancellation_ack(body, cancellation)
        cleanup = body["cleanup"]
        fields(cleanup, {"attempts", "confirmed"})
        if type(cleanup["confirmed"]) is not bool or type(cleanup["attempts"]) is not list or len(cleanup["attempts"]) > 128:
            raise D2Error("D4_CLEANUP_FACTS_INVALID")
        resolved = body["status"] != "unknown" and cleanup["confirmed"] is True
        resource_keys = validate_resources(body["resources"], body["actions"], m, resolved=resolved)
        if resolved:
            if not cleanup["attempts"] or cleanup["attempts"][-1].get("confirmed") is not True:
                raise D2Error("D4_REAL_STOP_CONFIRMATION_REQUIRED")
            if not resource_keys:
                last = cleanup["attempts"][-1]
                if last.get("source") != "supervisor_journal" or last.get("observation", {}).get("process_created") is not False:
                    raise D2Error("D4_NEVER_STARTED_PROOF_REQUIRED")
            if body["status"] == "finished" and not resource_keys:
                raise D2Error("D4_NORMAL_EXECUTION_FACTS_REQUIRED")
            if resource_keys:
                running = c.execute("SELECT envelope FROM d2.d3_progress WHERE operation_id=%s AND kind='running'", (m["operation_id"],)).fetchone()
                if not running or running["envelope"]["body"].get("started_at") != body["started_at"]:
                    raise D2Error("D4_RUNNING_RECEIPT_BINDING_INVALID")
                initial = running["envelope"]["body"].get("resource", {})
                matches = [item for item in body["resources"] if item["action_key"] == initial.get("action_key")]
                if (len(matches) != 1 or any(matches[0].get(key) != initial.get(key) for key in ("action_id", "container_id", "created_at", "image_id"))
                        or matches[0]["initial"]["host_pid"] != initial.get("host_pid")
                        or not {(item["pid"], item["starttime"]) for item in initial.get("processes", [])}
                            <= {(item["pid"], item["starttime"]) for item in matches[0]["initial"]["processes"]}):
                    raise D2Error("D4_RUNNING_RECEIPT_BINDING_INVALID")
        fields(body["intake"], {"files"})
        _entries(m["entry"], evidence_subject(body), body["intake"]["files"], manifest_size=0)
        return resolved

    # 原unknown和正常回执各自不可变；unknown隔离目标锁，普通入口没有恢复或重写旧unknown能力。
    def receipt(self, fp, envelope):
        body = verify(envelope, self.settings["receipt_public_key"])
        self.expire_due()
        with self.connect() as c:
            ws, scope = self.principal(c, fp, "supervisor")
            row, m = self.locked_run(c, body.get("run_id"), ws, scope)
            for table, resolved in (("receipts", True), ("d4_unknowns", False)):
                old = c.execute("SELECT * FROM d2." + table + " WHERE operation_id=%s", (m["operation_id"],)).fetchone()
                if old:
                    if old["digest"] != digest(envelope):
                        raise D2Error("D4_ORIGINAL_FACT_IMMUTABLE_NO_RECOVERY")
                    return {"accepted": True, "replayed": True, "resolved": resolved, "responsibility_retained": not resolved}
            resolved = self.validate_final(c, body, m)
            fact = {"receipt_digest": digest(envelope), "occurred_at": body["finished_at"],
                    "supervisor_cancel_acknowledged": body["cancel_id"] is not None}
            run = self.get(c, "Run", m["run_id"], ws, scope)
            if not resolved:
                c.execute("INSERT INTO d2.d4_unknowns(operation_id,envelope,digest) VALUES(%s,%s,%s)", (m["operation_id"], Jsonb(envelope), digest(envelope)))
                if run["execution_state"] != "execution_unknown":
                    self.move(c, m, "EX_unknown", "execution_unknown", fact)
                for kind, obj in self.subjects(c, m):
                    if obj["cleanup_state"] == "pending" and not body["cleanup"]["confirmed"]:
                        self.update(c, kind, obj, "CL_fail", fact, cleanup_state="cleanup_failed")
                self.mirror(c, m, fact, provider_state_raw={"status": "unknown", "receipt_digest": digest(envelope)}, last_queried_at=utcnow())
                c.execute("UPDATE d2.target_locks SET quarantined=true WHERE run_id=%s", (m["run_id"],))
                return {"accepted": True, "replayed": False, "resolved": False, "responsibility_retained": True}
            c.execute("INSERT INTO d2.receipts(operation_id,envelope,digest) VALUES(%s,%s,%s)", (m["operation_id"], Jsonb(envelope), digest(envelope)))
            ended = c.execute("INSERT INTO d2.d3_progress(operation_id,kind,envelope,digest) VALUES(%s,'ended',%s,%s) RETURNING *", (m["operation_id"], Jsonb(envelope), digest(envelope))).fetchone()
            fact["ended_seq"] = ended["seq"]
            cancellation = c.execute("SELECT * FROM d2.d3_cancellations WHERE operation_id=%s", (m["operation_id"],)).fetchone()
            if body["status"] == "finished" and not cancellation:
                if run["execution_state"] != "running":
                    raise D2Error("D4_NORMAL_COMPLETION_STATE_INVALID")
                self.move(c, m, "EXR_collect", "collecting", fact)
            self.mirror(c, m, fact, confirmed_ended_at=body["finished_at"], provider_state_raw={"status": body["status"], "error": body["error"],
                "receipt_digest": digest(envelope), "ended_seq": ended["seq"]}, last_queried_at=utcnow())
            return {"accepted": True, "replayed": False, "resolved": True, "ended_seq": ended["seq"]}

    # 先提交outbox投递计数再派发；pending/ACK与最终原回执分开，unknown仍保留责任。
    def deliver(self, fp, run_id):
        with self.connect() as c:
            ws, scope = self.principal(c, fp, "operator")
            row, m = self.locked_run(c, run_id, ws, scope)
            out = c.execute("SELECT * FROM d2.outbox WHERE run_id=%s FOR UPDATE", (run_id,)).fetchone()
            final = c.execute("SELECT 1 FROM d2.receipts WHERE operation_id=%s", (m["operation_id"],)).fetchone()
            unknown = c.execute("SELECT 1 FROM d2.d4_unknowns WHERE operation_id=%s", (m["operation_id"],)).fetchone()
            if final or unknown:
                c.execute("UPDATE d2.outbox SET acknowledged=true WHERE event_id=%s", (out["event_id"],))
                return {"ok": True, "operation_id": m["operation_id"], "acknowledged": True, "pending": False,
                        "replayed": True, "status": "unknown" if unknown else "recorded", "responsibility_retained": bool(unknown)}
            if out["acknowledged"]:
                raise D2Error("D4_OUTBOX_ACK_WITHOUT_FINAL_FACT")
            c.execute("UPDATE d2.outbox SET deliveries=deliveries+1 WHERE event_id=%s", (out["event_id"],))
            payload = out["payload"]
        result = mtls_post(self.settings["supervisor_url"], "/dispatch", payload, self.settings["cert"], self.settings["key"], self.settings["ca"])
        if result.get("operation_id") != m["operation_id"]:
            raise D2Error("D4_DISPATCH_OPERATION_MISMATCH")
        with self.connect() as c:
            self.principal(c, fp, "operator", scope=scope)
            self.locked_run(c, run_id, ws, scope)
            final = c.execute("SELECT 1 FROM d2.receipts WHERE operation_id=%s", (m["operation_id"],)).fetchone()
            unknown = c.execute("SELECT 1 FROM d2.d4_unknowns WHERE operation_id=%s", (m["operation_id"],)).fetchone()
            if not final and not unknown:
                return {"ok": True, "operation_id": m["operation_id"], "status": "accepted", "acknowledged": False, "pending": True}
            c.execute("UPDATE d2.outbox SET acknowledged=true WHERE event_id=%s", (out["event_id"],))
        return {"ok": True, "operation_id": m["operation_id"], "acknowledged": True, "pending": False,
                "status": "unknown" if unknown else "recorded", "responsibility_retained": bool(unknown)}

    # 实际采集目录与签名文件集合、逐字节摘要及观察绑定须闭合，不将松散文件当已提交证据。
    def intake_bytes(self, body, m):
        subject = evidence_subject(body)
        directory = regular_path(self.intake_root / m["scope_id"] / m["run_id"] / m["operation_id"], directory=True)
        wanted = {item["path"] for item in body["intake"]["files"]}
        found = set()
        for path in directory.rglob("*"):
            checked = regular_path(path, directory=path.is_dir())
            if not checked.is_relative_to(directory):
                raise D2Error("D4_INTAKE_OUTSIDE_ROOT")
            if checked.is_file():
                found.add(checked.relative_to(directory).as_posix())
            if len(found) > 127:
                raise D2Error("D4_INTAKE_FILE_LIMIT")
        if found != wanted:
            raise D2Error("D4_INTAKE_FILE_SET_MISMATCH")
        _entries(m["entry"], subject, body["intake"]["files"], manifest_size=0)
        result = {}
        for item in body["intake"]["files"]:
            raw = _read(directory.joinpath(*PurePosixPath(item["path"]).parts),
                        limit=evidence_file_limit(m["entry"], subject, item["path"]))
            if len(raw) != item["size_bytes"] or hashlib.sha256(raw).hexdigest() != item["sha256"]:
                raise D2Error("D4_INTAKE_BYTES_CHANGED")
            result[item["path"]] = raw
        observation = strict_json(result[m["task_id"] + "/observation.json"])
        if observation.get("schema") != "d4-observation/v1" or observation.get("operation_id") != m["operation_id"] or observation.get("entry") != m["entry"]:
            raise D2Error("D4_OBSERVATION_FILE_BINDING_INVALID")
        report_projection(observation)  # Reject an unrenderable projection before immutable commitment.
        return result, observation

    # 会话锁跨文件落位及分开的DB事务，防同Run并发重复staging；最终提交仍归DB owner。
    def commit(self, fp, run_id):
        # A session advisory lock spans the intentionally separate DB intake,
        # file-placement and final-commit transactions. No duplicate stage or
        # intake is created by concurrent commits of this same authorized Run.
        with self.connect() as guard:
            ws, scope = self.principal(guard, fp, "operator")
            self.get(guard, "Run", run_id, ws, scope)
            key = "d4-evidence-commit:" + run_id
            guard.execute("SELECT pg_advisory_lock(hashtextextended(%s,0))", (key,))
            try:
                return self._commit_once(fp, run_id)
            finally:
                guard.execute("SELECT pg_advisory_unlock(hashtextextended(%s,0))", (key,))

    # 先核可信停止和证据，再事务内写Artifact／Observation、按取消序号收尾、结算和解锁。
    def _commit_once(self, fp, run_id):
        with self.connect() as c:
            ws, scope = self.principal(c, fp, "operator")
            row, m = self.locked_run(c, run_id, ws, scope)
            old = c.execute("SELECT * FROM d2.observation_index WHERE run_id=%s", (run_id,)).fetchone()
            if old:
                return {"observation_id": str(old["observation_id"]), "reference": old["reference"], "replayed": True}
            receipt = c.execute("SELECT * FROM d2.receipts WHERE operation_id=%s", (m["operation_id"],)).fetchone()
            if not receipt or receipt["digest"] != digest(receipt["envelope"]):
                raise D2Error("TRUSTED_RESOLVED_RECEIPT_REQUIRED")
            body = verify(receipt["envelope"], self.settings["receipt_public_key"])
            if not self.validate_final(c, body, m):
                raise D2Error("STOP_AND_EXECUTION_RESOLUTION_REQUIRED")
            intake = c.execute("SELECT * FROM d2.intakes WHERE run_id=%s", (run_id,)).fetchone()
        files, observation_data = self.intake_bytes(body, m)
        subject = evidence_subject(body)
        if intake:
            if intake["receipt_digest"] != receipt["digest"]:
                raise D2Error("INTAKE_RECEIPT_MISMATCH")
            staged = intake["reference"]
            reference = {key: staged[key] for key in ("manifest_ref", "manifest_sha256")}
            if not self.store.verify(reference, expected_subject=subject)["available"]:
                reference = self.store.finish(staged)
        else:
            staged = self.store.stage(m["entry"], subject, files)
            with self.connect() as c:
                self.principal(c, fp, "operator", scope=scope)
                c.execute("INSERT INTO d2.intakes VALUES(%s,%s,%s)", (run_id, receipt["digest"], Jsonb(staged)))
            reference = self.store.finish(staged)
        verification = self.store.verify(reference, expected_subject=subject)
        if not verification["available"]:
            raise D2Error("COMMITTED_BYTES_UNAVAILABLE")
        with self.connect() as c:
            self.principal(c, fp, "operator", scope=scope)
            row, m = self.locked_run(c, run_id, ws, scope)
            self.bound_body(body, m)
            if c.execute("SELECT 1 FROM d2.observation_index WHERE run_id=%s", (run_id,)).fetchone():
                raise D2Error("CONCURRENT_COMMIT_ALREADY_RECORDED")
            f = self.registered(c, m["project_ref"], ws, scope)
            self.validate_plans(c, f, {key: m[key] for key in ("execution_baseline_sha256", "execution_platform_version")})
            artifact_ids = []
            for item in verification["files"]:
                version = self.support(c, "ObjectVersionKey", ws, scope, {"relative_path": "evidence/" + run_id + "/" + item["path"],
                    "sha256": item["sha256"], "size_bytes": item["size_bytes"]}, owner="evidence_service")
                upload = self.support(c, "UploadSessionKey", ws, scope, {"run_id": run_id, "receipt_digest": receipt["digest"]}, owner="evidence_service")
                artifact = self.insert(c, "Artifact", "evidence_service", ws, scope, artifact_state="committed", object_version_ref=version,
                    upload_session_ref=upload, sha256=item["sha256"], size_bytes=item["size_bytes"],
                    media_type="application/json" if item["path"].endswith(".json") else "application/xml" if item["path"].endswith(".xml") else "text/plain",
                    provenance_ref=m["provenance_ref"], retention_policy_ref=f["revisions"]["retention"]["id"], committed_at=utcnow())
                artifact_ids.append(artifact["artifact_id"])
            artifact_set = self.support(c, "ArtifactSetKey", ws, scope, {"artifact_ids": artifact_ids, "reference": reference}, owner="evidence_service")
            completion = self.support(c, "CompletionManifestKey", ws, scope, {"attempt_id": m["attempt_id"], "operation_id": m["operation_id"],
                "receipt_digest": receipt["digest"], "required_artifact_ids": artifact_ids, "cleanup": body["cleanup"], "reference": reference}, owner="evidence_service")
            cancellation = c.execute("SELECT * FROM d2.d3_cancellations WHERE operation_id=%s", (m["operation_id"],)).fetchone()
            ended = c.execute("SELECT * FROM d2.d3_progress WHERE operation_id=%s AND kind='ended'", (m["operation_id"],)).fetchone()
            if not ended or ended["digest"] != receipt["digest"]:
                raise D2Error("TRUSTED_END_ORDER_REQUIRED")
            if cancellation:
                if cancellation["completion_first"]:
                    if ended["seq"] >= cancellation["seq"] or body["status"] != "finished":
                        raise D2Error("CANCEL_RACE_ORDER_INVALID")
                    outcome = "completed"
                else:
                    if cancellation["seq"] >= ended["seq"]:
                        raise D2Error("CANCEL_RACE_ORDER_INVALID")
                    outcome = "cancelled"
            else:
                outcome = "completed" if body["status"] == "finished" else "error"
            observation = self.insert(c, "Observation", "evidence_service", ws, scope, origin_kind="platform_execution", attempt_id=m["attempt_id"],
                related_task_id=m["task_id"], target_snapshot_id=m["target_snapshot_id"], observed_by_ref=f["supervisor_id"], occurred_at=body["received_at"],
                committed_at=utcnow(), observation_schema_ref=f["revisions"]["observation_schema"]["id"], payload={"entry": m["entry"], "report": observation_data,
                "cleanup": body["cleanup"], "error": body["error"], "execution_outcome": outcome, "formal_verdict": None}, artifact_set_ref=artifact_set,
                provenance_ref=m["provenance_ref"], source_assurance_ref=m["source_assurance_ref"])
            c.execute("INSERT INTO d2.observation_index(run_id,observation_id,reference) VALUES(%s,%s,%s)", (run_id, observation["observation_id"], Jsonb(reference)))
            fact = {"receipt_digest": receipt["digest"], "committed_observation_id": observation["observation_id"], "completion_manifest_ref": completion,
                    "ended_seq": ended["seq"], "cancel_seq": cancellation["seq"] if cancellation else None, "execution_outcome": outcome,
                    "supervisor_cancel_acknowledged": body["cancel_id"] is not None}
            for kind, obj in self.subjects(c, m):
                if obj["cleanup_state"] != "cleaned":
                    self.update(c, kind, obj, "CL_done", fact, cleanup_state="cleaned")
            state = self.get(c, "Run", run_id, ws, scope)["execution_state"]
            edge = "EXC_complete" if outcome == "completed" else "EX_cancel_stopped" if outcome == "cancelled" else {"preparing": "EXP_error", "running": "EXR_error"}.get(state)
            if edge is None or outcome == "completed" and state != "collecting":
                raise D2Error("D4_CLOSEOUT_STATE_INVALID")
            for kind, obj in self.subjects(c, m):
                if kind == "Run":
                    self.assert_children(c, m, outcome)
                self.update(c, kind, obj, edge, fact, execution_state=outcome, ended_at=body["finished_at"],
                    **({"completion_manifest_ref": completion} if kind == "Attempt" else {}))
            self.mirror(c, m, fact)
            c.execute("INSERT INTO d2.entity_links VALUES(%s,%s,%s,%s,%s,%s,%s)", ("Attempt", m["attempt_id"], "completion_manifest_ref", "CompletionManifestKey", completion, ws, scope))
            reservations = c.execute("SELECT * FROM d2.reservations WHERE run_id=%s ORDER BY level,unit FOR UPDATE", (run_id,)).fetchall()
            check_reservations(reservations, m, self.get(c, "Run", run_id, ws, scope))
            for item in reservations:
                c.execute("UPDATE d2.accounts SET reserved=reserved-%s WHERE workspace_id=%s AND scope_id=%s AND level=%s AND account_id=%s AND unit=%s",
                    (item["amount"] - item["used"], ws, scope, item["level"], item["account_id"], item["unit"]))
            c.execute("UPDATE d2.reservations SET settled=true WHERE run_id=%s", (run_id,))
            c.execute("DELETE FROM d2.target_locks WHERE run_id=%s", (run_id,))
            return {"observation_id": observation["observation_id"], "reference": reference, "replayed": False, "execution_outcome": outcome}

    # 只读历史manifest、回执、Artifact和当前证据；复测只有双方同平台绑定且证据可核才比较。
    def report(self, fp, run_id):
        with self.connect() as c:
            ws, scope = self.principal(c, fp, "operator")
            row, m = self.locked_run(c, run_id, ws, scope)
            run = self.get(c, "Run", run_id, ws, scope)
            index = c.execute("SELECT * FROM d2.observation_index WHERE run_id=%s", (run_id,)).fetchone()
            observation = self.get(c, "Observation", str(index["observation_id"]), ws, scope) if index else None
            receipt = c.execute("SELECT envelope,digest FROM d2.receipts WHERE operation_id=%s", (m["operation_id"],)).fetchone()
            receipt_fact_source = "receipts" if receipt else None
            if not receipt:
                receipt = c.execute("SELECT envelope,digest FROM d2.d4_unknowns WHERE operation_id=%s", (m["operation_id"],)).fetchone()
                if receipt:
                    receipt_fact_source = "d4_unknowns"
            if receipt and receipt["digest"] != digest(receipt["envelope"]):
                raise D2Error("D4_REPORT_RECEIPT_DIGEST_INVALID")
            body = verify(receipt["envelope"], self.settings["receipt_public_key"]) if receipt else None
            if body:
                self.bound_body(body, m)
            if index and (receipt_fact_source != "receipts" or not body or index["reference"].get("manifest_ref") != "evidence/" + run_id + "/manifest.json"):
                raise D2Error("D4_REPORT_COMMITTED_INDEX_BINDING_INVALID")
            verification = self.store.verify(index["reference"], expected_subject=evidence_subject(body)) if index else {"available": False, "reason": "NO_COMMITTED_OBSERVATION"}
            if observation and (observation["attempt_id"] != m["attempt_id"] or observation["related_task_id"] != m["task_id"]
                    or observation["target_snapshot_id"] != m["target_snapshot_id"] or observation["provenance_ref"] != m["provenance_ref"]
                    or observation["source_assurance_ref"] != m["source_assurance_ref"]):
                raise D2Error("REPORT_OBSERVATION_BINDING_MISMATCH")
            f = self.registered(c, m["project_ref"], ws, scope)
            self.validate_plans(c, f, {key: m[key] for key in ("execution_baseline_sha256", "execution_platform_version")})
            snapshot = self.get(c, "TargetSnapshot", m["target_snapshot_id"], ws, scope)
            if (snapshot["snapshot_body"]["project"] != m["project"] or snapshot["snapshot_body"]["source_tree_sha256"] != m["source_tree_sha256"]
                    or m["driver_revision"] != f["revisions"]["driver"]["id"]):
                raise D2Error("D4_REPORT_FROZEN_SOURCE_BINDING_INVALID")
            payload = observation["payload"]["report"] if observation else {}
            projection = report_projection(payload)
            if observation:
                if not self.validate_final(c, body, m):
                    raise D2Error("D4_REPORT_RESOLVED_RECEIPT_REQUIRED")
                artifact_set = self.get(c, "ArtifactSetKey", observation["artifact_set_ref"], ws, scope)
                if (artifact_set.get("reference") != index["reference"]
                        or observation["observation_schema_ref"] != f["revisions"]["observation_schema"]["id"]):
                    raise D2Error("D4_REPORT_ARTIFACT_BINDING_INVALID")
                if verification["available"]:
                    committed_files = {}
                    for artifact_id in artifact_set.get("artifact_ids", []):
                        artifact = self.get(c, "Artifact", artifact_id, ws, scope)
                        version = self.get(c, "ObjectVersionKey", artifact["object_version_ref"], ws, scope)
                        path = version.get("relative_path")
                        if (path in committed_files or artifact["artifact_state"] != "committed"
                                or artifact["sha256"] != version.get("sha256") or artifact["size_bytes"] != version.get("size_bytes")
                                or artifact["provenance_ref"] != m["provenance_ref"]):
                            raise D2Error("D4_REPORT_ARTIFACT_BINDING_INVALID")
                        committed_files[path] = (artifact["sha256"], artifact["size_bytes"])
                    if committed_files != {"evidence/" + run_id + "/" + item["path"]: (item["sha256"], item["size_bytes"]) for item in verification["files"]}:
                        raise D2Error("D4_REPORT_ARTIFACT_BINDING_INVALID")
            retest = {"baseline_run_id": m["baseline_run_id"], "source_ref": "registered Run manifest", "comparison": None}
            # A registered baseline does not create this Run's Observation.
            # Pending reports remain readable without comparing absent facts.
            if m["baseline_run_id"] and observation is not None:
                _, baseline_manifest = self.locked_run(c, m["baseline_run_id"], ws, scope)
                baseline_index = c.execute("SELECT * FROM d2.observation_index WHERE run_id=%s", (m["baseline_run_id"],)).fetchone()
                baseline_receipt = c.execute("SELECT envelope,digest FROM d2.receipts WHERE operation_id=%s", (baseline_manifest["operation_id"],)).fetchone()
                if (not baseline_index or not baseline_receipt or baseline_receipt["digest"] != digest(baseline_receipt["envelope"])
                        or baseline_manifest["project_ref"] != m["project_ref"] or baseline_manifest["entry"] != m["entry"]
                        or baseline_manifest["execution_baseline_sha256"] != m["execution_baseline_sha256"]):
                    raise D2Error("D4_REPORT_RETEST_BASELINE_INVALID")
                baseline_body = verify(baseline_receipt["envelope"], self.settings["receipt_public_key"])
                self.bound_body(baseline_body, baseline_manifest)
                if not self.store.verify(baseline_index["reference"], expected_subject=evidence_subject(baseline_body))["available"]:
                    raise D2Error("D4_REPORT_RETEST_BASELINE_BYTES_UNAVAILABLE")
                baseline_observation = self.get(c, "Observation", str(baseline_index["observation_id"]), ws, scope)
                retest["comparison"] = json.dumps(compare_observations(baseline_observation["payload"]["report"], payload), ensure_ascii=False, sort_keys=True)
            context = {"run": {**run, "task_id": m["task_id"], "attempt_id": m["attempt_id"], "operation_id": m["operation_id"],
                **report_runtime_facts(body, receipt_fact_source=receipt_fact_source), "execution_platform_version": m["execution_platform_version"],
                "execution_version_source": "frozen manifest / baseline " + m["execution_baseline_sha256"]},
                "target": {"name": m["target_ref"], "target_ref": m["target_ref"], "snapshot_at": f["snapshot_at"],
                "snapshot_id": m["target_snapshot_id"], "revision_digest": m["source_tree_sha256"], "profile": PROFILE, "identity_ref": m["identity_ref"]},
                "observation": {**(observation or {}), "verified": bool(observation and verification["available"]),
                    "verification_ref": receipt["digest"] if receipt else None},
                "coverage": payload.get("coverage", {}), "checks": payload.get("checks", []), "gaps": projection["gaps"],
                "retest": retest, "evidence": {}, "environment_sources": m["environment"].get("locally_built", [])}
            if observation and verification["available"]:
                reference = index["reference"]
                prefix = "evidence/" + run_id + "/"
                manifest_raw = _read(self.store.final / run_id / "manifest.json")
                context["evidence"] = {"manifest": {"path": reference["manifest_ref"], "sha256": reference["manifest_sha256"], "size_bytes": len(manifest_raw)},
                    "files": [{**item, "path": prefix + item["path"]} for item in verification["files"]],
                    "response_bodies": projection["response_bodies"]}
            return {"run": context["run"], "observation": observation, "verification": verification, "context": context, "markdown": render_report(context)}


def create_app(settings):
    repo = D4Repository(settings)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    stop = threading.Event()
    app.state.deadline_stop = stop
    app.state.deadline_last_error = None
    def deadlines():
        while not stop.wait(.2):
            try:
                repo.expire_due()
                app.state.deadline_last_error = None
            except Exception as exc:
                app.state.deadline_last_error = getattr(exc, "code", type(exc).__name__)
    thread = threading.Thread(target=deadlines, daemon=True)
    thread.start()
    @app.exception_handler(D2Error)
    async def failure(request, exc):
        return JSONResponse({"ok": False, "error": exc.code}, status_code=403)
    @app.exception_handler(EvidenceError)
    async def evidence_failure(request, exc):
        return JSONResponse({"ok": False, "error": exc.code}, status_code=403)
    def fp(request):
        value = request.scope.get("tls_fingerprint")
        if type(value) is not str:
            raise D2Error("MTLS_IDENTITY_REQUIRED")
        return value
    @app.post("/project/register")
    async def project(request: Request):
        return repo.register_project(fp(request), await request.json())
    @app.post("/run")
    async def run(request: Request):
        return repo.admit(fp(request), await request.json())
    @app.post("/cancel")
    async def cancel(request: Request):
        return repo.cancel(fp(request), await request.json())
    @app.post("/supervisor/register")
    async def register(request: Request):
        return repo.register(fp(request), await request.json())
    @app.post("/supervisor/action")
    async def action(request: Request):
        return repo.action(fp(request), await request.json())
    @app.post("/supervisor/poll")
    async def poll(request: Request):
        return repo.poll(fp(request), await request.json())
    @app.post("/supervisor/progress")
    async def progress(request: Request):
        payload = await request.json(); fields(payload, {"envelope"})
        return repo.progress(fp(request), payload["envelope"])
    @app.post("/supervisor/receipt")
    async def receipt(request: Request):
        payload = await request.json(); fields(payload, {"envelope"})
        return repo.receipt(fp(request), payload["envelope"])
    @app.post("/dispatch")
    async def dispatch(request: Request):
        import asyncio
        payload = await request.json(); fields(payload, {"run_id"})
        return await asyncio.to_thread(repo.deliver, fp(request), payload["run_id"])
    @app.post("/commit")
    async def commit(request: Request):
        payload = await request.json(); fields(payload, {"run_id"})
        return repo.commit(fp(request), payload["run_id"])
    @app.post("/report")
    async def report(request: Request):
        payload = await request.json(); fields(payload, {"run_id"})
        return repo.report(fp(request), payload["run_id"])
    @app.post("/shutdown")
    async def shutdown(request: Request):
        fields(await request.json(), set())
        with repo.connect() as c:
            repo.principal(c, fp(request), "operator")
            active = c.execute("SELECT 1 FROM d2.runs r JOIN d2.entities e ON e.kind='Run' AND e.id=r.run_id WHERE r.manifest->>'profile'=%s AND e.body->>'execution_state' NOT IN ('completed','error','cancelled')", (PROFILE,)).fetchone()
            if active:
                raise D2Error("D4_UNRESOLVED_RUNS")
        stop.set(); thread.join(timeout=2); app.state.shutdown_callback()
        return {"ok": True}
    return app


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--settings", type=Path, required=True)
    parser.add_argument("--bootstrap", action="store_true", help="register only service-owned Scope foundations; no project execution")
    args = parser.parse_args()
    settings = strict_json(args.settings.read_bytes(), maximum=256 * 1024)
    verify_release(Path(settings["platform_root"]), Path(settings["baseline_path"]))
    if args.bootstrap:
        print(json.dumps(D4Repository(settings).bootstrap(), ensure_ascii=False, indent=2))
        return
    serve_mtls(create_app(settings), settings["host"], settings["port"], settings["cert"], settings["key"], settings["ca"], settings["allowed_fingerprints"])


if __name__ == "__main__":
    main()
