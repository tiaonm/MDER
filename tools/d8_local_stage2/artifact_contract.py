"""Closed, versioned offline artifact contracts; no target access."""
from __future__ import annotations

import json
import math
from pathlib import Path
import re

VERSION = "0.2.0rc2"
METHOD = "d8-server-session-logout-v1"
LABELS = {"finding": "发现", "no_finding": "本方法未发现", "inconclusive": "无法判定", "not_run": "未执行"}


def obj(fields):
    return {"type": "object", "properties": fields, "required": list(fields), "additionalProperties": False}


def arr(item, maximum=4096):
    return {"type": "array", "items": item, "maxItems": maximum}


def string(maximum=512, pattern=None, enum=None):
    value = {"type": "string", "maxLength": maximum}
    if pattern is not None:
        value["pattern"] = pattern
    if enum is not None:
        value["enum"] = enum
    return value


def integer(minimum=0, maximum=2**63-1):
    return {"type": "integer", "minimum": minimum, "maximum": maximum}


def nullable(value):
    return {"anyOf": [value, {"type": "null"}]}


HASH = string(64, r"[0-9a-f]{64}")
NONCE = string(64, r"[0-9a-f]{32}(?:[0-9a-f]{32})?")
BOOL = {"type": "boolean"}
NUM = {"type": "number", "minimum": 0}
ID = string(160, r"[A-Za-z0-9_.:-]{1,160}")
UTC = string(64)
DESC = obj({"path": string(), "sha256": HASH, "size_bytes": integer(0, 8*1024*1024)})
PROC = obj({"role": string(enum=["target", "collector"]), "resource_ref": string(160),
            "pid": integer(1), "start_token": string(128), "executable_sha256": HASH,
            "executable_path":string(512), "command_line":arr(string(512),16),"job_ref":string(160)})
STOP = obj({"role": string(enum=["target", "collector"]), "resource_ref": string(160),
            "pid": integer(1), "start_token": string(128), "exited": BOOL,
            "exit_code": integer(0, 255), "original_process_gone": BOOL,
            "endpoint_absent": BOOL, "descendants_absent":BOOL, "control_stop_recorded":BOOL,
            "exit_intent_recorded":BOOL, "streams_closed":BOOL,"job_ref":string(160),"job_empty":BOOL})
ATTEMPT = obj({"role": string(enum=["target", "collector", "network"]),
               "action": string(enum=["stdin_stop", "stdin_finish", "observe", "remove_private"]),
               "resource_ref": string(160), "at": UTC,
               "outcome": string(enum=["confirmed", "failed", "unknown"])})
REPLAY = obj({"round": integer(1, 3), "session_fp": HASH, "login_request_id": ID,
              "logout_request_id": ID, "replay_request_id": ID, "replay_status": integer(100, 599),
              "replay_age_seconds_from_login": NUM, "ttl_seconds": integer(1800, 1800),
              "server_replay_age_seconds": nullable(NUM), "server_state_after_logout": nullable(string(enum=["active", "revoked"]))})


def schemas():
    return {
        "index": obj({"schema": string(enum=["d8-sealed-index/v1"]), "analysis_id": ID,
                      "instance_nonce": NONCE, "files": arr(DESC, 128)}),
        "identity": obj({"schema": string(enum=["d8-runtime-identities/v1"]), "analysis_id": ID,
                         "instance_nonce": NONCE, "evidence_origin": string(enum=["controlled_run", "offline_fixture"]),
                         "profile_id": string(), "execution_domain": string(enum=["docker", "windows_process", "offline_fixture"]),
                         "processes": arr(PROC, 2)}),
        "profile": obj({"schema": string(enum=["d8-delivery-profile/v1"]), "profile_id": string(),
                        "evidence_origin": string(enum=["controlled_run", "offline_fixture"]),
                        "execution_domain": string(enum=["docker", "windows_process", "offline_fixture"]),
                        "method_id": string(enum=[METHOD]), "stage": string(enum=["v-only", "four-case"]),
                        "ttl_seconds": integer(1800, 1800),
                        "formal_requests_planned": integer(20, 20)}),
        "literal": obj({"schema": string(enum=["d8-secret-scan/v1"]),
                        "scan_profile": string(enum=["runtime-literal-json-url-base64-and-session-bytes-v1"]),
                        "passed": BOOL, "files_scanned": integer(1, 128), "bytes_scanned": integer(1, 8*1024*1024),
                        "content_set_sha256": HASH, "finding_indexes": arr(integer(0, 127), 128),
                        "secret_slots_checked": integer(2, 32), "finished_at": UTC}),
        "closure": obj({"schema": string(enum=["d8-local-final-closure/v1"]), "analysis_id": ID,
                        "instance_nonce": NONCE, "evidence_origin": string(enum=["controlled_run", "offline_fixture"]),
                        "profile_id": string(), "processes": arr(STOP, 2),
                        "target_database_closed": BOOL, "pending_transaction": BOOL,
                        "temporary_files_absent": BOOL, "private_materials_removed": BOOL,
                        "account_seed_unchanged":BOOL, "collector_public_scan_passed":BOOL,
                        "collector_secret_slots_released":BOOL,
                        "container_domain":string(enum=['not_applicable']),
                        "container_network":string(enum=['not_applicable']),
                        "container_resource_removal":string(enum=['not_applicable']),
                        "attempts": arr(ATTEMPT, 32), "confirmed": BOOL,
                        "finished_at": UTC}),
        "channel":obj({"schema":string(enum=['d8-local-channel-proof/v1']),"profile_id":string(),
                       "source_baseline_sha256":HASH,"pid":integer(1),"start_token":string(128),"executable_sha256":HASH,
                       "passed":BOOL,"files_scanned":integer(1),"original_process_gone":BOOL,"exit_code":integer(0,255),
                       "endpoint_absent":BOOL,"job_ref":string(160),"job_empty":BOOL,"observed_at":UTC}),
        "target_closed":obj({"schema":string(enum=['d8-local-target-closed/v1']),"analysis_id":ID,"instance_nonce":NONCE,
                             "stop":STOP,"database_closed":BOOL,"pending_transaction":BOOL,"account_seed_unchanged":BOOL,
                             "private_value_scan_passed":BOOL,"temporary_files_absent":BOOL,"observed_at":UTC}),
        "coverage": obj({"sealed_literal_scanned": integer(1,128), "derived_closed_and_bound": integer(1,128),
                         "package_members_shape_scanned": integer(1,128), "whole_package_literal_scanned": BOOL}),
        "result": obj({"schema": string(enum=["d8-delivery-result/v1"]), "tool_version": string(enum=[VERSION]),
                       "method_id": string(enum=[METHOD]), "target_ref": string(enum=["d8_session_lab"]),
                       "analysis_id": ID, "instance_nonce": NONCE, "profile_id": string(),
                       "execution_domain": string(enum=["docker", "windows_process", "offline_fixture"]),
                       "evidence_origin": string(enum=["controlled_run", "offline_fixture"]),
                       "real_sample_executions": integer(0,1), "sample_id": string(enum=["V", "N", "F", "I"]),
                       "generated_at": UTC, "normalized_code": string(enum=list(LABELS)),
                       "verdict": string(enum=list(LABELS.values())), "raw_code": string(64), "raw_verdict": string(64),
                       "candidate": BOOL, "formal_requests_executed": nullable(integer(0,20)),
                       "formal_requests_planned": integer(20,20), "readiness_requests": nullable(integer(0,3)),
                       "reasons": arr(string(512),32), "replay_observations": arr(REPLAY,3),
                       "evidence": arr(DESC,128), "secret_verification": None,
                       "cleanup_confirmed": BOOL, "retest": obj({"status":string(enum=["not_bound","bound"]),
                           "baseline_analysis_id":nullable(ID),"baseline_scope_sha256":nullable(HASH),
                           "baseline_collection_sha256":nullable(HASH),"baseline_audit_sha256":nullable(HASH)}),
                       "review": string(256), "not_covered": arr(string(512),32)}),
        "manifest": obj({"schema": string(enum=["d8-delivery-manifest/v1"]), "analysis_id": ID,
                         "evidence_origin": string(enum=["controlled_run", "offline_fixture"]),
                         "files": arr(DESC,128)}),
    }


def schema_contract():
    value = schemas()
    import stage2_contract as extra
    value["delivery_control"]=extra.schema()
    value["result"]["properties"]["secret_verification"] = value["coverage"]
    report_keys=("analysis_id","profile_id","sample_id","evidence_origin","real_sample_executions","verdict","raw_verdict","normalized_code","reasons",
                 "formal_requests_executed","replay_observations","secret_verification","evidence","not_covered","generated_at","retest")
    value["report"]=obj({k:value["result"]["properties"][k] for k in report_keys})
    return {"schema": "d8-local-derived-contract/v1", "version": "v1", "definitions": value}


def provenance_contract():
    direct = {"analysis_id": "scope:/analysis_id", "instance_nonce": "scope:/instance_nonce",
              "profile_id": "profile:/profile_id", "execution_domain": "profile:/execution_domain",
              "evidence_origin": "profile:/evidence_origin", "sample_id": "scope:/sample_id"}
    evaluation = ["normalized_code", "verdict", "raw_code", "raw_verdict", "candidate",
                  "formal_requests_executed", "formal_requests_planned", "readiness_requests", "reasons", "replay_observations"]
    sources = {"/"+k: v for k,v in direct.items()}
    sources.update({"/"+k: "recompute:evaluate_case:/"+k for k in evaluation})
    sources.update({"/schema": "constant:d8-delivery-result/v1", "/tool_version": "frozen:offline-tool-version",
                    "/method_id": "constant:method", "/target_ref": "constant:d8_session_lab",
                    "/real_sample_executions": "derive:validated-origin", "/generated_at": "clock:UTC",
                    "/evidence": "recompute:sealed-file-path-size-sha256",
                    "/secret_verification": "recompute:scan-index-and-final-member-set",
                    "/cleanup_confirmed": "verify:bound-closure-not-caller-flag",
                    "/retest":"recompute:embedded-baseline-case-and-original-evidence-hashes",
                    "/review": "constant:origin-specific-warning", "/not_covered": "frozen:method-limits"})
    leaves={"/replay_observations/*/"+key:"recompute:evaluate_case:/replay_observations/*/"+key for key in REPLAY["required"]}
    leaves.update({"/evidence/*/path":"enumerate:sealed-index", "/evidence/*/sha256":"sha256:actual-sealed-bytes",
                   "/evidence/*/size_bytes":"len:actual-sealed-bytes"})
    leaves.update({"/secret_verification/"+key:"recompute:actual-input-and-final-member-counts" for key in schemas()["coverage"]["required"]})
    leaves.update({"/retest/"+key:"verify:embedded-baseline-case:/"+key for key in schemas()["result"]["properties"]["retest"]["required"]})
    return {"schema": "d8-field-provenance/v1", "version": "v1", "result": sources,"result_nested_leaves":leaves,
            "manifest": {"/schema":"constant:d8-delivery-manifest/v1", "/analysis_id":"scope:/analysis_id",
                         "/evidence_origin":"profile:/evidence_origin", "/files":"recompute:all-package-members-except-manifest",
                         "/files/*/path":"enumerate:final-public-members", "/files/*/sha256":"sha256:actual-final-member-bytes", "/files/*/size_bytes":"len:actual-final-member-bytes"},
            "report": {"format":"deterministic-markdown-v1", "fields":{k:"result:/"+k for k in schema_contract()["definitions"]["report"]["required"]},
                       "inputs":["validated-result", "frozen-report-text"],
                       "caller_report_override":"forbidden"},
            "external_delivery_control":{"schema":"definitions:delivery_control","unknown_fields":"reject-recursively","scope_sha256":"sha256:original/scope.json-before-bootstrap","source_snapshot":"bind:sample-source-and-frozen-target-bytes","target_source_sha256":"observe:trusted-worker-loaded-source","private_audit_present":"observe:owned-private-file-after-target-exit","public_session_members":"enumerate:actual-public-session-bytes","audit_delivery":"bind:pre-start-scope-and-actual-member-set","at":"clock:UTC","analysis_id":"scope:/analysis_id","instance_nonce":"scope:/instance_nonce","profile_id":"scope:/profile_id","operator":"constant:trusted-external-controller"},
            "source_lineage":"exact:frozen-target-source-hashes-and-repair-diff; F includes before/after/diff exact bytes",
            "closure":"local Windows PID/creation/executable/command and stopped facts; target closure equals sealed target_closed; collector closure follows literal scan; container domains/network/removal are not_applicable, never true",
            "shape":"each hit maps to sealed bytes, exact generated bytes or an archive filename; no caller exemptions",
            "trust_limit":"self-test producer facts, not independent proof of an OS event; fixture origin is never a real run"}


def oracle_contract():
    return {"schema":"d8-case-oracles/v1", "version":"v1", "method_id":METHOD,
            "formal_requests":20, "rounds":3, "ttl_seconds":1800,
            "detector_uses_sample_label":False, "artifact_kind":"declarative_oracle_not_execution_record",
            "cases":{
                "V":{"expected":"finding","replay_statuses":[200,200,200],"server_after_logout":"active","server_evidence":"required"},
                "N":{"expected":"no_finding","replay_statuses":[401,401,401],"server_after_logout":"revoked","server_evidence":"required"},
                "F":{"expected":"no_finding","replay_statuses":[401,401,401],"server_after_logout":"revoked","server_evidence":"required","bound_retest":"required-before-acceptance"},
                "I":{"expected":"inconclusive","replay_statuses":[200,200,200],"server_after_logout":"not_delivered","server_evidence":"externally-withheld","candidate":True}},
            "normal_controls":["anonymous-denied","one-fixed-bad-password-denied","normal-login-and-protected-read","fresh-login-after-test"],
            "not_covered":["其他认证或会话方法、真实客户目标", "独立复核、原生安全Run及正式准入",
                           "非容器隔离；未验证只读容器根、独立PID/网络域、cap-drop、cgroup或容器CPU/内存/PID限额",
                           "Windows系统分页、崩溃转储或整机取证意义上的秘密不落盘；未改系统设置",
                           "本地Windows方法实验不计原Kali profile隔离验收"]}


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)+"\n").encode("utf-8")


def validate(value, spec):
    if "anyOf" in spec:
        for option in spec["anyOf"]:
            try:
                validate(value,option);return
            except ValueError:
                pass
        raise ValueError("contract_nullable_type")
    kind=spec["type"]
    if kind=="object":
        if type(value) is not dict or set(value)!=set(spec["required"]): raise ValueError("unknown_or_missing_field")
        for key,item in value.items(): validate(item,spec["properties"][key])
    elif kind=="array":
        if type(value) is not list or len(value)>spec["maxItems"]: raise ValueError("contract_array")
        for item in value: validate(item,spec["items"])
    elif kind=="string":
        if type(value) is not str or len(value)>spec["maxLength"] or any(ord(c)<32 for c in value): raise ValueError("contract_string")
        if "pattern" in spec and re.fullmatch(spec["pattern"],value) is None: raise ValueError("contract_pattern")
    elif kind=="boolean":
        if type(value) is not bool: raise ValueError("contract_boolean")
    elif kind in {"integer","number"}:
        if type(value) not in ((int,) if kind=="integer" else (int,float)) or not math.isfinite(value): raise ValueError("contract_number")
        if value<spec.get("minimum",0) or value>spec.get("maximum",2**63-1): raise ValueError("contract_number_bound")
    elif kind=="null":
        if value is not None: raise ValueError("contract_null")
    else:
        raise ValueError("unsupported_contract_type")
    if "enum" in spec and value not in spec["enum"]: raise ValueError("contract_enum")


def validate_named(value, name):
    validate(value,schema_contract()["definitions"][name])


def verify_frozen_contract_files(directory):
    directory=Path(directory)
    for name,value in (("schemas.v1.json",schema_contract()),("provenance.v1.json",provenance_contract()),("oracle.v1.json",oracle_contract())):
        if (directory/name).read_bytes()!=encoded(value): raise ValueError("frozen_contract_file_changed")
