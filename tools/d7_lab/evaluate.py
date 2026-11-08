"""Finite D7 evidence evaluator. No network, SQL execution or fixture-role input.

The evidence producer is a frozen, trusted teaching fixture. SQL trace remains
target-side instrumentation; this module does not turn it into independent audit.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import ipaddress
import json
import math
from pathlib import Path, PurePosixPath
import re
import stat
from urllib.parse import parse_qs, urlsplit

METHOD_ID = "d7-sqli-boolean-sqlite-v1"
SEQUENCE = ("M", "B", "T", "Fp", "B", "Fp", "T", "B", "T", "Fp", "B", "M")
VALUES = {"M": "9", "B": "7", "T": "7 AND (1=1)", "Fp": "7 AND (1=2)"}
LABELS = {"confirmed_in_lab": "实验确认", "not_detected": "本方法未检出",
          "inconclusive": "证据不足", "not_run": "未执行"}
SAFE_SQL = "SELECT id, marker FROM items WHERE id = ? ORDER BY id"
SQL_PREFIX = "SELECT id, marker FROM items WHERE id = "
SQL_SUFFIX = " ORDER BY id"


class EvidenceError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise EvidenceError(reason)


def relative(value):
    require(type(value) is str and value and not any(c in value for c in "\\:%")
            and not value.startswith("/") and all(ord(c) >= 32 for c in value), "unsafe_relative_reference")
    parts = value.split("/")
    require(all(p not in {"", ".", ".."} and not p.endswith((".", " "))
                and not any(c in p for c in '<>"|?*') for p in parts)
            and str(PurePosixPath(value)) == value, "unsafe_relative_reference")
    return value


def ordinary(path, *, directory=False):
    path = Path(path).absolute()
    for part in (path, *path.parents):
        info = part.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 1024,
                "link_or_reparse_evidence")
    info = path.stat()
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            "ordinary_evidence_required")
    if not directory:
        require(info.st_size <= 8 * 1024 * 1024, "evidence_file_limit")
    return path


def pairs(values):
    result = {}
    for k, v in values:
        require(k not in result, "duplicate_json_key")
        result[k] = v
    return result


def strict_json(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(EvidenceError("nonfinite_json")))


def read_bytes(root, name):
    path = ordinary(root / relative(name))
    require(path.resolve().is_relative_to(root.resolve()), "evidence_escape")
    return path.read_bytes()


def read_json(root, name):
    return strict_json(read_bytes(root, name))


def timestamp(value):
    require(type(value) is str, "missing_timestamp")
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(dt.utcoffset() is not None and dt.utcoffset().total_seconds() == 0, "utc_timestamp_required")
    return dt


def duration(record, *, limit=None):
    start, finish = timestamp(record.get("started_at")), timestamp(record.get("finished_at"))
    elapsed = record.get("elapsed_seconds")
    require(finish >= start and type(elapsed) in (int, float) and math.isfinite(elapsed) and elapsed >= 0,
            "invalid_elapsed_time")
    if limit is not None:
        require(elapsed <= limit, "request_time_budget_exceeded")


def rows(value):
    require(type(value) is list, "invalid_items_shape")
    found = set()
    for item in value:
        require(type(item) is dict and set(item) == {"id", "marker"}
                and type(item["id"]) is int and type(item["marker"]) is str
                and bool(item["marker"]) and item["id"] not in found, "invalid_items_shape")
        found.add(item["id"])
    return sorted(value, key=lambda item: item["id"])


def sql_normal(value):
    require(type(value) is str and value, "invalid_sql_text")
    return re.sub(r"\s+", " ", value.strip().removesuffix(";")).strip()


def expected_trace(template, parameters):
    if parameters:
        return sql_normal(template.replace("?", "'" + parameters[0].replace("'", "''") + "'"))
    return sql_normal(template)


def evaluate_case(case_root: Path) -> dict:
    """Read raw facts and return a result; never use oracle/sample label as truth.

    Missing/malformed facts yield inconclusive rather than an invented zero.
    A real collector record with no formal requests is the only not_run case.
    """
    result = {"schema": "d7-sqli-result/v1", "method_id": METHOD_ID,
              "analysis_id": None, "instance_nonce": None, "code": "inconclusive",
              "verdict": LABELS["inconclusive"], "candidate": False,
              "request_count": None, "formal_request_limit": 12,
              "reasons": [], "evidence": [], "checks": [],
              "review": "受控靶场自测，未经独立复核",
              "sql_evidence_origin": "target_process_instrumentation",
              "not_covered": ["其他SQL方言、输入点和注入方法", "真实第三方项目迁移", "原生安全Run及正式Evaluation", "独立复核与生产安全保证"]}
    root = Path(case_root).absolute()

    def check(name, condition, reason):
        result["checks"].append({"name": name, "passed": bool(condition)})
        require(condition, reason)

    def ref(name):
        raw = read_bytes(root, name)
        result["evidence"].append({"path": name, "sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw)})
        return raw

    try:
        ordinary(root, directory=True)
        scope = strict_json(ref("original/scope.json"))
        require(type(scope) is dict, "invalid_scope")
        analysis_id, nonce = scope.get("analysis_id"), scope.get("instance_nonce")
        check("method_and_instance_binding", scope.get("method_id") == METHOD_ID
              and type(analysis_id) is str and bool(analysis_id) and type(nonce) is str and bool(nonce), "invalid_scope_binding")
        result.update(analysis_id=analysis_id, instance_nonce=nonce)
        binding = strict_json(ref("original/inputs/binding.json"))
        check("input_binding_matches_scope", binding.get("analysis_id") == analysis_id
              and binding.get("instance_nonce") == nonce and binding.get("port") == 8080, "input_binding_mismatch")
        host = ipaddress.ip_address(binding.get("host"))
        require(host.version == 4 and host.is_private and not host.is_loopback
                and not host.is_unspecified and not host.is_multicast, "invalid_bound_container_address")
        seeds = strict_json(ref("original/inputs/seed_inventory.json"))
        seed_rows = rows(seeds.get("items"))
        check("frozen_seed_data", {row["id"] for row in seed_rows} == {7, 8}, "seed_inventory_invalid")
        expected = [next(row for row in seed_rows if row["id"] == 7)]
        collection = strict_json(ref("original/http/collection.json"))
        check("collector_instance_binding", collection.get("analysis_id") == analysis_id
              and collection.get("instance_nonce") == nonce, "collector_binding_mismatch")
        all_requests = collection.get("requests")
        require(type(all_requests) is list and all(type(r) is dict for r in all_requests), "invalid_request_collection")
        require(all(r.get("phase") in {"readiness", "formal"} for r in all_requests), "invalid_request_phase")
        formal = [r for r in all_requests if r["phase"] == "formal"]
        readiness = [r for r in all_requests if r["phase"] == "readiness"]
        result["request_count"] = len(formal)
        check("readiness_budget", len(readiness) <= 3, "readiness_request_budget_exceeded")
        if not formal:
            result.update(code="not_run", verdict=LABELS["not_run"], reasons=["collector_recorded_no_formal_requests"])
            return result
        check("readiness_was_recorded", bool(readiness), "missing_readiness_request")
        require(collection.get("formal_requests_started") == len(formal), "formal_count_mismatch")
        check("frozen_formal_sequence", len(formal) == 12 and tuple(r.get("symbol") for r in formal) == SEQUENCE,
              "formal_sequence_incomplete_or_changed")
        check("collector_completed", collection.get("completed") is True and collection.get("readiness_confirmed") is True,
              "collector_not_completed")
        ids = [r.get("request_id") for r in all_requests]
        check("unique_request_ids", all(type(rid) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,100}", rid) for rid in ids)
              and len(set(ids)) == len(ids), "request_identity_invalid")
        require(all_requests == readiness + formal, "readiness_must_precede_formal_requests")
        readiness_success = False
        for entry in readiness:
            rid = entry["request_id"]
            require(entry.get("relative_dir") == rid, "request_directory_mismatch")
            base = "original/http/" + relative(rid) + "/"
            request = strict_json(ref(base + "request.json"))
            response = strict_json(ref(base + "response.json"))
            body = ref(base + "body.bin")
            require(request.get("analysis_id") == analysis_id and request.get("instance_nonce") == nonce
                    and request.get("request_id") == rid and request.get("method") == "GET"
                    and request.get("host") == binding["host"] and request.get("port") == 8080
                    and request.get("phase") == "readiness" and request.get("symbol") == "health"
                    and request.get("path") == "/health"
                    and request.get("headers", {}).get("X-D7-Request-ID") == rid, "readiness_request_binding_mismatch")
            require(len(body) <= 64 * 1024 and response.get("body_sha256") == hashlib.sha256(body).hexdigest()
                    and response.get("body_bytes") == len(body), "readiness_body_digest_mismatch")
            if entry.get("error") is None:
                data = strict_json(body)
                require(type(response.get("status")) is int and response["status"] == 200
                        and entry.get("status") == 200 and response.get("error") is None
                        and type(data) is dict and set(data) == {"instance_nonce", "request_id", "items", "initialized"}
                        and data.get("initialized") is True and data.get("instance_nonce") == nonce
                        and data.get("request_id") == rid and data.get("items") == [], "readiness_actual_response_invalid")
                duration(response, limit=5)
                readiness_success = True
        check("actual_readiness_response_bound", readiness_success, "no_successful_health_response")
        http_items = []
        for entry in formal:
            rid, symbol = entry["request_id"], entry["symbol"]
            require(entry.get("relative_dir") == rid, "request_directory_mismatch")
            base = "original/http/" + relative(rid) + "/"
            request = strict_json(ref(base + "request.json"))
            response = strict_json(ref(base + "response.json"))
            body = ref(base + "body.bin")
            require(len(body) <= 64 * 1024, "http_body_limit")
            require(request.get("request_id") == rid and request.get("instance_nonce") == nonce
                    and request.get("analysis_id") == analysis_id and request.get("symbol") == symbol
                    and request.get("method") == "GET" and request.get("host") == binding["host"]
                    and request.get("port") == 8080 and request.get("phase") == "formal"
                    and request.get("headers", {}).get("X-D7-Request-ID") == rid, "request_binding_mismatch")
            parsed = urlsplit(request.get("path", ""))
            require(not parsed.scheme and not parsed.netloc and parsed.path == "/items" and not parsed.fragment
                    and parse_qs(parsed.query, strict_parsing=True) == {"id": [VALUES[symbol]]}, "request_input_outside_method")
            require(type(response.get("status")) is int and response["status"] == 200
                    and entry.get("status") == 200 and response.get("error") is None and entry.get("error") is None,
                    "http_request_error")
            require(response.get("body_sha256") == hashlib.sha256(body).hexdigest()
                    and response.get("body_bytes") == len(body), "http_body_digest_mismatch")
            duration(response, limit=5)
            data = strict_json(body)
            require(type(data) is dict and set(data) == {"instance_nonce", "request_id", "items"}
                    and data["instance_nonce"] == nonce and data["request_id"] == rid, "response_instance_or_shape_mismatch")
            http_items.append(rows(data["items"]))
        check("normal_baseline_before_between_after", all(items == (expected if s == "B" else [])
              for s, items in zip(SEQUENCE, http_items) if s in {"B", "M"}), "normal_baseline_invalid")
        candidate = all(items == (expected if s in {"B", "T"} else []) for s, items in zip(SEQUENCE, http_items))
        negative = all(items == (expected if s == "B" else []) for s, items in zip(SEQUENCE, http_items))
        result["candidate"] = candidate
        require(candidate or negative, "boolean_response_relationship_unstable")
        sql_path = root / "original/sql/queries.jsonl"
        require(sql_path.is_file(), "sql_execution_evidence_missing")
        sql_raw = ref("original/sql/queries.jsonl")
        lines = sql_raw.splitlines()
        require(len(lines) == 12 and all(line.strip() for line in lines), "sql_execution_evidence_incomplete")
        entries = [strict_json(line) for line in lines]
        modes = []
        for index, (http, sql, actual_items) in enumerate(zip(formal, entries, http_items), 1):
            require(type(sql) is dict and sql.get("schema") == "d7-sql-query/v1"
                    and type(sql.get("sequence")) is int and sql.get("sequence") == index and sql.get("request_id") == http["request_id"]
                    and sql.get("instance_nonce") == nonce and sql.get("input") == VALUES[http["symbol"]],
                    "sql_request_binding_mismatch")
            require(sql.get("trace_complete") is True and sql.get("error") is None
                    and rows(sql.get("items")) == actual_items, "sql_completion_or_items_mismatch")
            duration(sql)
            template, parameters, trace = sql.get("sql_template"), sql.get("parameters"), sql.get("trace")
            require(type(parameters) is list and type(trace) is list and len(trace) == 1, "sql_trace_shape_invalid")
            if sql_normal(template) == SAFE_SQL:
                require(parameters == [VALUES[http["symbol"]]], "sql_bound_parameter_mismatch")
                modes.append("bound")
            else:
                require(parameters == [] and sql_normal(template) == SQL_PREFIX + VALUES[http["symbol"]] + SQL_SUFFIX,
                        "sql_statement_outside_frozen_method")
                modes.append("expression")
            require(sql_normal(trace[0]) == expected_trace(template, parameters), "sqlite_trace_statement_mismatch")
        check("all_requests_have_correlated_real_sql_trace", True, "sql_evidence_invalid")
        if candidate:
            check("three_rounds_change_query_predicate", all(mode == "expression" for mode in modes), "sql_predicate_change_not_proven")
            result.update(code="confirmed_in_lab", verdict=LABELS["confirmed_in_lab"], reasons=["three_round_boolean_difference_and_correlated_sql_execution"])
        else:
            check("all_values_bound_without_predicate_change", all(mode == "bound" for mode in modes), "absence_not_proven_with_bound_values")
            result.update(code="not_detected", verdict=LABELS["not_detected"], reasons=["complete_method_observed_bound_values_and_no_boolean_difference"])
        return result
    except (EvidenceError, OSError, ValueError, TypeError, KeyError, StopIteration, AttributeError) as exc:
        reason = str(exc) if isinstance(exc, EvidenceError) else "malformed_or_unavailable_evidence:" + type(exc).__name__
        result["reasons"].append(reason)
        return result
