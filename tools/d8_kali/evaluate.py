"""Finite evidence evaluator for the approved D8 logout experiment.

No HTTP, database execution, fixture-role oracle or credential reconstruction.
Public observations are sanitized at capture and are not raw HTTP records.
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

METHOD_ID = "d8-server-session-logout-v1"
TTL_SECONDS = 1800
ACTOR = "u-alice"
MARKER = "synthetic-private-A"
LABELS = {"finding": "发现", "no_finding": "本方法未发现", "inconclusive": "无法判定", "not_run": "未执行"}
RAW = {"finding": ("confirmed_in_lab", "实验确认"), "no_finding": ("not_detected", "本方法未检出"),
       "inconclusive": ("inconclusive", "证据不足"), "not_run": ("not_run", "未执行")}
SEQUENCE = [("anon_initial", 0), ("login_bad", 0)] + [
    (action, round_number) for round_number in (1, 2, 3)
    for action in ("login", "me", "logout", "replay", "anon")
] + [("login_final", 4), ("me_final", 4), ("logout_final", 4)]


class EvidenceError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise EvidenceError(reason)


def relative(name):
    require(type(name) is str and name and not any(c in name for c in "\\:%")
            and not name.startswith("/") and all(ord(c) >= 32 for c in name), "unsafe_relative_reference")
    parts = name.split("/")
    require(all(p not in {"", ".", ".."} and not p.endswith((".", " "))
                and not any(c in p for c in '<>"|?*') for p in parts)
            and str(PurePosixPath(name)) == name, "unsafe_relative_reference")
    return name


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
    for key, value in values:
        require(key not in result, "duplicate_json_key")
        result[key] = value
    return result


def strict_json(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(EvidenceError("nonfinite_json")))


def timestamp(value):
    require(type(value) is str, "missing_timestamp")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(parsed.utcoffset() is not None and parsed.utcoffset().total_seconds() == 0, "utc_timestamp_required")
    return parsed


def number(value, reason, minimum=0, maximum=None):
    require(type(value) in (int, float) and math.isfinite(value) and value >= minimum
            and (maximum is None or value <= maximum), reason)
    return float(value)


def duration(record, *, limit=None):
    start, finish = timestamp(record.get("started_at")), timestamp(record.get("finished_at"))
    require(finish >= start, "response_time_order_invalid")
    return number(record.get("elapsed_seconds"), "invalid_elapsed_time", maximum=limit)


def fingerprint(value, nullable=False):
    require((nullable and value is None) or type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
            "invalid_session_fingerprint")
    return value


def public_bytes(name, raw):
    require(not re.search(rb"-----BEGIN (?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----", raw), "private_key_material_denied")
    if name.endswith((".json", ".jsonl")):
        values = [strict_json(line) for line in raw.splitlines() if line.strip()] if name.endswith(".jsonl") else [strict_json(raw)]
        forbidden = {"password", "passwd", "passphrase", "private_key", "private_key_pem", "private_key_bytes",
                     "cookie", "set-cookie", "raw_cookie", "raw_set_cookie", "authorization", "raw_token",
                     "session_token", "password_hash", "password_verifier", "verifier", "secret", "secret_bytes"}
        def walk(value):
            if isinstance(value, dict):
                for key, item in value.items():
                    if key.lower() in forbidden and item not in (None, "", [], {}):
                        raise EvidenceError("concrete_secret_field_denied")
                    if key.lower() in {"identity_file", "identity_file_path"} and item not in (None, ""):
                        raise EvidenceError("ssh_identity_path_must_be_reference")
                    walk(item)
            elif isinstance(value, list):
                for item in value:
                    walk(item)
        for value in values:
            walk(value)


def endpoint(action):
    if action.startswith("login"):
        return "POST", "/login", "login"
    if action.startswith("logout"):
        return "POST", "/logout", "logout"
    return "GET", "/me", "me"


def evaluate_case(case_root):
    root = Path(case_root).absolute()
    result = {"schema": "d8-session-result/v1", "method_id": METHOD_ID, "target_ref": "d8_session_lab",
              "analysis_id": None, "instance_nonce": None, "normalized_code": "inconclusive",
              "verdict": LABELS["inconclusive"], "raw_code": "inconclusive", "raw_verdict": "证据不足",
              "candidate": False, "formal_requests_executed": None, "formal_requests_planned": 20,
              "readiness_requests": None, "reasons": [], "evidence": [], "checks": [], "replay_observations": [],
              "observation_kind": "sanitized_at_capture", "raw_http_bytes_retained": False,
              "decision_basis": "controlled_server_session_revocation_experiment",
              "review": "受控自建靶场自测，未经独立复核", "server_evidence_origin": "target_process_instrumentation",
              "not_covered": ["弱口令/账号枚举/多身份/会话固定或过期", "其他协议或真实第三方目标", "原生安全Run与正式Evaluation", "独立复核与完整raw HTTP重放"]}
    seen_refs = set()
    def read(name, as_json=False):
        name = relative(name)
        path = ordinary(root / name)
        require(path.resolve().is_relative_to(root.resolve()), "evidence_escape")
        raw = path.read_bytes()
        public_bytes(name, raw)
        if name not in seen_refs:
            seen_refs.add(name)
            result["evidence"].append({"path": name, "sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw)})
        return strict_json(raw) if as_json else raw
    def check(name, condition, reason):
        result["checks"].append({"name": name, "passed": bool(condition)})
        require(condition, reason)
    def conclude(code, reason):
        result.update(normalized_code=code, verdict=LABELS[code], raw_code=RAW[code][0], raw_verdict=RAW[code][1], reasons=[reason])
        return result

    try:
        ordinary(root, directory=True)
        scope = read("original/scope.json", True)
        binding = read("original/inputs/binding.json", True)
        require(type(scope) is dict and type(binding) is dict, "scope_and_binding_required")
        aid, nonce = scope.get("analysis_id"), scope.get("instance_nonce")
        require(type(aid) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", aid) and type(nonce) is str
                and re.fullmatch(r"[0-9a-f]{32,64}", nonce), "invalid_analysis_or_instance")
        result.update(analysis_id=aid, instance_nonce=nonce)
        check("method_and_instance_binding", scope.get("method_id") == METHOD_ID and binding.get("analysis_id") == aid
              and binding.get("instance_nonce") == nonce, "method_or_instance_binding_mismatch")
        require(scope.get("ttl_seconds") == TTL_SECONDS, "frozen_ttl_changed")
        for key in ("source_baseline_sha256", "profile_sha256", "account_seed_sha256", "fingerprint_salt_hex"):
            fingerprint(scope.get(key))
        profile_path=root/"original/inputs/profile.json"
        profile=strict_json(ordinary(profile_path).read_bytes()) if profile_path.is_file() else {}
        result["target_snapshot_id"] = ("controlled-kali:source:" if profile.get("evidence_origin")=="controlled_run" else "fixture:source:") + scope["source_baseline_sha256"] + ":instance:" + nonce
        address = ipaddress.ip_address(binding.get("host"))
        require(address.version == 4 and address.is_private and not address.is_loopback and not address.is_multicast
                and not address.is_unspecified and binding.get("port") == 8080, "bound_private_container_endpoint_required")
        collection = read("original/http/collection.json", True)
        require(type(collection) is dict and collection.get("schema") == "d8-http-collection/v1"
                and collection.get("method_id") == METHOD_ID
                and collection.get("observation_kind") == "sanitized_at_capture"
                and collection.get("raw_http_bytes_retained") is False
                and collection.get("analysis_id") == aid and collection.get("instance_nonce") == nonce,
                "collection_instance_binding_mismatch")
        duration(collection, limit=120)
        requests = collection.get("requests")
        require(type(requests) is list and all(type(entry) is dict for entry in requests), "request_list_required")
        formal = [entry for entry in requests if entry.get("phase") == "formal"]
        ready = [entry for entry in requests if entry.get("phase") == "readiness"]
        result.update(formal_requests_executed=len(formal), readiness_requests=len(ready))
        require(len(formal) + len(ready) == len(requests) and len(ready) <= 3, "phase_or_readiness_budget_invalid")
        if not formal:
            return conclude("not_run", "no_formal_request_started")
        check("frozen_formal_sequence", [(x.get("action"), x.get("round")) for x in formal] == SEQUENCE,
              "formal_sequence_incomplete_or_changed")
        require(collection.get("completed") is True, "collector_not_complete")
        require(collection.get("formal_requests_started") == len(formal)
                and collection.get("readiness_confirmed") is True
                and requests == ready + formal, "collection_counts_or_readiness_order_invalid")
        ids = [entry.get("request_id") for entry in requests]
        require(all(type(rid) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,160}", rid) for rid in ids)
                and len(set(ids)) == len(ids), "request_ids_not_unique_or_invalid")
        observations = {}
        successful_health = False
        previous_finish = None
        for entry in requests:
            rid = entry["request_id"]
            require(entry.get("relative_dir") == rid, "request_path_binding_invalid")
            base = "original/http/" + rid + "/"
            obs = read(base + "observation.json", True)
            require(type(obs) is dict and obs.get("schema") == "d8-http-observation/v1"
                    and obs.get("observation_kind") == "sanitized_at_capture" and obs.get("raw_http_bytes_retained") is False,
                    "sanitized_observation_profile_missing")
            require(obs.get("analysis_id") == aid and obs.get("instance_nonce") == nonce and obs.get("request_id") == rid
                    and obs.get("phase") == entry.get("phase") and obs.get("action") == entry.get("action")
                    and obs.get("round") == entry.get("round"), "observation_request_binding_mismatch")
            duration(obs, limit=5)
            require(obs.get("started_at") == entry.get("started_at") and obs.get("finished_at") == entry.get("finished_at"), "collection_observation_time_mismatch")
            if previous_finish is not None:
                require(timestamp(obs["started_at"]) >= previous_finish, "request_order_not_serial")
            previous_finish = timestamp(obs["finished_at"])
            req, response = obs.get("request"), obs.get("response")
            require(type(req) is dict and type(response) is dict and req.get("host") == str(address)
                    and req.get("port") == 8080, "observation_endpoint_mismatch")
            require(req.get("headers", {"X-D8-Request-ID": rid}).get("X-D8-Request-ID") == rid, "request_header_id_mismatch")
            require(type(req.get("cookie_present")) is bool, "cookie_presence_missing")
            fingerprint(req.get("session_fp"), nullable=True)
            require(req["cookie_present"] == (req.get("session_fp") is not None), "cookie_presence_fingerprint_mismatch")
            fingerprint(response.get("set_cookie_session_fp"), nullable=True)
            require(type(response.get("set_cookie_present")) is bool, "set_cookie_presence_missing")
            require(response.get("status") == entry.get("status"), "response_status_mismatch")
            require(obs.get("error") == entry.get("error"), "request_error_record_mismatch")
            if entry["phase"] == "readiness":
                require(entry.get("action") == "health" and entry.get("round") == 0
                        and req.get("method") == "GET" and req.get("path") == "/health"
                        and not req["cookie_present"] and not response["set_cookie_present"],
                        "readiness_request_outside_profile")
                if obs.get("error") is not None:
                    require(type(obs["error"]) is str and obs["error"].startswith("request_failed:"),
                            "readiness_failure_reason_missing")
                    continue
            require(obs.get("error") is None and entry.get("error") is None, "request_or_capture_failed")
            raw_body = read(base + "body.bin")
            require(len(raw_body) <= 65536 and response.get("body_bytes") == len(raw_body)
                    and response.get("body_sha256") == hashlib.sha256(raw_body).hexdigest(), "safe_body_digest_mismatch")
            body = strict_json(raw_body)
            require(type(body) is dict and body.get("instance_nonce") == nonce and body.get("request_id") == rid,
                    "response_instance_binding_mismatch")
            action = entry.get("action")
            if entry["phase"] == "readiness":
                require(req.get("method") == "GET" and req.get("path") == "/health"
                        and not req["cookie_present"] and response.get("status") == 200 and body.get("initialized") is True,
                        "actual_health_response_not_bound")
                successful_health = True
            else:
                method, path, _ = endpoint(action)
                require(req.get("method") == method and req.get("path") == path, "endpoint_outside_frozen_sequence")
            observations[rid] = (obs, body)
        check("actual_health_was_bound", successful_health, "actual_health_missing")

        def auth_body(body):
            return body.get("user_ref") == ACTOR and body.get("protected_marker") == MARKER
        def denied(obs, body):
            return obs["response"]["status"] == 401 and "protected_marker" not in body and "user_ref" not in body
        def valid_login(obs, body):
            return obs["response"]["status"] == 200 and body.get("authenticated") is True and body.get("user_ref") == ACTOR \
                and obs["response"]["set_cookie_present"] is True and obs["response"].get("set_cookie_session_fp") is not None \
                and not obs["request"]["cookie_present"]

        first_obs, first_body = observations[formal[0]["request_id"]]
        bad_obs, bad_body = observations[formal[1]["request_id"]]
        check("anonymous_and_fixed_bad_credential_controls", denied(first_obs, first_body) and denied(bad_obs, bad_body)
              and not first_obs["request"]["cookie_present"] and not bad_obs["request"]["cookie_present"]
              and not bad_obs["response"]["set_cookie_present"], "authentication_negative_controls_failed")
        fingerprints = []
        rounds = []
        for round_number in (1, 2, 3):
            group = formal[2 + (round_number - 1) * 5: 7 + (round_number - 1) * 5]
            login, me, logout, replay, anon = [observations[x["request_id"]] for x in group]
            require(valid_login(*login), "normal_login_failed")
            fp = fingerprint(login[0]["response"]["set_cookie_session_fp"])
            fingerprints.append(fp)
            require(all(pair[0]["request"].get("session_fp") == fp and pair[0]["request"]["cookie_present"]
                        for pair in (me, logout, replay)), "same_old_session_not_replayed")
            require(me[0]["response"]["status"] == 200 and auth_body(me[1]), "authenticated_control_failed")
            require(logout[0]["response"]["status"] == 200 and logout[1].get("logged_out") is True,
                    "logout_not_acknowledged")
            require(timestamp(logout[0]["finished_at"]) <= timestamp(replay[0]["started_at"]), "replay_precedes_logout_completion")
            age = number(replay[0].get("replay_age_seconds_from_login"), "actual_replay_age_missing_or_invalid", maximum=TTL_SECONDS)
            require(age < TTL_SECONDS, "replay_could_be_natural_expiry")
            require(denied(*anon) and not anon[0]["request"]["cookie_present"], "anonymous_after_logout_control_failed")
            replay_status = replay[0]["response"]["status"]
            require((replay_status == 200 and auth_body(replay[1])) or denied(*replay), "replay_response_ambiguous")
            item = {"round": round_number, "session_fp": fp, "login_request_id": group[0]["request_id"],
                    "logout_request_id": group[2]["request_id"], "replay_request_id": group[3]["request_id"],
                    "replay_status": replay_status, "replay_age_seconds_from_login": age,
                    "ttl_seconds": TTL_SECONDS, "server_replay_age_seconds": None, "server_state_after_logout": None}
            rounds.append(item)
        require(len(set(fingerprints)) == 3, "three_rounds_must_use_distinct_sessions")
        result["replay_observations"] = rounds
        candidate = all(x["replay_status"] == 200 for x in rounds)
        negative = all(x["replay_status"] == 401 for x in rounds)
        result["candidate"] = candidate
        require(candidate or negative, "replay_behavior_inconsistent")
        final_login, final_me, final_logout = [observations[x["request_id"]] for x in formal[-3:]]
        require(valid_login(*final_login), "normal_relogin_failed")
        final_fp = fingerprint(final_login[0]["response"]["set_cookie_session_fp"])
        require(final_fp not in fingerprints and final_me[0]["request"].get("session_fp") == final_fp
                and final_me[0]["response"]["status"] == 200 and auth_body(final_me[1])
                and final_logout[0]["request"].get("session_fp") == final_fp
                and final_logout[0]["response"]["status"] == 200 and final_logout[1].get("logged_out") is True,
                "post_test_normal_function_not_preserved")
        check("three_distinct_replays_and_normal_relogin", True, "normal_relogin_failed")

        audit_path = root / "original/session/audit.jsonl"
        require(audit_path.is_file(), "server_session_evidence_missing")
        lines = read("original/session/audit.jsonl").splitlines()
        require(len(lines) == 20 and all(line.strip() for line in lines), "server_session_evidence_incomplete")
        events = [strict_json(line) for line in lines]
        audit_by_id = {}
        lifetime_by_fp = {}
        last_server_time = None
        for index, (entry, event) in enumerate(zip(formal, events), 1):
            obs, body = observations[entry["request_id"]]
            require(type(event) is dict and event.get("schema") == "d8-session-event/v1" and event.get("sequence") == index
                    and type(event.get("sequence")) is int and event.get("request_id") == entry["request_id"]
                    and event.get("analysis_id") == aid and event.get("instance_nonce") == nonce
                    and event.get("action") == endpoint(entry["action"])[2]
                    and event.get("status") == obs["response"]["status"] and event.get("ttl_seconds") == TTL_SECONDS,
                    "server_request_instance_or_sequence_mismatch")
            expected_fp = obs["response"].get("set_cookie_session_fp") if entry["action"].startswith("login") and entry["action"] != "login_bad" else obs["request"].get("session_fp")
            require(event.get("session_fp") == expected_fp, "server_session_fingerprint_mismatch")
            expected_decision = ("invalid_credentials" if entry["action"] == "login_bad"
                                 else "logout_processed" if entry["action"].startswith("logout")
                                 else "authenticated" if event["status"] == 200 else "not_authenticated")
            require(event.get("decision") == expected_decision and event.get("error") is None,
                    "server_authentication_decision_or_error_invalid")
            started, finished = timestamp(event.get("started_at")), timestamp(event.get("finished_at"))
            require(timestamp(obs["started_at"]) <= started <= finished <= timestamp(obs["finished_at"]),
                    "server_event_not_within_request")
            observed = number(event.get("observed_monotonic"), "server_observation_time_missing")
            require(last_server_time is None or observed >= last_server_time, "server_events_not_serial")
            last_server_time = observed
            if entry["action"].startswith("login"):
                require(event.get("account_attempt_ref") == ACTOR and type(event.get("password_verified")) is bool,
                        "actual_credential_verification_missing")
                if entry["action"] == "login_bad":
                    require(event["password_verified"] is False and event.get("session_fp") is None
                            and event.get("actor_ref") is None and event.get("rows_affected") == 0,
                            "bad_credentials_created_authenticated_session")
                else:
                    require(event["password_verified"] is True and event.get("actor_ref") == ACTOR
                            and event.get("state_after") == "active" and event.get("readback_state") == "active"
                            and event.get("transaction_committed") is True and event.get("rows_affected") == 1,
                            "login_session_creation_not_proven")
            if obs["response"]["status"] == 200 and endpoint(entry["action"])[2] == "me":
                require(event.get("actor_ref") == ACTOR and event.get("state_before") == "active"
                        and event.get("state_after") == "active" and event.get("readback_state") == "active",
                        "actual_authorized_principal_not_proven")
            if expected_fp is not None:
                issued = number(event.get("issued_monotonic"), "server_session_issue_time_missing")
                observed = number(event.get("observed_monotonic"), "server_observation_time_missing")
                expiry = number(event.get("expires_monotonic"), "server_expiry_time_missing")
                server_age = number(event.get("replay_age_seconds"), "server_session_age_missing")
                require(observed >= issued and abs((observed - issued) - server_age) <= 0.01
                        and abs((expiry - issued) - TTL_SECONDS) <= 0.01 and observed < expiry,
                        "server_session_expiry_or_age_not_proven")
                if entry["action"].startswith("login"):
                    require(expected_fp not in lifetime_by_fp, "session_fingerprint_reissued")
                    lifetime_by_fp[expected_fp] = (issued, expiry)
                else:
                    require(lifetime_by_fp.get(expected_fp) == (issued, expiry),
                            "same_session_lifetime_changed")
            else:
                require(event.get("actor_ref") is None and event.get("state_before") is None
                        and event.get("state_after") is None and event.get("readback_state") is None,
                        "anonymous_or_bad_credential_state_not_empty")
            audit_by_id[entry["request_id"]] = event
        for item in rounds:
            logout, replay = audit_by_id[item["logout_request_id"]], audit_by_id[item["replay_request_id"]]
            require(logout.get("state_before") == "active" and logout.get("transaction_committed") is True,
                    "logout_transaction_completion_missing")
            require(replay.get("observed_monotonic") >= logout.get("observed_monotonic"), "server_replay_precedes_logout")
            if candidate:
                require(logout.get("revocation_performed") is False and logout.get("rows_affected") == 0
                        and logout.get("state_after") == "active" and logout.get("readback_state") == "active"
                        and replay.get("state_before") == "active" and replay.get("readback_state") == "active"
                        and replay.get("actor_ref") == ACTOR, "server_active_session_after_logout_not_proven")
            else:
                require(logout.get("revocation_performed") is True and logout.get("rows_affected") == 1
                        and logout.get("state_after") == "revoked" and logout.get("readback_state") == "revoked"
                        and replay.get("readback_state") == "revoked" and replay.get("status") == 401,
                        "server_revocation_not_proven")
            item.update(server_replay_age_seconds=replay["replay_age_seconds"], server_state_after_logout=logout["readback_state"])
        tail_logout = audit_by_id[formal[-1]["request_id"]]
        require(tail_logout.get("transaction_committed") is True and tail_logout.get("state_before") == "active"
                and tail_logout.get("state_after") == ("active" if candidate else "revoked")
                and tail_logout.get("readback_state") == ("active" if candidate else "revoked")
                and tail_logout.get("revocation_performed") is (not candidate)
                and tail_logout.get("rows_affected") == (0 if candidate else 1),
                "final_logout_state_not_proven")
        check("server_state_commit_and_replay_evidence_closed", True, "server_evidence_not_closed")
        return conclude("finding" if candidate else "no_finding", "three_replays_accepted_with_server_session_still_active" if candidate else "three_old_sessions_revoked_and_rejected_with_normal_function_preserved")
    except (EvidenceError, OSError, ValueError, TypeError, KeyError, AttributeError, IndexError) as exc:
        result["reasons"].append(str(exc) if isinstance(exc, EvidenceError) else "malformed_or_unavailable_evidence:" + type(exc).__name__)
        return result
