"""Written-only D56 B1 contract suite. Running requires a later named approval.

Synthetic fixtures are not real approvals, parser runs, findings, or holdout
labels. No test starts an engine, target, process, service, provider or database.
"""

import copy
from dataclasses import replace
import hashlib
import json
import unittest

import engine_protocol as ep
from engine_protocol import schema_registry

from verification.engine_protocol_v2.support import FIXTURES, load, case, golden, admission, artifact_context, plan, reader, stream, verify_bundle, fact_check, reseal_coverage, literal_bytes, digest, reseal_case


class ContractCase(unittest.TestCase):
    def reject(self, code, function, *args, **kwargs):
        with self.assertRaises(ep.ProtocolError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code.value, code)


class CanonicalTests(ContractCase):
    def test_literal_positive_vectors(self):
        for row in load("canonical-vectors.json")["positive"]:
            with self.subTest(row["id"]):
                expected = bytes.fromhex(row["expected_hex"])
                self.assertEqual(ep.canonical_bytes(row["value"]), expected)
                self.assertEqual(ep.sha256_bytes(expected), row["expected_sha256"])
                self.assertEqual(ep.loads_canonical(expected), row["value"])

    def test_literal_negative_vectors(self):
        for row in load("canonical-vectors.json")["negative"]:
            with self.subTest(row["id"]):
                self.reject(row["expected_code"], ep.loads_canonical, bytes.fromhex(row["raw_hex"]))

    def test_python_float_is_not_coerced(self):
        self.reject("SCHEMA_INVALID", ep.canonical_bytes, {"n": 1.0})

    def test_non_string_key_rejected(self):
        self.reject("SCHEMA_INVALID", ep.canonical_bytes, {1: "x"})

    def test_bound_checked_before_input_parse(self):
        self.reject("BUDGET_LIMIT", ep.loads_canonical, b"{}", max_bytes=1)

    def test_schema_bool_does_not_satisfy_integer(self):
        event = golden()["events"][0]
        event["seq"] = True
        self.reject("SCHEMA_INVALID", ep.validate, "se.worker_event/1", event)

    def test_unknown_fields_rejected(self):
        c = case()
        c["job"]["extra"] = 1
        self.reject("SCHEMA_INVALID", ep.validate, "se.engine_job_index/1", c["job"])

    def test_missing_required_field_rejected(self):
        c = case()
        del c["job"]["plan_ref"]
        self.reject("SCHEMA_INVALID", ep.validate, "se.engine_job_index/1", c["job"])

    def test_null_not_missing_but_nonnullable_rejected(self):
        c = case()
        c["job"]["policy_ref"] = None
        self.reject("SCHEMA_INVALID", ep.validate, "se.engine_job_index/1", c["job"])

    def test_unknown_protocol_rejected(self):
        c = case()
        c["job"]["protocol_version"] = "1.0.0-rc2"
        self.reject("VERSION_UNSUPPORTED", ep.validate, "se.engine_job_index/1", c["job"])

    def test_no_schema_fallback(self):
        self.reject("VERSION_UNSUPPORTED", ep.validate, "se.model_reply/1", {})

    def test_schema_exports_are_pinned_and_closed(self):
        catalog = ep.schema_catalog()
        self.assertEqual(len(catalog), 41)
        self.assertNotIn("se.model_reply/1", catalog)
        for name in catalog:
            doc = ep.schema_document(name)
            self.assertEqual(doc["$schema"], "https://json-schema.org/draft/2020-12/schema")
            self.assertTrue(doc["$ref"].startswith("#/$defs/"))

    def test_literal_fixture_identities_have_not_been_overwritten(self):
        index = load("fixture-index.json")
        for reference in index["files"]:
            data = (FIXTURES / reference["path"]).read_bytes()
            self.assertEqual(len(data), reference["bytes"])
            self.assertEqual(hashlib.sha256(data).hexdigest(), reference["sha256"])

    def test_validated_payload_is_deeply_immutable(self):
        value = ep.validate("se.analysis_manifest/1", case()["manifest"])
        with self.assertRaises(TypeError):
            value.payload["id"] = "changed"
        with self.assertRaises(AttributeError):
            value["scope"]["allowed_source_paths"].append("other.py")
        copy_value = value.as_dict()
        copy_value["id"] = "changed"
        self.assertNotEqual(value["id"], "changed")


class ReferenceTests(ContractCase):
    def test_exact_source_grant(self):
        c = case()
        ep.require_read(c["manifest"]["files"][0]["content_ref"], c["job"]["read_grants"], c["job"], admission(c).read)

    def test_digest_does_not_prove_grant_issuance(self):
        c = case()
        ctx = replace(admission(c).read, trusted_grant_digests=frozenset())
        self.reject("REFERENCE_UNAUTHORIZED", ep.check_grant, c["job"]["read_grants"][0], c["job"], ctx)

    def test_expired_grant_rejected(self):
        c = case()
        ctx = replace(admission(c).read, now_utc="2026-11-01T00:00:00.000Z")
        self.reject("REFERENCE_UNAUTHORIZED", ep.check_grant, c["job"]["read_grants"][0], c["job"], ctx)

    def test_same_blob_hash_other_content_identity_rejected(self):
        c = case()
        ref = copy.deepcopy(c["manifest"]["files"][0]["content_ref"])
        ref["content_id"] = "c.other"
        self.reject("REFERENCE_UNAUTHORIZED", ep.require_read, ref, c["job"]["read_grants"], c["job"], admission(c).read)

    def test_cross_workspace_even_with_exact_grant_rejected(self):
        c = case()
        ref = copy.deepcopy(c["manifest"]["files"][0]["content_ref"])
        ref["workspace_id"] = "w.other"
        grant = copy.deepcopy(c["job"]["read_grants"][0])
        grant["source_refs"] = [ref]
        ctx = replace(admission(c).read, trusted_grant_digests=frozenset([digest(grant)]))
        self.reject("SCOPE_MISMATCH", ep.require_read, ref, [grant], c["job"], ctx)

    def cache_case(self):
        c, g = case(), golden()
        ref = copy.deepcopy(g["envelope"]["artifacts"][-1])
        ref.update(snapshot_id="s.ancestor", run_id="r.old", job_id="j.old", attempt_id="a.old")
        grant = copy.deepcopy(c["job"]["read_grants"][0])
        grant.update(id="grant.cache", purpose="incremental_cache", source_refs=[], artifact_refs=[ref])
        ctx = replace(admission(c).read, trusted_grant_digests=frozenset([digest(grant)]), allowed_ancestor_snapshots=frozenset([("w.fixture", "p.fixture", "s.ancestor")]))
        return c, ref, grant, ctx

    def test_cache_requires_M_commit_fact(self):
        c, ref, grant, ctx = self.cache_case()
        self.reject("ARTIFACT_UNCOMMITTED", ep.require_read, ref, [grant], c["job"], ctx)

    def test_explicit_committed_ancestor_cache_allowed(self):
        c, ref, grant, ctx = self.cache_case()
        ctx = replace(ctx, committed_artifact_digests=frozenset([digest(ref)]))
        ep.require_read(ref, [grant], c["job"], ctx)

    def test_ancestor_not_globally_readable(self):
        c, ref, grant, ctx = self.cache_case()
        ctx = replace(ctx, committed_artifact_digests=frozenset([digest(ref)]), allowed_ancestor_snapshots=frozenset())
        self.reject("REFERENCE_UNAUTHORIZED", ep.require_read, ref, [grant], c["job"], ctx)

    def test_object_kind_cannot_be_aliased(self):
        c = case()
        bad = copy.deepcopy(c["job"]["manifest_ref"])
        bad["object_kind"] = "policy_view"
        self.reject("SCHEMA_INVALID", ep.verify_object_ref, bad, c["manifest"], kind="analysis_manifest")

    def test_object_bytes_and_id_are_checked(self):
        c = case()
        bad = copy.deepcopy(c["manifest"])
        bad["id"] = "manifest.other"
        self.reject("ARTIFACT_INTEGRITY", ep.verify_object_ref, c["job"]["manifest_ref"], bad, kind="analysis_manifest")

    def test_self_reported_committed_field_is_not_accepted(self):
        ref = golden()["envelope"]["artifacts"][0]
        ref["committed"] = True
        self.reject("SCHEMA_INVALID", ep.validate, "se.artifact_ref/1", ref)


class SourceTests(ContractCase):
    def coords(self):
        return load("coordinate-input.json"), load("source-vectors.json"), (FIXTURES / "sources/coordinates.py").read_bytes()

    def test_literal_unicode_bom_crlf_spans(self):
        c, v, raw = self.coords()
        for row in v["positive"]:
            with self.subTest(row["id"]):
                ep.validate_span(row["span"], raw, c["manifest"])

    def test_eof_anchor_not_fake_zero_span(self):
        c, v, raw = self.coords()
        ep.validate_anchor(v["eof_anchor"], raw, c["manifest"])

    def test_source_view_mapping_is_not_a_constant_offset(self):
        c, v, raw = self.coords()
        view = ep.make_source_view(raw, language="python", normalize_crlf=True)
        for row in v["view_mappings"]:
            result = ep.span_from_view(view, c["manifest"], "coordinates.py", raw, row["view_start"], row["view_end"])
            self.assertEqual((result["start_byte"], result["end_byte"]), (row["raw_start"], row["raw_end"]))

    def test_wrong_derived_column_rejected(self):
        c, v, raw = self.coords()
        span = v["positive"][0]["span"]
        span["start_column_byte"] = 0
        self.reject("POSITION_INVALID", ep.validate_span, span, raw, c["manifest"])

    def test_split_utf8_scalar_rejected(self):
        c, v, raw = self.coords()
        span = v["positive"][0]["span"]
        span.update(start_byte=4, start_column_byte=4)
        self.reject("POSITION_INVALID", ep.validate_span, span, raw, c["manifest"])

    def test_split_crlf_rejected(self):
        c, v, raw = self.coords()
        span = v["positive"][1]["span"]
        span.update(end_byte=16, end_column_byte=16)
        self.reject("POSITION_INVALID", ep.validate_span, span, raw, c["manifest"])

    def test_zero_width_source_span_rejected(self):
        c, v, raw = self.coords()
        span = v["positive"][0]["span"]
        span.update(end_byte=3, end_column_byte=3)
        self.reject("POSITION_INVALID", ep.validate_span, span, raw, c["manifest"])

    def test_changed_source_hash_not_rebound_by_label(self):
        c, v, raw = self.coords()
        self.reject("ARTIFACT_INTEGRITY", ep.validate_span, v["positive"][0]["span"], raw + b"x", c["manifest"])

    def test_non_utf8_not_transcoded(self):
        self.reject("INPUT_ENCODING_UNSUPPORTED", ep.make_source_view, b"\xff", language="python")

    def test_non_utf8_declaration_even_ascii_body_rejected(self):
        self.reject("INPUT_ENCODING_UNSUPPORTED", ep.make_source_view, b"# coding: latin-1\nx=1\n", language="python")

    def test_bare_CR_layout_not_silently_normalized(self):
        self.reject("INPUT_ENCODING_UNSUPPORTED", ep.make_source_view, b"x=1\ry=2\r", language="python")

    def test_empty_source_view_is_legal(self):
        view = ep.make_source_view(b"", language="python")
        self.assertEqual(view.data, b"")
        self.assertEqual(view.raw_byte_offset(0), 0)

    def test_path_escape_and_device_names_rejected(self):
        for path in ("../x.py", "/x.py", "C:/x.py", "a\\x.py", "a//x.py", "a/CON.txt", "a/x. "):
            with self.subTest(path):
                self.reject("SCHEMA_INVALID", ep.validate_path, path)

    def test_case_collision_not_auto_renamed(self):
        c = case()
        inv = c["inventory"]
        row = copy.deepcopy(inv["entries"][0])
        row["path"] = "SAMPLE.py"
        inv["entries"].insert(0, row)
        self.reject("SCHEMA_INVALID", ep.validate_inventory, inv)


class ArtifactAndFactTests(ContractCase):
    def test_full_index_contract_projection(self):
        c, g = case(), golden()
        ep.validate_index_job(c["job"], manifest=c["manifest"], inventory=c["inventory"], policy=c["policy"], budget=c["budget"], capability=c["capability"], frontends=c["frontends"], context=admission(c))
        result = verify_bundle(c, g)
        self.assertEqual(result.observed_records, 9)
        self.assertEqual(result.observed_artifacts, 9)
        self.assertEqual(result.stage, "checked_bytes_and_projection_not_runtime_commit")

    def test_directory_proves_actual_record_processing(self):
        c, g = case(), golden()
        observed = []
        receipt = ep.verify_directory(g["directories"]["node"], reader(g), artifact_context(c, g), consume=observed.append)
        self.assertEqual(receipt.observed_records, 4)
        self.assertEqual(len(observed), 4)

    def test_empty_reader_cannot_pass_nonempty_directory(self):
        c, g = case(), golden()
        self.reject("ARTIFACT_INTEGRITY", ep.verify_directory, g["directories"]["node"], lambda path, limit: b"", artifact_context(c, g))

    def test_declared_zero_cannot_mask_nonzero_page(self):
        c, g = case(), golden()
        directory = g["directories"]["node"]
        directory["members"][0]["records"] = 0
        self.reject("ARTIFACT_INTEGRITY", ep.verify_directory, directory, reader(g), artifact_context(c, g))

    def test_directory_actual_total_not_declared_label(self):
        c, g = case(), golden()
        directory = g["directories"]["node"]
        directory["record_count"] += 1
        self.reject("ARTIFACT_INTEGRITY", ep.verify_directory, directory, reader(g), artifact_context(c, g))

    def test_empty_directory_is_explicit_zero_pages(self):
        c, g = case(), golden()
        receipt = ep.verify_directory(g["directories"]["diagnostic"], reader(g), artifact_context(c, g))
        self.assertEqual((receipt.observed_pages, receipt.observed_records), (0, 0))

    def test_page_first_last_keys_checked(self):
        c, g = case(), golden()
        directory = g["directories"]["node"]
        directory["members"][0]["first_key"] = "n.fake"
        self.reject("ARTIFACT_INTEGRITY", ep.verify_directory, directory, reader(g), artifact_context(c, g))

    def test_duplicate_page_ordinal_rejected(self):
        c, g = case(), golden()
        directory = g["directories"]["node"]
        directory["members"].append(copy.deepcopy(directory["members"][0]))
        directory["member_count"] = 2
        directory["record_count"] = 8
        self.reject("ARTIFACT_INTEGRITY", ep.verify_directory, directory, reader(g), artifact_context(c, g))

    def test_truncated_page_with_recomputed_hash_still_rejected(self):
        c, g = case(), golden()
        directory = g["directories"]["node"]
        member = directory["members"][0]
        raw = reader(g)(member["path"], member["bytes"])[:-1]
        member["bytes"] = len(raw)
        member["sha256"] = hashlib.sha256(raw).hexdigest()
        self.reject("ARTIFACT_INTEGRITY", ep.verify_directory, directory, reader(g, {member["path"]: raw}), artifact_context(c, g))

    def test_extra_collected_member_not_ignored(self):
        c, g = case(), golden()
        self.reject("ARTIFACT_INTEGRITY", verify_bundle, c, g, collected=g["collected_paths"] + [g["prefix"] + "extra.json"])

    def test_artifact_from_other_attempt_rejected(self):
        c, g = case(), golden()
        ref = g["envelope"]["artifacts"][0]
        ref["attempt_id"] = "a.other"
        self.reject("SCOPE_MISMATCH", ep.validate_artifact_ref, ref, artifact_context(c, g))

    def test_output_prefix_does_not_grant_other_directory(self):
        c, g = case(), golden()
        ref = g["envelope"]["artifacts"][0]
        ref["relative_path"] = "out/other/page.jsonl"
        self.reject("REFERENCE_UNAUTHORIZED", ep.validate_artifact_ref, ref, artifact_context(c, g))

    def test_missing_SourceFile_cannot_be_completed_decode(self):
        c, g = case(), golden()
        self.reject("ARTIFACT_INTEGRITY", fact_check, c, g, {"node": []})

    def test_position_mismatch_in_fact_not_repaired(self):
        c, g = case(), golden()
        rows = g["records"]["node"]
        rows[-1]["origin"]["span"]["start_column_byte"] = 1
        self.reject("POSITION_INVALID", fact_check, c, g, {"node": rows})

    def test_AI_layer_cannot_be_syntax_fact(self):
        c, g = case(), golden()
        rows = g["records"]["node"]
        rows[-1]["layer"] = "ai_hypothesis"
        self.reject("SCHEMA_INVALID", fact_check, c, g, {"node": rows})

    def test_exact_edge_is_not_multiple_targets(self):
        c, g = case(), golden()
        rows = g["records"]["edge"]
        rows[0]["target_ids"] = ["n.module", "n.scope"]
        self.reject("SCHEMA_INVALID", fact_check, c, g, {"edge": rows})

    def test_dangling_edge_reference_rejected(self):
        c, g = case(), golden()
        rows = g["records"]["edge"]
        rows[0]["target_ids"] = ["n.missing"]
        self.reject("ARTIFACT_INTEGRITY", fact_check, c, g, {"edge": rows})

    def test_lexical_scope_cycle_rejected(self):
        c, g = case(), golden()
        rows = g["records"]["node"]
        rows[2]["scope_id"] = "n.scope"
        self.reject("ARTIFACT_INTEGRITY", fact_check, c, g, {"node": rows})


class CoverageTests(ContractCase):
    def test_populations_are_separate(self):
        c, g = case(), golden()
        result = ep.counts(g["coverage"], plan(c))
        self.assertEqual(result["files"].planned, 1)
        self.assertEqual(result["phase.parse"].planned, 1)
        self.assertEqual(result["capabilities"].planned, 2)
        self.assertEqual(result["files"].completion_fraction, (1, 1))

    def test_missing_unit_cannot_shrink_denominator(self):
        c, g = case(), golden()
        g["coverage"]["unit_records"].pop()
        self.reject("ARTIFACT_INTEGRITY", ep.validate_coverage, g["coverage"], plan(c))

    def test_failed_unit_not_reclassified_excluded(self):
        c, g = case(), golden()
        g["coverage"]["unit_records"][0].update(disposition="excluded", processing_state=None, reason_code="EXCLUDED")
        self.reject("ARTIFACT_INTEGRITY", ep.validate_coverage, g["coverage"], plan(c))

    def test_complete_file_requires_all_phases(self):
        c, g = case(), golden()
        g["coverage"]["unit_records"][2].update(processing_state="not_run", reason_code="CANCELLED")
        self.reject("ARTIFACT_INTEGRITY", ep.validate_coverage, g["coverage"], plan(c))

    def test_complete_envelope_requires_complete_units(self):
        c, g = case(), golden()
        for row in g["coverage"]["unit_records"]:
            row.update(processing_state="not_run", reason_code="CANCELLED")
        envelope = reseal_coverage(g["envelope"], g["coverage"])
        self.reject("ARTIFACT_INTEGRITY", ep.validate_envelope, envelope, g["coverage"], plan(c))

    def test_cancel_is_partial_not_clean(self):
        c, g = case(), golden()
        for row in g["coverage"]["unit_records"]:
            row.update(processing_state="not_run", reason_code="CANCELLED")
        g["coverage"]["gaps"] = [{"code":"CANCELLED","unit_refs":[row["unit_id"] for row in g["coverage"]["unit_records"]],"detail":"fixture cancelled before units"}]
        envelope = reseal_coverage(g["envelope"], g["coverage"])
        envelope.update(processing_state="partial", termination_reason="cancel", factset_ref=None)
        ep.validate_envelope(envelope, g["coverage"], plan(c))
        self.assertEqual(ep.counts(g["coverage"], plan(c))["files"].attempted, 0)

    def test_coverage_reference_hash_not_inherited(self):
        c, g = case(), golden()
        g["envelope"]["coverage_ref"]["sha256"] = "0" * 64
        self.reject("ARTIFACT_INTEGRITY", ep.validate_envelope, g["envelope"], g["coverage"], plan(c))

    def test_security_true_field_never_accepted(self):
        value = golden()["envelope"]
        value["safe"] = True
        self.reject("SCHEMA_INVALID", ep.validate, "se.result_envelope/1", value)

    def test_zero_denominator_is_not_one_hundred_percent(self):
        result = ep.PopulationCounts(0, 0, 0, 0, 0, 0, 0, 0, 0)
        self.assertIsNone(result.completion_fraction)


class EventAndCancellationTests(ContractCase):
    def test_exact_normal_trace_and_terminal_binding(self):
        c, g = case(), golden()
        state = stream(c, g)
        raw = (FIXTURES / "normal-events.jsonl").read_bytes()
        for offset in range(0, len(raw), 17):
            state.feed(raw[offset:offset + 17])
        state.finish_eof()
        state.verify_terminal_result(g["envelope"])
        self.assertEqual(state.observed_events, 12)

    def test_noncanonical_progress_prefix_not_stripped(self):
        c, g = case(), golden()
        state = stream(c, g)
        self.reject("SCHEMA_INVALID", state.accept_line, b".\n")
        self.reject("SCHEMA_INVALID", state.accept_line, literal_bytes(g["events"][0]) + b"\n")

    def test_first_event_must_be_started(self):
        c, g = case(), golden()
        event = copy.deepcopy(g["events"][1]); event["seq"] = 1
        self.reject("SCHEMA_INVALID", stream(c, g).accept_line, literal_bytes(event) + b"\n")

    def test_seq_gap_is_permanent_stream_failure(self):
        c, g = case(), golden()
        state = stream(c, g)
        state.accept_line(literal_bytes(g["events"][0]) + b"\n")
        bad = copy.deepcopy(g["events"][1]); bad["seq"] = 3
        self.reject("ARTIFACT_INTEGRITY", state.accept_line, literal_bytes(bad) + b"\n")
        self.reject("SCHEMA_INVALID", state.accept_line, literal_bytes(g["events"][1]) + b"\n")

    def test_other_stream_identity_rejected(self):
        c, g = case(), golden()
        bad = g["events"][0]; bad["stream_id"] = "stream.other"
        self.reject("ARTIFACT_INTEGRITY", stream(c, g).accept_line, literal_bytes(bad) + b"\n")

    def test_other_job_cannot_share_event_seq(self):
        c, g = case(), golden()
        bad = g["events"][0]; bad["job_id"] = "j.other"
        self.reject("SCOPE_MISMATCH", stream(c, g).accept_line, literal_bytes(bad) + b"\n")

    def test_second_started_rejected(self):
        c, g = case(), golden(); state = stream(c, g)
        first = g["events"][0]; state.accept_line(literal_bytes(first) + b"\n")
        first["seq"] = 2
        self.reject("SCHEMA_INVALID", state.accept_line, literal_bytes(first) + b"\n")

    def test_terminal_is_unique(self):
        c, g = case(), golden(); state = stream(c, g)
        for event in g["events"]:
            state.accept_line(literal_bytes(event) + b"\n")
        self.reject("SCHEMA_INVALID", state.accept_line, literal_bytes(g["events"][-1]) + b"\n")

    def test_EOF_without_terminal_retains_unknown(self):
        c, g = case(), golden(); state = stream(c, g)
        state.accept_line(literal_bytes(g["events"][0]) + b"\n")
        self.reject("EXECUTION_UNKNOWN", state.finish_eof)

    def test_EOF_half_record_rejected(self):
        framer = ep.JSONLFramer(); framer.feed(b'{"a":1}')
        self.reject("SCHEMA_INVALID", framer.finish_eof)

    def test_line_limit_includes_LF(self):
        framer = ep.JSONLFramer()
        self.reject("BUDGET_LIMIT", framer.feed, b"x" * 65536 + b"\n")

    def test_CRLF_control_stream_rejected(self):
        c, g = case(), golden()
        self.reject("SCHEMA_INVALID", stream(c, g).accept_line, literal_bytes(g["events"][0]) + b"\r\n")

    def test_cancel_latches_after_control_file_disappears(self):
        c = case(); latch = ep.CancellationLatch(c["job"])
        self.assertFalse(latch.observe(None, now_utc=c["now_utc"]))
        self.assertTrue(latch.observe((FIXTURES / "cancel-request.json").read_bytes(), now_utc=c["now_utc"]))
        self.assertTrue(latch.observe(None, now_utc=c["now_utc"]))

    def test_invalid_cancel_channel_cannot_be_ignored_then_reused(self):
        c = case(); latch = ep.CancellationLatch(c["job"])
        self.reject("SCHEMA_INVALID", latch.observe, b'{"wrong":true}', now_utc=c["now_utc"])
        self.reject("SCHEMA_INVALID", latch.observe, (FIXTURES / "cancel-request.json").read_bytes(), now_utc=c["now_utc"])

    def test_cancel_from_other_attempt_rejected(self):
        c = case(); request = load("cancel-request.json"); request["attempt_id"] = "a.other"
        self.reject("SCOPE_MISMATCH", ep.CancellationLatch(c["job"]).observe, literal_bytes(request), now_utc=c["now_utc"])

    def test_cancel_then_complete_not_accepted(self):
        c, g = case(), golden(); state = stream(c, g)
        for event in g["events"][:-1]:
            state.accept_line(literal_bytes(event) + b"\n")
        state.note_cancel(load("cancel-request.json"))
        self.reject("CANCELLED", state.accept_line, literal_bytes(g["events"][-1]) + b"\n")

    def test_cancel_commit_order_is_not_acknowledged_exit(self):
        self.assertEqual(ep.finalization_decision("open", "request_cancel").next_state, "cancel_requested")
        self.assertEqual(ep.finalization_decision("cancel_requested", "normal_commit").disposition, "reject_normal_commit")
        self.assertEqual(ep.finalization_decision("committed", "request_cancel").disposition, "already_finalized")

    def test_checkpoint_partition_cannot_omit_pending_units(self):
        c = case(); p = plan(c)
        cp = {"schema":"se.checkpoint/1","protocol_version":"1.0.0-rc1",**ep.binding_dict(c["job"]),"completed_unit_refs":[],"pending_unit_refs":[],"last_artifact_refs":[],"cancel_request_ref":None}
        self.reject("ARTIFACT_INTEGRITY", ep.validate_checkpoint, cp, c["job"], p)

    def test_checkpoint_not_run_units_are_not_completed(self):
        c, g = case(), golden(); p = plan(c)
        for row in g["coverage"]["unit_records"]:row.update(processing_state="not_run",reason_code="CANCELLED")
        keys = list(p.units)
        cp = {"schema":"se.checkpoint/1","protocol_version":"1.0.0-rc1",**ep.binding_dict(c["job"]),"completed_unit_refs":[keys[0]],"pending_unit_refs":keys[1:],"last_artifact_refs":[],"cancel_request_ref":None}
        self.reject("ARTIFACT_INTEGRITY", ep.validate_checkpoint, cp, c["job"], p, coverage=g["coverage"])


class AdmissionTests(ContractCase):
    def admit(self, c, ctx=None):
        return ep.validate_index_job(c["job"], manifest=c["manifest"], inventory=c["inventory"], policy=c["policy"], budget=c["budget"], capability=c["capability"], frontends=c["frontends"], context=ctx or admission(c))

    def test_normal_fixture_is_only_engineering_authority(self):
        c = case(); result = self.admit(c)
        self.assertEqual(result["task_kind"], "index")
        self.assertEqual(c["policy"]["mode"], "engineering")

    def test_other_project_identity_is_not_a_hardcoded_whitelist(self):
        c = case()

        def rename(value):
            if type(value) is dict:
                for key, child in value.items():
                    if key == "project_id":
                        value[key] = "p.second_project"
                    else:
                        rename(child)
            elif type(value) is list:
                for child in value:
                    rename(child)

        rename(c)
        ctx = reseal_case(c)
        self.assertEqual(self.admit(c, ctx)["project_id"], "p.second_project")

    def test_lack_of_M_approval_fact_blocks(self):
        c = case(); ctx = replace(admission(c), approved_release_digests=frozenset())
        self.reject("CAPABILITY_NOT_ADMITTED", self.admit, c, ctx)

    def test_not_currently_ready_cell_blocks(self):
        c = case(); ctx = replace(admission(c), ready_capability_cells=frozenset())
        self.reject("CAPABILITY_NOT_ADMITTED", self.admit, c, ctx)

    def test_experimental_mode_not_implicitly_allowed(self):
        c = case(); ctx = replace(admission(c), allow_experimental=False)
        self.reject("CAPABILITY_NOT_ADMITTED", self.admit, c, ctx)

    def test_production_does_not_accept_experimental_release(self):
        c = case(); c["policy"]["mode"] = "production"
        ctx = reseal_case(c)
        self.reject("CAPABILITY_NOT_ADMITTED", self.admit, c, ctx)

    def test_unimplemented_cell_not_ready_even_in_engineering(self):
        c = case(); c["capability"]["cells"][0]["implemented"] = False
        ctx = reseal_case(c)
        self.reject("CAPABILITY_NOT_ADMITTED", self.admit, c, ctx)

    def test_withdrawn_release_not_reactivated_by_approval_hash(self):
        c = case(); c["capability"]["state"] = "withdrawn"
        ctx = reseal_case(c)
        self.reject("CAPABILITY_NOT_ADMITTED", self.admit, c, ctx)

    def test_production_needs_each_selected_cell_acceptance(self):
        c = case(); c["policy"]["mode"] = "production"
        c["capability"]["state"] = "approved"
        approval = copy.deepcopy(c["capability"]["license_refs"][0]); approval.update(object_kind="approval", object_id="fixture.approval")
        accepted = copy.deepcopy(approval); accepted.update(object_kind="acceptance", object_id="fixture.acceptance")
        c["capability"]["approval_ref"] = approval
        c["capability"]["acceptance_refs"] = [accepted]
        ctx = reseal_case(c)
        self.reject("CAPABILITY_NOT_ADMITTED", self.admit, c, ctx)

    def test_frontend_revision_not_inherited_from_old_requirement(self):
        c = case(); c["frontends"][0]["frontend_version"] = "0.0.1-fixture"
        ctx = reseal_case(c)
        self.reject("ARTIFACT_INTEGRITY", self.admit, c, ctx)

    def test_trusted_but_overbroad_source_grant_is_rejected(self):
        c = case(); ref = copy.deepcopy(c["manifest"]["files"][0]["content_ref"])
        ref["content_id"] = "c.other"
        c["job"]["read_grants"][0]["source_refs"].append(ref)
        ctx = reseal_case(c)
        self.reject("REFERENCE_UNAUTHORIZED", self.admit, c, ctx)

    def test_production_cannot_receive_calibration_dataset_field(self):
        c = case(); c["job"]["dataset_id"] = "anything"
        self.reject("SCHEMA_INVALID", self.admit, c)

    def test_inherited_model_budget_is_forbidden(self):
        c = case(); c["budget"]["model_requests"] = 1
        self.reject("SCHEMA_INVALID", ep.validate, "se.budget_view/1", c["budget"])

    def test_disabled_task_never_uses_dict_fallback(self):
        c = case(); c["job"]["task_kind"] = "analyze"
        self.reject("TASK_NOT_ENABLED", self.admit, c)

    def test_artifact_path_identity_is_not_a_source_whitelist(self):
        c = case()
        self.assertNotIn("dataset_id", c["manifest"])
        self.assertNotIn("expected_label", c["manifest"])
        self.assertEqual(set(c["manifest"]["scope"]["allowed_source_paths"]), {x["path"] for x in c["manifest"]["files"]})


if __name__ == "__main__":
    unittest.main()
