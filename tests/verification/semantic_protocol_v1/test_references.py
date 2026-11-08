"""D69 references: eight authored methods; not executed during authoring."""

from .support import *


class ReferenceTests(ContractTest):

    def test_b217_source_read_scope_current(self):
        ref=content();grants,ctx=grant_context([ref]);ep.require_read(ref,grants=grants,context=ctx)
        self.assertEqual(ref["object"]["protocol_version"],"1.0.0-rc1")

    def test_b218_same_hash_cross_scope_rejected(self):
        ref=content();other=copy.deepcopy(ref);other["object"]["workspace_id"]="w.other"
        grants,ctx=grant_context([other])
        self.rejects("B2_SCOPE_MISMATCH",lambda:ep.require_read(other,grants=grants,context=ctx))
        self.assertEqual(ref["object"]["sha256"],other["object"]["sha256"])

    def test_b219_cross_attempt_uncommitted_rejected(self):
        artifact=wire("se.semantic_artifact_ref/1",binding={**B,"attempt_id":"a.other"},kind="unit",relative_path="facts/data.json",bytes=2,sha256=sha(b"{}"),artifact_schema="se.semantic_unit_record/1",producer=PRODUCER)
        ref={"family":"b2_artifact","object":artifact};grants,ctx=grant_context([ref]);ctx=replace(ctx,committed_artifact_digests=frozenset())
        self.rejects("B2_ARTIFACT_UNCOMMITTED",lambda:ep.require_read(ref,grants=grants,context=ctx))

    def test_b220_exact_bytes_and_schema_ref(self):
        ref=content();ep.verify_ref_bytes(ref,b"value = 1\n")
        self.rejects("B2_ARTIFACT_INTEGRITY",lambda:ep.verify_ref_bytes(ref,b"other"))
        bad=copy.deepcopy(ref);bad["object"]["bytes"]=True
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.verify_ref_bytes(bad,b"value = 1\n"))

    def test_b221_local_external_discriminator(self):
        ref=local();ep.validate(ref["schema"],ref)
        ref["variant"]="external"
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.validate(ref["schema"],ref))

    def test_b222_legacy_envelope_identity_kept(self):
        ref=content();before=copy.deepcopy(ref);grants,ctx=grant_context([ref])
        record=ep.validate_legacy_ref(ref,data=b"value = 1\n",grants=grants,context=ctx)
        self.assertEqual(record.as_dict(),before["object"])
        self.assertEqual(ref,before)

    def test_b223_ancestor_read_explicit_scope(self):
        ref=content();ref["object"]["snapshot_id"]="s.ancestor";grants,ctx=grant_context([ref])
        self.rejects("B2_REFERENCE_UNAUTHORIZED",lambda:ep.require_read(ref,grants=grants,context=ctx))
        ctx=replace(ctx,allowed_ancestor_snapshots=frozenset([(S["workspace_id"],S["project_id"],"s.ancestor")]))
        ep.require_read(ref,grants=grants,context=ctx)

    def test_b224_stale_grant_rejected(self):
        ref=content();grants,ctx=grant_context([ref]);stale=copy.deepcopy(grants[0]);stale["expires_at"]="2026-10-31T12:00:00.000Z"
        ctx=replace(ctx,trusted_grant_digests=frozenset([dh(stale)]))
        self.rejects("B2_REFERENCE_UNAUTHORIZED",lambda:ep.require_read(ref,grants=(stale,),context=ctx))
