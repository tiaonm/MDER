"""BE007-012 actual B2 admission; no native parsing or mocked success."""

from dataclasses import replace
import unittest

import engine_protocol.semantic_revision1 as ep
from engine_protocol.semantic.records import digest
from security_engine.semantics.boundary import admit
from security_engine.semantics.ir import SemanticError
from .support_semantic_bridge import bootstrap


class SemanticBoundaryTests(unittest.TestCase):
    def test_be007_approved_semantic_job_only(self):
        f = bootstrap()
        admitted = admit(f.inputs)
        self.assertEqual(admitted.job.sha256, f.inputs.material.job.sha256)
        self.assertEqual(admitted.job["task_kind"], "analyze")
        self.assertEqual(f.inputs.material.plan["purpose"], "engineering")
        self.assertIsNotNone(f.inputs.material.plan)
        with self.assertRaises(SemanticError):
            admit(None)

    def test_be008_legacy_index_not_semantic_job(self):
        f = bootstrap()
        row = f.inputs.material.job.as_dict()
        row.update(schema="se.engine_job_index/1", protocol_version="1.0.0-rc1")
        # Explicit relabel attack is malformed; not claimed to be a valid B1 Job.
        storage = ep.SemanticRecord(row["schema"], row, digest(row))
        with self.assertRaises(ep.SemanticProtocolError):
            admit(replace(f.inputs, material=replace(f.inputs.material, job=storage)))
        self.assertEqual(f.reads, [])
        self.assertEqual(f.sink.files, {})

    def test_be009_untrusted_scope_or_grant_denied(self):
        f = bootstrap()
        ctx = f.contexts[0]
        f.contexts[0] = replace(ctx, current_binding={**dict(ctx.current_binding), "attempt_id": "attempt.other"})
        with self.assertRaises(ep.SemanticProtocolError):
            admit(f.inputs)
        f.contexts[0] = replace(ctx, trusted_grant_digests=frozenset())
        with self.assertRaises(ep.SemanticProtocolError):
            admit(f.inputs)
        self.assertEqual(f.reads, [])

    def test_be010_candidate_not_production_admitted(self):
        f = bootstrap(purpose="production")
        with self.assertRaises(ep.SemanticProtocolError) as caught:
            admit(f.inputs)
        self.assertEqual(caught.exception.code, ep.SemanticErrorCode.CAPABILITY_NOT_ADMITTED)
        self.assertEqual(f.sink.files, {})

    def test_be011_license_and_revision_enforced(self):
        f = bootstrap(models=True)
        admit(f.inputs)
        ctx = f.contexts[0]
        f.contexts[0] = replace(ctx, trusted_license_digests=frozenset())
        with self.assertRaises(ep.SemanticProtocolError):
            admit(f.inputs)
        f.contexts[0] = replace(ctx, withdrawn_model_digests=ctx.allowed_model_digests)
        with self.assertRaises(ep.SemanticProtocolError) as withdrawn:
            admit(f.inputs)
        self.assertEqual(withdrawn.exception.code, ep.SemanticErrorCode.MODEL_WITHDRAWN)
        f.contexts[0] = ctx
        with self.assertRaises(ep.SemanticProtocolError):
            admit(replace(f.inputs, expected_implementation_sha256="0" * 64))

    def test_be012_empty_model_bundle_required(self):
        f = bootstrap()
        self.assertEqual(admit(f.inputs).registry.models, ())
        self.assertEqual(f.inputs.material.model_bundle["empty_reason"], "explicit_no_external_models")
        with self.assertRaises(SemanticError):
            replace(f.inputs.material, model_bundle=None)
        extra = bootstrap(models=True).inputs.material.models.effects
        invalid = replace(f.inputs.material, models=ep.ModelInputs((), extra))
        with self.assertRaises(ep.SemanticProtocolError):
            admit(replace(f.inputs, material=invalid))
