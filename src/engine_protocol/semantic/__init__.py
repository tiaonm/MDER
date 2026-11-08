# B2语义扩展的显式公共导出；导入本模块不向B1注册新任务，也不自动启用运行能力。
"""Explicit B2 extension. Import does not register or enable tasks in B1."""

from .versions import COMPONENT_VERSION, PROTOCOL_VERSION, BASELINE_ID, CANONICAL_ID, SCHEMA_INDEX_SHA256
from .errors import SemanticErrorCode, SemanticProtocolError
from .records import (SemanticRecord, Snapshot, Attempt, Producer, RefValue, RecordLike,
                      BoundedReader, canonical_record_id, scope_seed_digest)
from .schema_registry import schema_catalog, schema_document, validate, decode
from .references import (TrustedAdmissionContext, make_object_ref, make_artifact_ref,
                         verify_ref_bytes, verify_record_ref, require_read, require_record_read,
                         wrap_ref, ref_key)
from .manifests import validate_manifest, validate_source_scope
from .admission import validate_semantic_job
from .models import ModelInputs, validate_model_bundle
from .artifacts import encode_page, verify_directory, verify_semantic_bundle
from .coverage import PopulationUnit, PopulationMaterial, population_plan, validate_coverage
from .evidence import SourceEntry, ExternalFactsetMaterial, validate_origin, validate_evidence_closure
from .events import SemanticEventStream, encode_event
from .cancellation import (SemanticCancellationLatch, validate_checkpoint, FinalizationContext,
                           StagingDecision, finalization_decision)
from .legacy_b1 import LegacyFactsetMaterial, LegacyFactsetReceipt, validate_legacy_ref, validate_legacy_factset

__version__ = COMPONENT_VERSION
__all__ = (
    "COMPONENT_VERSION", "PROTOCOL_VERSION", "BASELINE_ID", "CANONICAL_ID", "SCHEMA_INDEX_SHA256",
    "SemanticErrorCode", "SemanticProtocolError", "SemanticRecord", "Snapshot", "Attempt", "Producer",
    "RefValue", "RecordLike", "BoundedReader", "canonical_record_id", "scope_seed_digest", "schema_catalog",
    "schema_document", "validate", "decode", "TrustedAdmissionContext", "make_object_ref", "make_artifact_ref",
    "verify_ref_bytes", "verify_record_ref", "require_read", "require_record_read", "wrap_ref", "ref_key",
    "validate_manifest", "validate_source_scope", "validate_semantic_job", "ModelInputs", "validate_model_bundle",
    "encode_page", "verify_directory", "verify_semantic_bundle", "PopulationUnit", "PopulationMaterial",
    "population_plan", "validate_coverage", "SourceEntry", "ExternalFactsetMaterial", "validate_origin",
    "validate_evidence_closure", "SemanticEventStream", "encode_event", "SemanticCancellationLatch",
    "validate_checkpoint", "FinalizationContext", "StagingDecision", "finalization_decision",
    "LegacyFactsetMaterial", "LegacyFactsetReceipt", "validate_legacy_ref", "validate_legacy_factset",
)
