# 显式选择第2版校验器的导出面；基础wire／数据类型继续复用原对象，不回写旧版校验器。
"""Explicit opt-in corrected validators; legacy package is untouched."""
from engine_protocol.semantic import (CANONICAL_ID, SCHEMA_INDEX_SHA256, SemanticErrorCode, SemanticProtocolError, SemanticRecord, Snapshot, Attempt, Producer, RefValue, RecordLike, BoundedReader, canonical_record_id, scope_seed_digest, schema_catalog, schema_document, validate, decode, TrustedAdmissionContext, make_object_ref, make_artifact_ref, verify_ref_bytes, verify_record_ref, require_read, require_record_read, wrap_ref, ref_key, validate_manifest, validate_source_scope, validate_semantic_job, ModelInputs, validate_model_bundle, encode_page, verify_directory, PopulationUnit, PopulationMaterial, population_plan, validate_coverage, SourceEntry, ExternalFactsetMaterial, SemanticEventStream, encode_event, SemanticCancellationLatch, validate_checkpoint, FinalizationContext, StagingDecision, finalization_decision, LegacyFactsetMaterial, LegacyFactsetReceipt, validate_legacy_ref, validate_legacy_factset)
from .versions import COMPONENT_VERSION, PROTOCOL_VERSION, BASELINE_ID
from .evidence import validate_origin, validate_evidence_closure, source_support_complete
from .artifacts import verify_semantic_bundle
# 组件版本来自本修订，旧B1/B2的schema与公共数据类型身份不由这里重新声明。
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
    "source_support_complete", "validate_evidence_closure", "SemanticEventStream", "encode_event", "SemanticCancellationLatch",
    "validate_checkpoint", "FinalizationContext", "StagingDecision", "finalization_decision",
    "LegacyFactsetMaterial", "LegacyFactsetReceipt", "validate_legacy_ref", "validate_legacy_factset",
)

