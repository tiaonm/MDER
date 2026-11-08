# B1公共符号汇总：类型、结构核验与上下文核验分层导出；导入本身不签发权限或取得目标材料。
"""B1 index protocol: pure validators and explicit local schema access.

Importing has no schema reads, target reads, registration, process, network,
database or model activity. Structural validation never grants authorization.
"""

from .versions import PACKAGE_VERSION, PROTOCOL_VERSION, BASELINE_ID, CANONICAL_ID
from .errors import ErrorCode, ProtocolError
from .canonical import canonical_bytes, loads_canonical, object_digest, sha256_bytes
from .bindings import SnapshotBinding, JobBinding, ValidatedRecord, binding_dict, assert_binding
from .schema_registry import schema_catalog, schema_document, validate, decode
from .references import (
    ObjectRef, ContentRef, ArtifactRef, ReadGrant, ReadContext, InventoryEntryRef,
    SourceSpanOrigin, SourceFileOrigin, DerivedOrigin, UnlocatedOrigin, LocatedOrigin,
    DiagnosticOrigin,
    make_object_ref, make_content_ref, verify_ref_bytes, verify_object_ref,
    check_grant, require_read,
)
from .sources import (
    SourceSpan, SourceView, PreparedSource, SourceInventory, InventoryEntry,
    ManifestFile, Exclusion, FrontendRequirement, FrontendDescriptor,
    ScopeView, AnalysisManifest, DiagnosticAnchor, validate_path, path_key,
    validate_inventory, validate_manifest, source_bytes, validate_span,
    validate_anchor, make_source_view, span_from_view, prepare_source,
    validate_prepared_span,
)
from .jobs import EngineJobIndex, IndexOptions, CancelChannel, PolicyView, BudgetView, CapabilityCell, CapabilityReleaseView, AdmissionContext, validate_index_job, verify_previous_factset
from .coverage import CoveragePlan, PopulationCounts, CoveragePopulation, CoverageUnit, CoverageGap, CoverageDocument, index_coverage_plan, population_documents, validate_coverage, counts, unit_id
from .artifacts import (
    ArtifactContext, DirectoryMember, DirectoryIndex, ResultEnvelope, DirectoryReceipt, IndexResultReceipt, make_artifact_ref,
    encode_page, verify_directory, validate_artifact_ref, validate_envelope,
    verify_index_bundle,
)
from .facts import LocalRecordRef, NodeRecord, EdgeRecord, IndexRecord, DiagnosticRecord, FactSetHeader, verify_fact_projection
from .cancellation import CancelRequest, Checkpoint, CancellationLatch, make_cancel_request, validate_checkpoint, FinalizationDecision, finalization_decision
from .events import WorkerEvent, JSONLFramer, EventStream, encode_event

__version__ = PACKAGE_VERSION

# 显式公共面保持兼容；新增注释不新增API，也不把后续semantic能力混入旧B1协议身份。
__all__ = (
    "PACKAGE_VERSION", "PROTOCOL_VERSION", "BASELINE_ID", "CANONICAL_ID",
    "ErrorCode", "ProtocolError", "canonical_bytes", "loads_canonical",
    "object_digest", "sha256_bytes", "SnapshotBinding", "JobBinding",
    "ValidatedRecord", "binding_dict", "assert_binding", "schema_catalog",
    "schema_document", "validate", "decode", "ObjectRef", "ContentRef",
    "ArtifactRef", "ReadGrant", "ReadContext", "make_object_ref", "make_content_ref",
    "verify_ref_bytes", "verify_object_ref", "check_grant", "require_read",
    "SourceSpan", "SourceView", "PreparedSource", "validate_path", "path_key",
    "validate_inventory", "validate_manifest", "source_bytes", "validate_span",
    "validate_anchor", "make_source_view", "span_from_view", "prepare_source",
    "validate_prepared_span", "EngineJobIndex", "IndexOptions", "CancelChannel",
    "AdmissionContext", "validate_index_job", "verify_previous_factset", "CoveragePlan",
    "PopulationCounts", "index_coverage_plan", "population_documents",
    "validate_coverage", "counts", "unit_id", "ArtifactContext", "DirectoryReceipt",
    "IndexResultReceipt", "make_artifact_ref", "encode_page", "verify_directory",
    "validate_artifact_ref", "validate_envelope", "verify_index_bundle",
    "LocalRecordRef", "NodeRecord", "EdgeRecord", "verify_fact_projection",
    "CancelRequest", "CancellationLatch", "make_cancel_request", "validate_checkpoint",
    "FinalizationDecision", "finalization_decision", "WorkerEvent", "JSONLFramer",
    "EventStream", "encode_event",
    "InventoryEntryRef", "SourceSpanOrigin", "SourceFileOrigin", "DerivedOrigin",
    "UnlocatedOrigin", "LocatedOrigin", "DiagnosticOrigin", "SourceInventory",
    "InventoryEntry", "ManifestFile", "Exclusion", "FrontendRequirement",
    "FrontendDescriptor", "ScopeView", "AnalysisManifest", "DiagnosticAnchor",
    "PolicyView", "BudgetView", "CapabilityCell", "CapabilityReleaseView",
    "CoveragePopulation", "CoverageUnit", "CoverageGap", "CoverageDocument",
    "DirectoryMember", "DirectoryIndex", "ResultEnvelope", "IndexRecord",
    "DiagnosticRecord", "FactSetHeader", "Checkpoint",
)
