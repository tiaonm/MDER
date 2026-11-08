"""E私有、不可变计算参数；不是公共wire，也不是可由客户JSON自签的准入凭据。"""
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
from hashlib import sha256
import json
import re

VERSION = 'e-experience-kernel/0.1.0-rc1'


class ContractError(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise ContractError(reason)


def text(value, *, limit=2048):
    require(type(value) is str and 0 < len(value) <= limit and '\x00' not in value, 'bounded_text_required')
    return value


def digest_value(value):
    # 仅用于本纯核私有计算身份；不替代B1/B2的规范身份或数字签名。
    return sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def sha(value):
    require(type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None, 'sha256_required')


def timestamp(value):
    require(type(value) is datetime and value.tzinfo is not None and value.utcoffset() is not None, 'aware_time_required')


def strings(value, limit=64):
    require(type(value) is tuple and len(value) <= limit, 'bounded_tuple_required')
    for item in value:
        text(item)


@dataclass(frozen=True)
class EvidenceRef:
    identity: str
    sha256: str


@dataclass(frozen=True)
class Experience:
    version: str
    experience_id: str
    revision: int
    workspace: str
    kind: str
    languages: tuple[str, ...]
    payload_sha256: str
    source_result_sha256: str
    basis_sha256: str
    conditions: tuple[str, ...]
    exceptions: tuple[str, ...]
    references: tuple[EvidenceRef, ...]
    expires_at: datetime
    review_origin: str


@dataclass(frozen=True)
class ExperiencePermit:
    """M在当前Scope/来源回读后构造；类型和摘要本身不证明M已做真实回读。"""
    workspace: str
    experience_version: str
    experience_payload_sha256: str
    source_result_sha256: str
    basis_sha256: str
    handoff_sha256: str
    source_check_sha256: str
    checked_at: datetime
    valid_until: datetime
    current_state: str
    allowed_mechanisms: tuple[str, ...] = ()
    mapping_references: tuple[EvidenceRef, ...] = ()


@dataclass(frozen=True)
class KernelIdentity:
    version: str
    implementation_sha256: str


@dataclass(frozen=True)
class Intent:
    """M/审核者明确选取的语义意图；自然语言说明不被解释成可执行表达式。"""
    mechanism: str
    language: str
    exception_codes: tuple[str, ...] = ()
    targets: tuple[str, ...] = ()


@dataclass(frozen=True)
class Draft:
    identity: str
    decision: str
    reason: str
    experience_version: str
    experience_sha256: str
    source_result_sha256: str
    basis_sha256: str
    workspace: str
    language: str
    mechanism: str
    kernel: KernelIdentity
    proposal_json: str
    conditions: tuple[str, ...]
    exceptions: tuple[str, ...]
    references: tuple[EvidenceRef, ...]
    handoff_sha256: str
    executable: bool = False
    production_admission: bool = False


@dataclass(frozen=True)
class DatasetIdentity:
    identity: str
    sha256: str
    usage: str  # development/regression/heldout由M登记，纯核不证明独立性。


@dataclass(frozen=True)
class Case:
    identity: str
    language: str
    path: str
    source_sha256: str
    start_line: int
    end_line: int
    expected: str  # candidate/normal/gap
    expectation: EvidenceRef


@dataclass(frozen=True)
class Observation:
    case_id: str
    source_sha256: str
    draft_id: str
    implementation_sha256: str
    completed: bool
    matched_lines: tuple[int, ...] = ()
    gap_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class Thresholds:
    minimum_candidates: int = 1
    minimum_normals: int = 1
    maximum_false_positives: int = 0
    minimum_precision_ppm: int = 1000000
    minimum_recall_ppm: int = 1000000


def mapping_for(permit):
    """机制映射由M精确审核登记；approved文本本身不授予任意机制。"""
    strings(permit.allowed_mechanisms, 32)
    require(len(permit.allowed_mechanisms) == len(set(permit.allowed_mechanisms)), 'duplicate_mechanism_mapping')
    require(type(permit.mapping_references) is tuple and len(permit.mapping_references) <= 32 and
            (not permit.allowed_mechanisms or bool(permit.mapping_references)), 'mechanism_mapping_provenance_required')
    for ref in permit.mapping_references:
        require(type(ref) is EvidenceRef, 'typed_mapping_evidence_required'); text(ref.identity); sha(ref.sha256)
    return {'allowed_mechanisms': list(permit.allowed_mechanisms),
            'references': [asdict(r) for r in permit.mapping_references]}


def permit_for(experience, permit, now):
    require(type(experience) is Experience and type(permit) is ExperiencePermit, 'typed_M_inputs_required')
    mapping_for(permit)
    timestamp(now); timestamp(experience.expires_at); timestamp(permit.checked_at); timestamp(permit.valid_until)
    require(permit.current_state == 'approved_current_source_verified', 'experience_not_currently_approved')
    require(permit.checked_at <= now < permit.valid_until and now < experience.expires_at, 'experience_or_permit_expired')
    require(timedelta(0) < permit.valid_until - permit.checked_at <= timedelta(minutes=5), 'source_check_window_invalid')
    require((experience.workspace, experience.version, experience.payload_sha256, experience.source_result_sha256, experience.basis_sha256) ==
            (permit.workspace, permit.experience_version, permit.experience_payload_sha256, permit.source_result_sha256, permit.basis_sha256), 'experience_binding_changed')
    require(type(experience.revision) is int and experience.revision > 0 and
            experience.version == experience.experience_id + ':' + str(experience.revision), 'experience_revision_invalid')
    require(experience.kind in ('risk_pattern', 'false_positive', 'model_gap', 'repair_pair'), 'experience_kind_invalid')
    require(experience.review_origin in ('operator', 'delegated_source_review'), 'review_origin_invalid')
    strings(experience.languages, 2)
    require(bool(experience.languages) and set(experience.languages) <= {'python', 'javascript'}, 'language_invalid')
    for value in (experience.payload_sha256, experience.source_result_sha256, experience.basis_sha256,
                  permit.handoff_sha256, permit.source_check_sha256):
        sha(value)
    text(experience.workspace); text(experience.version); strings(experience.conditions); strings(experience.exceptions)
    require(type(experience.references) is tuple and 0 < len(experience.references) <= 64, 'experience_provenance_required')
    for ref in experience.references:
        require(type(ref) is EvidenceRef, 'typed_evidence_required'); text(ref.identity); sha(ref.sha256)
