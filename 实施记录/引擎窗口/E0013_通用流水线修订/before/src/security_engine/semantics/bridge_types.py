# 语义桥启动输入是非wire的显式管理对象及回调，导入这些类型不创建权限、进程或I/O。
"""Non-wire, explicit M bootstrap inputs. Importing creates no authority or I/O."""

from dataclasses import dataclass
from typing import Callable, Protocol
from types import MappingProxyType

import engine_protocol as b1
import engine_protocol.semantic_revision1 as ep
from engine_protocol.semantic.records import checked
from security_engine.semantics.ir import SemanticError


class ArtifactSink(Protocol):
    def create(self, reference: ep.SemanticRecord, raw: bytes) -> None:
        """M-owned create-only persistent output; never overwrite an old member."""


@dataclass(frozen=True)
class AdmissionMaterial:
    job: ep.SemanticRecord
    manifest: ep.SemanticRecord
    source_inventory: b1.ValidatedRecord
    plan: ep.SemanticRecord
    expectation_sources: tuple[ep.SemanticRecord, ...]
    policy: ep.SemanticRecord
    budget: ep.SemanticRecord
    release: ep.SemanticRecord
    frontends: tuple[ep.SemanticRecord, ...]
    implementation: ep.SemanticRecord
    model_bundle: ep.SemanticRecord
    models: ep.ModelInputs
    grants: tuple[ep.SemanticRecord, ...]
    e1_inputs: tuple[ep.LegacyFactsetMaterial, ...] = ()
    external_materials: tuple = ()
    external_source_entries: tuple[ep.SourceEntry, ...] = ()

    # 关键bootstrap材料须是对应已验证记录类型，不把普通dict当已准入对象。
    def __post_init__(self):
        if type(self.source_inventory) is not b1.ValidatedRecord or type(self.models) is not ep.ModelInputs:
            raise SemanticError("typed_bootstrap_material_required")
        for value in (self.job, self.manifest, self.plan, self.policy, self.budget,
                      self.release, self.implementation, self.model_bundle,
                      *self.frontends, *self.expectation_sources, *self.grants):
            if type(value) is not ep.SemanticRecord:
                raise SemanticError("typed_bootstrap_material_required")


@dataclass(frozen=True)
class BridgeInputs:
    material: AdmissionMaterial
    source_entries: tuple[ep.SourceEntry, ...]
    reader: ep.BoundedReader
    context_provider: Callable[[], ep.TrustedAdmissionContext]
    expected_implementation_sha256: str
    producer: dict
    sink: ArtifactSink
    event_sink: Callable[[bytes], None]
    cancel_reader: Callable[[], ep.SemanticRecord | None]
    now_utc: Callable[[], str]
    monotonic: Callable[[], float]
    stream_id: str

    # 强制管理回调与排他输出sink存在，复制producer及来源集合以固定启动输入。
    def __post_init__(self):
        if type(self.material) is not AdmissionMaterial or not self.expected_implementation_sha256:
            raise SemanticError("explicit_M_bootstrap_required")
        if not all(callable(x) for x in (self.reader, self.context_provider, self.event_sink,
                                        self.cancel_reader, self.now_utc, self.monotonic)):
            raise SemanticError("explicit_M_callbacks_required")
        if not callable(getattr(self.sink, "create", None)):
            raise SemanticError("owned_persistent_sink_required")
        object.__setattr__(self, "producer", MappingProxyType(dict(self.producer)))
        object.__setattr__(self, "source_entries", tuple(self.source_entries))


@dataclass(frozen=True)
class Admitted:
    inputs: BridgeInputs
    job: ep.SemanticRecord
    bounds: object
    source_entries: tuple[ep.SourceEntry, ...]
    registry: object
    identity_inputs: tuple


# 只返回算法结果、错误和停止原因；默认没有OS退出观察或提交授权，函数返回不等于资源停止。
@dataclass(frozen=True)
class WorkerOutcome:
    result: ep.SemanticRecord | None
    checkpoint: ep.SemanticRecord | None
    coverage: ep.SemanticRecord | None
    population: ep.PopulationMaterial | None
    bundle: object | None
    private_result: object | None
    original_error: BaseException | None
    stop_reason: str | None
    # A function return/finished event is not an independent OS observation.
    os_exit_observed: None = None
    commit_authorized: bool = False
