# 索引引擎的B1准入边界：输入字节与可信管理上下文分离，材料内自称的权限不能替代外部授权。
"""Exact B1 consumer. M contexts are explicit API inputs, never decoded authority."""

from dataclasses import dataclass
from types import MappingProxyType

import engine_protocol as ep

from .versions import (
    ENGINE_ID, ENGINE_VERSION, PUBLIC_PACKAGE_VERSION, PUBLIC_PROTOCOL_VERSION,
    PUBLIC_BASELINE, PYTHON_FRONTEND_ID, JAVASCRIPT_FRONTEND_ID,
    FRONTEND_VERSION, PYTHON_SYNTAX, JAVASCRIPT_SYNTAX,
)
from .limits import Limits
from .frontends.base import Options, require_python_runtime

ARTIFACT_SCHEMAS = frozenset((
    "se.node_record/1", "se.edge_record/1", "se.index_record/1", "se.diagnostic_record/1",
    "se.directory_index/1", "se.coverage/1", "se.factset_header/1",
    "se.checkpoint/1", "se.result_envelope/1",
))


@dataclass(frozen=True)
class RawInputs:
    job: bytes
    manifest: bytes
    inventory: bytes
    policy: bytes
    budget: bytes
    capability: bytes
    frontends: tuple[bytes, ...]


@dataclass(frozen=True)
class Launch:
    admission: ep.AdmissionContext
    artifacts: ep.ArtifactContext
    stream_id: str


@dataclass(frozen=True)
class Accepted:
    job: ep.ValidatedRecord
    manifest: ep.ValidatedRecord
    inventory: ep.ValidatedRecord
    policy: ep.ValidatedRecord
    budget: ep.ValidatedRecord
    capability: ep.ValidatedRecord
    frontends: tuple[ep.ValidatedRecord, ...]
    launch: Launch
    limits: Limits
    options: Options


# 只接受当前声明的公共协议包、协议号及基线组合，不静默兼容其他版本。
def require_public_identity():
    if (ep.PACKAGE_VERSION, ep.PROTOCOL_VERSION, ep.BASELINE_ID) != (
        PUBLIC_PACKAGE_VERSION, PUBLIC_PROTOCOL_VERSION, PUBLIC_BASELINE,
    ):
        raise ep.ProtocolError(ep.ErrorCode.VERSION_UNSUPPORTED, "$engine_protocol", "D56 public package required")


# 逐份解码并核任务、清单、能力、预算和前端组合；管理输出域、生产者和授权实现必须精确匹配。
def admit(raw: RawInputs, launch: Launch) -> Accepted:
    require_public_identity()
    if (type(raw) is not RawInputs or type(launch) is not Launch or
            type(launch.admission) is not ep.AdmissionContext or
            type(launch.artifacts) is not ep.ArtifactContext):
        raise ep.ProtocolError(ep.ErrorCode.SCHEMA_INVALID, "$inputs", "exact byte inputs and trusted M launch required")
    values = {}
    schemas = {
        "job": "se.engine_job_index/1", "manifest": "se.analysis_manifest/1",
        "inventory": "se.source_inventory/1", "policy": "se.policy_view/1",
        "budget": "se.budget_view/1", "capability": "se.capability_release_view/1",
    }
    first = ep.loads_canonical(raw.job, max_bytes=1_048_576)
    if type(first) is not dict or first.get("task_kind") != "index":
        raise ep.ProtocolError(ep.ErrorCode.TASK_NOT_ENABLED, "$job.task_kind", "E1 is index-only")
    for field, schema in schemas.items():
        limit = 16_777_216 if field in ("manifest", "inventory") else 1_048_576
        values[field] = ep.decode(schema, getattr(raw, field), max_bytes=limit)
    if type(raw.frontends) is not tuple or len(raw.frontends) > 2:
        raise ep.ProtocolError(ep.ErrorCode.SCHEMA_INVALID, "$frontends", "bounded exact frontend bytes required")
    frontends = tuple(ep.decode("se.frontend_descriptor/1", x) for x in raw.frontends)
    plain = {k: x.as_dict() for k, x in values.items()}
    descriptors = [x.as_dict() for x in frontends]
    ep.validate_index_job(
        plain["job"], manifest=plain["manifest"], inventory=plain["inventory"],
        policy=plain["policy"], budget=plain["budget"], capability=plain["capability"],
        frontends=descriptors, context=launch.admission,
    )
    limits = Limits.from_budget(plain["budget"])
    context = launch.artifacts
    ep.assert_binding(context.binding, plain["job"])
    if (context.producer_id, context.producer_version) != (ENGINE_ID, ENGINE_VERSION):
        raise ep.ProtocolError(ep.ErrorCode.ARTIFACT_INTEGRITY, "$launch", "producer identity differs")
    if not context.output_prefix.startswith("out/") or not context.output_prefix.endswith("/"):
        raise ep.ProtocolError(ep.ErrorCode.SCHEMA_INVALID, "$launch", "owned out prefix required")
    ep.validate_path(context.output_prefix[:-1])
    if (type(context.max_total_bytes) is not int or not 1 <= context.max_total_bytes <= limits.max_evidence_bytes or
            type(context.max_members) is not int or not 1 <= context.max_members <= limits.max_members):
        raise ep.ProtocolError(ep.ErrorCode.BUDGET_LIMIT, "$launch", "artifact supervisor exceeds approved budget")
    if context.allowed_schemas != frozenset(plain["policy"]["allowed_artifact_schemas"]) or not ARTIFACT_SCHEMAS <= context.allowed_schemas:
        raise ep.ProtocolError(ep.ErrorCode.REFERENCE_UNAUTHORIZED, "$launch", "required artifact shapes not approved")
    if not isinstance(launch.stream_id, str) or not launch.stream_id or len(launch.stream_id) > 128:
        raise ep.ProtocolError(ep.ErrorCode.SCHEMA_INVALID, "$stream_id", "immutable M stream identity required")
    analyzer = ep.validate("se.object_ref/1", dict(context.analyzer_ref)).as_dict()
    ep.assert_binding(analyzer, plain["job"], job=False)
    release = plain["capability"]
    if analyzer["object_kind"] != "implementation" or analyzer not in release["implementation_refs"]:
        raise ep.ProtocolError(ep.ErrorCode.REFERENCE_UNAUTHORIZED, "$analyzer", "implementation not in approved release")
    dependencies = [dict(x) for x in context.dependency_refs]
    if dependencies != release["dependency_refs"]:
        raise ep.ProtocolError(ep.ErrorCode.REFERENCE_UNAUTHORIZED, "$dependencies", "launch/release dependencies differ")
    minor = 12
    for desc in descriptors:
        if desc["implementation_ref"] not in release["implementation_refs"] or desc["frontend_version"] != FRONTEND_VERSION:
            raise ep.ProtocolError(ep.ErrorCode.CAPABILITY_NOT_ADMITTED, "$frontend", "implementation/revision not selected")
        syntax = desc["declared_syntax"]
        if desc["language"] == "python":
            if desc["frontend_id"] != PYTHON_FRONTEND_ID or len(syntax) != 1 or syntax[0] not in PYTHON_SYNTAX:
                raise ep.ProtocolError(ep.ErrorCode.VERSION_UNSUPPORTED, "$python.syntax", "select one Python 3.8-3.12 grammar")
            minor = int(syntax[0].rsplit(".", 1)[1])
        elif desc["frontend_id"] != JAVASCRIPT_FRONTEND_ID or tuple(syntax) != JAVASCRIPT_SYNTAX:
            raise ep.ProtocolError(ep.ErrorCode.VERSION_UNSUPPORTED, "$javascript.syntax", "exact JS ESM/CommonJS/JSX descriptor required")
    require_python_runtime()
    return Accepted(**values, frontends=frontends, launch=launch, limits=limits,
                    options=Options(minor, plain["job"]["index_options"]["include_declarations"]))


# 只读原任务明确授权的前序factset闭包，核每个目录／页字节与读授权，拒绝额外未解释输入成员。
def read_previous(job: dict, read_context: ep.ReadContext, artifact_reader, budget):
    """Read only the exact M-granted committed previous factset closure, not source."""
    previous = job["index_options"]["previous_factset_ref"]
    if previous is None:
        return None
    refs = {x["relative_path"]: x for x in job["input_artifacts"]}
    if len(refs) != len(job["input_artifacts"]):
        raise ep.ProtocolError(ep.ErrorCode.ARTIFACT_INTEGRITY, "$cache", "duplicate cache path")
    roots = [x for x in refs.values() if x["kind"] == "factset_header"
             and x["sha256"] == previous["sha256"] and x["bytes"] == previous["bytes"]]
    if len(roots) != 1:
        raise ep.ProtocolError(ep.ErrorCode.ARTIFACT_INTEGRITY, "$cache", "previous root not unique")
    used = set()
    read_bytes = 0

    # 每个引用须位于确切输入目录且被读授权覆盖；唯一成员累计读取预算，摘要相同不自行产生权限。
    def read(reference, limit):
        nonlocal read_bytes
        budget.poll()
        if refs.get(reference["relative_path"]) != reference:
            raise ep.ProtocolError(ep.ErrorCode.REFERENCE_UNAUTHORIZED, "$cache", "member not in exact input catalog")
        ep.require_read(reference, job["read_grants"], job, read_context)
        data = artifact_reader(reference, min(reference["bytes"], limit))
        ep.verify_ref_bytes(reference, data)
        if reference["relative_path"] not in used:
            read_bytes += len(data)
            if read_bytes > budget.limits.max_evidence_bytes:
                from .limits import Interrupted
                raise Interrupted("cache_input_bytes")
        used.add(reference["relative_path"])
        return data

    header = ep.decode("se.factset_header/1", read(roots[0], 16_777_216), max_bytes=16_777_216).as_dict()
    ep.verify_previous_factset(job, header, read_context)
    producer = roots[0]
    prefix = producer["relative_path"].rsplit("/", 1)[0] + "/"
    ctx = ep.ArtifactContext(
        ep.binding_dict(header), prefix, ARTIFACT_SCHEMAS, producer["producer_id"],
        producer["producer_version"], header["analyzer_ref"], tuple(header["dependency_refs"]),
        budget.limits.max_evidence_bytes, budget.limits.max_members,
    )
    fields = {"node_directory_ref": "node", "edge_directory_ref": "edge",
              "index_directory_ref": "index", "diagnostics_directory_ref": "diagnostic"}
    for field, kind in fields.items():
        directory_ref = header[field]
        ep.validate_artifact_ref(directory_ref, ctx)
        directory = ep.decode("se.directory_index/1", read(directory_ref, 16_777_216), max_bytes=16_777_216).as_dict()
        if directory["factset_id"] != header["id"] or directory["record_kind"] != kind:
            raise ep.ProtocolError(ep.ErrorCode.ARTIFACT_INTEGRITY, "$cache", "directory belongs to another factset")
        for member in directory["members"]:
            reference = refs.get(member["path"])
            if reference is None or reference["kind"] != directory["record_kind"] + "_page" or any(
                reference[k] != member[k] for k in ("bytes", "sha256")
            ) or reference["artifact_schema"] != member["record_schema"]:
                raise ep.ProtocolError(ep.ErrorCode.ARTIFACT_INTEGRITY, "$cache", "cache page identity differs")
            ep.validate_artifact_ref(reference, ctx)

        def page_reader(path, limit):
            return read(refs[path], limit)

        ep.verify_directory(directory, page_reader, ctx)
    if header["coverage_ref"]["artifact_schema"] != "se.coverage/1" or header["coverage_ref"]["kind"] != "coverage":
        raise ep.ProtocolError(ep.ErrorCode.ARTIFACT_INTEGRITY, "$cache", "wrong previous coverage reference")
    ep.decode("se.coverage/1", read(header["coverage_ref"], 16_777_216), max_bytes=16_777_216)
    if used != set(refs):
        raise ep.ProtocolError(ep.ErrorCode.REFERENCE_UNAUTHORIZED, "$cache", "unexplained cache input members")
    return header
