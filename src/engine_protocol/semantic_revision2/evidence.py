# 第2版原字节与静态证据闭合；外部原记录所属根保留，判据修订与旧事实存档分开。
"""Raw-source and noncircular static evidence closure, not runtime confirmation."""

from dataclasses import dataclass
from graphlib import TopologicalSorter, CycleError
from engine_protocol.sources import PreparedSource, make_source_view, validate_prepared_span
from engine_protocol.errors import ProtocolError as B1ProtocolError
from engine_protocol.semantic.records import RecordLike, RefValue, checked, digest, canonical, binding_equal, scope_seed_digest
from engine_protocol.semantic.references import (reference, verify_ref_bytes, verify_record_ref, require_read,
                         require_record_read, wrap_ref, TrustedAdmissionContext)
from engine_protocol.semantic.legacy_b1 import LegacyFactsetMaterial, validate_legacy_factset
from engine_protocol.semantic.schema_registry import decode, validate_support
from engine_protocol.semantic.errors import SemanticErrorCode as E, SemanticProtocolError, fail, from_b1
from engine_protocol.semantic.versions import RECORD_SCHEMAS, MAX_MEMBERS, MAX_EVIDENCE_BYTES


# Wire/data types are the EXACT original objects. A copied dataclass would
# break explicit isinstance/type boundaries even with identical fields.
from engine_protocol.semantic.evidence import SourceEntry, ExternalFactsetMaterial


# 源域支持完整不等于参数常量已知：仅身份式parameter/read/assign/return允许唯一constant_value_unknown，其他Top／未初始化／字段歧义仍拒绝。
def source_support_complete(row, source):
    """Exact source support, NOT a claim that the parameter's value is known.

    Only identity-like data movement may retain constant Top. Other precision
    loss, Top reference domains, maybe/uninitialized data and field ambiguity
    still reject a complete path. The ordinary byte/scope/edge guards also run.
    """
    if (row.get('schema') != 'se.semantic_operation_record/1' or
            row.get('processing_state') != 'complete' or row.get('precision_loss_refs') or
            row.get('op') not in ('parameter', 'read', 'assign', 'return')):
        return False
    value = row.get('value', {})
    if value.get('initialization') != 'initialized' or value.get('field_depth') != 0:
        return False
    for name in ('sources', 'points_to', 'function_refs'):
        if value.get(name, {}).get('kind') != 'finite':
            return False
    if source not in value['sources']['items']:
        return False
    unknown = set(value.get('unknown_reasons', ()))
    return (not unknown and value.get('constants') is not None or
            unknown == {'constant_value_unknown'} and value.get('constants') is None)


def _record_key(row: dict) -> tuple[str, str, str]:
    kind = next((k for k, sid in RECORD_SCHEMAS.items() if sid == row.get("schema")), None)
    if kind is None:
        fail(E.PROVENANCE_UNCLOSED, "$record", "not a semantic fact record")
    return row["factset_id"], kind, row["id"]


def _record_refs(value: object):
    if type(value) is dict:
        if value.get("schema") == "se.semantic_record_ref/1":
            yield checked(value).as_dict()
        else:
            for item in value.values():
                yield from _record_refs(item)
    elif type(value) is list:
        for item in value:
            yield from _record_refs(item)


# 完整核外部根、目录、成员及读取许可，相同事实集ID不得指向两个不同根。
def _external(external_records: tuple, *, context, grants):
    index = {}
    roots = {}
    for material in external_records:
        if isinstance(material, LegacyFactsetMaterial):
            receipt = validate_legacy_factset(material, grants=grants, context=context)
            fset = receipt.header["id"]
            root_key = digest(receipt.header_ref)
            if fset in roots and roots[fset] != root_key:
                fail(E.PROVENANCE_UNCLOSED, "$external", "ambiguous external factset ID")
            roots[fset] = root_key
            for kind, rid, row in receipt.records:
                index[(fset, kind, rid)] = (row, root_key, True)
        elif isinstance(material, ExternalFactsetMaterial):
            from engine_protocol.semantic.artifacts import verify_directory
            require_read(material.header_ref, grants=grants, context=context)
            verify_ref_bytes(material.header_ref, material.header_bytes)
            header = decode("se.semantic_factset_header/1", material.header_bytes).as_dict()
            verify_record_ref(material.header_ref, header)
            require_read(header["directory_ref"], grants=grants, context=context)
            verify_ref_bytes(header["directory_ref"], material.directory_bytes)
            directory = decode("se.semantic_directory_index/1", material.directory_bytes)
            verify_record_ref(header["directory_ref"], directory)
            if len(material.members) > MAX_MEMBERS or sum(len(raw) for _, raw in material.members) > MAX_EVIDENCE_BYTES:
                fail(E.BUDGET_LIMIT, "$external", "external evidence bound")
            by_key = {}
            for ref, raw in material.members:
                require_read(ref, grants=grants, context=context)
                verify_ref_bytes(ref, raw)
                if digest(reference(ref)) in by_key:
                    fail(E.ARTIFACT_INTEGRITY, "$external", "duplicate external material")
                by_key[digest(reference(ref))] = raw
            def reader(ref, limit):
                raw = by_key.get(digest(reference(ref)))
                if raw is None or len(raw) > limit:
                    fail(E.ARTIFACT_INTEGRITY, "$external", "exact external member absent")
                return raw
            seed_raw = reader(header["scope_seed_ref"], 1_048_576)
            seed = decode("se.semantic_scope_seed/1", seed_raw)
            verify_record_ref(header["scope_seed_ref"], seed)
            if header["factset_id"] != "semantic." + scope_seed_digest(seed):
                fail(E.PROVENANCE_UNCLOSED, "$external", "external scope seed differs")
            binding_equal(seed["binding"], header["binding"])
            if directory["factset_id"] != header["factset_id"]:
                fail(E.PROVENANCE_UNCLOSED, "$external", "external directory differs")
            records = verify_directory(directory, member_bytes=reader, context=context, grants=grants)
            fset = header["factset_id"]
            root_key = digest(reference(material.header_ref))
            if fset in roots and roots[fset] != root_key:
                fail(E.PROVENANCE_UNCLOSED, "$external", "ambiguous external factset ID")
            roots[fset] = root_key
            for rec in records:
                row = rec.as_dict()
                if row["schema"] in RECORD_SCHEMAS.values():
                    index[_record_key(row)] = (row, root_key, False)
        else:
            fail(E.SCHEMA_INVALID, "$external", "typed complete external material required")
    return index


class _EvidenceIndex(dict):
    """Verified original header roots, not caller-authorized identity aliases."""


# 保留已核外部根引用，用于原外部事实内部local引用的当前授权检查；不建立调用者任意身份别名。
def _index(local_records, external_records, context, grants):
    local = {}
    for raw in local_records:
        row = checked(raw).as_dict()
        if row["schema"] not in RECORD_SCHEMAS.values():
            continue
        binding_equal(row["binding"], context.current_binding)
        key = _record_key(row)
        if key in local:
            fail(E.PROVENANCE_UNCLOSED, "$records", "duplicate record identity")
        local[key] = (row, None, False)
    external = _external(external_records, context=context, grants=grants)
    if local.keys() & external.keys():
        fail(E.PROVENANCE_UNCLOSED, "$records", "local/external identity collision")
    result = _EvidenceIndex({**external, **local})
    result.root_refs = {digest(reference(m.header_ref)): m.header_ref for m in external_records
                        if isinstance(m, ExternalFactsetMaterial)}
    return result


# local引用在其原所属root中解析，外部root还要临时构造external授权核当前根／记录种类；原wire记录不改写。
def _resolve(ref, index, *, own_factset, context, grants, own_root=None):
    value = require_record_read(ref, grants=grants, context=context).as_dict()
    target = value["target"]
    if value["variant"] == "legacy_b1":
        inner = target["record_ref"]
        key = inner["factset_id"], inner["record_kind"], inner["record_id"]
        wanted_root = digest(target["factset_ref"])
    else:
        key = target["factset_id"], target["record_kind"], target["record_id"]
        wanted_root = own_root if value["variant"] == "local" else digest(target["header_ref"])
    entry = index.get(key)
    if entry is None or entry[1] != wanted_root:
        fail(E.PROVENANCE_UNCLOSED, "$record_ref", "record absent or from another exact root")
    if value["variant"] == "local" and key[0] != own_factset:
        fail(E.SCOPE_MISMATCH, "$record_ref", "local ref crosses factset")
    if value["variant"] == "local" and own_root is not None:
        # Resolve in the original containing root, while retaining CURRENT exact
        # header/kind authorization. This temporary check does not rewrite the
        # original local RecordRef or reserialize any external material.
        root_ref = index.root_refs.get(own_root)
        if root_ref is None:
            fail(E.PROVENANCE_UNCLOSED, "$record_ref", "verified owning root absent")
        authorization = {"schema": "se.semantic_record_ref/1", "protocol_version": "1.1.0-rc1",
                         "variant": "external", "target": {**target, "header_ref": root_ref}}
        require_record_read(authorization, grants=grants, context=context)
    return key, entry[0]


# 唯一源码描述与实际原字节支持区间／锚点，派生前提沿原所属root解析，不凭路径文本补原件。
def _origin(origin, *, source_entries, source_bytes, index, own_factset, context, grants, own_root=None):
    value = checked(origin, "se.semantic_origin/1").as_dict()
    kind, body = value["kind"], value["value"]
    if kind == "derived":
        require_read(body["algorithm_ref"], grants=grants, context=context)
        for ref in body["premise_refs"]:
            _resolve(ref, index, own_factset=own_factset, context=context, grants=grants, own_root=own_root)
    elif kind in ("source_span", "diagnostic_anchor", "source_file"):
        point = body.get("span", body.get("anchor", body))
        path = point["path"]
        matches = [x for x in source_entries if isinstance(x, SourceEntry) and x.path == path
                   and (kind == "source_file" and x.content_ref == body["content_ref"]
                        or kind != "source_file" and x.inventory_entry_ref == body["entry_ref"])]
        if len(matches) != 1:
            fail(E.ORIGIN_INVALID, "$origin", "unique approved raw source absent")
        entry = matches[0]
        raw = entry.raw_bytes if entry.raw_bytes is not None else source_bytes.get(path)
        if type(raw) is not bytes:
            fail(E.ORIGIN_INVALID, "$origin", "explicit raw source bytes absent")
        validate_support("B1InventoryEntryRef", entry.inventory_entry_ref)
        require_read(entry.content_ref, grants=grants, context=context)
        inv = {"family": "b1_object", "object": entry.inventory_entry_ref["source_inventory_ref"]}
        require_read(inv, grants=grants, context=context)
        verify_ref_bytes(entry.content_ref, raw)
        expected = entry.inventory_entry_ref
        if expected["path"] != path or expected["bytes"] != len(raw) or expected["sha256"] != entry.content_ref["object"]["sha256"]:
            fail(E.ORIGIN_INVALID, "$origin", "source entry identity differs")
        if kind == "source_file":
            if body["content_ref"] != entry.content_ref:
                fail(E.ORIGIN_INVALID, "$origin", "file origin content differs")
        else:
            if body["entry_ref"] != expected:
                fail(E.ORIGIN_INVALID, "$origin", "origin inventory entry differs")
            binding_equal(point, entry.content_ref["object"], snapshot=True)
            try:
                make_source_view(raw, language=entry.language)
                prepared = PreparedSource({k: point[k] for k in ("workspace_id", "project_id", "snapshot_id")},
                                          path, raw, expected["sha256"],
                                          tuple([0] + [i + 1 for i, byte in enumerate(raw) if byte == 10]))
                if kind == "source_span":
                    validate_prepared_span(point, prepared)
                elif point["file_sha256"] != expected["sha256"] or prepared.point(point["offset"]) != (point["line"], point["column_byte"]):
                    fail(E.ORIGIN_INVALID, "$anchor", "anchor point differs")
            except B1ProtocolError as error:
                raise SemanticProtocolError(E.ORIGIN_INVALID, "$origin", "B1 raw location rejected") from error
    else:
        require_read(body["input_ref"], grants=grants, context=context)
    return checked(value)


# 只核单个来源，不能替代整个事实集、推导图及见证路径闭合。
def validate_origin(origin: RecordLike, *, source_entries: tuple[SourceEntry, ...],
                     source_bytes: dict[str, bytes], local_records: tuple[RecordLike, ...],
                     external_records: tuple, context: TrustedAdmissionContext, grants: tuple):
    index = _index(local_records, external_records, context, grants)
    own = next((k[0] for k, v in index.items() if v[1] is None), "no_local_records")
    return _origin(origin, source_entries=source_entries, source_bytes=source_bytes,
                   index=index, own_factset=own, context=context, grants=grants)


# 旧B1事实仍作保留叶；B2前提、类型、模型及来源逐条闭合并核无环，不借新修订重写旧证据。
# 完整见证路径要求原参数根、逐步支持、范围与预算均成立；有缺口或未展开摘要不得自称完整。
def validate_evidence_closure(records: tuple[RecordLike, ...], *, external_records: tuple,
                              source_entries: tuple[SourceEntry, ...], model_bundle: RecordLike,
                              context: TrustedAdmissionContext, grants: tuple,
                              source_bytes: dict[str, bytes] | None = None):
    # Raw bytes are an explicit M-only API argument; never resolve a source path.
    from engine_protocol.semantic.errors import SemanticProtocolError
    bundle = checked(model_bundle, "se.semantic_model_bundle/1").as_dict()
    for model_ref in bundle["descriptor_refs"]:
        revision_digest = model_ref["object"]["sha256"]
        if revision_digest in context.withdrawn_model_digests:
            fail(E.MODEL_WITHDRAWN, "$proof", "model was withdrawn before current projection")
        if revision_digest not in context.allowed_model_digests:
            fail(E.MODEL_NOT_ALLOWED, "$proof", "model not allowed in current projection")
    index = _index(records, external_records, context, grants)
    local_fsets = {k[0] for k, v in index.items() if v[1] is None}
    if len(local_fsets) > 1:
        fail(E.SCOPE_MISMATCH, "$facts", "multiple local factsets")
    graph = {}
    witness_counts = {}
    for key, (row, root, legacy) in index.items():
        if legacy:
            # B1 originals are retained leaves, not upgraded to precise B2 proof steps.
            graph[key] = set()
            continue
        for ref in _record_refs(row):
            _resolve(ref, index, own_factset=key[0], context=context, grants=grants, own_root=root)
        for name in ("unit_ref", "parent_unit_ref"):
            if row.get(name) is not None:
                target = _resolve(row[name], index, own_factset=key[0], context=context, grants=grants, own_root=root)[1]
                if target.get("schema") != "se.semantic_unit_record/1":
                    fail(E.PROVENANCE_UNCLOSED, "$unit_ref", "target kind differs")
        if row["schema"] == "se.semantic_control_edge_record/1":
            for name in ("from_block_ref", "to_block_ref"):
                target = _resolve(row[name], index, own_factset=key[0], context=context, grants=grants, own_root=root)[1]
                if target.get("schema") != "se.semantic_cfg_block_record/1":
                    fail(E.PROVENANCE_UNCLOSED, "$control", "target is not CFG block")
        _origin(row["origin"], source_entries=source_entries, source_bytes=source_bytes or {},
                index=index, own_factset=key[0], context=context, grants=grants, own_root=root)
        if row["schema"] == "se.semantic_operation_record/1" and row["op"] not in ("opaque", "suspend") and row["origin"]["kind"] in ("diagnostic_anchor", "source_file", "unlocated"):
            fail(E.ORIGIN_INVALID, "$operation", "non-value origin cannot support value operation")
        if row["schema"] == "se.semantic_dependency_record/1" and row["certainty"] == "exact_static":
            if not row["premise_refs"] or row["origin"]["kind"] == "unlocated":
                fail(E.PROVENANCE_UNCLOSED, "$dependency", "exact claim lacks premises")
        parents = list(row.get("premise_refs", ()))
        if row["origin"]["kind"] == "derived":
            parents += row["origin"]["value"]["premise_refs"]
        graph[key] = {_resolve(ref, index, own_factset=key[0], context=context, grants=grants, own_root=root)[0] for ref in parents}
        for model_ref in row.get("model_refs", ()):
            if model_ref not in bundle["descriptor_refs"]:
                fail(E.MODEL_NOT_ALLOWED, "$facts", "unfrozen model in proof")
        if row.get("model_ref") is not None and row["model_ref"] not in bundle["descriptor_refs"]:
            fail(E.MODEL_NOT_ALLOWED, "$effect", "unfrozen model effect")
        if row["schema"] == "se.semantic_witness_path_record/1":
            if row["complete_source_support"] and (row["gap_refs"] or row["precision_loss_refs"] or row["processing_state"] != "complete"):
                fail(E.PROVENANCE_UNCLOSED, "$witness", "complete support despite gap")
            query = _resolve(row["query_ref"], index, own_factset=key[0], context=context, grants=grants, own_root=root)[1]
            if query.get("schema") != "se.semantic_witness_query_record/1":
                fail(E.PROVENANCE_UNCLOSED, "$witness", "wrong query kind")
            query_key = digest(row["query_ref"])
            witness_counts[query_key] = witness_counts.get(query_key, 0) + 1
            if witness_counts[query_key] > query["max_paths"]:
                fail(E.BUDGET_LIMIT, "$witness", "per-query path count exceeded")
            if len(row["step_refs"]) > query["max_steps"]:
                fail(E.BUDGET_LIMIT, "$witness", "query step budget")
            if row["complete_source_support"]:
                steps = row["step_refs"]
                if not steps or steps[0] != query["source_token_ref"] or steps[-1] != query["destination_ref"]:
                    fail(E.PROVENANCE_UNCLOSED, "$witness", "source/destination path mismatch")
                first_key, first = _resolve(steps[0], index, own_factset=key[0], context=context, grants=grants, own_root=root)
                if index[first_key][2] or first.get("schema") != "se.semantic_operation_record/1" or first.get("op") != "parameter":
                    fail(E.PROVENANCE_UNCLOSED, "$witness", "source root is not a proved B2 parameter")
                if not source_support_complete(first, query['source_token_ref']):
                    fail(E.PROVENANCE_UNCLOSED, "$witness", "source root support is incomplete")
                for left, right in zip(steps, steps[1:]):
                    lk = _resolve(left, index, own_factset=key[0], context=context, grants=grants, own_root=root)[0]
                    rk, rr = _resolve(right, index, own_factset=key[0], context=context, grants=grants, own_root=root)
                    right_parents = list(rr.get("premise_refs", ()))
                    if rr.get("origin", {}).get("kind") == "derived":
                        right_parents += rr["origin"]["value"]["premise_refs"]
                    if index[rk][2] or (lk not in graph.get(rk, set()) and left not in right_parents):
                        fail(E.PROVENANCE_UNCLOSED, "$witness", "unsupported consecutive proof step")
                    if not source_support_complete(rr, query['source_token_ref']):
                        fail(E.PROVENANCE_UNCLOSED, "$witness", "unknown step claimed precise")
            prior_depth = 0
            for transition in row["summary_expansions"]:
                edge = _resolve(transition["edge_ref"], index, own_factset=key[0], context=context, grants=grants, own_root=root)[1]
                if (edge.get("schema") != "se.semantic_dependency_record/1"
                        or edge.get("summary_transition") != transition
                        or transition["edge_ref"] not in row["transition_refs"]):
                    fail(E.PROVENANCE_UNCLOSED, "$witness", "no edge-specific summary transition")
                if transition["enter_depth"] != prior_depth + 1 or transition["enter_depth"] > query["max_summary_depth"]:
                    fail(E.BUDGET_LIMIT, "$witness", "summary explanation depth")
                if row["complete_source_support"] and transition["unexpanded_reason"] is not None:
                    fail(E.PROVENANCE_UNCLOSED, "$witness", "unexpanded path claimed complete")
                prior_depth = transition["enter_depth"]
    try:
        tuple(TopologicalSorter(graph).static_order())
    except CycleError as error:
        raise SemanticProtocolError(E.PROVENANCE_UNCLOSED, "$proof", "circular evidence support") from error
    return tuple(checked(r) for r in records)
