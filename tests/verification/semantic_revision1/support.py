"""Literal benign records; complete serialized originals, not an ID-only mock."""
import copy
from dataclasses import replace
import engine_protocol.semantic_revision1 as ep
from verification.semantic_protocol_v1.support import (
    nominal, fact, local, seed, rid, obj, wire, literal, dh, content,
    source_entry, grant_context, evidence_args, refs_in, PRODUCER)


def external_case(kinds=("unit", "operation"), mutate=None):
    c = nominal()
    j = c["job"]
    scope = wire("se.semantic_scope_seed/1", binding=j["binding"], factset_id="pending",
        source_manifest_ref=j["manifest_ref"],
        **{k:j[k] for k in ("plan_ref", "expectation_source_refs", "implementation_ref",
            "budget_ref", "frontend_refs", "model_bundle_ref", "e1_factset_refs", "policy_ref")},
        release_ref=j["capability_release_ref"])
    fset = "semantic." + ep.scope_seed_digest(scope)
    scope["factset_id"] = fset
    rows = [fact(k) for k in kinds]
    mapping = {}
    for row in rows:
        old = row["id"]
        row["binding"] = dict(j["binding"])
        row["factset_id"] = fset
        row["identity_seed"].update(binding=dict(j["binding"]), factset_id=fset)
        row["id"] = rid(row["identity_seed"])
        mapping[old] = row["id"]
    def remap(value):
        if isinstance(value,dict):
            if value.get("schema") == "se.semantic_record_ref/1" and value["variant"] == "local":
                value["target"].update(factset_id=fset, record_id=mapping[value["target"]["record_id"]])
            else:
                for item in value.values(): remap(item)
        elif isinstance(value,list):
            for item in value: remap(item)
    remap(rows)
    if mutate: mutate(rows)
    parts = [(obj(scope), literal(scope))]
    members = []
    for kind in sorted(set(kinds)):
        records = sorted((r for r in rows if r["identity_seed"]["record_kind"] == kind), key=lambda r:r["id"])
        raw = b"".join(literal(r)+b"\n" for r in records)
        path = "facts/"+kind+".jsonl"
        artifact = ep.make_artifact_ref(binding=j["binding"],kind=kind,relative_path=path,
            data=raw,artifact_schema=records[0]["schema"],producer=PRODUCER)
        parts.append((ep.wrap_ref(artifact),raw))
        members.append(wire("se.semantic_directory_member/1",relative_path=path,record_kind=kind,
            artifact_schema=records[0]["schema"],bytes=len(raw),sha256=dh_bytes(raw),records=len(records),
            first_id=records[0]["id"],last_id=records[-1]["id"],producer=PRODUCER,encoding="canonical_jsonl"))
    directory=wire("se.semantic_directory_index/1",binding=j["binding"],id="directory.revision",
        factset_id=fset,member_count=len(members),members=members,evidence_bytes=sum(x["bytes"] for x in members))
    header=wire("se.semantic_factset_header/1",binding=j["binding"],id=fset,factset_id=fset,
        source_manifest_ref=j["manifest_ref"],
        **{k:j[k] for k in ("plan_ref","expectation_source_refs","implementation_ref","budget_ref",
                           "frontend_refs","model_bundle_ref","e1_factset_refs")},
        scope_seed_ref=obj(scope),population_ref=content(),coverage_ref=content(),directory_ref=obj(directory),
        processing_state="complete",static_only=True,stop_reason=None)
    mat=ep.ExternalFactsetMaterial(obj(header),literal(header),literal(directory),tuple(parts))
    entry,_=source_entry()
    refs=[mat.header_ref,obj(directory),*[r for r,_ in parts],entry.content_ref,
          {"family":"b1_object","object":entry.inventory_entry_ref["source_inventory_ref"]}]
    grants,ctx=grant_context(refs,binding=j["binding"])
    args=dict(external_records=(mat,),source_entries=(entry,),source_bytes={entry.path:entry.raw_bytes},
              model_bundle=c["model"],context=ctx,grants=grants)
    return mat,args,rows


def dh_bytes(raw):
    import hashlib
    return hashlib.sha256(raw).hexdigest()


def check(args):
    return ep.validate_evidence_closure((),**args)
