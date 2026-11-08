# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Independent benign wire builders. Synthetic M facts never leave this suite."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

import engine_protocol as b1
import engine_protocol.semantic as ep
from engine_protocol.semantic.records import digest as subject_digest

ROOT = Path(__file__).resolve().parents[3]
FIXTURES = Path(__file__).with_name("fixtures")
S = {"workspace_id": "w.benign", "project_id": "p.benign", "snapshot_id": "s.benign"}
B = {**S, "run_id": "r.benign", "job_id": "j.benign", "attempt_id": "a.benign", "manifest_sha256": "0" * 64}
PRODUCER = {"id": "author.benign", "version": "0.1.0-rc1", "protocol_version": "1.1.0-rc1"}
NOW = "2026-11-01T00:00:00.000Z"
ALG = {'blocks_per_function':4096,'call_string':2,'call_targets_including_unknown':128,'constants':8,'contexts_including_overflow':8,'diagnostics':10000,'edges_shared':1000000,'explanation_depth':5,'field_depth':3,'fields':32,'file_bytes':2097152,'file_parse_and_lower_ms':5000,'files':5000,'functions':10000,'inventory_bytes':104857600,'nodes_shared':500000,'operations_per_function':16384,'parse_work_bytes':104857600,'pending':100000,'points_to':16,'poll_items':1000,'poll_ms':100,'recursive_started_rounds':8,'sources':64,'state_publications':64,'transfers':1000000,'traversal_depth':256,'wall_ms':1200000,'witness_paths':8,'witness_steps':256}
TRANSPORT = {'control_stream_bytes':8388608,'evidence_bytes':536870912,'line_bytes_including_lf':65536,'members':4096,'page_bytes':1048576,'page_records':2000,'scratch_bytes':134217728,'stderr_bytes':1048576}
OS = {'cpu_millis':2000,'memory_bytes':1073741824,'pids':64}


def literal(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def dh(value):
    return sha(literal(value))


def ss(values):
    return sorted(values, key=literal)


def wire(sid, **fields):
    return {"schema": sid, "protocol_version": "1.1.0-rc1", **fields}


def content(raw=b"value = 1\n", cid="c.benign"):
    return {"family": "b1_content", "object": {"schema": "se.content_ref/1", "protocol_version": "1.0.0-rc1", **S,
            "content_id": cid, "bytes": len(raw), "sha256": sha(raw)}}


def old_object(value, kind):
    return {"family": "b1_object", "object": {"schema": "se.object_ref/1", "protocol_version": "1.0.0-rc1", **S,
            "object_kind": kind, "object_id": value["id"], "object_schema": value["schema"],
            "bytes": len(literal(value)), "sha256": dh(value)}}


def obj(value):
    scope = {"kind": "attempt", "binding": value["binding"]} if "binding" in value else {"kind": "snapshot", "snapshot": value["snapshot"]}
    return {"family": "b2_object", "object": wire("se.semantic_object_ref/1", scope=scope,
            object_kind=value["schema"].split("/")[0].removeprefix("se.semantic_"), object_id=value.get("id", value.get("factset_id")),
            object_schema=value["schema"], bytes=len(literal(value)), sha256=dh(value), producer=copy.deepcopy(PRODUCER))}


def refs_in(value):
    if type(value) is dict:
        if set(value) == {"family", "object"}:
            yield value
        else:
            for v in value.values():
                yield from refs_in(v)
    elif type(value) is list:
        for v in value:
            yield from refs_in(v)


def grant_context(refs, *, binding=None, plan_hashes=(), release_hashes=(), licenses=(), models=(), deviations=()):
    binding = dict(binding or B)
    refs = ss(list({dh(r): r for r in refs}.values()))
    grant = wire("se.semantic_read_grant/1", binding=binding, id="grant.benign", purpose="engineering_evaluate",
                 allowed_refs=refs, allowed_record_kinds=sorted(["unit", "operation", "cfg_block", "control_edge", "dependency", "summary", "effect", "diagnostic", "witness_query", "witness_path", "precision_loss", "solve_group", "node", "edge", "index"]),
                 issued_at="2026-10-31T00:00:00.000Z", expires_at="2026-11-02T00:00:00.000Z")
    context = ep.TrustedAdmissionContext(NOW, binding, trusted_plan_digests=frozenset(plan_hashes),
        trusted_capability_digests=frozenset(release_hashes), trusted_license_digests=frozenset(dh(x) for x in licenses),
        allowed_model_digests=frozenset(models), trusted_deviation_digests=frozenset(dh(x) for x in deviations),
        trusted_grant_digests=frozenset([dh(grant)]),
        committed_artifact_digests=frozenset(dh(x) for x in refs if x["family"] != "b1_content"))
    return (grant,), context


def nominal():
    raw = b"value = 1\n"
    src = content(raw)
    license_ref = content(b"D69 original benign materials; internal evaluation only.\n", "c.license")
    inv = {"schema": "se.source_inventory/1", "protocol_version": "1.0.0-rc1", **S, "id": "inventory.benign",
           "legacy_source_manifest_ref": None, "entries": [{"path": "sample.py", "bytes": len(raw), "sha256": sha(raw), "disposition": "included", "reason_code": None}]}
    inv_ref = old_object(inv, "source_inventory")
    c = {"inventory": inv, "raw": raw, "source": src, "license": license_ref, "descriptors": [], "effects": [], "e1_inputs": ()}
    c["policy"] = wire("se.semantic_policy_view/1", snapshot=S, id="policy.benign", purpose="engineering", task_kind="analyze", stage="semantic",
        allowed_cells=["python.semantic"], allowed_source_inventory_ref=inv_ref, allowed_model_refs=[], allowed_artifact_schemas=["se.semantic_unit_record/1"],
        allow_constant_text=False, external_io="deny", holdout_access="deny", model_requests=0, network_requests=0, persistent_cache="deny")
    c["budget"] = wire("se.semantic_budget_view/1", snapshot=S, id="budget.benign", graph_accounting="live_peak_shared", algorithm_caps=copy.deepcopy(ALG),
        transport_caps=copy.deepcopy(TRANSPORT), os_caps=copy.deepcopy(OS), cancel_closeout_ms=2000, hard_stop_ms=5000, exit_observe_ms=10000, deviation_ref=None)
    c["implementation"] = wire("se.semantic_implementation_view/1", snapshot=S, id="implementation.benign", component_version="0.1.0-rc1", ir_version="e2-semantic/1", flow_version="e2-flow/1",
        source_set_ref=src, dependency_refs=[], license_refs=[license_ref], graph_accounting="live_peak_shared")
    c["frontends"] = [wire("se.semantic_frontend_view/1", snapshot=S, id="frontend.benign", language="python", distribution_refs=[src], grammar_ref=src, abi="author-data-only", declared_syntax_ref=src, license_refs=[license_ref])]
    c["model"] = wire("se.semantic_model_bundle/1", snapshot=S, id="models.empty", revision="1", descriptor_refs=[], license_refs=[], empty_reason="explicit_no_external_models")
    c["release"] = wire("se.semantic_capability_release/1", snapshot=S, id="release.benign", status="candidate", component_ref=obj(c["implementation"]), protocol="1.1.0-rc1", capability_cells=["python.semantic"], accepted_engineering_refs=[], accepted_integration_refs=[], allowed_budget_accounting=["live_peak_shared"], license_refs=[license_ref], dependency_refs=[])
    c["expectations"] = [wire("se.semantic_expectation_source/1", snapshot=S, id="expectation.benign", category="authored_contract", content_ref=src, version="1", license_refs=[license_ref], applicable_cells=["python.semantic"], visibility="engineering_visible")]
    c["manifest"] = wire("se.semantic_manifest/1", snapshot=S, id="manifest.benign", source_inventory_ref=inv_ref, e1_factset_refs=[], policy_ref=obj(c["policy"]), budget_ref=obj(c["budget"]), implementation_ref=obj(c["implementation"]), frontend_refs=ss([obj(x) for x in c["frontends"]]), model_bundle_ref=obj(c["model"]), license_refs=[license_ref])
    c["plan"] = wire("se.semantic_plan/1", snapshot=S, id="plan.benign", purpose="engineering", source_manifest_ref=obj(c["manifest"]), expectation_source_refs=ss([obj(x) for x in c["expectations"]]), scope_source_refs=[src], capability_cells=["python.semantic"], policy_ref=obj(c["policy"]), budget_ref=obj(c["budget"]), implementation_ref=obj(c["implementation"]), model_bundle_ref=obj(c["model"]), approval_evidence_ref=license_ref, deviation_refs=[])
    return reseal(copy.deepcopy(c))


def reseal(c):
    for descriptor in c["descriptors"]:
        descriptor["effect_refs"] = ss([obj(x) for x in c["effects"]])
    c["model"]["descriptor_refs"] = ss([obj(x) for x in c["descriptors"]])
    c["policy"]["allowed_model_refs"] = copy.deepcopy(c["model"]["descriptor_refs"])
    c["release"]["component_ref"] = obj(c["implementation"])
    c["release"]["dependency_refs"] = c["implementation"]["dependency_refs"]
    m, p = c["manifest"], c["plan"]
    for key, name in (("policy_ref", "policy"), ("budget_ref", "budget"), ("implementation_ref", "implementation"), ("model_bundle_ref", "model")):
        m[key] = obj(c[name]); p[key] = obj(c[name])
    m["frontend_refs"] = ss([obj(f) for f in c["frontends"]])
    p["source_manifest_ref"] = obj(m); p["expectation_source_refs"] = ss([obj(x) for x in c["expectations"]])
    binding = {**B, "manifest_sha256": dh(m)}
    c["job"] = wire("se.engine_job_semantic/1", binding=binding, id="job.benign", task_kind="analyze", analysis_stage="semantic", manifest_ref=obj(m), plan_ref=obj(p), expectation_source_refs=p["expectation_source_refs"], source_inventory_ref=m["source_inventory_ref"], e1_factset_refs=m["e1_factset_refs"], e1_inputs=[], implementation_ref=m["implementation_ref"], frontend_refs=m["frontend_refs"], model_bundle_ref=m["model_bundle_ref"], capability_release_ref=obj(c["release"]), policy_ref=m["policy_ref"], budget_ref=m["budget_ref"], read_grants=[], cancel_channel={"kind":"file","logical_root":"cancel.benign","relative_path":"cancel/request.json","request_schema":"se.semantic_cancel_request/1","poll_interval_ms":100})
    records = [c[k] for k in ("job", "manifest", "plan", "policy", "budget", "implementation", "model", "release")] + c["frontends"] + c["expectations"] + c["descriptors"] + c["effects"]
    refs = list(refs_in(records))
    grants, context = grant_context(refs, binding=binding, plan_hashes=[dh(p)], release_hashes=[dh(c["release"])], licenses=[c["license"]], models=[dh(x) for x in c["descriptors"]], deviations=p["deviation_refs"] if c.get("approve_deviation") else ())
    c["grants"], c["context"] = grants, context
    c["job"]["read_grants"] = list(grants)
    return c


def admit(c):
    return ep.validate_semantic_job(c["job"], manifest=c["manifest"], source_inventory=c["inventory"], e1_inputs=c["e1_inputs"], plan=c["plan"], expectation_sources=tuple(c["expectations"]), policy=c["policy"], budget=c["budget"], release=c["release"], frontends=tuple(c["frontends"]), implementation=c["implementation"], model_bundle=c["model"], model_descriptors=ep.ModelInputs(tuple(c["descriptors"]), tuple(c["effects"])), grants=c["grants"], context=c["context"])


def with_model(c):
    c["effects"] = [wire("se.semantic_model_effect/1", snapshot=S, id="effect.benign", revision="1", selector={"language":"python","module":"sample","qualified_symbol":"identity"}, effect_kind="propagate", input_positions=[0], output_positions=[0], preconditions=[], guarantees=[], license_refs=[c["license"]], provenance_refs=[c["source"]])]
    c["descriptors"] = [wire("se.semantic_model_descriptor/1", snapshot=S, id="descriptor.benign", revision="1", language="python", applicability_ref=c["source"], effect_refs=[], precondition_refs=[], license_refs=[c["license"]], provenance_refs=[c["source"]])]
    c["model"]["empty_reason"] = None
    return reseal(c)


def clean_value():
    finite = {"kind":"finite","items":[]}
    return wire("se.semantic_value/1", sources=copy.deepcopy(finite), constants=[], points_to=copy.deepcopy(finite), function_refs=copy.deepcopy(finite), initialization="initialized", type_tags=[], guarantees=[], resumable="no", field_depth=0, unknown_reasons=[])


def local(rid="operation.source", kind="operation", factset="semantic.benign"):
    return wire("se.semantic_record_ref/1", variant="local", target={"factset_id":factset,"record_kind":kind,"record_id":rid})


def seed(kind="operation", ordinal=0, *, binding=None, factset="semantic.benign"):
    return {"binding":dict(binding or B),"factset_id":factset,"record_kind":kind,"source_ref":content(),"unit_key":"sample.module","context_key":[],"ordinal":ordinal,"algorithm_version":"e2-flow/1","typed_input_key":"1"*64}


def rid(s):
    return s["record_kind"] + "." + dh(s)


def source_entry(raw=b"value = 1\n"):
    inv = {"schema":"se.source_inventory/1","protocol_version":"1.0.0-rc1",**S,"id":"inventory.benign","legacy_source_manifest_ref":None,"entries":[{"path":"sample.py","bytes":len(raw),"sha256":sha(raw),"disposition":"included","reason_code":None}]}
    iref = old_object(inv,"source_inventory")
    entry_ref = {"source_inventory_ref":iref["object"],"path":"sample.py","bytes":len(raw),"sha256":sha(raw)}
    return ep.SourceEntry("sample.py","python",entry_ref,content(raw),raw), inv


def origin(raw=b"value = 1\n", *, start=0, end=5):
    entry, _ = source_entry(raw)
    def point(n):
        return raw.count(b"\n",0,n)+1,n-(raw.rfind(b"\n",0,n)+1)
    a,b=point(start),point(end)
    span={"schema":"se.source_span/1","protocol_version":"1.0.0-rc1",**S,"path":"sample.py","file_sha256":sha(raw),"start_byte":start,"end_byte":end,"start_line":a[0],"end_line":b[0],"start_column_byte":a[1],"end_column_byte":b[1]}
    return wire("se.semantic_origin/1",kind="source_span",value={"span":span,"entry_ref":entry.inventory_entry_ref})


def fact(kind="unit", ordinal=0, **extra):
    s=seed(kind,ordinal); row=wire("se.semantic_"+kind+"_record/1",binding=s["binding"],factset_id=s["factset_id"],id=rid(s),identity_seed=s,origin=origin(),processing_state="complete",precision_loss_refs=[])
    if kind=="unit":row.update(source_ref=content(),language="python",unit_kind="module",parent_unit_ref=None,population_ref=content(),frontend_ref=content())
    elif kind=="operation":row.update(unit_ref=local(rid(seed("unit")),"unit"),ordinal=ordinal,op="parameter",operand_refs=[],value=clean_value(),premise_refs=[])
    elif kind=="cfg_block":row.update(unit_ref=local(rid(seed("unit")),"unit"),ordinal=ordinal,operation_refs=[],entry_kind="normal")
    elif kind=="control_edge":row.update(from_block_ref=local(rid(seed("cfg_block")),"cfg_block"),to_block_ref=local(rid(seed("cfg_block")),"cfg_block"),edge_kind="normal",condition_ref=None)
    elif kind=="dependency":row.update(from_ref=local(rid(seed("operation"))),to_ref=local(rid(seed("operation"))),relation="value_may_depend",certainty="candidate",premise_refs=[],model_refs=[],summary_transition=None)
    elif kind=="solve_group":row.update(member_refs=[local(rid(seed("unit")),"unit")],input_key="2"*64,source_refs=[content()],external_summary_refs=[],implementation_ref=content(),model_bundle_ref=content(),budget_ref=content(),rounds_started=0,rounds_completed=0)
    elif kind=="summary":row.update(unit_ref=local(rid(seed("unit")),"unit"),context_key=[],solve_group_ref=local(rid(seed("solve_group")),"solve_group"),value=clean_value(),effect_refs=[],must_overwrite_refs=[],may_throw=True,returns_normally=True,premise_refs=[],counter_snapshot=[])
    elif kind=="witness_query":row.update(source_token_ref=local(rid(seed("operation"))),destination_ref=local(rid(seed("operation"))),max_paths=8,max_steps=256,max_summary_depth=5)
    elif kind=="witness_path":row.update(query_ref=local(rid(seed("witness_query")),"witness_query"),step_refs=[local(rid(seed("operation")))],transition_refs=[],summary_expansions=[],gap_refs=[],complete_source_support=True,relation="static_possible_relation",runtime_trace=False,security_confirmation=False)
    elif kind=="diagnostic":row.update(code="bounded_unknown",severity="warning",message="benign unknown",affected_refs=[],stop_reason=None)
    elif kind=="precision_loss":row.update(reason="bounded_unknown",affected_refs=[],source_refs=[content()],counter_snapshot=[],limit_ref=None)
    row.update(extra);return row


def evidence_args(records):
    entry,_=source_entry();refs=[entry.content_ref,{"family":"b1_object","object":entry.inventory_entry_ref["source_inventory_ref"]}]
    grants,ctx=grant_context(refs)
    empty=wire("se.semantic_model_bundle/1",snapshot=S,id="empty",revision="1",descriptor_refs=[],license_refs=[],empty_reason="explicit_no_external_models")
    return dict(external_records=(),source_entries=(entry,),source_bytes={entry.path:entry.raw_bytes},model_bundle=empty,context=ctx,grants=grants)


def page_case(rows=None):
    rows = sorted(rows or [fact()],key=lambda r:r["id"])
    raw=b"".join(literal(r)+b"\n" for r in rows);first=rows[0]
    kind=first["identity_seed"]["record_kind"]
    member=wire("se.semantic_directory_member/1",relative_path="facts/page.jsonl",record_kind=kind,artifact_schema=first["schema"],bytes=len(raw),sha256=sha(raw),records=len(rows),first_id=first["id"],last_id=rows[-1]["id"],producer=PRODUCER,encoding="canonical_jsonl")
    directory=wire("se.semantic_directory_index/1",binding=B,id="directory.benign",factset_id="semantic.benign",member_count=1,evidence_bytes=len(raw),members=[member])
    _,ctx=grant_context([])
    return directory,lambda ref,limit:raw,ctx,raw


def population_case(state="not_run"):
    c=nominal();pop=ep.population_plan(binding=c["job"]["binding"],manifest=c["manifest"],source_inventory=c["inventory"])
    material=ep.PopulationMaterial(pop,c["inventory"],(ep.PopulationUnit("files","sample.py","sample.py",state),))
    dims=[]
    for kind in ["files","functions","regions","cfg_blocks","operations","contexts","call_sites","model_sites","witness_queries"]:
        counts={x:int(kind=="files" and x==state) for x in ["complete","partial","failed","not_run"]}
        unknown=kind=="functions" and state in ("failed","not_run")
        dims.append({"kind":kind,"population_ref":obj(pop.as_dict()),"known_total":None if unknown else int(kind=="files"),"unknown_sources":[c["source"]] if unknown else [],**counts,"semantic_unknown":0,"ratio_basis":"whole_known" if kind=="files" else "no_denominator"})
    cov=wire("se.semantic_coverage/1",binding=c["job"]["binding"],id="coverage.benign",factset_id="semantic.benign",population_ref=obj(pop.as_dict()),dimensions=dims,loss_refs=[],processing_state="partial" if state!="complete" else "complete")
    return c,material,cov


def coverage_with_rows(rows):
    c,material,cov=population_case("complete")
    binding=c["job"]["binding"]
    rows=copy.deepcopy(rows);mapping={}
    for row in rows:
        old=row["id"];row["binding"]=binding;row["identity_seed"]["binding"]=binding;row["id"]=rid(row["identity_seed"]);mapping[old]=row["id"]
    def remap(value):
        if type(value) is dict:
            if value.get("schema")=="se.semantic_record_ref/1" and value["variant"]=="local":
                value["target"]["record_id"]=mapping.get(value["target"]["record_id"],value["target"]["record_id"])
            for child in value.values():remap(child)
        elif type(value) is list:
            for child in value:remap(child)
    remap(rows)
    units=list(material.units)
    for row in rows:
        dimensions=[];kind=row["schema"]
        if kind=="se.semantic_unit_record/1":dimensions.append("functions")
        if kind=="se.semantic_cfg_block_record/1":dimensions.append("cfg_blocks")
        if kind=="se.semantic_summary_record/1":dimensions.append("contexts")
        if kind=="se.semantic_witness_query_record/1":dimensions.append("witness_queries")
        if kind=="se.semantic_effect_record/1" and row["model_ref"] is not None:dimensions.append("model_sites")
        if kind=="se.semantic_operation_record/1":
            dimensions.append("operations")
            if row["op"]=="call":dimensions.append("call_sites")
            if row["op"] in ("opaque","suspend"):dimensions.append("regions")
        units.extend(ep.PopulationUnit(dim,row["id"],"sample.py",row["processing_state"],False,row["id"]) for dim in dimensions)
    material=replace(material,units=tuple(units))
    for dim in cov["dimensions"]:
        selected=[u for u in units if u.dimension==dim["kind"]];dim["known_total"]=len(selected);dim["unknown_sources"]=[]
        for state in ("complete","partial","failed","not_run"):dim[state]=sum(u.processing_state==state for u in selected)
        dim["ratio_basis"]="whole_known" if selected else "no_denominator"
    return material,cov,tuple(rows)


def legacy_case():
    base=working_path(ROOT, 'verification')/"engine_protocol_v2"/"fixtures"
    g=json.loads((base/"golden-projection.json").read_bytes())
    refs=[];parts=[]
    for artifact in g["envelope"]["artifacts"]:
        schema=artifact["artifact_schema"]
        if schema=="se.factset_header/1":raw=literal(g["header"])
        elif schema=="se.coverage/1":raw=literal(g["coverage"])
        elif schema=="se.directory_index/1":
            directory=next(d for d in g["directories"].values() if dh(d)==artifact["sha256"]);raw=literal(directory)
        else:
            kind={"se.node_record/1":"node","se.edge_record/1":"edge","se.index_record/1":"index","se.diagnostic_record/1":"diagnostic"}[schema]
            raw=b"".join(literal(x)+b"\n" for x in g["records"][kind])
        ref={"family":"b1_artifact","object":artifact};parts.append((ref,raw));refs.append(ref)
    root_ref={"family":"b1_object","object":g["envelope"]["factset_ref"]};refs.append(root_ref)
    header=g["header"];binding={k:header[k] for k in B}
    grants,context=grant_context(refs,binding=binding)
    return ep.LegacyFactsetMaterial(root_ref,literal(header),tuple(parts)),grants,context


def checkpoint_case():
    c,pop,cov=population_case()
    cp=wire("se.semantic_checkpoint/1",binding=c["job"]["binding"],id="checkpoint.benign",cancel_observed=False,deadline_observed=False,stop_reason=None,last_event_seq=1,population_ref=obj(pop.document.as_dict()),completed_refs=[],partial_refs=[],not_run_refs=[],failed_refs=[],original_failure_refs=[],counter_snapshot=[])
    return c,pop,cp


def event(seq=1,kind="accepted",*,binding=None):
    ref=obj(wire("se.semantic_model_bundle/1",snapshot=S,id="event.ref",revision="1",descriptor_refs=[],license_refs=[],empty_reason="explicit_no_external_models"))
    bodies={"accepted":{"job_ref":ref},"artifact":{"artifact_ref":ref},"progress":{"checkpoint_ref":ref},"diagnostic":{"diagnostic_ref":local()},"checkpoint":{"checkpoint_ref":ref},"finished":{"result_ref":ref,"checkpoint_ref":ref,"processing_state":"complete","stop_reason":None}}
    return wire("se.semantic_worker_event/1",binding=dict(binding or B),stream_id="stream.benign",seq=seq,kind=kind,body=bodies[kind],timestamp=NOW)


def result_case():
    c,pop,cp=checkpoint_case()
    header=obj(wire("se.semantic_model_bundle/1",snapshot=S,id="header.reference.only",revision="1",descriptor_refs=[],license_refs=[],empty_reason="explicit_no_external_models"))
    result=wire("se.semantic_result_envelope/1",binding=c["job"]["binding"],id="result.benign",header_ref=header,processing_state="complete",stop_reason=None,coverage_ref=obj(pop.document.as_dict()),diagnostic_refs=[],checkpoint_ref=obj(cp),worker_ended_at=NOW,static_only=True,security_confirmation=False)
    job_ref=obj(c["job"])
    cleanup={"family":"b2_artifact","object":wire("se.semantic_artifact_ref/1",binding=c["job"]["binding"],kind="cleanup_observation",relative_path="observations/exit.json",bytes=2,sha256=sha(b"{}"),artifact_schema="se.cleanup_observation/1",producer=PRODUCER)}
    context=ep.FinalizationContext(job_ref,False,False,0,True,True,(cleanup,),c["job"]["binding"])
    return result,cp,context


class ContractTest(unittest.TestCase):
    def rejects(self, code, call):
        with self.assertRaises(ep.SemanticProtocolError) as caught:
            call()
        self.assertEqual(caught.exception.code.value, code)

    def child(self, source):
        # Future approved engineering acceptance only. Child imports no target application.
        script="import sys\nsys.path.insert(0,"+repr(str(ROOT))+")\n"+source
        result=subprocess.run([sys.executable,"-I","-X","utf8","-B","-c",script],capture_output=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr.decode("utf-8",errors="replace"))
