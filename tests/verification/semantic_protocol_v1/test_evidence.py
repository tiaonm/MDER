"""D69 evidence: eight authored methods; not executed during authoring."""

from .support import *


class EvidenceTests(ContractTest):

    def test_b241_span_bom_crlf_exact(self):
        raw=b"\xef\xbb\xbfvalue = 1\r\n";entry,_=source_entry(raw);value=origin(raw,start=3,end=8)
        grants,ctx=grant_context([entry.content_ref,{"family":"b1_object","object":entry.inventory_entry_ref["source_inventory_ref"]}])
        ep.validate_origin(value,source_entries=(entry,),source_bytes={"sample.py":raw},local_records=(),external_records=(),context=ctx,grants=grants)
        value["value"]["span"]["start_column_byte"]=0
        self.rejects("B2_ORIGIN_INVALID",lambda:ep.validate_origin(value,source_entries=(entry,),source_bytes={"sample.py":raw},local_records=(),external_records=(),context=ctx,grants=grants))

    def test_b242_anchor_not_value(self):
        span=origin();s=span["value"]["span"];anchor={"schema":"se.diagnostic_anchor/1","protocol_version":"1.0.0-rc1",**S,"path":"sample.py","file_sha256":s["file_sha256"],"offset":0,"line":1,"column_byte":0}
        o=wire("se.semantic_origin/1",kind="diagnostic_anchor",value={"anchor":anchor,"entry_ref":span["value"]["entry_ref"]})
        rows=[fact("unit"),fact("operation",origin=o)]
        self.rejects("B2_ORIGIN_INVALID",lambda:ep.validate_evidence_closure(tuple(rows),**evidence_args(rows)))

    def test_b243_derived_nonempty_premises(self):
        o=wire("se.semantic_origin/1",kind="derived",value={"algorithm_ref":content(),"premise_refs":[]})
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.validate(o["schema"],o))

    def test_b244_witness_dependency_dag(self):
        rows=[fact("unit"),fact("operation",0),fact("operation",1,premise_refs=[local(rid(seed("operation",0)))])]
        self.assertEqual(len(ep.validate_evidence_closure(tuple(rows),**evidence_args(rows))),3)

    def test_b245_cfg_call_cycles_not_proof_cycles(self):
        rows=[fact("unit"),fact("cfg_block"),fact("control_edge")]
        self.assertEqual(len(ep.validate_evidence_closure(tuple(rows),**evidence_args(rows))),3)

    def test_b246_self_support_or_missing_parent(self):
        rows=[fact("unit"),fact("operation",premise_refs=[local(rid(seed("operation")))])]
        self.rejects("B2_PROVENANCE_UNCLOSED",lambda:ep.validate_evidence_closure(tuple(rows),**evidence_args(rows)))
        rows=[fact("unit"),fact("operation",premise_refs=[local("operation.absent")])]
        self.rejects("B2_PROVENANCE_UNCLOSED",lambda:ep.validate_evidence_closure(tuple(rows),**evidence_args(rows)))

    def test_b247_edge_specific_summary_depth5(self):
        transition={"edge_ref":local(rid(seed("dependency")),"dependency"),"caller_summary_ref":local(rid(seed("summary")),"summary"),"callee_summary_ref":local(rid(seed("summary",1)),"summary"),"enter_depth":1,"unexpanded_reason":None}
        path=fact("witness_path",complete_source_support=False,transition_refs=[transition["edge_ref"]],summary_expansions=[transition])
        rows=[fact("unit"),fact("operation"),fact("solve_group"),fact("summary"),fact("summary",1,context_key=["site.a"]),fact("dependency"),fact("witness_query"),path]
        self.rejects("B2_PROVENANCE_UNCLOSED",lambda:ep.validate_evidence_closure(tuple(rows),**evidence_args(rows)))
        path["summary_expansions"][0]["enter_depth"]=6
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.validate(path["schema"],path))

    def test_b248_static_only_not_runtime_security(self):
        value=fact("witness_path");ep.validate(value["schema"],value)
        value["runtime_trace"]=True
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.validate(value["schema"],value))
        value["runtime_trace"]=False;value["security_confirmation"]=True
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.validate(value["schema"],value))
