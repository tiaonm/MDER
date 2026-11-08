"""D69 artifacts: eight authored methods; not executed during authoring."""

from .support import *


class ArtifactTests(ContractTest):

    def test_b233_valid_multi_kind_directory(self):
        a,ra,ctx,_=page_case([fact("diagnostic")]);b,rb,_,_=page_case([fact()])
        a["members"][0]["relative_path"]="facts/a.jsonl";b["members"][0]["relative_path"]="facts/b.jsonl"
        directory=copy.deepcopy(a);directory["members"]+=b["members"];directory["member_count"]=2;directory["evidence_bytes"]+=b["evidence_bytes"]
        by_path={"facts/a.jsonl":ra(None,0),"facts/b.jsonl":rb(None,0)}
        rows=ep.verify_directory(directory,member_bytes=lambda ref,n:by_path[ref["relative_path"]],context=ctx,grants=())
        self.assertEqual(len(rows),2)

    def test_b234_duplicate_disordered_keys(self):
        directory,reader,ctx,raw=page_case([fact("unit",0),fact("unit",1)])
        ep.verify_directory(directory,member_bytes=reader,context=ctx,grants=())
        bad=b"\n".join(raw.split(b"\n")[:-1][::-1])+b"\n";directory["members"][0]["sha256"]=sha(bad)
        self.rejects("B2_ARTIFACT_INTEGRITY",lambda:ep.verify_directory(directory,member_bytes=lambda r,n:bad,context=ctx,grants=()))

    def test_b235_wrong_page_bytes_digest(self):
        directory,reader,ctx,raw=page_case();directory["members"][0]["sha256"]="0"*64
        self.rejects("B2_ARTIFACT_INTEGRITY",lambda:ep.verify_directory(directory,member_bytes=reader,context=ctx,grants=()))

    def test_b236_wrong_record_schema_producer(self):
        directory,reader,ctx,raw=page_case();directory["members"][0]["artifact_schema"]="se.semantic_operation_record/1"
        self.rejects("B2_VERSION_UNSUPPORTED",lambda:ep.verify_directory(directory,member_bytes=reader,context=ctx,grants=()))
        directory,reader,ctx,raw=page_case();directory["members"][0]["producer"]={**PRODUCER,"version":"latest"}
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.verify_directory(directory,member_bytes=reader,context=ctx,grants=()))

    def test_b237_target_ids_and_kinds(self):
        rows=[fact("unit"),fact("cfg_block"),fact("control_edge",from_block_ref=local(rid(seed("unit")),"unit"))]
        self.rejects("B2_PROVENANCE_UNCLOSED",lambda:ep.validate_evidence_closure(tuple(rows),**evidence_args(rows)))

    def test_b238_page_line_member_boundaries(self):
        directory,reader,ctx,raw=page_case();directory["members"][0]["records"]=2001
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.verify_directory(directory,member_bytes=reader,context=ctx,grants=()))
        row=fact("operation");row["operand_refs"]=[local("operation."+str(i)) for i in range(600)]
        self.rejects("B2_BUDGET_LIMIT",lambda:ep.encode_page((row,)))

    def test_b239_shared_evidence_limit(self):
        from unittest.mock import patch
        directory,reader,ctx,raw=page_case()
        with patch("engine_protocol.semantic.artifacts.MAX_EVIDENCE_BYTES",1):
            self.rejects("B2_BUDGET_LIMIT",lambda:ep.verify_directory(directory,member_bytes=reader,context=ctx,grants=()))

    def test_b240_header_no_self_hash_cycle(self):
        directory,reader,ctx,raw=page_case();m=directory["members"][0];m.update(encoding="canonical_json",artifact_schema="se.semantic_factset_header/1",records=None,first_id=None,last_id=None)
        self.rejects("B2_PROVENANCE_UNCLOSED",lambda:ep.verify_directory(directory,member_bytes=reader,context=ctx,grants=()))
