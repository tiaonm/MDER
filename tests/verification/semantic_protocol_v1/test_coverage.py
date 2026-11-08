"""D69 coverage: eight authored methods; not executed during authoring."""

from .support import *


class CoverageTests(ContractTest):

    def test_b249_manifest_not_run_denominator(self):
        c,pop,cov=population_case();ep.validate_coverage(cov,population=pop,records=())
        files=next(d for d in cov["dimensions"] if d["kind"]=="files")
        self.assertEqual((files["known_total"],files["not_run"]),(1,1))

    def test_b250_failed_parse_unknown_total(self):
        c,pop,cov=population_case("failed");ep.validate_coverage(cov,population=pop,records=())
        functions=next(d for d in cov["dimensions"] if d["kind"]=="functions");self.assertIsNone(functions["known_total"])
        functions["known_total"]=0
        self.rejects("B2_STATE_INVALID",lambda:ep.validate_coverage(cov,population=pop,records=()))

    def test_b251_processing_partition(self):
        c,pop,cov=population_case();next(d for d in cov["dimensions"] if d["kind"]=="files")["complete"]=1
        self.rejects("B2_STATE_INVALID",lambda:ep.validate_coverage(cov,population=pop,records=()))

    def test_b252_population_revision_monotonic(self):
        c,pop,cov=population_case();doc=pop.document.as_dict();doc["revision"]=2;pop=replace(pop,document=doc)
        self.rejects("B2_STATE_INVALID",lambda:ep.validate_coverage(cov,population=pop,records=()))

    def test_b253_overflow_in_eight(self):
        rows=[fact("unit"),fact("solve_group")]+[fact("summary",i,context_key=["site."+str(i)]) for i in range(8)]
        pop,cov,rows=coverage_with_rows(rows)
        self.rejects("B2_BUDGET_LIMIT",lambda:ep.validate_coverage(cov,population=pop,records=rows))
        rows=[fact("unit"),fact("solve_group")]+[fact("summary",i,context_key=["overflow"] if i==7 else ["site."+str(i)]) for i in range(8)]
        pop,cov,rows=coverage_with_rows(rows);ep.validate_coverage(cov,population=pop,records=rows)

    def test_b254_unknown_callee_in_128(self):
        rows=[fact("unit"),fact("operation",op="call")]+[fact("dependency",i,relation="call_target",to_ref=local("unit.target."+str(i),"unit")) for i in range(127)]
        rows.append(fact("dependency",127,relation="call_target",to_ref=local("operation.unknown_callee")))
        pop,cov,bounded=coverage_with_rows(rows);ep.validate_coverage(cov,population=pop,records=bounded)
        rows.append(fact("dependency",128,relation="call_target",to_ref=local("unit.extra","unit")))
        pop,cov,too_many=coverage_with_rows(rows)
        self.rejects("B2_BUDGET_LIMIT",lambda:ep.validate_coverage(cov,population=pop,records=too_many))

    def test_b255_loss_reason_affected_refs(self):
        row=fact("precision_loss");ep.validate(row["schema"],row)
        row["reason"]=""
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.validate(row["schema"],row))
        rows=[fact("unit"),fact("precision_loss",affected_refs=[local("operation.missing")])]
        self.rejects("B2_PROVENANCE_UNCLOSED",lambda:ep.validate_evidence_closure(tuple(rows),**evidence_args(rows)))

    def test_b256_empty_denominator_not_100(self):
        c,pop,cov=population_case("complete");ep.validate_coverage(cov,population=pop,records=())
        next(d for d in cov["dimensions"] if d["kind"]=="functions")["ratio_basis"]="whole_known"
        self.rejects("B2_STATE_INVALID",lambda:ep.validate_coverage(cov,population=pop,records=()))
