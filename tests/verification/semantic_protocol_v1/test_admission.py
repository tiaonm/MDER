"""D69 admission: eight authored methods; not executed during authoring."""

from .support import *


class AdmissionTests(ContractTest):

    def test_b209_nonnull_plan_and_expectation(self):
        c=nominal();admit(c)
        c["job"]["plan_ref"]=None
        self.rejects("B2_SCHEMA_INVALID",lambda:admit(c))
        c=nominal();c["job"]["expectation_source_refs"]=[]
        self.rejects("B2_SCHEMA_INVALID",lambda:admit(c))

    def test_b210_untrusted_plan_rejected(self):
        c=nominal();c["context"]=replace(c["context"],trusted_plan_digests=frozenset())
        self.rejects("B2_PLAN_NOT_APPROVED",lambda:admit(c))

    def test_b211_candidate_not_production_ready(self):
        c=nominal();c["policy"]["purpose"]="production";c["plan"]["purpose"]="production";reseal(c)
        self.rejects("B2_CAPABILITY_NOT_ADMITTED",lambda:admit(c))

    def test_b212_engineering_explicit_grant(self):
        c=nominal();record=admit(c)
        self.assertEqual(record["analysis_stage"],"semantic")
        self.assertEqual(c["release"]["status"],"candidate")

    def test_b213_source_manifest_closure(self):
        c=nominal();second=copy.deepcopy(c["source"]);second["object"]["content_id"]="c.other"
        c["plan"]["scope_source_refs"]=ss([c["source"],second]);reseal(c)
        self.rejects("B2_SCOPE_MISMATCH",lambda:admit(c))

    def test_b214_release_dependency_pins(self):
        c=nominal();admit(c)
        c["release"]["dependency_refs"]=[c["source"]]
        c["job"]["capability_release_ref"]=obj(c["release"])
        c["context"]=replace(c["context"],trusted_capability_digests=frozenset([dh(c["release"])]))
        self.rejects("B2_CAPABILITY_NOT_ADMITTED",lambda:admit(c))

    def test_b215_live_profile_cumulative_impl_rejected(self):
        c=nominal();c["implementation"]["graph_accounting"]="cumulative_reservation_shared"
        c["release"]["allowed_budget_accounting"]=sorted(["live_peak_shared","cumulative_reservation_shared"]);reseal(c)
        self.rejects("B2_CAPABILITY_NOT_ADMITTED",lambda:admit(c))

    def test_b216_cumulative_exception_explicit_approval(self):
        c=nominal();dev=content(b"Explicit synthetic accounting exception.","c.deviation")
        c["budget"]["graph_accounting"]="cumulative_reservation_shared";c["implementation"]["graph_accounting"]="cumulative_reservation_shared"
        c["budget"]["deviation_ref"]=dev;c["plan"]["deviation_refs"]=[dev];c["release"]["allowed_budget_accounting"]=["cumulative_reservation_shared"];reseal(c)
        self.rejects("B2_CAPABILITY_NOT_ADMITTED",lambda:admit(c))
        c["approve_deviation"]=True;reseal(c);self.assertEqual(admit(c)["task_kind"],"analyze")
