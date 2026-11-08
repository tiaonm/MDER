"""D69 identity: eight authored methods; not executed during authoring."""

from .support import *


class IdentityTests(ContractTest):

    def test_b201_versions_exact(self):
        self.assertEqual((ep.COMPONENT_VERSION,ep.PROTOCOL_VERSION,ep.BASELINE_ID),("0.1.0-rc1","1.1.0-rc1","B2-D68/1"))
        self.assertEqual(b1.PROTOCOL_VERSION,"1.0.0-rc1")
        self.assertEqual(len(ep.schema_catalog()),40)

    def test_b202_closed_fields_and_types(self):
        value=clean_value();ep.validate(value["schema"],value)
        value["surprise"]=True
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.validate(value["schema"],value))
        e=event();e["seq"]=True
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.validate(e["schema"],e))

    def test_b203_binding_complete(self):
        value=event();del value["binding"]["attempt_id"]
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.validate(value["schema"],value))

    def test_b204_record_id_seed_canonical(self):
        s=seed();self.assertEqual(ep.canonical_record_id(s),rid(s))
        self.assertEqual(ep.canonical_record_id(dict(reversed(list(s.items())))),rid(s))

    def test_b205_record_id_semantic_set_order(self):
        value=clean_value();value["guarantees"]=["initialized","numeric"]
        ep.validate(value["schema"],value)
        value["guarantees"].reverse()
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.validate(value["schema"],value))

    def test_b206_ordered_program_order_preserved(self):
        a=seed();a["context_key"]=["site.a","site.b"]
        b=copy.deepcopy(a);b["context_key"].reverse()
        self.assertNotEqual(ep.canonical_record_id(a),ep.canonical_record_id(b))
        self.assertNotEqual(ep.canonical_record_id(seed(ordinal=0)),ep.canonical_record_id(seed(ordinal=1)))

    def test_b207_value_projection_bounded(self):
        value=clean_value();value["constants"]=ss([{"kind":"number","value":{"kind":"integer","decimal":str(i)}} for i in range(9)])
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.validate(value["schema"],value))
        value=clean_value();value["constants"]=None
        self.rejects("B2_STATE_INVALID",lambda:ep.validate(value["schema"],value))

    def test_b208_no_private_repr_identity(self):
        s=seed();s["context_key"]=frozenset(("a","b"))
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.canonical_record_id(s))
