"""D69 models: eight authored methods; not executed during authoring."""

from .support import *


class ModelTests(ContractTest):

    def test_b225_explicit_empty_bundle(self):
        c=nominal();admit(c)
        self.assertEqual(c["model"]["empty_reason"],"explicit_no_external_models")
        self.assertEqual(c["model"]["descriptor_refs"],[])

    def test_b226_omitted_models_not_empty(self):
        c=nominal();del c["model"]["descriptor_refs"]
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.validate_model_bundle(c["model"],descriptors=(),effects=(),policy=c["policy"],release=c["release"],context=c["context"]))

    def test_b227_declarative_effect_no_code(self):
        c=with_model(nominal());admit(c)
        c["effects"][0]["code"]="return 1";reseal(c)
        self.rejects("B2_SCHEMA_INVALID",lambda:admit(c))

    def test_b228_license_refs_required(self):
        c=with_model(nominal());c["descriptors"][0]["license_refs"]=[];reseal(c)
        self.rejects("B2_SCHEMA_INVALID",lambda:admit(c))

    def test_b229_model_revision_fixed(self):
        c=with_model(nominal());c["descriptors"][0]["revision"]="latest";reseal(c)
        self.rejects("B2_SCHEMA_INVALID",lambda:admit(c))

    def test_b230_withdrawn_model_rejected(self):
        c=with_model(nominal());c["context"]=replace(c["context"],withdrawn_model_digests=frozenset([dh(c["descriptors"][0])]))
        self.rejects("B2_MODEL_WITHDRAWN",lambda:admit(c))

    def test_b231_model_applicability_exact(self):
        c=with_model(nominal());c["effects"][0]["selector"]["language"]="javascript";reseal(c)
        self.rejects("B2_MODEL_NOT_ALLOWED",lambda:admit(c))

    def test_b232_model_set_drift_rejected(self):
        c=with_model(nominal());admit(c)
        self.rejects("B2_MODEL_NOT_ALLOWED",lambda:ep.validate_model_bundle(c["model"],descriptors=(),effects=(),policy=c["policy"],release=c["release"],context=c["context"]))
