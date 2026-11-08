"""仅编译并检查准确私有接线，不调用lower/analyze，不读目标或外部保留资料。"""
from hashlib import sha256
import inspect
import json
from pathlib import Path
import unittest

from security_engine.rules.runner import analyze
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.config_inputs import AuxiliaryConfig, ConfigInputError
from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.catalog import Catalogue
from security_engine.semantics.limits import Budget
from verification.security_engine_v2.e0007.support import Unit, program


class PrivateApiTests(unittest.TestCase):
    def test_existing_entry_only_adds_optional_keyword_auxiliary_tuple(self):
        sig = inspect.signature(analyze)
        self.assertEqual(tuple(sig.parameters), ('document', 'raw_files', 'rule_document', 'model_document',
                         'cancelled', 'bounds', 'project_inventory', 'auxiliary_configs'))
        self.assertEqual(sig.parameters['auxiliary_configs'].default, ())
        self.assertEqual(sig.parameters['auxiliary_configs'].kind, inspect.Parameter.KEYWORD_ONLY)
        sig.bind(None, None, None, None, auxiliary_configs=())

    def test_untyped_or_duplicate_auxiliary_inventory_is_rejected_before_roles(self):
        u = Unit('author_config_entry.py')
        raw = b'<attacks><attack><class>Preview</class></attack></attacks>'
        config = AuxiliaryConfig('settings/views.xml', raw, sha256(raw).hexdigest())
        for values in ([], [{}], (config, config)):
            with self.subTest(values_type=type(values).__name__):
                with self.assertRaises(ConfigInputError):
                    ModelBindings(program(u), catalogue(), Budget(), auxiliary_configs=values)

    def test_configuration_text_alone_never_grants_http_or_source_identity(self):
        u = Unit('author_config_no_handler.py')
        raw = b'<attacks><attack><class>Preview</class></attack></attacks>'
        config = AuxiliaryConfig('settings/views.xml', raw, sha256(raw).hexdigest())
        bindings = ModelBindings(program(u), catalogue(), Budget(), auxiliary_configs=(config,))
        self.assertEqual(bindings.xml_selections[0].classes, ('Preview',))
        self.assertFalse(bindings.parameter_roles or bindings.sources)

    def test_original_old_pack_data_never_implicitly_activates_new_http_source_family(self):
        root = Path(__file__).resolve().parents[3]
        for name in ('E0013_通用流水线修订', 'E0014_通用语义修订', 'E0015_真实求值链修订'):
            base = root / '交付文档/引擎窗口' / name
            old = Catalogue.parse(json.loads((base / 'rule_pack.json').read_text('utf-8')),
                                  json.loads((base / 'model_pack.json').read_text('utf-8')))
            bindings = ModelBindings(program(Unit('author_old_pack.py')), old, Budget())
            self.assertFalse(hasattr(bindings, 'python_http'))
            self.assertIsNone(old.resolve('python', 'http.server.request.parameters', roles={'source'}))
