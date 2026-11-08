"""Reference-set production/consumption regressions; no target source execution."""
import ast
from copy import deepcopy
from hashlib import sha256
import inspect
from itertools import permutations
from pathlib import Path
import unittest

import engine_protocol.semantic_revision1 as ep
from engine_protocol.semantic.records import canonical
from engine_protocol.semantic.schema_registry import _registry, _node
from security_engine.semantics import artifacts
from security_engine.semantics.identity_bridge import sorted_set
from verification.security_engine_v2.support_semantic_bridge import bootstrap, snippets


class ReferenceOrderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = bootstrap(snippets('py06', 'js06', 'py07'))
        cls.refs = {entry.path: entry.content_ref for entry in fixture.inputs.source_entries}
        cls.defs = _registry()[1]['$defs']
        cls.node = cls.defs['se.semantic_population_revision/1']['properties']['unresolved_source_refs']

    def validate_set(self, value):
        _node(self.node, value, self.defs, '$.unresolved_source_refs')

    def test_01_empty_set_stays_empty(self):
        value = sorted_set([])
        self.assertEqual(value, [])
        self.validate_set(value)

    def test_02_single_reference_is_preserved(self):
        original = next(iter(self.refs.values()))
        value = sorted_set([original])
        self.assertEqual(value, [original])
        self.validate_set(value)

    def test_03_BE018_path_order_differs_from_canonical_order(self):
        path_order = [self.refs[p] for p in ('malformed.js', 'malformed.py')]
        value = sorted_set(path_order)
        self.assertNotEqual(value, path_order)
        self.assertEqual(value, [self.refs['malformed.py'], self.refs['malformed.js']])
        self.validate_set(value)

    def test_04_multiple_input_permutations_have_one_canonical_result(self):
        original = list(self.refs.values())
        expected = sorted(original, key=canonical)
        for inputs in permutations(original):
            value = sorted_set(list(inputs))
            self.assertEqual(value, expected)
            self.validate_set(value)

    def test_05_duplicate_reference_is_not_silently_deleted(self):
        original = next(iter(self.refs.values()))
        value = sorted_set([original, original])
        self.assertEqual(len(value), 2)
        with self.assertRaises(ep.SemanticProtocolError) as got:
            self.validate_set(value)
        self.assertIn('duplicate set member', str(got.exception))

    def test_06_unsorted_public_set_is_still_rejected(self):
        value = list(reversed(sorted_set(list(self.refs.values()))))
        with self.assertRaises(ep.SemanticProtocolError) as got:
            self.validate_set(value)
        self.assertIn('noncanonical set order', str(got.exception))

    def test_07_reference_bodies_and_population_are_not_modified(self):
        original = list(self.refs.values())
        before = deepcopy(original)
        value = sorted_set(original)
        self.assertEqual(original, before)
        self.assertEqual(len(value), len(before))
        self.assertEqual(sorted(map(canonical, value)), sorted(map(canonical, before)))

    def test_08_actual_mapped_producer_uses_existing_public_order_helper(self):
        path = Path(inspect.getsourcefile(artifacts))
        self.assertEqual(sha256(path.read_bytes()).hexdigest(),
                         '5111fbeceb3f358ca89dacd3fcbd843eece064e2e08c11fb2f9603f018da7d52')
        tree = ast.parse(path.read_text('utf8'))
        function = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'finish_population')
        values = [k.value for n in ast.walk(function) if isinstance(n, ast.Call)
                  for k in n.keywords if k.arg == 'unresolved_source_refs']
        self.assertEqual(len(values), 1)
        self.assertIsInstance(values[0], ast.Call)
        self.assertEqual(values[0].func.id, 'sorted_set')
        self.assertIs(artifacts.sorted_set, sorted_set)
