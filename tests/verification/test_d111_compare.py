"""Verifier-only boundaries; not native/model execution credit."""
from copy import deepcopy
import unittest
from verification.d111_compare import identity,expected_matches


def row(column=20,target='express.request.body.username'):
    return {'rule_id':'native.nosql','source':{'path':'routes/index.js','sha256':'a'*64},
            'start':{'line':36,'col':3,'offset':1000},'end':{'line':36,'col':80,'offset':1077},
            'input_location':{'path':'routes/index.js','sha256':'a'*64,'start':{'line':36,'col':column,'offset':1000+column},
                              'end':{'line':36,'col':column+8,'offset':1008+column}},
            'source_model':{'id':'javascript.002','target':target}}


class Comparison(unittest.TestCase):
    def test_01_same_line_different_fields_not_collapsed(self):
        first=row();second=row(50,'express.request.body.password')
        self.assertNotEqual(identity(first),identity(second))
        self.assertEqual(len({identity(first),identity(second)}),2)
    def test_02_rule_pack_version_does_not_relabel_same_evidence(self):
        first=row();second=deepcopy(first);second['rule_pack_sha256']='b'*64
        self.assertEqual(identity(first),identity(second))
    def test_03_structural_no_input(self):
        first=row();first.update(input_location=None,source_model=None,rule_id='native.templateescape')
        self.assertEqual(identity(first),identity(deepcopy(first)))
    def test_04_two_expected_fields_required(self):
        expected={'rule':'native.nosql','path':'routes/index.js','line':36,'min_count':2,
                  'source_targets':['express.request.body.username','express.request.body.password']}
        first=row();second=row(50,'express.request.body.password')
        self.assertFalse(expected_matches([first],expected));self.assertFalse(expected_matches([first,deepcopy(first)],expected))
        self.assertTrue(expected_matches([first,second],expected))
