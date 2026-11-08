import base64
from hashlib import sha256
import unittest
from verification.d111_scope import frozen_subset,compare,complete_layer


class Scope(unittest.TestCase):
    def setUp(self):
        self.oracle=[{'id':'D111-B01','path':'d111/a.js','source_base64':base64.b64encode(b'const x=1;').decode(),
                      'expected_rules':[]}]
        self.entry={'path':'d111/a.js','bytes':10,'sha256':sha256(b'const x=1;').hexdigest(),'state':'complete'}
    def test_01_exact_existing_subset(self):
        self.assertEqual(frozen_subset([self.entry],self.oracle),self.oracle)
    def test_02_changed_bytes_rejected(self):
        with self.assertRaises(ValueError):frozen_subset([{**self.entry,'sha256':'0'*64}],self.oracle)
    def test_03_extra_or_duplicate_rejected(self):
        for entries in ([{**self.entry,'path':'other.js'}],[self.entry,self.entry]):
            with self.assertRaises(ValueError):frozen_subset(entries,self.oracle)
    def test_04_missing_coverage_not_empty_success(self):
        with self.assertRaises(ValueError):compare(self.oracle,{'coverage':[],'observations':[]})
    def test_05_failed_file_not_negative_pass(self):
        self.assertFalse(compare(self.oracle,{'coverage':[{**self.entry,'state':'failed'}],'observations':[]})[0]['ok'])
    def test_06_empty_or_mislabelled_layer_not_pass(self):
        self.assertFalse(complete_layer([],'boundary26',26))
        self.assertFalse(complete_layer([{'layer':'boundary18','ok':True}],'boundary26',26))
        self.assertFalse(complete_layer([{'layer':'boundary26','ok':True}],'boundary26',26))
        self.assertTrue(complete_layer([{'layer':'boundary26','ok':True}]*26,'boundary26',26))
