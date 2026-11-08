"""原创作者材料的现有证据契约回归；不读取保留评价或运行目标。"""
from hashlib import sha256
import unittest

from verification.e0019_parameter_carrier.test_real_shapes import shape, evaluate


class ParameterEvidenceContractChecks(unittest.TestCase):
    def assert_route(self, mechanism, access):
        data = shape(mechanism=mechanism, access=access)
        rows, engine, _incomplete = evaluate(data)
        token = 'source:' + sha256((data.access.origin.file_sha256 + data.access.id
                                    + 'e-i3.httpserver-parameters').encode()).hexdigest()
        matching = [row for row in rows if row['source_token'] == token]
        self.assertTrue(matching, '必须有真实具名来源候选，不能由空集合断言通过')
        for row in matching:
            self.assertEqual(row['source_model']['id'], 'e-i3.httpserver-parameters')
            self.assertTrue(row['source_model']['target'].startswith('http.server.request.parameters'))
            self.assertEqual(row['input_location']['span'], dict(data.access.origin.coordinates))
            self.assertEqual(row['input_location']['sha256'], data.access.origin.file_sha256)
            paths = row['evidence']['paths']
            self.assertTrue(paths)
            for route in paths:
                self.assertTrue(route)
                self.assertEqual(route[0]['operation'], 'rule_source')
                self.assertEqual(route[0]['location'], row['input_location'])
                self.assertIn(data.catalogue.model_sha, route[0]['model_refs'])
                last = route[-1]['location']
                sink = row['sink_location']
                # 支撑链末端是实际sink参数/其内嵌表达式，不捏造新的调用API或跨度。
                self.assertEqual((last['path'], last['sha256']), (sink['path'], sink['sha256']))
                self.assertGreaterEqual(last['span']['start_byte'], sink['span']['start_byte'])
                self.assertLessEqual(last['span']['end_byte'], sink['span']['end_byte'])
            self.assertFalse(row['evidence']['runtime_trace'])
            self.assertFalse(row['evidence']['security_confirmation'])
            self.assertEqual(row['classification'], 'candidate_only')
        return matching

    def test_three_defaults_keep_existing_rule_source_route_identity_and_model_revision(self):
        for mechanism, access in (('path', 'string'), ('shell', 'list'), ('url', 'none')):
            with self.subTest(mechanism=mechanism, access=access):
                self.assert_route(mechanism, access)

    def test_sql_direct_and_get_keep_exact_api_and_original_outer_source_identity(self):
        for access in ('direct', 'list'):
            with self.subTest(access=access):
                rows = self.assert_route('sql', access)
                self.assertTrue(all(row['sink_model'] == {'id': 'e-dev.sqlite-query',
                                                         'target': 'sqlite3.cursor.execute'} for row in rows))


if __name__ == '__main__':
    unittest.main()
