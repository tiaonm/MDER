# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline adversarial export checks; these fixtures are never real B-017 progress."""
from pathlib import Path
from datetime import datetime, timezone
import copy
import hashlib
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit
import zipfile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools/b017_blackbox'))
import delivery as d
import evaluate as e

STAMP = '2026-10-26T00:00:00+00:00'


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(d.encoded(value))


def inferred_rule(value):
    # Only the test fixture contract uses shape inference; the production contract
    # is authored and frozen before target execution by the runner's owner.
    if isinstance(value, dict):
        return {'type': 'object', 'fields': {k: inferred_rule(v) for k, v in value.items()}}
    if isinstance(value, list):
        return {'type': 'array', 'items': inferred_rule(value[0]) if value else {'type': 'string'}}
    if value is None:
        return {'type': 'null'}
    if type(value) is bool:
        return {'type': 'boolean'}
    if type(value) is int:
        return {'type': 'integer'}
    if type(value) is float:
        return {'type': 'number'}
    return {'type': 'string'}


class ExportTests(unittest.TestCase):
    def setUp(self):
        temp = ROOT / 'runtime/b017/test-temp'
        temp.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix='offline-delivery-', dir=temp)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.case = self.root / 'case'
        self.release = self.root / 'release'
        self.release.mkdir()
        for name in ('delivery.py', 'evaluate.py', 'shape_scan.py'):
            shutil.copyfile(ROOT / 'tools/b017_blackbox' / name, self.release / name)
        for name in ('startup.yaml', 'business_rules.yaml', 'identity_data.yaml', 'source-binding.json', 'oracle.json'):
            write(self.release / name, {'schema': 'offline_fixture', 'name': name})
        write(self.release / 'identity_data.yaml', {'schema': 'offline_fixture', 'authority_ref': 'offline:test'})
        write(self.release / 'source-binding.json', {'schema': 'offline_fixture', 'target_ref': 'fixture', 'version': 'fixture'})
        self.aid = 'offline_b017_fixture'
        scope = {'schema': 'b017-scope/v1', 'analysis_id': self.aid,
                 'profile_id': e.PROFILE, 'formal_expected': 15, 'trace_delivery': 'absent',
                 'source_binding_sha256': d.sha((self.release / 'source-binding.json').read_bytes()),
                 'tool_baseline_sha256': '0' * 64, 'authority_ref': 'offline:test',
                 'target_ref': 'fixture', 'version': 'fixture', 'evidence_origin': 'controlled_run'}
        write(self.case / 'original/scope.json', scope)
        rules = [{'pattern': 'original/scope.json', 'rule': inferred_rule(scope)}]
        ids = []
        for number in (1, 2, 3):
            roles = ('baseline_before', 'false', 'true', 'literal', 'baseline_after') if number == 2 else e.ROLES
            for role in roles:
                rid = 'r' + str(number) + '_' + role
                ids.append(rid)
                req = {'schema': 'b017-http-request/v1', 'request_id': rid, 'phase': 'formal', 'round': number,
                       'role': role, 'method': 'GET', 'url': e.URL, 'q': e.QUERIES[role], 'started_at': STAMP}
                body = {'status': 'success', 'data': [] if role in {'false', 'literal'} else [{'id': 1}]}
                raw = d.encoded(body)
                response = {'schema': 'b017-http-response/v1', 'request_id': rid, 'status': 200,
                            'error': None, 'content_type': 'application/json', 'body_sha256': d.sha(raw),
                            'stored_body_sha256': d.sha(raw), 'bytes_received': len(raw),
                            'finished_at': STAMP, 'elapsed_seconds': 0.01}
                folder = self.case / 'original/http' / rid
                write(folder / 'request.json', req)
                write(folder / 'response.json', response)
                (folder / 'body.json').write_bytes(raw)
                if number == 1 and role == 'baseline_before':
                    rules += [{'pattern': 'original/http/*/request.json', 'rule': inferred_rule(req)},
                              {'pattern': 'original/http/*/response.json', 'rule': inferred_rule(response)},
                              {'pattern': 'original/http/*/body.json', 'rule': {'type': 'object', 'fields': {
                                  'status': {'type': 'string'}, 'data': {'type': 'array', 'items': {
                                      'type': 'object', 'fields': {'id': {'type': 'integer'}}}}}}}]
        collection = {'schema': 'b017-http-collection/v1', 'formal_request_ids': ids}
        write(self.case / 'original/collection.json', collection)
        rules.append({'pattern': 'original/collection.json', 'rule': inferred_rule(collection)})
        closure = {'schema': 'b017-closure/v1', 'analysis_id': self.aid, 'status': 'confirmed',
                   'container_removed': True, 'network_removed': True,
                   'container_inspect_not_found': True, 'network_inspect_not_found': True,
                   'published_endpoint_absent': True,
                   'os_independent_verified': False, 'application_database_closed': None,
                   'application_pending_transaction': None,
                   'exit_state': {'status': 'exited', 'running': False, 'pid': 0}}
        write(self.case / 'original/management/closure.json', closure)
        rules.append({'pattern': 'original/management/closure.json', 'rule': inferred_rule(closure)})
        holder = {'schema': 'b017-collector-identity/v1', 'analysis_id': self.aid, 'pid': 1,
                  'start_token': '134374000000000000', 'executable_sha256': d.sha(Path(sys.executable).read_bytes())}
        write(self.case / 'original/management/collector-identity.json', holder)
        rules.append({'pattern': 'original/management/collector-identity.json', 'rule': inferred_rule(holder)})
        secret_observation = {'schema': 'b017-secret-observation/v1', 'analysis_id': self.aid,
                              'header_counts': {'set_cookie_count': 0, 'authorization_count': 0, 'proxy_authorization_count': 0},
                              'observed_distinct_scan_values': 0, 'first_disk_handling': 'sensitive_header_values_never_written',
                              'body_policy': 'closed_product_fields_known_value_and_shape_refusal'}
        write(self.case / 'original/management/secret-observation.json', secret_observation)
        rules.append({'pattern': 'original/management/secret-observation.json', 'rule': inferred_rule(secret_observation)})
        write(self.release / 'public-contract.json', {'schema': 'b017-public-fields/v1', 'paths': rules})
        self.baseline = self.root / 'baseline.json'
        write(self.baseline, {'schema': 'offline_baseline', 'files': d.filemap(self.release),
                             'runtime': {'executable_sha256': d.sha(Path(sys.executable).read_bytes())}})
        scope['tool_baseline_sha256'] = d.sha(self.baseline.read_bytes())
        write(self.case / 'original/scope.json', scope)
        for name in ('startup.yaml', 'business_rules.yaml', 'identity_data.yaml', 'source-binding.json', 'oracle.json'):
            target = self.case / 'original/inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(self.release / name, target)
        shutil.copyfile(self.baseline, self.case / 'original/inputs/tool-baseline.json')
        exit_fact = {'schema': 'b017-collector-exit/v1', 'analysis_id': self.aid,
                     'pid': 1, 'start_token': '134374000000000000', 'executable_sha256': d.sha(Path(sys.executable).read_bytes()),
                     'exit_code': 0, 'original_gone': True, 'streams_closed': True, 'observed_at': STAMP}
        write(self.case / 'original/management/collector-exit.json', exit_fact)
        self.seal()

    def seal(self, count=0, retained=False, status=None):
        original = {n: raw for n, raw in d.read_files(self.case).items()
                    if n.startswith('original/') and n != 'original/management/collector-exit.json'}
        index = {'schema': 'b017-sealed-index/v1', 'analysis_id': self.aid,
                 'files': [d.descriptor(n, r) for n, r in sorted(original.items())]}
        write(self.case / 'capture-index.json', index)
        original['capture-index.json'] = (self.case / 'capture-index.json').read_bytes()
        receipt = {'schema': 'b017-literal-scan/v1', 'analysis_id': self.aid,
                   'status': status or ('scanned' if count else 'not_applicable_empty_observed_set'),
                   'observed_secret_values': count, 'known_secret_values_retained_until_scan': retained,
                   'sealed_files': [d.descriptor(n, r) for n, r in sorted(original.items())],
                   'private_material_found': False, 'passed': True, 'observed_at': STAMP}
        write(self.case / 'literal-scan.json', receipt)

    def export(self):
        return d.deliver(self.case, self.root / 'delivery', self.release, self.baseline)

    def test_real_producer_shape_can_export_and_import_without_trace_escalation(self):
        result = self.export()
        verified = d.inspect_archive(result['archive'], result['archive_sha256'], self.release, self.baseline)
        self.assertEqual(verified['result']['evaluation']['normalized_code'], 'inconclusive')
        self.assertTrue(verified['result']['evaluation']['candidate'])
        self.assertEqual(verified['result']['evaluation']['formal_completed'], 15)
        self.assertFalse(verified['result']['secret_verification']['whole_package_literal_scanned'])

    def test_unknown_nested_field_is_not_ignored(self):
        value = {'outer': {'known': 'ok', 'secret_alias': 'hidden'}}
        rule = {'type': 'object', 'fields': {'outer': {'type': 'object', 'fields': {'known': {'type': 'string'}}}}}
        with self.assertRaisesRegex(d.ExportRefused, 'unknown_or_missing'):
            d.validate_rule(value, rule)

    def test_object_rule_without_field_closure_is_refused(self):
        with self.assertRaisesRegex(d.ExportRefused, 'not_closed'):
            d.validate_rule({'anything': 1}, {'type': 'object'})

    def test_unclassified_member_added_after_scan_is_refused(self):
        write(self.case / 'original/unclassified.json', {'pretend': 'source'})
        with self.assertRaisesRegex(d.ExportRefused, 'sealed_original_set'):
            self.export()

    def test_modified_original_after_scan_is_refused(self):
        p = self.case / 'original/scope.json'
        p.write_bytes(p.read_bytes() + b' ')
        with self.assertRaisesRegex(d.ExportRefused, 'sealed_original_set'):
            self.export()

    def test_literal_scan_member_omission_is_refused(self):
        p = self.case / 'literal-scan.json'
        r = json.loads(p.read_bytes());r['sealed_files'].pop();write(p, r)
        with self.assertRaisesRegex(d.ExportRefused, 'coverage_not_exact'):
            self.export()

    def test_empty_secret_set_cannot_claim_actual_literal_scan(self):
        self.seal(status='scanned')
        with self.assertRaisesRegex(d.ExportRefused, 'empty_scan_misrepresented'):
            self.export()

    def test_observed_secrets_require_retained_holder(self):
        self.seal(count=1, retained=False)
        with self.assertRaisesRegex(d.ExportRefused, 'secret_holder_or_scan_missing'):
            self.export()

    def test_unknown_postscan_field_refuses_export(self):
        p = self.case / 'original/management/collector-exit.json'
        r = json.loads(p.read_bytes());r['unknown'] = 'not allowed';write(p, r)
        with self.assertRaisesRegex(d.ExportRefused, 'unknown_collector_exit'):
            self.export()

    def test_cleanup_unknown_is_not_hidden_by_HTTP_candidate(self):
        p = self.case / 'original/management/closure.json';value = json.loads(p.read_bytes())
        value['status'] = 'execution_unknown';write(p, value);self.seal()
        with self.assertRaisesRegex(d.ExportRefused, 'cleanup_unknown'):
            self.export()

    def test_Docker_removal_boolean_requires_not_found_fact(self):
        p = self.case / 'original/management/closure.json';value = json.loads(p.read_bytes())
        value['container_inspect_not_found'] = False;write(p, value);self.seal()
        with self.assertRaisesRegex(d.ExportRefused, 'cleanup_unknown'):
            self.export()

    def test_endpoint_absence_is_required_even_after_Docker_removal(self):
        p = self.case / 'original/management/closure.json';value = json.loads(p.read_bytes())
        value['published_endpoint_absent'] = False;write(p, value);self.seal()
        with self.assertRaisesRegex(d.ExportRefused, 'cleanup_unknown'):
            self.export()

    def test_postscan_identity_cannot_refer_to_another_process(self):
        p = self.case / 'original/management/collector-exit.json';value = json.loads(p.read_bytes())
        value['start_token'] = '134374000000000001';write(p, value)
        with self.assertRaisesRegex(d.ExportRefused, 'postscan_collector_identity_source'):
            self.export()

    def test_unapproved_OS_guarantee_is_refused(self):
        p = self.case / 'original/management/closure.json';value = json.loads(p.read_bytes())
        value['os_independent_verified'] = True;write(p, value);self.seal()
        with self.assertRaisesRegex(d.ExportRefused, 'unsupported_OS'):
            self.export()

    def test_resealed_unknown_nested_member_does_not_match_star_path(self):
        src = self.case / 'original/http/r1_baseline_before/request.json'
        dest = self.case / 'original/http/r1_baseline_before/hidden/request.json'
        dest.parent.mkdir();shutil.copyfile(src, dest);self.seal()
        with self.assertRaisesRegex(d.ExportRefused, 'unclassified_or_ambiguous'):
            self.export()

    def test_frozen_input_cannot_be_replaced_by_new_source_truth(self):
        write(self.case / 'original/inputs/oracle.json', {'schema': 'offline_fixture', 'truth': 'confirmed'})
        self.seal()
        with self.assertRaisesRegex(d.ExportRefused, 'frozen_input_bytes_changed'):
            self.export()

    def test_saved_result_cannot_promote_missing_trace(self):
        receipt = self.export()
        with zipfile.ZipFile(receipt['archive']) as z:
            members = {n: z.read(n) for n in z.namelist()}
        result = json.loads(members['result.json'])
        result['evaluation']['normalized_code'] = 'finding'
        members['result.json'] = d.encoded(result)
        members['manifest.json'] = d.encoded({'schema': 'b017-evidence-manifest/v1', 'files': [
            d.descriptor(n, r) for n, r in sorted(members.items()) if n != 'manifest.json']})
        altered = self.root / 'forged.zip'
        d.write_zip(members, altered)
        with self.assertRaisesRegex(d.ExportRefused, 'cannot_override_originals'):
            d.inspect_archive(altered, d.sha(altered.read_bytes()), self.release, self.baseline)

    def test_report_cannot_claim_whole_package_literal_scan(self):
        receipt = self.export()
        with zipfile.ZipFile(receipt['archive']) as z:
            members = {n: z.read(n) for n in z.namelist()}
        members['report.md'] += '\n全包已逐值扫描\n'.encode('utf-8')
        members['manifest.json'] = d.encoded({'schema': 'b017-evidence-manifest/v1', 'files': [
            d.descriptor(n, r) for n, r in sorted(members.items()) if n != 'manifest.json']})
        altered = self.root / 'false-report.zip'
        d.write_zip(members, altered)
        with self.assertRaisesRegex(d.ExportRefused, 'cannot_override_originals'):
            d.inspect_archive(altered, d.sha(altered.read_bytes()), self.release, self.baseline)

    def test_zip_path_escape_and_casefold_collision_are_rejected(self):
        for names in (['../bad'], ['A.json', 'a.json']):
            path = self.root / ('unsafe' + str(len(names)) + '.zip')
            with zipfile.ZipFile(path, 'w') as z:
                for name in names:
                    z.writestr(name, b'{}')
            with self.assertRaises(d.shape_scan.ShapeScanError):
                d.shape_scan.scan_public_zip(path)

    def test_shape_scan_rejects_private_key_and_unbound_token(self):
        for index, body in enumerate([b'-----BEGIN PRIVATE KEY-----', b'Authorization: Bearer private12345', b'password: "not-public"']):
            path = self.root / ('shape' + str(index) + '.zip')
            members = {'text.txt': body}
            d.write_zip(members, path)
            with self.assertRaises(d.ExportRefused):
                d.review_shapes(path, members)

    def test_shape_scan_rejects_arbitrary_hex_secret_even_in_json(self):
        path = self.root / 'hex.zip'
        members = {'text.json': d.encoded({'unexpected_value': 'a' * 64})}
        d.write_zip(members, path)
        with self.assertRaisesRegex(d.ExportRefused, 'unexplained_public_secret_shape'):
            d.review_shapes(path, members)

    def test_absolute_or_broken_report_links_refuse(self):
        for body in [b'[x](C:/secret/file)', b'[x](./missing.json)']:
            with self.assertRaises(d.ExportRefused):
                d.verify_links({'report.md': body})

    def test_release_file_addition_invalidates_complete_baseline(self):
        (self.release / 'unexpected.py').write_bytes(b'# extra\n')
        with self.assertRaisesRegex(d.ExportRefused, 'producer_file_set'):
            self.export()

    def test_export_never_overwrites_existing_delivery(self):
        self.export()
        with self.assertRaisesRegex(d.ExportRefused, 'historical_overwrite'):
            self.export()

    def merger_fixture(self):
        spec = importlib.util.spec_from_file_location('b017_merge_test', ROOT / 'tools/security_delivery_b017/merge.py')
        merger = importlib.util.module_from_spec(spec);spec.loader.exec_module(merger)
        release = self.root / 'releases/security-delivery-b017-offline-fixture'
        release.mkdir(parents=True)
        for name in ('merge.py', 'mapping.v3.json', 'README.md'):
            shutil.copyfile(ROOT / 'tools/security_delivery_b017' / name, release / name)
        deps = {'producer_release': self.release.relative_to(self.root).as_posix(),
                'producer_baseline': self.baseline.relative_to(self.root).as_posix(),
                'producer_baseline_sha256': d.sha(self.baseline.read_bytes()),
                'python_executable_sha256': d.sha(Path(sys.executable).read_bytes()),
                'legacy_archive_sha256': merger.LEGACY_SHA}
        write(release / 'dependencies.lock.json', deps)
        baseline = self.root / 'merger-baseline.json';write(baseline, {'files': merger.filemap(release)})
        output_parent = self.root / 'runtime/security-delivery';output_parent.mkdir(parents=True)
        shutil.copyfile(ROOT / 'runtime/security-delivery/delivery-v3.zip', output_parent / 'delivery-v3.zip')
        receipt = self.export();source = self.root / 'runtime/b017/source.zip';source.parent.mkdir(parents=True)
        shutil.copyfile(receipt['archive'], source)
        return merger, release, baseline, source, receipt['archive_sha256'], output_parent / 'new-delivery'

    def test_full_offline_merge_preserves_original_bytes_and_twelve_mapping_edges(self):
        merger, release, baseline, source, digest, output = self.merger_fixture()
        with mock.patch.object(merger, 'HERE', release):
            result = merger.assemble(self.root, baseline, source, digest, output)
        with zipfile.ZipFile(result['archive']) as z:
            new = {n: z.read(n) for n in z.namelist()}
        with zipfile.ZipFile(ROOT / 'runtime/security-delivery/delivery-v3.zip') as z:
            self.assertTrue(all(new['original/sources/previous/' + n] == z.read(n) for n in z.namelist()))
        audit = json.loads((output / 'export_audit.json').read_bytes())
        self.assertEqual(audit['old_mapping_edges_preserved'], 12)
        self.assertEqual(audit['broken_links'], 0)
        self.assertEqual(audit['new_target_requests'], 0)
        self.assertFalse(audit['whole_package_literal_scanned'])

    def test_merger_refuses_changed_old_mapping_even_with_new_file_baseline(self):
        merger, release, baseline, source, digest, output = self.merger_fixture()
        p = release / 'mapping.v3.json';mapping = json.loads(p.read_bytes())
        mapping['d8']['inconclusive'] = 'finding';write(p, mapping)
        write(baseline, {'files': merger.filemap(release)})
        with mock.patch.object(merger, 'HERE', release):
            with self.assertRaisesRegex(ValueError, 'previous_mapping_edge'):
                merger.assemble(self.root, baseline, source, digest, output)

    def test_actual_root_collector_and_management_projection_feed_export_contract(self):
        # The real producer functions execute against an in-memory HTTP double;
        # no socket, target, container or real sample is created by this test.
        import collector
        import runner
        case = self.root / 'actual-producer-offline/case';case.mkdir(parents=True)
        self.case = case
        for p in (ROOT / 'tools/b017_blackbox').iterdir():
            if p.is_file():
                shutil.copyfile(p, self.release / p.name)
        write(self.baseline, {'schema': 'offline_baseline', 'files': d.filemap(self.release),
                             'runtime': {'executable_sha256': d.sha(Path(sys.executable).read_bytes())}})
        for name in ('startup.yaml', 'business_rules.yaml', 'identity_data.yaml', 'source-binding.json', 'oracle.json'):
            dest = case / 'original/inputs' / name;dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(self.release / name, dest)
        shutil.copyfile(self.baseline, case / 'original/inputs/tool-baseline.json')
        source = json.loads((self.release / 'source-binding.json').read_bytes())
        scope = {'schema': 'b017-scope/v1', 'analysis_id': self.aid, 'profile_id': e.PROFILE,
                 'target_ref': source['target_ref'], 'version': source['version'], 'formal_expected': 15,
                 'trace_delivery': 'absent', 'source_binding_sha256': d.sha((self.release / 'source-binding.json').read_bytes()),
                 'tool_baseline_sha256': d.sha(self.baseline.read_bytes()), 'created_at': STAMP,
                 'authority_ref': 'approved:B-017-20261026', 'evidence_origin': 'controlled_run'}
        write(case / 'original/scope.json', scope)

        class FakeSocket:
            def shutdown(self, _how):
                pass
            def close(self):
                pass

        class FakeResponse:
            status = 200
            def __init__(self, query):
                self.raw = d.encoded({'status': 'success', 'data': [] if query in
                                     {e.QUERIES['false'], e.QUERIES['literal']} else [{'id': 1}]})
            def getheader(self, key, default=None):
                return 'application/json' if key == 'Content-Type' else default
            def getheaders(self):
                return [('Content-Type', 'application/json')]
            def read(self, maximum):
                return self.raw[:maximum]

        class FakeConnection:
            def __init__(self, host, port, timeout):
                assert (host, port, timeout) == ('127.0.0.1', 18779, 5)
                self.sock = FakeSocket();self.query = None
            def connect(self):
                pass
            def request(self, method, path, headers):
                assert method == 'GET' and urlsplit(path).path == '/rest/products/search'
                self.query = parse_qs(urlsplit(path).query, keep_blank_values=True)['q'][0]
                assert self.query in e.QUERIES.values()
            def getresponse(self):
                return FakeResponse(self.query)
            def close(self):
                pass

        collector.STOP.clear()
        with mock.patch.object(collector.http.client, 'HTTPConnection', FakeConnection):
            secrets, collection = collector.collect(case, time.monotonic() + 60)
        self.assertEqual(secrets, [])
        self.assertEqual(collection['formal_responses_completed'], 15)
        cid, nid, endpoint = 'c' * 64, 'd' * 64, 'e' * 64
        net = {'Id': nid, 'Name': 'b017-offline-fixture', 'Driver': 'bridge', 'Internal': True,
               'Labels': {'b017_run': self.aid}, 'Containers': {}}
        obj = {'Id': cid, 'Created': STAMP, 'Image': source['local_image_id'], 'Mounts': [],
               'Config': {'Image': source['image_ref'], 'User': '65532', 'Labels': {'b017_run': self.aid}},
               'HostConfig': {'NetworkMode': net['Name'], 'CapDrop': ['ALL'],
                              'SecurityOpt': ['no-new-privileges'], 'Init': True, 'Memory': 1073741824,
                              'NanoCpus': 1000000000, 'PidsLimit': 128, 'Privileged': False,
                              'PidMode': '', 'Binds': None, 'ReadonlyRootfs': False,
                              'PortBindings': {'3000/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '18779'}]}},
               'State': {'Status': 'running', 'Running': True, 'Pid': 42, 'ExitCode': 0,
                         'StartedAt': STAMP, 'FinishedAt': STAMP}}
        write(case / 'original/management/created.json', {'schema': 'b017-created/v1', 'analysis_id': self.aid,
              'observed_at': STAMP, 'container': runner.created_facts(obj, net), 'network': runner.network_facts(net)})
        net['Containers'] = {cid: {'EndpointID': endpoint}}
        write(case / 'original/management/started.json', {'schema': 'b017-started/v1', 'analysis_id': self.aid,
              'observed_at': STAMP, 'container': runner.state(obj), 'network_id': nid,
              'endpoint_ids': runner.network_facts(net)['endpoints'], 'top_lines': ['PID CMD', '42 node app.js'],
              'published_ports': runner.ports(obj)})
        obj['State'].update(Status='exited', Running=False, Pid=0)
        write(case / 'original/management/closure.json', {'schema': 'b017-closure/v1', 'analysis_id': self.aid,
              'status': 'confirmed', 'container_id': cid, 'network_id': nid,
              'identity_checked_before_signal': True, 'signal_dispatched': True, 'signal_at': STAMP,
              'exit_state': runner.state(obj), 'container_removed': True, 'container_inspect_not_found': True,
              'network_removed': True, 'network_inspect_not_found': True, 'os_independent_verified': False,
              'network_create_dispatched': True, 'container_create_dispatched': True, 'published_endpoint_absent': True,
              'application_database_closed': None, 'application_pending_transaction': None,
              'cleanup_elapsed_seconds': 1.0, 'attempts': [{'action': 'SIGTERM', 'at': STAMP, 'outcome': 'sent'}],
              'observed_at': STAMP})
        event = {'schema': 'b017-management-event/v1', 'sequence': 1, 'analysis_id': self.aid,
                 'event': 'offline_fixture_only', 'at': STAMP, 'container_id': cid, 'network_id': nid,
                 'detail': 'not_a_real_target'}
        (case / 'original/management/events.jsonl').write_bytes((json.dumps(event) + '\n').encode('utf-8'))
        write(case / 'original/management/collector-exit.json', {'schema': 'b017-collector-exit/v1',
              'analysis_id': self.aid, 'pid': 1, 'start_token': '134374000000000000',
              'executable_sha256': d.sha(Path(sys.executable).read_bytes()), 'exit_code': 0,
              'original_gone': True, 'streams_closed': True, 'observed_at': STAMP})
        write(case / 'original/management/collector-identity.json', {'schema': 'b017-collector-identity/v1',
              'analysis_id': self.aid, 'pid': 1, 'start_token': '134374000000000000',
              'executable_sha256': d.sha(Path(sys.executable).read_bytes())})
        # The genuine producer seal must precede the genuine postscan exit fact.
        postscan = (case / 'original/management/collector-exit.json').read_bytes()
        (case / 'original/management/collector-exit.json').unlink()
        collector.seal(case, secrets)
        (case / 'original/management/collector-exit.json').write_bytes(postscan)
        receipt = self.export()
        result = d.inspect_archive(receipt['archive'], receipt['archive_sha256'], self.release, self.baseline)
        self.assertEqual(result['result']['evaluation']['formal_completed'], 15)
        self.assertTrue(result['result']['evaluation']['candidate'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
