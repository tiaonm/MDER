"""Bounded, offline projection of the nine authorized historical packages."""
from __future__ import annotations

from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

import export_report_v4 as exports


class ReportV4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.template, cls.sources, cls.hashes, cls.release = exports.prepare()
        cls.by_name = {item['name']: item for item in cls.sources}

    def source(self, name='d2-normal'):
        item = self.by_name[name]
        return item, exports.markdown(item['source'] / 'report.md')

    def project(self, text=None, item=None, **overrides):
        if item is None:
            item, original = self.source()
            if text is None:
                text = original
        arguments = {'source_sha256': item['expected_files']['report.md']['sha256'],
            'source_metadata': item['source_metadata'], 'template': self.template,
            'generated_at': '2026-10-22T15:00:00.000Z'}
        arguments.update(overrides)
        return exports.project_v1_markdown(text, **arguments)

    def reject(self, code, call):
        with self.assertRaises(exports.Error) as captured:
            call()
        self.assertEqual(captured.exception.code, code)

    def changed_audit(self, change):
        family, path, _digest = exports.AUDITS[0]
        body = exports.read(path)
        change(body)
        with tempfile.TemporaryDirectory(prefix='report-v4-audit-') as temporary:
            target = Path(temporary) / 'source.json'
            target.write_bytes(exports.packages.json_bytes(body))
            return exports.inspect_source(target, expected_sha256=exports.sha(target), family=family)

    def test_frozen_v1_bytes_remain_and_v2_has_exactly_the_single_authorized_change(self):
        folder = exports.ROOT / 'platform/src/quality_platform/templates'
        old = (folder / 'customer_observation_v1.md').read_bytes()
        new = (folder / 'customer_observation_v2.md').read_bytes()
        archived = exports.ROOT / 'releases/platform-0.3.0rc3/src/quality_platform/templates/customer_observation_v1.md'
        self.assertEqual(exports.bytes_sha(old), exports.V1_SHA)
        self.assertEqual(old, archived.read_bytes())
        self.assertEqual(new, old.replace(exports.OLD.encode(), exports.NEW.encode(), 1))
        self.assertEqual(exports.bytes_sha(new), exports.V2_SHA)

    def test_all_nine_sources_are_original_audited_packages_with_original_execution_versions(self):
        self.assertEqual(len(self.sources), 9)
        self.assertEqual(len(self.by_name), 9)
        self.assertEqual(self.release['platform_files_checked'], 30)
        for item in self.sources:
            expected = 'v0.2.0rc2' if item['family'] == 'd2' else 'v0.3.0rc3'
            if item['name'] == 'd3-original-unknown-stop-resolution':
                expected = 'v0.3.0rc2'
            self.assertEqual(item['source_metadata']['execution_platform_version'], expected)
            self.assertTrue(exports.packages.verify_bundle(item['source'], item['expected_files'])['passed'])

    def test_projection_changes_only_sentence_and_generation_metadata_and_keeps_execution_version(self):
        item, original = self.source()
        projected = self.project()
        own = exports.metadata(projected)
        self.assertEqual(own['execution_platform_version'], 'v0.2.0rc2')
        self.assertEqual(own['generator_version'], 'v0.3.0rc4')
        self.assertEqual(own['template_version'], 'v2')
        self.assertEqual(own['generated_at'], '2026-10-22T15:00:00.000Z')
        self.assertEqual(own['template_sha256'], exports.V2_SHA)
        for heading in ['## 3 检查明细', '## 4 缺口', '## 5 证据', '## 6 复测对比']:
            self.assertEqual(original.split(heading, 1)[1].split('\n## ', 1)[0].split('\n---\n', 1)[0],
                projected.split(heading, 1)[1].split('\n## ', 1)[0].split('\n---\n', 1)[0])
        self.assertIn(exports.NEW, projected)
        self.assertNotIn(exports.OLD, projected)
        self.assertEqual(exports.sha(item['source'] / 'report.md'), item['expected_files']['report.md']['sha256'])

    def test_crlf_historical_report_line_endings_are_not_normalized_by_projection(self):
        item, original = self.source('d3-manual_cancel')
        self.assertIn('\r\n', original)
        projected = self.project(original, item)
        self.assertEqual(projected.count('\r\n'), original.count('\r\n'))
        self.assertEqual(projected.replace('\r\n', '').count('\n'), 0)
        self.assertEqual(projected.split('## 3 检查明细', 1)[1].split('\r\n---\r\n', 1)[0],
            original.split('## 3 检查明细', 1)[1].split('\r\n---\r\n', 1)[0])

    def test_recovery_producer_version_original_execution_time_and_observation_remain_exact(self):
        item, original = self.source('d3-original-unknown-stop-resolution')
        projected = self.project(original, item)
        self.assertIn('| 停止复核生产者版本 | 0.3.0rc3 |', projected)
        self.assertIn('| 追加停止复核时间 | 2026-10-22T13:24:17.790644+00:00 |', projected)
        self.assertIn('开始 2026-10-22T13:09:02.151Z · 结束 2026-10-22T13:09:04.752Z', projected)
        self.assertIn('| observation_id | ' + item['observation_id'] + ' |', projected)
        self.assertEqual(original.split('## 运行与清理记录', 1)[1].split('\r\n---\r\n', 1)[0],
            projected.split('## 运行与清理记录', 1)[1].split('\r\n---\r\n', 1)[0])

    def test_wrong_original_report_digest_refuses_projection_before_any_output(self):
        self.reject('REPORT_SOURCE_METADATA_OR_DIGEST_MISMATCH',
            lambda: self.project(source_sha256='0' * 64))

    def test_forged_historical_execution_metadata_refuses_projection(self):
        wrong = deepcopy(self.source()[0]['source_metadata'])
        wrong['execution_platform_version'] = 'v0.3.0rc4'
        self.reject('REPORT_SOURCE_METADATA_OR_DIGEST_MISMATCH',
            lambda: self.project(source_metadata=wrong))

    def test_changed_observation_text_cannot_be_hidden_as_template_projection(self):
        item, original = self.source()
        changed = original.replace('| execution_state | completed |', '| execution_state | error |')
        self.assertNotEqual(changed, original)
        self.reject('REPORT_SOURCE_METADATA_OR_DIGEST_MISMATCH', lambda: self.project(changed, item))

    def test_missing_or_duplicate_authorized_anchor_is_refused_even_with_matching_new_digest(self):
        item, original = self.source()
        for changed in (original.replace(exports.OLD, ''), original + exports.OLD):
            with self.subTest(kind='missing' if exports.OLD not in changed else 'duplicate'):
                self.reject('REPORT_SOURCE_PROJECTION_ANCHORS_INVALID',
                    lambda: self.project(changed, item, source_sha256=exports.bytes_sha(changed.encode())))

    def test_generation_time_must_be_explicit_utc_and_new_template_digest_must_be_frozen(self):
        for value in ['2026-10-22T15:00:00', '2026-10-22T15:00:00+00:00', 'invalid']:
            with self.subTest(value=value):
                self.reject('REPORT_GENERATION_UTC_REQUIRED', lambda: self.project(generated_at=value))
        wrong = {**self.template, 'sha256': 'a' * 64}
        self.reject('REPORT_NEW_TEMPLATE_METADATA_INVALID', lambda: self.project(template=wrong))

    def test_wrong_original_audit_digest_is_refused(self):
        family, path, _digest = exports.AUDITS[0]
        self.reject('REPORT_SOURCE_AUDIT_DIGEST_MISMATCH',
            lambda: exports.inspect_source(path, expected_sha256='0' * 64, family=family))

    def test_wrong_original_zip_digest_is_refused_before_projection(self):
        self.reject('REPORT_SOURCE_ZIP_DIGEST_MISMATCH', lambda: self.changed_audit(
            lambda body: body['packages'][0].update(zip_sha256='0' * 64)))

    def test_wrong_source_evidence_digest_and_version_mapping_are_refused(self):
        def wrong_evidence(body):
            files = body['packages'][0]['expected_files']
            files[next(name for name in files if name != 'report.md')]['sha256'] = '0' * 64
        self.reject('REPORT_BUNDLE_FILE_SET_OR_DIGEST_MISMATCH', lambda: self.changed_audit(wrong_evidence))
        def wrong_version(body):
            body['packages'][0]['report_metadata']['execution_platform_version'] = 'v0.3.0rc4'
        self.reject('REPORT_SOURCE_VERSION_BINDING_INVALID', lambda: self.changed_audit(wrong_version))

    def test_projected_package_keeps_five_evidence_files_and_links_after_zip_relocation_offline(self):
        item, _original = self.source('d3-connection_failure')
        before = {name: exports.sha(item['source'] / name) for name in item['expected_files']}
        with tempfile.TemporaryDirectory(prefix='report-v4-portable-') as temporary:
            package = Path(temporary) / '客户 预览'
            package.mkdir()
            expected = deepcopy(item['expected_files'])
            for name in expected:
                destination = package / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                raw = self.project(exports.markdown(item['source'] / name), item).encode() if name == 'report.md' else (item['source'] / name).read_bytes()
                destination.write_bytes(raw)
                if name == 'report.md':
                    expected[name] = {'sha256': exports.bytes_sha(raw), 'size_bytes': len(raw)}
            archive = Path(temporary) / '客户 交付.zip'
            with patch.object(socket, 'socket', side_effect=AssertionError('network is forbidden')):
                self.assertTrue(exports.packages.verify_bundle(package, expected)['passed'])
                exports.packages.make_zip(package, archive, expected)
                relocated = exports.packages.migration_check(package, archive, expected)
                self.assertTrue(relocated['copied_to_new_directory'])
                self.assertTrue(relocated['zip_extracted_links_valid'])
                self.assertTrue(relocated['path_contains_spaces_and_chinese'])
            for name in expected:
                if name != 'report.md':
                    self.assertEqual((package / name).read_bytes(), (item['source'] / name).read_bytes())
        self.assertEqual(before, {name: exports.sha(item['source'] / name) for name in item['expected_files']})

    def test_offline_check_rejects_new_report_fact_change_even_when_new_file_digest_was_updated(self):
        item, original = self.source()
        projected = self.project()
        changed = projected.replace('| execution_state | completed |', '| execution_state | error |')
        self.assertNotEqual(changed, projected)
        with tempfile.TemporaryDirectory(prefix='report-v4-tamper-') as temporary:
            package = Path(temporary) / 'new'
            package.mkdir()
            (package / 'report.md').write_bytes(changed.encode())
            expected = deepcopy(item['expected_files'])
            expected['report.md'] = {'sha256': exports.bytes_sha(changed.encode()), 'size_bytes': len(changed.encode())}
            candidate = {'source_directory': str(item['source']), 'directory': str(package),
                'source_report_sha256': exports.bytes_sha(original.encode()),
                'source_metadata': item['source_metadata'], 'report_metadata': exports.metadata(projected),
                'expected_files': expected}
            audit = {'passed': True, 'packages': [candidate] * 9, 'template': self.template,
                'original_sources': {str(item['source'] / 'report.md'): exports.bytes_sha(original.encode())}}
            with patch.object(exports, 'read', return_value=audit):
                self.reject('REPORT_UNAUTHORIZED_BODY_CHANGE', lambda: exports.check_export(Path(temporary)))

    def test_default_prepare_verifies_sources_but_never_writes_or_executes_or_contacts_network(self):
        with tempfile.TemporaryDirectory(prefix='report-v4-prepare-') as temporary:
            output = Path(temporary) / 'not-created'
            stdout = io.StringIO()
            with redirect_stdout(stdout), patch.object(exports, 'execute', side_effect=AssertionError('execute forbidden')), \
                    patch.object(exports, 'write_new', side_effect=AssertionError('write forbidden')), \
                    patch.object(socket, 'socket', side_effect=AssertionError('network forbidden')):
                self.assertEqual(exports.main(['--output-root', str(output)]), 0)
            result = json.loads(stdout.getvalue())
            self.assertTrue(result['prepared_only'])
            self.assertEqual(result['packages_planned'], 9)
            self.assertEqual(result['files_written'], 0)
            self.assertFalse(result['new_execution'])
            self.assertFalse(result['database_contacted'])
            self.assertFalse(output.exists())


if __name__ == '__main__':
    unittest.main()
