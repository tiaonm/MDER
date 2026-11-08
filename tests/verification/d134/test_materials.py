"""小型本机ZIP边界用例；不接收真实保留资料，不创建解压目录或运行源码。"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import stat
import struct
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

from verification.d134 import materials as m


class SourceArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='d134-materials-unit-')
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'source.zip'

    def archive(self, rows, *, compression=zipfile.ZIP_STORED):
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            with zipfile.ZipFile(self.path, 'w', compression=compression) as z:
                for name, body in rows:
                    z.writestr(name, body)
        return self.path

    def read(self, rows):
        return m.read_source_archive(self.archive(rows))

    def rejected(self, rows, code):
        with self.assertRaisesRegex(m.SourceArchiveError, '^' + code + '$'):
            self.read(rows)

    def test_python_js_variants_and_zero_byte_dependency_preserved(self):
        result = self.read([('repo/main.py', b'print(1)'), ('repo/a.js', b'a'),
                            ('repo/a.mjs', b'b'), ('repo/a.cjs', b'c'), ('repo/pkg/__init__.py', b'')])
        self.assertEqual(result['prefix'], 'repo/')
        self.assertEqual(set(result['selected']), {'main.py', 'a.js', 'a.mjs', 'a.cjs', 'pkg/__init__.py'})
        self.assertEqual(result['selected']['pkg/__init__.py'], b'')

    def test_inventory_contains_unselected_bytes_and_digest(self):
        result = self.read([('repo/main.py', b'x'), ('repo/data.bin', b'abc')])
        row = next(r for r in result['inventory'] if r['path'] == 'data.bin')
        self.assertEqual(row['sha256'], hashlib.sha256(b'abc').hexdigest())
        self.assertEqual(row['bytes'], 3)
        self.assertEqual(row['reason'], 'not_supported_source_suffix')
        json.dumps(result['inventory'])

    def test_metadata_is_separate_and_keeps_source_digest(self):
        raw = b'\xef\xbb\xbfProject readme'
        result = self.read([('repo/main.py', b'x'), ('repo/README.md', raw), ('repo/LICENSE', b'MIT')])
        self.assertEqual(set(result['selected']), {'main.py'})
        self.assertEqual(result['metadata']['README.md']['text'], 'Project readme')
        self.assertEqual(result['metadata']['README.md']['sha256'], hashlib.sha256(raw).hexdigest())
        self.assertEqual(result['metadata']['LICENSE']['role'], 'license')
        json.dumps(result['metadata'])

    def test_invalid_utf8_metadata_not_silently_replaced(self):
        result = self.read([('repo/a.py', b'x'), ('repo/README', b'\xff')])
        self.assertIsNone(result['metadata']['README']['text'])
        self.assertEqual(result['metadata']['README']['encoding'], 'not_utf8')

    def test_source_is_not_decoded_or_executed(self):
        body = b'raise RuntimeError("do not execute")\n\xff'
        self.assertEqual(self.read([('repo/main.py', body)])['selected']['main.py'], body)
        self.assertEqual({p.name for p in Path(self.temp.name).iterdir()}, {'source.zip'})

    def test_directories_including_explicit_root_have_inventory(self):
        result = self.read([('repo/', b''), ('repo/pkg/', b''), ('repo/pkg/x.py', b'x')])
        self.assertEqual([r['path'] for r in result['inventory']], ['.', 'pkg', 'pkg/x.py'])
        self.assertEqual(result['inventory'][0]['reason'], 'directory')

    def test_deflated_archive_accepted(self):
        path = self.archive([('repo/main.py', b'pass')], compression=zipfile.ZIP_DEFLATED)
        self.assertEqual(m.read_source_archive(path)['selected']['main.py'], b'pass')

    def test_supported_suffix_casefold(self):
        self.assertIn('MAIN.PY', self.read([('repo/MAIN.PY', b'x')])['selected'])

    def test_all_third_party_directories_excluded_at_any_depth(self):
        rows = [('repo/main.py', b'x')]
        rows += [('repo/app/' + name + '/x.js', b'x') for name in ('node_modules', 'vendor', 'public', 'assets', 'static')]
        rows += [('repo/STATIC/README.md', b'not first party')]
        result = self.read(rows)
        self.assertEqual(set(result['selected']), {'main.py'})
        self.assertEqual(result['metadata'], {})
        self.assertEqual(sum(r['reason'] == 'excluded_third_party_directory' for r in result['inventory']), 6)

    def test_minified_javascript_excluded(self):
        result = self.read([('repo/a.min.js', b'x'), ('repo/a.js', b'x')])
        self.assertEqual(set(result['selected']), {'a.js'})

    def test_metadata_only_archive_reports_no_selected_source(self):
        self.assertEqual(self.read([('repo/README.md', b'docs')])['selected'], {})

    def test_absolute_name_denied(self):
        self.rejected([('/repo/a.py', b'x')], 'MEMBER_PATH_UNSAFE')

    def test_parent_traversal_denied(self):
        self.rejected([('repo/../a.py', b'x')], 'MEMBER_PATH_UNSAFE')

    def test_backslash_denied(self):
        path = self.archive([('repo/a.py', b'x')])
        # Windows ZipInfo写入器会先规范分隔符；直接改两个头的等长原名才是真实负例。
        raw = path.read_bytes()
        self.assertEqual(raw.count(b'repo/a.py'), 2)
        path.write_bytes(raw.replace(b'repo/a.py', b'repo\\a.py'))
        with self.assertRaisesRegex(m.SourceArchiveError, '^MEMBER_PATH_UNSAFE$'):
            m.read_source_archive(path)

    def test_colon_and_stream_name_denied(self):
        self.rejected([('repo/a.py:data', b'x')], 'MEMBER_PATH_UNSAFE')

    def test_dot_component_denied(self):
        self.rejected([('repo/./a.py', b'x')], 'MEMBER_PATH_UNSAFE')

    def test_empty_component_denied(self):
        self.rejected([('repo//a.py', b'x')], 'MEMBER_PATH_UNSAFE')

    def test_trailing_dot_ambiguity_denied(self):
        self.rejected([('repo/a./main.py', b'x')], 'MEMBER_PATH_UNSAFE')

    def test_surrounding_space_denied(self):
        self.rejected([('repo/ pkg/main.py', b'x')], 'MEMBER_PATH_UNSAFE')

    def test_windows_reserved_name_denied(self):
        self.rejected([('repo/NUL.py', b'x')], 'MEMBER_PATH_UNSAFE')

    def test_control_character_name_denied(self):
        self.rejected([('repo/a\n.py', b'x')], 'MEMBER_NAME_INVALID')

    def test_null_truncation_denied(self):
        # ZipInfo本身会截断NUL，用局部元数据替身复现读取阶段的原名差异。
        path = self.archive([('repo/main.py', b'x')])
        old = zipfile.ZipFile.infolist
        def altered(archive):
            rows = old(archive)
            rows[0].orig_filename += '\0suffix'
            return rows
        with patch.object(zipfile.ZipFile, 'infolist', altered), self.assertRaisesRegex(m.SourceArchiveError, 'MEMBER_NAME_INVALID'):
            m.read_source_archive(path)

    def test_nfc_alias_denied(self):
        self.rejected([('repo/e\u0301.py', b'x')], 'MEMBER_PATH_UNSAFE')

    def test_casefold_duplicate_denied(self):
        self.rejected([('repo/A.py', b'x'), ('repo/a.py', b'y')], 'MEMBER_DUPLICATE_CASEFOLD')

    def test_exact_duplicate_denied(self):
        self.rejected([('repo/a.py', b'x'), ('repo/a.py', b'y')], 'MEMBER_DUPLICATE_CASEFOLD')

    def test_file_directory_duplicate_denied(self):
        self.rejected([('repo/pkg', b'x'), ('repo/pkg/', b'')], 'MEMBER_DUPLICATE_CASEFOLD')

    def test_multiple_roots_denied(self):
        self.rejected([('first/a.py', b'x'), ('second/b.py', b'x')], 'ARCHIVE_COMMON_ROOT')

    def test_root_file_without_prefix_denied(self):
        self.rejected([('a.py', b'x')], 'ARCHIVE_COMMON_ROOT')

    def test_file_as_parent_denied_independent_of_order(self):
        for rows in ([('repo/pkg', b'x'), ('repo/pkg/a.py', b'x')],
                     [('repo/pkg/a.py', b'x'), ('repo/pkg', b'x')]):
            with self.subTest(rows=rows):
                self.rejected(rows, 'MEMBER_FILE_AS_DIRECTORY')

    def test_symlink_denied_even_unselected(self):
        info = zipfile.ZipInfo('repo/vendor/link')
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.rejected([(info, b'../../outside'), ('repo/a.py', b'x')], 'MEMBER_SYMLINK')

    def test_directory_without_slash_denied(self):
        info = zipfile.ZipInfo('repo/pkg')
        info.create_system = 3
        info.external_attr = (stat.S_IFDIR | 0o755) << 16
        self.rejected([(info, b'')], 'MEMBER_KIND_INVALID')

    def test_directory_payload_denied(self):
        self.rejected([('repo/pkg/', b'x')], 'MEMBER_DIRECTORY_INVALID')

    def test_special_file_type_denied(self):
        info = zipfile.ZipInfo('repo/socket')
        info.create_system = 3
        info.external_attr = (stat.S_IFSOCK | 0o600) << 16
        self.rejected([(info, b'')], 'MEMBER_KIND_INVALID')

    def test_encryption_bit_denied_before_read(self):
        path = self.archive([('repo/a.py', b'x')])
        raw = bytearray(path.read_bytes())
        local, central = raw.index(b'PK\x03\x04'), raw.index(b'PK\x01\x02')
        struct.pack_into('<H', raw, local + 6, 1)
        struct.pack_into('<H', raw, central + 8, 1)
        path.write_bytes(raw)
        with self.assertRaisesRegex(m.SourceArchiveError, 'MEMBER_ENCRYPTED'):
            m.read_source_archive(path)

    def test_unsupported_compression_denied(self):
        path = self.archive([('repo/a.py', b'x')], compression=zipfile.ZIP_BZIP2)
        with self.assertRaisesRegex(m.SourceArchiveError, 'MEMBER_COMPRESSION_UNSUPPORTED'):
            m.read_source_archive(path)

    def test_empty_archive_denied(self):
        self.rejected([], 'ARCHIVE_MEMBER_COUNT')

    def test_invalid_archive_denied(self):
        self.path.write_bytes(b'not a zip')
        with self.assertRaisesRegex(m.SourceArchiveError, 'ARCHIVE_INVALID'):
            m.read_source_archive(self.path)

    def test_missing_archive_denied(self):
        with self.assertRaisesRegex(m.SourceArchiveError, 'ARCHIVE_READ_FAILED'):
            m.read_source_archive(self.path)

    def test_bad_crc_denied(self):
        path = self.archive([('repo/a.py', b'UNIQUE_PAYLOAD')])
        path.write_bytes(path.read_bytes().replace(b'UNIQUE_PAYLOAD', b'UNIQUE_PAYLOAE'))
        with self.assertRaisesRegex(m.SourceArchiveError, 'ARCHIVE_INVALID'):
            m.read_source_archive(path)

    def test_archive_byte_boundary_and_excess(self):
        path = self.archive([('repo/a.py', b'x')])
        size = path.stat().st_size
        with patch.object(m, 'MAX_ARCHIVE_BYTES', size):
            self.assertEqual(m.read_source_archive(path)['selected']['a.py'], b'x')
        with patch.object(m, 'MAX_ARCHIVE_BYTES', size - 1), self.assertRaisesRegex(m.SourceArchiveError, 'ARCHIVE_SIZE_LIMIT'):
            m.read_source_archive(path)

    def test_member_count_boundary_and_excess(self):
        path = self.archive([('repo/a.py', b'x'), ('repo/b.py', b'x')])
        with patch.object(m, 'MAX_MEMBERS', 2):
            self.assertEqual(len(m.read_source_archive(path)['selected']), 2)
        with patch.object(m, 'MAX_MEMBERS', 1), self.assertRaisesRegex(m.SourceArchiveError, 'ARCHIVE_MEMBER_COUNT'):
            m.read_source_archive(path)

    def test_member_size_boundary_and_excess(self):
        path = self.archive([('repo/a.py', b'abc')])
        with patch.object(m, 'MAX_MEMBER_BYTES', 3):
            self.assertEqual(m.read_source_archive(path)['selected']['a.py'], b'abc')
        with patch.object(m, 'MAX_MEMBER_BYTES', 2), self.assertRaisesRegex(m.SourceArchiveError, 'MEMBER_SIZE_LIMIT'):
            m.read_source_archive(path)

    def test_total_size_boundary_and_excess(self):
        path = self.archive([('repo/a.py', b'abc'), ('repo/a.txt', b'xy')])
        with patch.object(m, 'MAX_TOTAL_BYTES', 5):
            self.assertEqual(len(m.read_source_archive(path)['inventory']), 2)
        with patch.object(m, 'MAX_TOTAL_BYTES', 4), self.assertRaisesRegex(m.SourceArchiveError, 'ARCHIVE_TOTAL_SIZE_LIMIT'):
            m.read_source_archive(path)

    def test_selected_count_boundary_and_excess(self):
        path = self.archive([('repo/a.py', b'a'), ('repo/b.js', b'b')])
        with patch.object(m, 'MAX_SELECTED_FILES', 2):
            self.assertEqual(len(m.read_source_archive(path)['selected']), 2)
        with patch.object(m, 'MAX_SELECTED_FILES', 1), self.assertRaisesRegex(m.SourceArchiveError, 'SELECTED_FILE_COUNT_LIMIT'):
            m.read_source_archive(path)

    def test_selected_bytes_boundary_and_excess(self):
        path = self.archive([('repo/a.py', b'ab'), ('repo/b.js', b'c')])
        with patch.object(m, 'MAX_SELECTED_BYTES', 3):
            self.assertEqual(len(m.read_source_archive(path)['selected']), 2)
        with patch.object(m, 'MAX_SELECTED_BYTES', 2), self.assertRaisesRegex(m.SourceArchiveError, 'SELECTED_SIZE_LIMIT'):
            m.read_source_archive(path)

    def test_directory_count_cannot_evade_member_budget(self):
        path = self.archive([('repo/', b''), ('repo/pkg/', b''), ('repo/pkg/a.py', b'x')])
        with patch.object(m, 'MAX_MEMBERS', 2), self.assertRaisesRegex(m.SourceArchiveError, 'ARCHIVE_MEMBER_COUNT'):
            m.read_source_archive(path)

    def test_default_limits_match_frozen_small_archive_policy(self):
        self.assertEqual((m.MAX_ARCHIVE_BYTES, m.MAX_MEMBERS, m.MAX_MEMBER_BYTES,
                          m.MAX_TOTAL_BYTES, m.MAX_SELECTED_FILES, m.MAX_SELECTED_BYTES),
                         (8 * 1024 * 1024, 5000, 2 * 1024 * 1024, 64 * 1024 * 1024, 32, 1024 * 1024))

    def test_deterministic_selection_and_no_extractall(self):
        path = self.archive([('repo/z.py', b'z'), ('repo/a.py', b'a')])
        with patch.object(zipfile.ZipFile, 'extractall', side_effect=AssertionError('must not extract')):
            result = m.read_source_archive(path)
        self.assertEqual(list(result['selected']), ['a.py', 'z.py'])
        self.assertEqual({p.name for p in Path(self.temp.name).iterdir()}, {'source.zip'})


if __name__ == '__main__':
    unittest.main()
