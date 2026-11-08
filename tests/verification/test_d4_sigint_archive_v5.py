# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Fixed v5 unissued-phase regression; pure doubles/acquired raw originals."""
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import continue_d4_sigint_archive_v5 as producer
import finalize_d4_sigint_archive_v5 as host

LOCAL = Path(__file__).resolve().parents[2]
INPUTS = LOCAL/'runtime/d4/management-failures/rc4-unissued-20261023T045835Z-989e2e80'


class V5Tests(unittest.TestCase):
    def originals(self):
        manifest=(INPUTS/'acquisition.json').read_bytes();inventory=json.loads(manifest)
        files={str(producer.ROOT/row['path']):(LOCAL/Path(row['local_path'].replace('\\','/'))).read_bytes() for row in inventory['files']}
        files[str(producer.UNISSUED_MANIFEST)]=manifest
        start=json.loads(files[str(producer.FIXED_START)])
        row=next(row for row in start['services'] if row['role']=='recovery-rc4-supervisor')
        value=producer.Continuation.__new__(producer.Continuation)
        value.services={row['role']:row};value.args=SimpleNamespace(rc4_start_result=producer.FIXED_START)
        value.phase='rc4-supervisor';value.originals={row['role']:(json.loads(files[str(producer.UNISSUED_EVENTS/'001.stdout')])[0],{})}
        value.docker=Mock(return_value=object());value.record=Mock()
        paths=[producer.ROOT/row['path'] for row in inventory['files'] if row['path'].startswith('operator-events/20261023T045337Z-')]
        def raw(path,expected=None):
            data=files[str(path)]
            if expected is not None and producer.sha(data)!=expected:raise ValueError('original SHA differs')
            return data
        return value,files,paths,raw

    def test_both_defaults_are_zero_io(self):
        with patch.object(producer,'Continuation',side_effect=AssertionError('IO')),patch.object(host,'finalise',side_effect=AssertionError('IO')),redirect_stdout(io.StringIO()) as stream:
            self.assertEqual(producer.main([]),0);self.assertEqual(host.main([]),0)
        self.assertTrue(all(json.loads(line)['task_reads']==0 for line in stream.getvalue().splitlines()))

    def test_two_reports_are_live_calls_in_different_exclusive_directories(self):
        value=producer.Continuation.__new__(producer.Continuation)
        value.root=producer.ROOT;value.args=SimpleNamespace();value.report_sequence=0;value.references=[]
        calls=[]
        def live(operator):
            calls.append(operator.events)
            for name in ('authoritative-committed-management-report.json','retirement-input-bindings.json'):
                with (operator.events/name).open('xb') as stream:stream.write(b'{"actual_live_call":true}')
            return {'resolution_digest':'a'*64}
        with tempfile.TemporaryDirectory() as directory:
            value.events=Path(directory)
            with patch.object(producer.prior,'authoritative_report',side_effect=live),patch.object(producer,'raw',side_effect=lambda p:Path(p).read_bytes()):
                first=value.pre_signal_subject();second=value.pre_signal_subject()
            self.assertEqual([path.name for path in calls],['management-report-0001','management-report-0002'])
            self.assertEqual((first['report_sequence'],second['report_sequence']),(1,2));self.assertEqual(len(value.references),4)
            self.assertEqual(len({item['path'] for item in value.references}),4)

    def test_actual_twenty_six_originals_prove_unissued_and_only_read_old_operator(self):
        value,files,paths,read=self.originals()
        with patch.object(producer,'raw',side_effect=read),patch.object(Path,'rglob',return_value=iter(paths)),patch.object(Path,'is_file',return_value=True),\
                patch.object(producer,'absent_owned_inspect'),patch.object(producer,'process_identity',return_value=None):
            value.verify_unissued()
        calls=[call.args[0] for call in value.docker.call_args_list]
        self.assertEqual(len(calls),2);self.assertTrue(all(call[0]=='inspect' for call in calls))
        proof=value.record.call_args.args[1]
        self.assertTrue(proof['prior_signal_dispatch_absent']);self.assertTrue(proof['old_marker_preserved'])
        self.assertEqual(value.old_facts['database']['business_table_count'],22)

    def test_any_late_dispatch_file_rejects_before_any_daemon_call(self):
        value,files,paths,read=self.originals();paths.append(producer.UNISSUED_EVENTS/'recovery-rc4-supervisor-sigint-dispatch.json')
        with patch.object(producer,'raw',side_effect=read),patch.object(Path,'rglob',return_value=iter(paths)),patch.object(Path,'is_file',return_value=True):
            with self.assertRaises(ValueError):value.verify_unissued()
        value.docker.assert_not_called()

    def test_changed_original_byte_rejects_before_daemon_calls(self):
        value,files,paths,read=self.originals();files[str(producer.UNISSUED_MARKER)]+=b' '
        with patch.object(producer,'raw',side_effect=read):
            with self.assertRaises(ValueError):value.verify_unissued()
        value.docker.assert_not_called()

    def test_fixed_four_moves_keep_v4_intent_until_after_resource_archives(self):
        event=host.ROOT/'operator-events/20261023T050001Z-sigint-archive-12345678'
        moves=host.expected_moves('rc4-supervisor',event)
        self.assertEqual([kind for kind,_,_,_ in moves],['handle','int-marker','deferred','deferred'])
        self.assertEqual(moves[-2][2],host.ROOT/'service-handles/sigint-archive-rc4-supervisor.retiring.json')
        self.assertEqual(moves[-1][2],host.ROOT/'service-handles/sigint-archive-v5-rc4-supervisor.retiring.json')


if __name__=='__main__':unittest.main(verbosity=2)
