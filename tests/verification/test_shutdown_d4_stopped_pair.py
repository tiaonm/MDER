# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Pure fixed-pair shutdown gates; no TLS, Docker, DB or remote action."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock,patch

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(working_path(ROOT, 'verification')));sys.path.insert(0,str(ROOT/'releases/platform-0.4.0rc5/src'))
import shutdown_d4_stopped_pair as tool
from quality_platform.d2_common import verify


class StoppedPairShutdownTests(unittest.TestCase):
    def report(self):
        root=ROOT/'runtime/d4/stopped-resolution-public/20261023T073351Z-59e3552f/originals'
        value=json.loads((root/'acceptance/stopped-removed-rc5/20261023T073247Z-14959fb5/report-after.json').read_bytes())
        pub=ROOT/'runtime/d4/stopped-originals/20261023T065343Z-b90ab257/receipt-public.pem'
        proof=verify(value['resolution_envelope'],str(pub))
        return value,proof

    def test_default_calls_no_task_action(self):
        with patch.object(tool,'execute') as execute,redirect_stdout(io.StringIO()) as stream:self.assertEqual(tool.main([]),0)
        execute.assert_not_called();self.assertEqual(json.loads(stream.getvalue())['task_io'],0)

    def test_actual_committed_public_report_and_signature_match_fixed_bindings(self):
        report,proof=self.report();tool.validate_report(report,deepcopy(report),proof)

    def test_ack_or_physical_cleanup_alone_cannot_replace_committed_report(self):
        report,proof=self.report()
        for key,value in [('original_evidence_verified',False),('resolution_signature_verified',False),('responsibility_retained',True),('observation_id',None),('reservations_settled',False)]:
            bad=deepcopy(report);bad[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):tool.validate_report(bad,bad,proof)
        bad=deepcopy(report);bad['resolution_digest']='0'*64
        with self.assertRaises(ValueError):tool.validate_report(bad,bad,proof)

    def test_only_exact_nonforce_remove_is_possible_after_gate(self):
        subject={'id':tool.SUBJECTS['stopped-rc5-control']['id'],'name':'quality-d4-6a76cca0b89a-stopped-rc5-control'}
        self.assertTrue(tool.allowed_daemon(['inspect',subject['id']],subject))
        self.assertFalse(tool.allowed_daemon(['rm',subject['id']],subject))
        self.assertTrue(tool.allowed_daemon(['rm',subject['id']],subject,True))
        for args in (['stop',subject['id']],['kill',subject['id']],['rm','-f',subject['id']],['rm','742144'+'0'*58],['inspect','742144'+'0'*58],['ps','-a']):
            with self.subTest(arguments=args):self.assertFalse(tool.allowed_daemon(args,subject,True))

    def test_mount_order_is_not_a_spec_conflict_but_changed_field_is(self):
        first={key:key for key in ('Id','Name','Created','Image','Config','HostConfig','Path','Args')}
        first['Mounts']=[{'Destination':'/a','RW':False},{'Destination':'/b','RW':True}]
        second=deepcopy(first);second['Mounts'].reverse()
        self.assertEqual(tool.static_spec(first),tool.static_spec(second))
        second['Mounts'][0]['RW']=False
        self.assertNotEqual(tool.static_spec(first),tool.static_spec(second))

    def test_any_active_open_idle_or_prepared_database_state_blocks_shutdown(self):
        for key in ('active','idle_in_transaction','open_transactions','prepared'):
            state={'active':0,'idle_in_transaction':0,'open_transactions':0};prepared={'prepared':0}
            (prepared if key=='prepared' else state)[key]=1
            db=Mock();db.execute.side_effect=[None,Mock(fetchone=lambda:state),Mock(fetchone=lambda:prepared)]
            with self.subTest(key=key),self.assertRaises(ValueError):tool.database_activity(db)

    def test_listener_snapshot_checks_both_ipv4_and_ipv6(self):
        fixtures=ROOT/'runtime/d4/component-fixtures';fixtures.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=fixtures) as folder:
            path=Path(folder)
            (path/'tcp').write_text('header\n',encoding='ascii')
            (path/'tcp6').write_text('header\n0: 00000000000000000000000001000000:487D 0000:0000 0A 0 0 0 0 0 123\n',encoding='ascii')
            self.assertFalse(tool.listener(18557,path)['listener_absent'])
            self.assertTrue(tool.listener(18558,path)['listener_absent'])


if __name__=='__main__':unittest.main(verbosity=2)
