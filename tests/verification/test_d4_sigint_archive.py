# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Pure fixed-case continuation/archive checks; no daemon, PG or signals."""
from contextlib import redirect_stdout
import errno
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import continue_d4_sigint_archive as producer
import finalize_d4_sigint_archive as host


class ArchiveTests(unittest.TestCase):
    def plan(self,root):
        job=root/'operator-jobs/sigint-archive-v4-20261023T050000Z-12345678'
        event=root/'operator-events/20261023T050001Z-sigint-archive-12345678'
        moves=[{'kind':k,'role':r,'source':str(s),'destination':str(d),'sha256':'a'*64}
               for k,r,s,d in host.expected_moves('old-managers',event)]
        return {'schema':'d4-sigint-fixed-archive-plan/v1','phase':'old-managers','root':str(root),
            'operator_job':str(job),'operator_nonce':'1'*32,'approval_sha256':host.APPROVAL,'run_id':host.RUN,
            'operation_id':host.OPERATION,'created_at':'2026-10-23T05:00:01Z','subjects':[],
            'moves':moves,'references':[],'quiescence':{},'tool_sha256':{str(p):'b'*64 for p in host.TOOLS}},job,event/'archive-plan.json'

    def test_defaults_do_no_task_io(self):
        with patch.object(producer,'Continuation',side_effect=AssertionError('task IO')),patch.object(host,'finalise',side_effect=AssertionError('task IO')),redirect_stdout(io.StringIO()) as output:
            self.assertEqual(producer.main([]),0);self.assertEqual(host.main([]),0)
        for line in output.getvalue().splitlines():self.assertEqual(json.loads(line)['task_reads'],0)

    def test_fixed_eight_moves_and_global_markers_last(self):
        with tempfile.TemporaryDirectory() as temp,patch.object(host,'ROOT',Path(temp)):
            plan,job,path=self.plan(Path(temp));host.validate_plan(plan,path,job,'1'*32)
            self.assertEqual([x['kind'] for x in plan['moves']],['handle','int-marker','handle','int-marker']+['deferred']*4)

    def test_reordered_or_arbitrary_source_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp,patch.object(host,'ROOT',Path(temp)):
            plan,job,path=self.plan(Path(temp));plan['moves'][0]['source']=str(Path(temp)/'service-handles/other.json')
            with self.assertRaises(ValueError):host.validate_plan(plan,path,job,'1'*32)
            plan,job,path=self.plan(Path(temp));plan['moves'][0],plan['moves'][-1]=plan['moves'][-1],plan['moves'][0]
            with self.assertRaises(ValueError):host.validate_plan(plan,path,job,'1'*32)

    def test_cross_mount_error_never_copies_unlinks_or_claims_completion(self):
        with tempfile.TemporaryDirectory() as temp:
            source=Path(temp)/'handle.json';destination=Path(temp)/'archive.json';source.write_bytes(b'original')
            with patch.object(host,'raw',side_effect=lambda p,expected=None:Path(p).read_bytes()),patch.object(host,'child',side_effect=lambda p,**k:Path(p)):
                with self.assertRaises(OSError) as error:
                    host.archive_once(source,destination,host.digest(b'original'),rename=Mock(side_effect=OSError(errno.EXDEV,'different mount')))
            self.assertEqual(error.exception.errno,errno.EXDEV)
            self.assertEqual(source.read_bytes(),b'original');self.assertFalse(destination.exists())

    def test_same_plan_resume_only_accepts_exact_single_archived_copy(self):
        with tempfile.TemporaryDirectory() as temp:
            source=Path(temp)/'handle.json';destination=Path(temp)/'archive.json';destination.write_bytes(b'original')
            def checked(path,expected=None):
                value=Path(path).read_bytes();self.assertEqual(host.digest(value),expected);return value
            rename=Mock(side_effect=AssertionError('must not rename twice'))
            with patch.object(host,'raw',side_effect=checked):
                self.assertEqual(host.archive_once(source,destination,host.digest(b'original'),rename=rename),'already-archived')
                source.write_bytes(b'original')
                with self.assertRaises(ValueError):host.archive_once(source,destination,host.digest(b'original'),rename=rename)
            rename.assert_not_called()

    def test_archive_updates_state_only_after_native_rename_and_fsyncs_both_directories(self):
        source=Path('fixed/handle.json');destination=Path('fixed/archive.json')
        exists={'handle.json':True,'archive.json':False}
        def native(a,b):
            self.assertEqual((a,b),(source,destination));exists['handle.json']=False;exists['archive.json']=True
        with patch.object(Path,'exists',lambda path:exists[path.name]),patch.object(Path,'is_symlink',return_value=False),\
                patch.object(host,'raw',return_value=b'original'),patch.object(host,'child',side_effect=lambda p,**k:Path(p)),patch.object(host,'fsync_dir') as sync:
            self.assertEqual(host.archive_once(source,destination,host.digest(b'original'),rename=native),'archived')
        self.assertEqual(exists,{'handle.json':False,'archive.json':True});self.assertEqual(sync.call_count,2)

    def test_already_removed_control_only_performs_two_readonly_inspects(self):
        value=producer.Continuation.__new__(producer.Continuation)
        cid,pid,start,port=host.OLD['recovery-control']
        value.services={'recovery-control':{'handle':{'id':cid,'name':'fixed-control'},'process':{'pid':pid,'starttime':start},'port':port}}
        value.subjects=[];value.docker=Mock(return_value=object());value.record=Mock(return_value={'path':'proof','sha256':'a'*64})
        with patch.object(producer,'absent_owned_inspect'),patch.object(producer,'process_identity',return_value=None),patch.object(producer.prior.previous,'cgroup_observation',return_value=(True,{'exists':False})),patch.object(producer.prior,'listener_fact',return_value={'listener_absent':True}):
            value.absent_physical('recovery-control',Path('/sys/fs/cgroup/fixed'))
        self.assertEqual([call.args[0] for call in value.docker.call_args_list],[['inspect',cid],['inspect','fixed-control']])
        self.assertEqual(value.subjects[0]['role'],'recovery-control')

    def test_fixed_operator_job_and_nonce_reject_arbitrary_input(self):
        root=producer.ROOT
        self.assertEqual(producer.job_binding(root/'operator-jobs/sigint-archive-v4-20261023T050000Z-12345678','a'*32),str(root/'operator-jobs/sigint-archive-v4-20261023T050000Z-12345678'))
        for job,nonce in [(root/'operator-jobs/arbitrary','a'*32),(root/'operator-jobs/sigint-archive-v4-20261023T050000Z-12345678','bad')]:
            with self.assertRaises(ValueError):producer.job_binding(job,nonce)

    def test_docker_absence_accepts_actual_empty_array_only(self):
        cid=host.OLD['recovery-control'][0]
        result=Mock(returncode=1,stdout=b'[]\n',stderr=('Error: No such object: '+cid+'\n').encode())
        with patch.object(host.subprocess,'run',return_value=result):self.assertTrue(host.readonly_absent(cid)['absent'])
        result.stderr=b'Cannot connect to the Docker daemon'
        with patch.object(host.subprocess,'run',return_value=result):
            with self.assertRaises(ValueError):host.readonly_absent(cid)

    def test_database_nonquiescence_and_missing_real_history_reject(self):
        from copy import deepcopy
        local=Path(__file__).resolve().parents[2]/'runtime/d4/management-failures/rc3-sigint-20261023T043345Z-d38eb9e2/quiescence-post-recovery-control.json'
        document=json.loads(local.read_bytes())
        with patch.object(host,'filesystem'):
            host.quiescence(document)
            changed=deepcopy(document);changed['facts']['database']['after']['prepared']=1
            with self.assertRaises(ValueError):host.quiescence(changed)
            changed=deepcopy(document);del changed['facts']['database']['actual_migration_history']
            with self.assertRaises((ValueError,KeyError)):host.quiescence(changed)

    def test_acquired_partial_control_proof_is_not_rewritten_as_historical_completion(self):
        local=Path(__file__).resolve().parents[2]/'runtime/d4/management-failures/rc3-sigint-20261023T043345Z-d38eb9e2'
        acquisition=json.loads((local/'acquisition.json').read_bytes())
        originals={item['path']:(local/Path(item['local_path'].replace('\\','/')).name).read_bytes() for item in acquisition['files']}
        def read(path,expected=None):
            value=originals[Path(path).relative_to(producer.ROOT).as_posix()]
            self.assertEqual(producer.sha(value),expected);return value
        with patch.object(producer,'raw',side_effect=read):docs,facts=producer.partial_failure()
        self.assertEqual(len(docs),12);self.assertEqual(facts['database']['actual_migration_history']['count'],5)
        self.assertNotIn(producer.OLD_EVENTS+'/recovery-control-completed.json',docs)


if __name__=='__main__':unittest.main(verbosity=2)
