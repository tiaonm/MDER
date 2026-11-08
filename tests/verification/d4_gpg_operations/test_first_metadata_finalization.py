"""Fixed metadata-only continuation checks; no service or remote operations."""
import ast
from contextlib import redirect_stdout
import copy
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from . import finalize_first_metadata as finish
from . import retire_first_v2 as original
from . import start_second_after_finalize as start
from . import finish_first as wrapper


def native_archive():
    """Compile the unchanged original native primitive without its imports."""
    source=Path(__file__).parent.parent/'setup_d4_linux.py'
    tree=ast.parse(source.read_bytes())
    node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='atomic_archive_noreplace')
    namespace={'Path':Path,'stat':stat,'ctypes':ctypes,'sys':sys,'os':os}
    exec(compile(ast.Module(body=[node],type_ignores=[]),str(source),'exec'),namespace)
    return namespace['atomic_archive_noreplace']


def valid_result():
    folder=finish.EVENTS/'metadata-followup-20261024T120000Z-1234abcd'
    names=('0-id-inspect.json','0-name-inspect.json','1-id-inspect.json','1-name-inspect.json',
        'current-resources.json','quiescence-final-followup.json','archive-ready.json')
    return {'schema':'d4-first-supervisor-metadata-finalization/v1','phase':'first-supervisor','cleanup_confirmed':True,
        'original_operator_successful':False,'original_failure_retained':True,
        'original_operator_sha256':finish.ORIGINAL_SHA,'finalizer_source_sha256':'a'*64,'audit_sha256':finish.AUDIT_SHA,
        'original_inputs':{name:{'path':str(finish.EVENTS/name),'sha256':digest} for name,digest in finish.INPUTS.items()},
        'completed_marker':{'path':str(finish.ARCHIVE),'sha256':finish.MARKER_SHA},
        'followup_originals':[{'path':str(folder/name),'sha256':'b'*64} for name in names],
        'original_cgroup_path_persisted':False,'fresh_original_cgroup_path_reobserved':False,
        'original_physical_stop_record_retained':True,'current_auxiliary_cgroup_is_not_original_path':True,
        'additional_shutdown_requests':0,'additional_remove_requests':0,'signals_sent':0,'business_actions':0}


class FirstMetadataTests(unittest.TestCase):
    def test_defaults_do_not_read_or_write_task_files(self):
        for module in (finish,start,wrapper):
            with patch.object(Path,'read_bytes',side_effect=AssertionError('task read')),redirect_stdout(io.StringIO()) as output:
                self.assertEqual(module.main([]),0)
            self.assertTrue(json.loads(output.getvalue())['prepared_only'])

    def test_original_used_retirement_source_is_retained_byte_for_byte(self):
        self.assertEqual(hashlib.sha256(Path(original.__file__).read_bytes()).hexdigest(),finish.ORIGINAL_SHA)
        self.assertEqual(start.ORIGINAL_SHA,finish.ORIGINAL_SHA)
        original.select_phase('first-supervisor')
        self.assertEqual(original.AUDIT_SHA,finish.AUDIT_SHA)
        self.assertEqual(original.GLOBAL,finish.GLOBAL)
        digest=hashlib.sha256(Path(finish.__file__).read_bytes()).hexdigest()
        self.assertEqual(start.FINALIZER_SHA,digest);self.assertEqual(wrapper.FINALIZER_SHA,digest)
        ast.parse(wrapper.SCRIPT.replace('FINALIZER_SHA_VALUE',repr(digest)))

    def test_only_fixed_four_inspect_references_can_be_constructed(self):
        for row in (original.CONTROL,original.FIRST_SUPERVISOR):
            for key in ('id','name'):
                argv=finish.inspect_argv(row['handle'][key],original)
                self.assertEqual(argv[3:5],['inspect',row['handle'][key]])
        for ref in ('all',original.FIRST_SUPERVISOR['handle']['id']+'; rm -f','742144','foreign'):
            with self.assertRaisesRegex(ValueError,'fixed resource'):finish.inspect_argv(ref,original)
        tree=ast.parse(Path(finish.__file__).read_bytes())
        self.assertFalse(any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)
            and n.func.attr in {'shutdown_once','stop','retire','kill','start','execute'} for n in ast.walk(tree)))

    def test_real_native_archive_preserves_bytes_and_replay_does_not_move_again(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()/'runtime/d4') as directory:
            root=Path(directory);source=root/'pending';destination=root/'complete';source.write_bytes(b'original marker\n')
            digest=hashlib.sha256(source.read_bytes()).hexdigest();archive=native_archive()
            lifecycle=SimpleNamespace(atomic_archive_noreplace=archive)
            native=SimpleNamespace(native_mount=lambda first,second:None)
            finish.archive_marker(native,lifecycle,source,destination,digest)
            self.assertFalse(source.exists());self.assertEqual(destination.read_bytes(),b'original marker\n')
            with patch.object(lifecycle,'atomic_archive_noreplace',side_effect=AssertionError('second archive')):
                finish.archive_marker(native,lifecycle,source,destination,digest)

    def test_real_existing_destination_or_tampered_original_cannot_be_overwritten(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()/'runtime/d4') as directory:
            root=Path(directory);source=root/'pending';destination=root/'complete'
            source.write_bytes(b'original');digest=hashlib.sha256(b'original').hexdigest();destination.write_bytes(b'other')
            with self.assertRaisesRegex(ValueError,'exactly one'):finish.marker_state(source,destination,digest)
            with self.assertRaises(OSError):native_archive()(source,destination)
            self.assertEqual(source.read_bytes(),b'original');self.assertEqual(destination.read_bytes(),b'other')
            destination.unlink();source.write_bytes(b'tampered')
            with self.assertRaisesRegex(ValueError,'bytes changed'):finish.marker_state(source,destination,digest)
            source.unlink()
            with self.assertRaisesRegex(ValueError,'exactly one'):finish.marker_state(source,destination,digest)

    def test_failed_native_mount_check_keeps_original_pending_without_archive(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()/'runtime/d4') as directory:
            root=Path(directory);source=root/'pending';destination=root/'complete';source.write_bytes(b'original')
            native=SimpleNamespace(native_mount=lambda a,b:(_ for _ in ()).throw(ValueError('different mount IDs')))
            lifecycle=SimpleNamespace(atomic_archive_noreplace=lambda *args: self.fail('archive after mount refusal'))
            with self.assertRaisesRegex(ValueError,'mount IDs'):
                finish.archive_marker(native,lifecycle,source,destination,hashlib.sha256(b'original').hexdigest())
            self.assertTrue(source.exists());self.assertFalse(destination.exists())

    def test_multiple_link_file_identity_cannot_be_used_as_archive_marker(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()/'runtime/d4') as directory:
            root=Path(directory);source=root/'pending';destination=root/'complete';source.write_bytes(b'original')
            actual_stat=Path.stat
            def linked(path,*args,**kwargs):
                value=actual_stat(path,*args,**kwargs)
                if path==source and kwargs.get('follow_symlinks',True):
                    return SimpleNamespace(st_mode=value.st_mode,st_nlink=2,st_size=value.st_size,st_dev=value.st_dev,st_file_attributes=0)
                return value
            with patch.object(Path,'stat',linked),self.assertRaisesRegex(ValueError,'single-link'):
                finish.marker_state(source,destination,hashlib.sha256(b'original').hexdigest())

    def test_original_gate_keeps_exact_two_snapshots_and_15_second_bound(self):
        writes=[];q=SimpleNamespace(save=lambda *values:writes.append(values))
        gate=original.NormalGate(Path('unused'),q);baseline={'database':{'rows':'same'},'files':{'original':'same'}}
        with patch.object(gate,'database',return_value=baseline['database']) as database,patch.object(gate,'filesystem',return_value=baseline['files']) as files,patch.object(original.time,'monotonic',return_value=100):
            self.assertEqual(gate.observe('final-followup',baseline),baseline)
            self.assertEqual(gate.deadline,115);self.assertEqual(database.call_count,2);self.assertEqual(files.call_count,2)
        writes.clear()
        with patch.object(gate,'database',return_value=baseline['database']),patch.object(gate,'filesystem',side_effect=[baseline['files'],{'original':'changed'}]),self.assertRaisesRegex(ValueError,'DB/files changed'):
            gate.observe('final-followup',baseline)
        self.assertFalse(writes)

    def test_additional_actions_or_rewriting_original_success_or_cgroup_history_rejected(self):
        value=valid_result();self.assertIs(finish.validate_result(value,'a'*64),value)
        for key,new in [('original_operator_successful',True),('additional_shutdown_requests',1),('additional_remove_requests',1),
                ('signals_sent',1),('business_actions',1),('fresh_original_cgroup_path_reobserved',True),('original_cgroup_path_persisted',True),
                ('original_operator_sha256','c'*64),('finalizer_source_sha256','d'*64)]:
            changed=copy.deepcopy(value);changed[key]=new
            with self.subTest(key=key),self.assertRaises(ValueError):finish.validate_result(changed,'a'*64)
        changed=copy.deepcopy(value);changed['followup_originals'][0]['path']=str(finish.ROOT/'outside.json')
        with self.assertRaisesRegex(ValueError,'original set|paths'):finish.validate_result(changed,'a'*64)

    def test_consumer_fixed_record_and_two_source_lineages_are_guarded_before_start(self):
        with patch.object(start,'FINALIZER_SHA','a'*64):
            with self.assertRaisesRegex(ValueError,'fixed finalized'):start.build(str(finish.EVENTS/'result.json'),'b'*64)
            source=start.build(start.RESULT,'b'*64)
        ast.parse(source)
        self.assertLess(source.index('finished.validate_result('),source.index('operator.start()'))
        self.assertLess(source.index('finished.inspect_resources('),source.index('operator.start()'))
        self.assertLess(source.index('del sys.modules[p.stem]'),source.index('from setup_d4_linux import Operator'))
        self.assertIn("record['original_operator_successful'] is False",source)
        self.assertNotIn("['stop'",source);self.assertNotIn("['rm'",source);self.assertNotIn('shutdown_once(',source)

    def test_actual_producer_save_schema_matches_actual_embedded_consumer_assertion(self):
        tree=ast.parse(Path(finish.__file__).read_bytes());produced=[]
        for node in ast.walk(tree):
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr=='save' and len(node.args)>1:
                if isinstance(node.args[0],ast.Name) and node.args[0].id=='RESULT' and isinstance(node.args[1],ast.Dict):
                    pairs={k.value:v for k,v in zip(node.args[1].keys,node.args[1].values) if isinstance(k,ast.Constant)}
                    produced.append(ast.literal_eval(pairs['schema']))
        tree=ast.parse(Path(start.__file__).read_bytes())
        embedded=[n.value.value for n in ast.walk(tree) if isinstance(n,ast.Assign)
            and any(isinstance(t,ast.Name) and t.id=='source' for t in n.targets) and isinstance(n.value,ast.Constant) and isinstance(n.value.value,str)]
        consumed=[]
        for node in ast.walk(ast.parse(embedded[0])):
            if (isinstance(node,ast.Compare) and isinstance(node.left,ast.Subscript) and isinstance(node.left.value,ast.Name)
                    and node.left.value.id=='record' and isinstance(node.left.slice,ast.Constant) and node.left.slice.value=='schema'):
                consumed.append(ast.literal_eval(node.comparators[0]))
        self.assertEqual(produced,consumed);self.assertEqual(len(produced),1)

if __name__=='__main__':unittest.main(verbosity=2)
