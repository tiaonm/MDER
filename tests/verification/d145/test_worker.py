"""v5实际薄适配与完整清单纯契约；不调用ABI/解析器/引擎或容器。"""
from copy import deepcopy
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
from dataclasses import dataclass
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[3]
sys.path[:0]=[str(ROOT),str(ROOT/'src'),str(ROOT/'tests')]
from tools.native_i3_v5 import worker as w,diagnostics as d


class WorkerChecks(unittest.TestCase):
    def composition(self,root,pack,*,helper=True):
        names=['tools/native_i3_v4/worker.py','tools/native_i3_v4/diagnostics.py',w.WORKER]
        if helper:
            names.append('tools/native_i3_v5/diagnostics.py')
        rows=[]
        for name in names:
            raw=(ROOT/name).read_bytes();path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
            rows.append({'path':name,'bytes':len(raw),'sha256':sha256(raw).hexdigest()})
        value={'schema':'native-source-composition/1','version':'synthetic-v5','rule_pack':pack,
            'source_execution':False,'files':rows,'parent_composition_sha256':'a'*64,
            'base_binding_sha256':'b'*64,'base_only_b2_source_manifest':'c'*64,
            'e_increment_manifest_sha256':'d'*64,'e_increment_archive_sha256':'e'*64}
        raw=json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
        (root/'composition-manifest.json').write_bytes(raw)
        return sha256(raw).hexdigest()

    def test_production_version_mapping_and_diagnostic_location_are_v5(self):
        self.assertEqual(w._impl.PACK,w.PACK);self.assertEqual(w._impl.WORKER,w.WORKER)
        self.assertEqual(Path(w._impl.__file__).resolve(),Path(w.__file__).resolve())
        self.assertEqual(w.PACKS,{w.PACK,*w.LEGACY})
        self.assertEqual(len(w.LEGACY),3)

    def test_all_four_explicit_packs_are_full_manifest_checked(self):
        for pack in w.PACKS:
            with self.subTest(pack=pack),tempfile.TemporaryDirectory(prefix='d145-worker-pure-') as name:
                root=Path(name);identity=self.composition(root,pack)
                with patch.dict(os.environ,NATIVE_COMPOSITION_SHA256=identity):
                    self.assertEqual(w.checked_composition(root)['rule_pack'],pack)

    def test_unknown_pack_and_missing_v5_helper_are_rejected(self):
        for pack,helper in (('unknown/0.2.4',True),(w.PACK,False)):
            with tempfile.TemporaryDirectory(prefix='d145-worker-pure-') as name:
                root=Path(name);identity=self.composition(root,pack,helper=helper)
                with patch.dict(os.environ,NATIVE_COMPOSITION_SHA256=identity),self.assertRaises(ValueError):
                    w.checked_composition(root)

    def test_modified_component_and_changed_frozen_loader_are_refused(self):
        with tempfile.TemporaryDirectory(prefix='d145-worker-pure-') as name:
            root=Path(name);identity=self.composition(root,w.PACK);(root/w.WORKER).write_bytes(b'changed')
            with patch.dict(os.environ,NATIVE_COMPOSITION_SHA256=identity),self.assertRaisesRegex(ValueError,'MEMBER_CHANGED'):
                w.checked_composition(root)
        with patch.object(Path,'read_bytes',return_value=b'changed'),self.assertRaisesRegex(ValueError,'FROZEN_WORKER_CHANGED'):
            w._load()

    def test_three_legacy_pairs_equal_accurate_D142_parent_documents(self):
        parent=ROOT/'runtime/security/native-engine/v1/compositions/d142-primary-r1'
        self.assertEqual(sha256((parent/'composition-manifest.json').read_bytes()).hexdigest(),
                         '467279f5711c0b42f4348416b64164580f13eafe6aa39d840bc46bf4dc2fab61')
        for pack,expected in w.LEGACY.items():
            observed=tuple(sha256(json.dumps(json.loads((parent/'rules'/pack/leaf).read_bytes()),
                ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()
                for leaf in ('rules.json','models.json'))
            self.assertEqual(observed,expected)

    def test_diagnostics_failures_do_not_skip_repeat_or_change_analysis(self):
        calls=[]
        def fail():
            raise ValueError('diagnostic-only')
        self.assertEqual(w.observed_analysis(lambda:calls.append(1) or 7,fail,lambda _:None),7)
        self.assertEqual(calls,[1])
        @contextmanager
        def context():
            yield
        collector=type('Collector',(),{'finish':lambda self:b'benign'})()
        def error():
            raise ValueError('FIRST_CAUSE')
        with self.assertRaisesRegex(ValueError,'FIRST_CAUSE'):
            w.observed_analysis(error,lambda:(collector,context()),fail)

    def test_private_roundtrip_preserves_unknown_and_never_echoes_secret_fields(self):
        from verification.d142.test_diagnostics import DiagnosticTests
        f=DiagnosticTests();f.setUp()
        collector=d.DiagnosticCollector(f.job,source_reader=f.reader)
        self.assertTrue(collector.observe(f.event))
        collector.observe({'schema':'e-eval-diag/1','seq':2,'stage':'summary','event_count':1,'truncated':False,'dropped':0})
        parsed=d.parse_eval_diagnostics(collector.finish(),f.job,source_reader=f.reader)
        self.assertEqual(parsed['state'],'complete');self.assertIsNone(parsed['events'][0]['event']['args'][0]['sources'])
        self.assertFalse(parsed['candidate_evidence'])
        collector=d.DiagnosticCollector(f.job,source_reader=f.reader)
        event=deepcopy(f.event);event['source_text']='SECRET_NOT_TO_EMIT'
        self.assertFalse(collector.observe(event));self.assertNotIn(b'SECRET_NOT_TO_EMIT',collector.finish())


class AuxiliaryChecks(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='d145-aux-pure-');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.code=b'value = 1\n';self.xml=b'<?xml version="1.0"?><classes><class>Benign</class></classes>'
        self.job={'workspace':'benign-workspace','project_id':'benign-project','snapshot_id':'benign-snapshot','task_id':'benign-task',
            'files':[{'path':'benign.py','bytes':len(self.code),'sha256':sha256(self.code).hexdigest(),'language':'python'}]}
        self.write('source/benign.py',self.code);self.rebuild()

    def write(self,name,value):
        path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(value if type(value) is bytes else json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode())

    def rebuild(self):
        self.aux={'path':'db/config.xml','bytes':len(self.xml),'sha256':sha256(self.xml).hexdigest(),'role':'xml_static_context'}
        rows=[{key:self.job['files'][0][key] for key in ('path','bytes','sha256')},
              {key:self.aux[key] for key in ('path','bytes','sha256')}]
        identity=sha256(json.dumps(rows,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        self.inventory={'schema':'se.project_inventory/1','workspace':self.job['workspace'],'project_id':self.job['project_id'],
            'snapshot_id':self.job['snapshot_id'],'source_sha256':identity,'files':rows}
        self.sidecar={'schema':'d145-static-context-inputs/1',**{key:self.job[key] for key in
            ('workspace','project_id','snapshot_id','task_id')},'inventory_sha256':identity,'files':[self.aux]}
        self.write('source/db/config.xml',self.xml);self.write('static-context-inputs.json',self.sidecar)

    def read(self):
        return w.auxiliary_inputs(self.root,self.job,self.inventory)

    def test_config_exact_bytes_are_manifest_only_and_not_added_to_supported_files(self):
        before=deepcopy(self.job)
        self.assertEqual(self.read(),{'db/config.xml':self.xml});self.assertEqual(self.job,before)

    def test_missing_declaration_is_valid_only_without_auxiliary_inventory(self):
        (self.root/'static-context-inputs.json').unlink()
        with self.assertRaisesRegex(ValueError,'DECLARATION_MISSING'):
            self.read()
        self.inventory['files']=self.inventory['files'][:1]
        self.inventory['source_sha256']=sha256(json.dumps(self.inventory['files'],ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        self.assertEqual(self.read(),{})  # 源目录内仍有XML，不做目录发现或隐式补证。

    def test_sidecar_scope_and_unknown_fields_cannot_be_rebound(self):
        for field in ('workspace','project_id','snapshot_id','task_id','inventory_sha256','unknown_field'):
            with self.subTest(field=field):
                value=deepcopy(self.sidecar);value[field]='changed';self.write('static-context-inputs.json',value)
                with self.assertRaisesRegex(ValueError,'AUX_SCOPE'):
                    self.read()

    def test_duplicate_wrong_role_traversal_or_missing_inventory_row_is_refused(self):
        variants=[]
        value=deepcopy(self.sidecar);value['files'].append(deepcopy(value['files'][0]));variants.append(value)
        for field,changed in (('role','source'),('path','../outside.xml'),('sha256','0'*64)):
            value=deepcopy(self.sidecar);value['files'][0][field]=changed;variants.append(value)
        for value in variants:
            with self.subTest(value=value['files'][0]['path']):
                self.write('static-context-inputs.json',value)
                with self.assertRaises(ValueError):
                    self.read()

    def test_full_inventory_hash_and_copied_source_are_both_required(self):
        self.inventory['source_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'INVENTORY_SHA'):
            self.read()
        self.rebuild();self.write('source/db/config.xml',b'changed')
        with self.assertRaisesRegex(ValueError,'SOURCE_CHANGED'):
            self.read()

    def test_non_utf8_doctype_entity_encoding_and_malformed_xml_are_rejected(self):
        for raw in (b'\xff',b'<!DOCTYPE x><x/>',b'<!ENTITY x "value"><x/>',
                    b'<?xml version="1.0" encoding="latin1"?><x/>',b'<x>'):
            with self.subTest(raw=raw[:12]):
                self.xml=raw;self.rebuild()
                with self.assertRaisesRegex(ValueError,'AUX_XML_REJECTED'):
                    self.read()

    def test_reparse_source_is_rejected_even_when_bytes_and_sha_match(self):
        original=Path.lstat;target=self.root/'source/db/config.xml'
        def lstat(path,*args,**kwargs):
            if path==target:
                return SimpleNamespace(st_mode=0o100600,st_file_attributes=0x400)
            return original(path,*args,**kwargs)
        with patch.object(Path,'lstat',lstat),self.assertRaisesRegex(ValueError,'AUX_REPARSE'):
            self.read()

    def test_outer_transport_limit_does_not_claim_E_parser_admission(self):
        self.xml=b'<x>'+b' '*70000+b'</x>';self.rebuild()
        self.assertEqual(self.read()['db/config.xml'],self.xml)  # E仍另守64KiB/深度/节点等限制。
        self.xml=b'<x>'+b' '*262144+b'</x>';self.rebuild()
        with self.assertRaisesRegex(ValueError,'AUX_IDENTITY'):
            self.read()

    def test_auxiliary_count_limit_is_checked_before_reading_files(self):
        self.sidecar['files']=[deepcopy(self.aux) for _ in range(17)];self.write('static-context-inputs.json',self.sidecar)
        with self.assertRaisesRegex(ValueError,'AUX_COUNT'):
            self.read()


class InvocationChecks(unittest.TestCase):
    def test_exact_typed_factory_keyword_is_forwarded_without_source_or_class_facts(self):
        @dataclass(frozen=True)
        class Config:
            logical_path:str
            content:bytes
            sha256:str
        analyze=__import__('unittest.mock',fromlist=['Mock']).Mock(return_value='result')
        job={'files':[{'path':'benign.py'}]};files={'benign.py':b'value=1\n'};xml=b'<x/>'
        inventory={'files':[{'path':'benign.py'},{'path':'db/config.xml'}]}
        result=w.invoke_analysis(analyze,Config,job,files,{}, {},inventory,{'db/config.xml':xml},cancelled=lambda:False)
        self.assertEqual(result,'result');self.assertIs(analyze.call_args.args[1],files)
        configs=analyze.call_args.kwargs['auxiliary_configs'];self.assertIsInstance(configs,tuple)
        self.assertEqual(configs,(Config('db/config.xml',xml,sha256(xml).hexdigest()),))
        self.assertEqual(analyze.call_args.kwargs['project_inventory'],inventory['files'])
        w.invoke_analysis(analyze,Config,job,files,{}, {},inventory,{},cancelled=lambda:False)
        self.assertEqual(analyze.call_args.kwargs['auxiliary_configs'],())


SEALED_BRIDGE=r'''
import ast,dataclasses,hashlib,importlib.util,json,os,pathlib,sys
base=pathlib.Path(sys.argv[1]);identity=sys.argv[2];kind=sys.argv[3]
assert hashlib.sha256((base/'composition-manifest.json').read_bytes()).hexdigest()==identity
os.environ['NATIVE_COMPOSITION_SHA256']=identity
sys.path.insert(0,str(base))
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module);return module
worker=load('_d145_sealed_worker',base/'tools/native_i3_v5/worker.py')
manifest=worker.checked_composition(base)
assert manifest['rule_pack']=='e-development-mechanisms/0.2.4-rc1'
modules=[]
def module_ref(path):
    path=pathlib.Path(path).resolve();assert path.is_relative_to(base.resolve())
    raw=path.read_bytes();modules.append({'path':path.relative_to(base).as_posix(),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()})
module_ref(worker.__file__)
if kind=='auxiliary':
    from security_engine.rules.config_inputs import AuxiliaryConfig,ConfigInputError
    import security_engine.rules.config_inputs as actual
    module_ref(actual.__file__)
    assert dataclasses.is_dataclass(AuxiliaryConfig) and AuxiliaryConfig.__dataclass_params__.frozen
    assert [field.name for field in dataclasses.fields(AuxiliaryConfig)]==['logical_path','content','sha256']
    runner=base/'security_engine/rules/runner.py';module_ref(runner)
    function=next(node for node in ast.parse(runner.read_bytes()).body if isinstance(node,ast.FunctionDef) and node.name=='analyze')
    assert 'auxiliary_configs' in [arg.arg for arg in function.args.kwonlyargs]
    xml=b'<attacks><attack><class>Benign</class></attack></attacks>'
    job={'files':[{'path':'benign.py'}]};sources={'benign.py':b'value = 1\n'};inventory={'files':[{'path':'benign.py'},{'path':'db/benign.xml'}]}
    called=[]
    def no_analysis(document,raw_files,rules,models,**kwargs):
        configs=kwargs['auxiliary_configs'];assert type(configs) is tuple and len(configs)==1
        assert type(configs[0]) is AuxiliaryConfig and configs[0].logical_path=='db/benign.xml'
        assert configs[0].content==xml and configs[0].sha256==hashlib.sha256(xml).hexdigest()
        assert raw_files is sources and 'db/benign.xml' not in raw_files
        assert kwargs['project_inventory'] is inventory['files'];called.append(True)
        return 'typed-wiring-only'
    assert worker.invoke_analysis(no_analysis,AuxiliaryConfig,job,sources,{}, {},inventory,{'db/benign.xml':xml},cancelled=lambda:False)=='typed-wiring-only'
    assert len(called)==1
    try:
        AuxiliaryConfig('db/benign.xml',xml,'0'*64)
        raise AssertionError('identity mismatch not rejected')
    except ConfigInputError as error:
        assert error.reason=='config_identity_mismatch'
    result={'typed_tuple':True,'frozen_class':True,'fake_analysis_calls':1,'real_analyze_calls':0,'configuration_facts_claimed':False}
else:
    from security_engine import diagnostics as actual
    from security_engine.semantics.ir import Origin
    from security_engine.semantics.domain import Value
    module_ref(actual.__file__)
    diagnostics=load('_d145_sealed_diagnostics',base/'tools/native_i3_v5/diagnostics.py');module_ref(diagnostics.__file__)
    raw=b'value = 1\r\n';source_sha=hashlib.sha256(raw).hexdigest()
    job={'task_id':'task.bridge','workspace':'workspace.bridge','project_id':'project.bridge','snapshot_id':'snapshot.bridge',
         'composition_sha256':identity,'rule_pack_sha256':'a'*64,'model_pack_sha256':'b'*64,
         'files':[{'path':'benign.py','bytes':len(raw),'sha256':source_sha}]}
    span={'schema':'se.source_span/1','protocol_version':'1.0.0-rc1','workspace_id':job['workspace'],'project_id':job['project_id'],
          'snapshot_id':job['snapshot_id'],'path':'benign.py','file_sha256':source_sha,'start_byte':0,'end_byte':5,
          'start_line':1,'end_line':1,'start_column_byte':0,'end_column_byte':5}
    origin=Origin('span','benign.py',source_sha,tuple(span.items()))
    collector=diagnostics.DiagnosticCollector(job,source_reader=lambda entry:raw)
    with actual.capture(collector.observe,source_sha256s=(source_sha,),function_ids=('function.bridge',),
                        node_ids=('node.bridge','node.stop'),max_events=511,max_bytes=240*1024,max_line_bytes=7168):
        actual.emit('evaluation',origin=origin,function_id='function.ignored',node_id='node.ignored',normal_before=True,normal_after=False)
        actual.emit('evaluation',origin=origin,function_id='function.bridge',node_id='node.bridge',
                    value=Value.literal('str','PRIVATE_CONSTANT_NOT_TO_EMIT'),arguments=(None,),normal_before=True,normal_after=None)
        actual.emit('evaluation',origin=origin,function_id='function.bridge',node_id='node.stop',normal_before=True,normal_after=False)
    stderr=collector.finish();parsed=diagnostics.parse_eval_diagnostics(stderr,job,source_reader=lambda entry:raw)
    assert parsed['state']=='complete',parsed['errors']
    events=[row['event'] for row in parsed['events']];evaluation=[event for event in events if event['stage']=='evaluation']
    assert len(evaluation)==2 and all(event['function_id']=='function.bridge' for event in evaluation)
    assert evaluation[0]['normal_after'] is None and evaluation[0]['args'][0]['sources'] is None
    assert evaluation[1]['first_normal_stop'] is True
    assert b'PRIVATE_CONSTANT_NOT_TO_EMIT' not in stderr and not parsed['candidate_evidence'] and not parsed['security_confirmation']
    result={'transport_state':parsed['state'],'evaluation_events':len(evaluation),'filter_observed':True,
            'first_normal_stop_observed':True,'unknown_preserved':True,'constant_emitted':False,'candidate_evidence':False}
print(json.dumps({'kind':kind,'composition_sha256':identity,'modules':modules,'result':result,
    'source_lower_runs':0,'native_runs':0,'Docker_commands':0,'target_starts':0,'model_calls':0},ensure_ascii=False,sort_keys=True))
'''


class SealedPrivateWiringChecks(unittest.TestCase):
    """只从明确封存primary导入私有API，隔离子进程避免活动src/旧模块混用。"""
    def bridge(self,kind):
        path=ROOT/'runtime/security/native-engine/v1/compositions/d145-primary-r1'
        identity='5124ef75abb73ab646b007a4a27523060a7124ce880ed8f62ce61ff50c6e401c'
        done=subprocess.run([sys.executable,'-I','-S','-B','-X','utf8','-c',SEALED_BRIDGE,str(path),identity,kind],
                            capture_output=True,timeout=45)
        self.assertEqual(done.returncode,0,done.stderr.decode('utf-8',errors='replace'))
        value=json.loads(done.stdout)
        self.assertEqual(value['composition_sha256'],identity);self.assertEqual(value['native_runs'],0)
        print(json.dumps(value,ensure_ascii=False,sort_keys=True),flush=True)
        return value

    def test_sealed_AuxiliaryConfig_exact_type_to_actual_v5_invocation(self):
        value=self.bridge('auxiliary');self.assertTrue(value['result']['typed_tuple'])
        self.assertEqual(value['result']['real_analyze_calls'],0)

    def test_sealed_E_capture_Origin_to_v5_collector_and_parser(self):
        value=self.bridge('diagnostics');self.assertEqual(value['result']['transport_state'],'complete')
        self.assertTrue(value['result']['filter_observed']);self.assertFalse(value['result']['candidate_evidence'])


if __name__=='__main__':
    unittest.main()
