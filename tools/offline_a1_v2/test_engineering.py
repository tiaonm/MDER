"""Exactly D48's 8+24 pure engineering cases. Not run during implementation.

Synthetic bytes below are unit-test data only, never actual engine evidence.
This module contains no engine/service/Docker launch functions.
"""
from pathlib import Path
import base64,copy,unittest
from .common import EvidenceError,encoded,digest,strict_json,same_tree,verify_file,context
from .mapping import verify_material,verify_material_set,yaml_dump,lock_contract
from . import verdict

ROOT=Path(__file__).resolve().parents[2]
LOCK=ROOT/'verification/offline_a1_v2_inputs/0.2.0-rc1/input-lock.json'
RUN='synthetic-engineering-only-run';BIND='f'*64

def synthetic_fixture():
    lock=strict_json(LOCK.read_bytes());records=[]
    def wrap(role,case,value,err=b''):
        raw=encoded(value)
        return {'event':'command','role':role,'case_id':case,'run_id':RUN,'binding_sha256':BIND,'capture_complete':True,
            'output_truncated':False,'timed_out':False,'exit_code':0,'seconds':.01,
            'stdout_base64':base64.b64encode(raw).decode(),'stdout_sha256':digest(raw),
            'stderr_base64':base64.b64encode(err).decode(),'stderr_sha256':digest(err)}
    def value():return {'version':'1.179.0','results':[],'errors':[],'paths':{'scanned':[]},'skipped_rules':[]}
    for row in [x for x in lock['materials'] if x['role'] in {'normal','probe'}]:
        v=value()
        if row['role']=='probe':
            v['errors']=[{'error_type':['PatternParseError',row['json_pointer'][1:].split('/')],'severity':'error','message':'synthetic invalid pattern',
                'rule_id':row['rule_id'],'location':{'path':'/src/'+row['relative_path'],'start':{'line':1,'col':1},'end':{'line':1,'col':2}}}]
        rec=wrap(row['role'],row['case_id'],v);rec['arguments']=verdict.expected_arguments(row,lock);records.append(rec)
    v=value();v['paths']['scanned']=['/src/'+p for p in lock['meta_scan_targets']]
    for row in lock['materials']:
        if row['role']=='control' and row['control_role']=='bad':
            v['results'].append({'check_id':row['expected_metacheck_ids'][0],'path':'/src/'+row['relative_path'],'start':{'line':1,'col':1},'end':{'line':1,'col':2},'extra':{}})
    rec=wrap('meta','meta-scan',v);rec['arguments']=verdict.expected_arguments({'role':'meta'},lock);records.append(rec)
    clean={'container_id':'a'*64,'original_exit_observed':True,'removed_and_absent':True,'unknown_helper':False}
    return {'synthetic_engineering_only':True,'records':records,'lock':lock,'cleanup':clean}

def mutate_json(record,change):
    value=strict_json(base64.b64decode(record['stdout_base64']));change(value);raw=encoded(value)
    record['stdout_base64']=base64.b64encode(raw).decode();record['stdout_sha256']=digest(raw)

class Engineering32(unittest.TestCase):
    def setUp(self):
        self.f=synthetic_fixture();self.r=self.f['records'];self.l=self.f['lock'];self.c=self.f['cleanup']
        self.normal=next(x for x in self.l['materials'] if x['role']=='normal');self.probe=next(x for x in self.l['materials'] if x['role']=='probe')
    def reject(self,fn,*args):
        with self.assertRaises(EvidenceError):fn(*args)
    def final(self):return verdict.final(self.r,self.l,RUN,BIND,self.c)
    def test_P01(self):self.assertTrue(self.final()['accepted'])
    def test_P02(self):
        root=LOCK.parent/'materials';sources={x['name']:strict_json((ROOT/x['path']).read_bytes()) for x in self.l['source_configs']}
        self.assertEqual(verify_material(self.normal,(root/self.normal['relative_path']).read_bytes(),sources)['sha256'],self.normal['sha256'])
    def test_P03(self):self.assertEqual(verdict.normal(self.r[0],self.normal)['status'],'normal_native_complete')
    def test_P04(self):
        rows=[x for x in self.l['materials'] if x['role']=='probe']
        self.assertEqual({verdict.probe(rec,row)['rule_id'] for rec,row in zip(self.r[3:16],rows)},{x['rule_id'] for x in rows})
    def test_P05(self):self.assertEqual(len(verdict.meta(self.r[-1],self.l)['targets_observed']),15)
    def test_P06(self):self.assertEqual(len(verdict.meta(self.r[-1],self.l)['activated_pairs']),6)
    def test_P07(self):self.assertEqual(verdict.cleanup(self.c),'a'*64)
    def test_P08(self):
        context(self.r[0],RUN,BIND)
        spec=strict_json((ROOT/'规划/冻结计划/D48_offline_A1_engineering_cases_v1.json').read_bytes())
        for row in spec['old_failure_replay']:verify_file(ROOT/row['path'],row)
        self.assertTrue(strict_json((ROOT/spec['old_failure_replay'][0]['path']).read_bytes())['passed'])
        self.assertFalse(strict_json((ROOT/spec['old_failure_replay'][-1]['path']).read_bytes())['final_acceptance_passed'])
    def test_N01(self):
        root=ROOT/'runtime/d46/acceptance/a1-27228aeb7e044610bdf4a26d5878fd81'
        out=(root/'native-stdout.json').read_bytes();err=(root/'native-stderr.log').read_bytes();row=self.r[0]
        for key,raw in (('stdout',out),('stderr',err)):row[key+'_base64']=base64.b64encode(raw).decode();row[key+'_sha256']=digest(raw)
        self.reject(verdict.normal,row,self.normal)
    def test_N02(self):
        err=b'\x1b[31mERROR\x1b[0m: no valid yaml rules to run on';self.r[0]['stderr_base64']=base64.b64encode(err).decode();self.r[0]['stderr_sha256']=digest(err)
        self.reject(verdict.normal,self.r[0],self.normal)
    def test_N03(self):self.reject(verdict.processing,[],self.l,RUN,BIND)
    def test_N04(self):
        mutate_json(self.r[-1],lambda v:v['paths']['scanned'].pop(0));self.reject(verdict.meta,self.r[-1],self.l)
    def test_N05(self):
        mutate_json(self.r[-1],lambda v:v['paths']['scanned'].__setitem__(1,v['paths']['scanned'][0]));self.reject(verdict.meta,self.r[-1],self.l)
    def test_N06(self):
        mutate_json(self.r[-1],lambda v:v['paths']['scanned'].__setitem__(0,'/outside/unapproved.yaml'));self.reject(verdict.meta,self.r[-1],self.l)
    def test_N07(self):
        self.normal['rule_ids'].pop();sources={x['name']:strict_json((ROOT/x['path']).read_bytes()) for x in self.l['source_configs']}
        self.reject(verify_material,self.normal,(LOCK.parent/'materials'/self.normal['relative_path']).read_bytes(),sources)
    def test_N08(self):self.l['metacheck_ids'].pop();self.reject(lock_contract,self.l)
    def test_N09(self):self.reject(same_tree,{'value':True},{'value':1})
    def test_N10(self):
        sources={x['name']:strict_json((ROOT/x['path']).read_bytes()) for x in self.l['source_configs']};tree=copy.deepcopy(sources[self.normal['source_name']]);tree['rules'][0].pop('metadata',None);tree['rules'][0]['severity']='INFO'
        raw=yaml_dump(tree);self.normal['bytes']=len(raw);self.normal['sha256']=digest(raw);self.reject(verify_material,self.normal,raw,sources)
    def test_N11(self):
        self.normal['sha256']='0'*64;sources={x['name']:strict_json((ROOT/x['path']).read_bytes()) for x in self.l['source_configs']}
        self.reject(verify_material,self.normal,(LOCK.parent/'materials'/self.normal['relative_path']).read_bytes(),sources)
    def test_N12(self):
        raw=(LOCK.parent/'materials'/self.normal['relative_path']).read_bytes();self.normal['relative_path']='normal/bad.test.yaml'
        self.reject(verify_material,self.normal,raw,{})
    def test_N13(self):
        mutate_json(self.r[3],lambda v:v['errors'][0].__setitem__('rule_id','wrong'));self.reject(verdict.probe,self.r[3],self.probe)
    def test_N14(self):
        mutate_json(self.r[3],lambda v:v['errors'][0]['location'].__setitem__('path','/src/normal/rules.yaml'));self.reject(verdict.probe,self.r[3],self.probe)
    def test_N15(self):
        mutate_json(self.r[3],lambda v:v['errors'][0].__setitem__('error_type','Timeout'));self.reject(verdict.probe,self.r[3],self.probe)
    def test_N16(self):
        mutate_json(self.r[-1],lambda v:v['results'].pop(0));self.reject(verdict.meta,self.r[-1],self.l)
    def test_N17(self):
        path=next(x['relative_path'] for x in self.l['materials'] if x['role']=='control' and x['control_role']=='good')
        mutate_json(self.r[-1],lambda v:v['results'][0].__setitem__('path','/src/'+path));self.reject(verdict.meta,self.r[-1],self.l)
    def test_N18(self):
        mutate_json(self.r[-1],lambda v:v['results'][0].__setitem__('check_id','unexpected'));self.reject(verdict.meta,self.r[-1],self.l)
    def test_N19(self):
        mutate_json(self.r[-1],lambda v:v['errors'].append({'message':'partial failure'}));self.reject(verdict.meta,self.r[-1],self.l)
    def test_N20(self):
        self.r[0]['output_truncated']=True;self.reject(verdict.normal,self.r[0],self.normal)
        self.reject(strict_json,b'{"x":1,"x":2}');self.reject(strict_json,b'{')
    def test_N21(self):self.r[0].pop('stderr_base64');self.reject(verdict.normal,self.r[0],self.normal)
    def test_N22(self):self.c['unknown_helper']=True;self.reject(verdict.cleanup,self.c)
    def test_N23(self):self.reject(verdict.budget,self.r+[copy.deepcopy(self.r[0])])
    def test_N24(self):self.r[0]['run_id']='old-run';self.reject(verdict.processing,self.r,self.l,RUN,BIND)
