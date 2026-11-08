# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Defensive repair/retest engineering cases; no engine or application execution."""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import unittest
from product_console.store import StoreError
from product_console.security import contracts as c
from product_console.security.retest_comparison import compare_runs,mapped_span,package_key
from product_console.security.retests import Retests
from product_console.security.calibration_datasets import load
from verification.test_d28_assessments import MemoryStore

ROOT=Path(__file__).resolve().parents[2]
OLD='ss-'+'1'*32;NEW='ss-'+'2'*32;TASK='st-'+'1'*32;NEXT='st-'+'2'*32


def observation(identity='a',line=1,path='settings.py',code='RULE-A',engine='semgrep-ce'):
    return {'id':'fo-'+identity*64,'issue_id':'fi-'+identity*64,'task_id':TASK if identity=='a' else NEXT,
        'code':code,'source':{'path':path,'sha256':'1'*64,'bytes':9},'start':{'line':line,'col':1},'end':{'line':line,'col':8},
        'basis':{},'component':None if engine=='semgrep-ce' else {'ecosystem':'PyPI','name':'sample','version':'1.0'},
        'result_ref':{'sha256':'d'*64,'pointer':'/observations/0'},'raw_ref':{'sha256':'e'*64,'pointer':'/results/0'}}


def side(which=OLD,content=b'VALUE=A\n',rows=None,engine='semgrep-ce'):
    files={'settings.py':content}
    state={'id':TASK if which==OLD else NEXT,'snapshot_id':which,'observed_status':'completed','cleanup_state':'released_evidence_retained',
        'artifacts':{'request.json':{'sha256':'c'*64},'result.json':{'sha256':'d'*64}}}
    run={'engine':engine,'engine_version':'1.0','adapter_version':'adapter/v1','rule_pack':'pack/v1','rule_pack_sha256':'b'*64,
         'image_id':'image-sha','execution_profile':'profile/v1','tool_sha256':'f'*64,'usable':True,'exit_confirmed':True,
         'cleanup_state':'released_evidence_retained','tool_errors':[],'unscanned_files':[],'gaps':['no deployment evidence'],'denominators':{}}
    snapshot={'id':which,'source_sha256':'1'*64,'selection_sha256':'2'*64,'excluded':[],
              'files':[{'path':name,'sha256':c.digest(raw),'bytes':len(raw)} for name,raw in files.items()]}
    return {'snapshot':snapshot,'run':run,'rows':rows if rows is not None else [observation('a' if which==OLD else 'b',engine=engine)],
            'request':{'schema':'security-semgrep-task-request/v1','created_at':'2026-10-30T00:00:00+00:00' if which==OLD else '2026-10-30T01:00:00+00:00',
                       'specification':{'inputs':snapshot['files']}},'state':state,'plan':{'sha256':'3'*64},'raw':{},
            'normalized':{'packages':[{'ecosystem':'PyPI','name':'sample','version':'2.0','source':{'path':'settings.py'}}]},
            'read_source':lambda path:files[path],'content':files}


class ComparisonCases(unittest.TestCase):
    def setUp(self):self.base=side();self.target=side(NEW)
    def evaluate(self,mapping=None):return compare_runs(self.base,self.target,mapping or {},self.base['rows'][0]['id'])
    def test_unchanged_corresponds(self):self.assertEqual(self.evaluate()['focus']['status'],'still_observed')
    def test_no_observation_is_not_confirmed_fix(self):
        self.target['rows']=[];value=self.evaluate();self.assertEqual(value['focus']['status'],'not_observed');self.assertFalse(value['fixed_confirmed'])
    def test_failure_not_zero(self):
        self.target['run']['usable']=False;self.target['rows']=[];self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_cancel_not_zero(self):
        self.target['run']['usable']=False;self.target['state']['observed_status']='cancelled';self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_unconfirmed_cleanup(self):
        self.target['run']['cleanup_state']='retained_unknown';self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_unconfirmed_exit(self):
        self.target['run']['exit_confirmed']=False;self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_rule_version_changes(self):
        self.target['run']['rule_pack_sha256']='0'*64;self.assertTrue(self.evaluate()['basis_changes']);self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_unknown_adapter_not_inherited(self):
        self.base['run']['adapter_version']=self.target['run']['adapter_version']=None;self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_different_engine_not_merged(self):
        self.target['run']['engine']='osv-scanner';self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_environment_change_not_hidden(self):
        self.target['run']['execution_profile']='other';self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_unselected_file_not_fixed(self):
        self.target['request']['specification']['inputs']=[];self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_deleted_file_not_fixed(self):
        self.target['snapshot']['files']=[];self.target['rows']=[];self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_unscanned_file_not_fixed(self):
        self.target['run']['unscanned_files']=['settings.py'];self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_partial_parse_scope(self):
        self.target['run']['tool_errors']=[{'spans':[{'file':'unrecognized'}]}];self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_parse_error_in_file(self):
        self.target['run']['tool_errors']=[{'path':'/src/settings.py'}];self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_other_file_error_does_not_erase_this_scope(self):
        self.target['run']['tool_errors']=[{'path':'/src/other.py'}];self.assertEqual(self.evaluate()['focus']['status'],'still_observed')
    def test_skipped_rule_not_fixed(self):
        self.target['raw']['skipped_rules']=['RULE-A'];self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_line_shift_maps_unchanged_code(self):
        self.target=side(NEW,b'# new heading\nVALUE=A\n',[observation('b',line=2)]);self.assertEqual(self.evaluate()['focus']['status'],'still_observed')
    def test_same_line_changed_code_not_forced(self):
        self.target=side(NEW,b'VALUE=B\n');self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_duplicate_span_not_forced(self):
        self.base=side(content=b'VALUE=A\nVALUE=A\n');self.target=side(NEW,b'# heading\nVALUE=A\nVALUE=A\n',[observation('b',line=2)]);self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_duplicate_matching_observations_not_collapsed(self):
        self.target['rows'].append({**observation('c')});self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_rename_requires_explicit_mapping(self):
        self.target['snapshot']['files'][0]['path']='renamed.py';self.target['rows'][0]['source']['path']='renamed.py';self.target['read_source']=lambda p:b'VALUE=A\n'
        self.assertEqual(self.evaluate()['focus']['status'],'incomparable');self.assertEqual(self.evaluate({'settings.py':'renamed.py'})['focus']['status'],'still_observed')
    def test_new_rule_candidate_is_new_observation_only(self):
        self.target['rows'].append(observation('c',code='RULE-B'));self.assertEqual(self.evaluate()['counts']['newly_observed'],1)
    def test_new_file_has_no_old_coverage(self):
        self.target['rows'].append(observation('c',path='new.py'));self.assertEqual(self.evaluate()['counts']['newly_observed'],0)
    def test_unreadable_source_not_replaced_by_label(self):
        def missing(path):raise StoreError('MISSING','missing',409)
        self.target['read_source']=missing;self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_changed_sources_preserve_gap_and_delta(self):
        self.target=side(NEW,b'VALUE=B\n',[]);value=self.evaluate();self.assertEqual(value['source_delta']['modified'],['settings.py']);self.assertIn('no deployment evidence',value['gaps'])
    def test_inputs_not_mutated(self):
        old=deepcopy((self.base['rows'],self.target['rows']));self.evaluate();self.assertEqual(old,(self.base['rows'],self.target['rows']))
    def test_large_modified_file_mapping_fails_closed(self):
        self.assertIsNone(mapped_span(b'A\n'*13000,b'# heading\n'+b'A\n'*13000,observation()))
    def test_sca_upgraded_component_still_observed(self):
        self.base=side(engine='osv-scanner');self.target=side(NEW,engine='osv-scanner');self.target['rows'][0]['component']['version']='2.0';self.assertEqual(self.evaluate()['focus']['status'],'still_observed')
    def test_sca_missing_component_not_fix(self):
        self.base=side(engine='osv-scanner');self.target=side(NEW,rows=[],engine='osv-scanner');self.target['normalized']['packages']=[];self.assertEqual(self.evaluate()['focus']['status'],'incomparable')
    def test_sca_absent_advisory_has_nonfrozen_caveat(self):
        self.base=side(engine='osv-scanner');self.target=side(NEW,rows=[],engine='osv-scanner');value=self.evaluate();self.assertEqual(value['focus']['status'],'not_observed');self.assertTrue(any('公告库' in text for text in value['gaps']))
    def test_npm_names_not_pypi_normalized(self):
        self.assertNotEqual(package_key({'ecosystem':'npm','name':'a_b'}),package_key({'ecosystem':'npm','name':'a-b'}))


class MemoryRepository:
    def __init__(self):self.rows={'repair':[],'comparison':[]}
    def ready(self):return True
    def list(self,kind,db=None):return deepcopy(self.rows[kind])
    def get(self,kind,identity,db=None):
        row=next((x for x in self.rows[kind] if x['id']==identity),None)
        if row is None:raise StoreError('NOT_FOUND','missing',404)
        return deepcopy(row)
    def lock(self,db,key):pass
    def insert(self,db,kind,value):self.rows[kind].append(deepcopy(value))


class RepairCases(unittest.TestCase):
    def setUp(self):
        self.base=side();self.target=side(NEW);self.store=MemoryStore()
        for item in (self.base,self.target):item['snapshot']['calibration']={'dataset_id':'unit'}
        occ=deepcopy(self.base['rows'][0]);occ['source_evidence']={'available':True}
        self.detail={'snapshot':self.base['snapshot'],'occurrences':[occ]}
        self.projects=SimpleNamespace(detail=lambda identity,**kw:{'snapshot':deepcopy(self.base['snapshot'] if identity==OLD else self.target['snapshot'])},public=lambda value:deepcopy(value))
        fake=SimpleNamespace(projects=self.projects,manager=SimpleNamespace(store=self.store,detail=lambda tid:deepcopy(self.base['state'])),detail=lambda *args:deepcopy(self.detail))
        self.service=Retests(fake);self.service.repository=MemoryRepository()
        self.service.side=lambda sid,tid:deepcopy(self.base if tid==TASK else self.target)
        self.body={'schema':'security-repair-request/v1','occurrence_id':occ['id'],'expected_result_sha256':'d'*64,'expected_previous_id':None,
                   'target_snapshot_id':NEW,'expected_target_source_sha256':'1'*64,'expected_target_selection_sha256':'2'*64,
                   'target_path':'settings.py','status':'applied','summary':'Defensive calibration revision','evidence_note':'source bytes examined','origin':'automated_acceptance'}
        self.compare={'schema':'security-retest-compare/v1','target_task_id':NEXT,'expected_target_request_sha256':'c'*64,'expected_target_result_sha256':'d'*64}
    def append(self,body=None,key='one'):return self.service.append(OLD,'fi-'+'a'*64,body or self.body,key)
    def test_repair_replay_no_duplicate(self):
        first=self.append();self.assertEqual(first,self.append());self.assertEqual(len(self.service.repository.rows['repair']),1)
    def test_append_revision_preserves_old(self):
        first=self.append();second=self.append({**self.body,'expected_previous_id':first['id'],'status':'needs_context'},'two');self.assertEqual(second['revision'],2);self.assertEqual(first,self.service.repository.rows['repair'][0])
    def test_stale_revision_conflict(self):
        self.append()
        with self.assertRaises(StoreError):self.append(key='two')
    def test_source_digest_conflict(self):
        with self.assertRaises(StoreError):self.append({**self.body,'expected_target_source_sha256':'0'*64})
    def test_old_result_conflict(self):
        with self.assertRaises(StoreError):self.append({**self.body,'expected_result_sha256':'0'*64})
    def test_source_unavailable_blocks_new_claim(self):
        self.detail['occurrences'][0]['source_evidence']['available']=False
        with self.assertRaises(StoreError):self.append()
    def test_automated_acceptance_cannot_pollute_actual(self):
        self.detail['snapshot'].pop('calibration');self.target['snapshot'].pop('calibration')
        with self.assertRaises(StoreError):self.append()
    def test_mixed_purpose_blocked(self):
        self.target['snapshot'].pop('calibration')
        with self.assertRaises(StoreError):self.append()
    def test_invalid_status_not_promoted(self):
        for value in (None,[],{},'fixed_confirmed'):
            with self.subTest(value=value),self.assertRaises(StoreError):self.append({**self.body,'status':value})
    def test_compare_new_run_keeps_originals_and_claim_separate(self):
        repair=self.append();self.target['rows']=[];value=self.service.compare(repair['id'],self.compare,'compare');self.assertEqual(value['delta']['focus']['status'],'not_observed');self.assertFalse(value['fixed_confirmed']);self.assertEqual(repair['status'],'applied')
    def test_same_run_not_retest(self):
        repair=self.append()
        with self.assertRaises(StoreError):self.service.compare(repair['id'],{**self.compare,'target_task_id':TASK},'compare')
    def test_compare_wrong_request_rejected(self):
        repair=self.append()
        with self.assertRaises(StoreError):self.service.compare(repair['id'],{**self.compare,'expected_target_request_sha256':'0'*64},'compare')
    def test_compare_old_order_rejected(self):
        repair=self.append();self.target['request']['created_at']=self.base['request']['created_at']
        with self.assertRaises(StoreError):self.service.compare(repair['id'],self.compare,'compare')
    def test_compare_running_not_zero(self):
        repair=self.append();self.target['state']['observed_status']='running'
        with self.assertRaises(StoreError):self.service.compare(repair['id'],self.compare,'compare')
    def test_compare_replay_no_duplicate(self):
        repair=self.append();first=self.service.compare(repair['id'],self.compare,'compare');second=self.service.compare(repair['id'],self.compare,'compare');self.assertEqual(first,second);self.assertEqual(len(self.service.repository.rows['comparison']),1)
    def test_old_record_remains_after_new_revision(self):
        first=self.append();report=self.service.compare(first['id'],self.compare,'compare');self.append({**self.body,'expected_previous_id':first['id'],'summary':'Additional context'},'two');self.assertEqual(report,self.service.repository.rows['comparison'][0])
    def test_new_dataset_pins_leave_old_untouched(self):
        old=load(ROOT,'sast-baseline-v1');new=load(ROOT,'sast-repair-revision-v1');self.assertEqual(len(old['cases']),28);self.assertEqual(sum(case['expected'] for case in old['cases']),14);self.assertEqual(sum(case['expected'] for case in new['cases']),13)


if __name__=='__main__':unittest.main()
