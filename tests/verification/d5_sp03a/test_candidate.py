"""Local candidate/parser and fixture-state components, never a live SP03 run."""
from contextlib import redirect_stdout
from copy import deepcopy
import hashlib,io,json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from . import controlled_counter as counter
from . import prepare_candidate as prepare

class CandidateTests(unittest.TestCase):
    def test_defaults_have_no_task_io_or_server_start(self):
        for module in (counter,prepare):
            with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),redirect_stdout(io.StringIO()) as output:
                self.assertEqual(module.main([]),0)
            self.assertTrue(json.loads(output.getvalue())['prepared_only'])

    def test_target_without_private_identity_hash_cannot_start_or_write(self):
        with patch.dict(counter.os.environ,{},clear=True),patch.object(counter,'HTTPServer',side_effect=AssertionError('server')),patch.object(counter,'Counter',side_effect=AssertionError('write')):
            with self.assertRaisesRegex(ValueError,'private identity'):counter.main(['--serve'])

    def test_real_rc7_loader_and_source_verification_accept_exact_three_yaml(self):
        parser,compile_actions,_=prepare.modules()
        project=parser.load_project_config(prepare.HERE/'project-config',platform_root=prepare.RELEASE)
        proof=parser.verify_source_files(prepare.HERE/'target-source',project)
        self.assertTrue(proof['verified']);self.assertFalse(proof['executed'])
        self.assertEqual({p.name for p in (prepare.HERE/'project-config').iterdir()},{'startup.yaml','business_rules.yaml','identity_data.yaml'})
        self.assertEqual((prepare.HERE/'controlled_counter.py').read_bytes(),(prepare.HERE/'target-source/controlled_counter.py').read_bytes())
        profile=json.loads((prepare.HERE/'candidate/profile.json').read_bytes())
        self.assertEqual(compile_actions(project,'flow'),profile['actions'])
        self.assertEqual(project['input_sha256'],profile['config_sha256'])
        self.assertEqual(profile['source_sha256'],hashlib.sha256((prepare.HERE/'controlled_counter.py').read_bytes()).hexdigest())

    def test_new_stale_action_is_ordered_after_barrier_with_budget_remaining(self):
        profile=json.loads((prepare.HERE/'candidate/profile.json').read_bytes());actions=profile['actions']
        self.assertEqual(len(actions),10);self.assertEqual(profile['units_per_run'],{'start_unit':2,'http_request_unit':8})
        self.assertEqual(next(r for r in actions if r['key']=='step-stale')['requires'],['step-barrier'])
        self.assertEqual(next(r for r in actions if r['key']=='step-barrier')['requires'],['step-healthy'])
        for ready in range(1,6):self.assertGreaterEqual(8-(ready+2),1)
        self.assertFalse(profile['runtime_materialized']);self.assertIsNone(profile['runtime_scope_ids'])
        self.assertIsNone(profile['runtime_environment_definition']);self.assertIsNone(profile['actual_metrics'])

    def test_effect_requests_are_not_hidden_by_operation_deduplication(self):
        with tempfile.TemporaryDirectory(dir=prepare.ROOT/'runtime/d5') as directory:
            state=counter.Counter(Path(directory)/'state')
            self.assertEqual(state.effect('healthy',{'case_ref':counter.CASE,'kind':'healthy'})[1]['count'],1)
            self.assertEqual(state.effect('healthy',{'case_ref':counter.CASE,'kind':'healthy'})[1]['count'],2)
            self.assertEqual(state.effect('stale',{'case_ref':counter.CASE,'kind':'stale'})[0],409)
            self.assertEqual(len(list((state.root/'requests').iterdir())),3)
            self.assertEqual(len(list((state.root/'effects').iterdir())),2)

    def test_release_must_bind_same_barrier_and_committed_10_to_11(self):
        with tempfile.TemporaryDirectory(dir=prepare.ROOT/'runtime/d5') as directory:
            state=counter.Counter(Path(directory)/'state');state.effect('healthy',{'case_ref':counter.CASE,'kind':'healthy'});barrier=state.reach_barrier()
            self.assertFalse(state.released(barrier))
            release={'schema':'d5-sp03a-barrier-release/v1','case_ref':counter.CASE,'barrier_id':barrier['barrier_id'],
                'generation_before':10,'generation_after':11,'transition_fact_sha256':'a'*64,'state':'committed'}
            counter.write_new(state.root/'barrier-release.json',release);self.assertTrue(state.released(barrier))
            for key,value in [('barrier_id','foreign'),('generation_before',True),('generation_after',12),('state','not_committed')]:
                changed=deepcopy(release);changed[key]=value
                with patch.object(counter,'read_json',return_value=changed),self.subTest(key=key),self.assertRaises(ValueError):state.released(barrier)

    def test_barrier_keeps_minimum_ten_seconds_even_when_release_file_exists(self):
        with tempfile.TemporaryDirectory(dir=prepare.ROOT/'runtime/d5') as directory:
            state=counter.Counter(Path(directory)/'state');state.effect('healthy',{'case_ref':counter.CASE,'kind':'healthy'})
            with patch.object(state,'released',return_value=True),patch.object(counter.time,'sleep'),patch.object(counter.time,'monotonic',side_effect=[100,100,100,105,105,110,110,110]):
                status,body=state.barrier()
            self.assertEqual(status,200);self.assertEqual(body['count'],1)
            self.assertEqual(counter.read_json(state.root/'barrier-response.json')['held_seconds'],10)

    def test_no_confirmed_release_times_out_without_false_success_or_more_effects(self):
        with tempfile.TemporaryDirectory(dir=prepare.ROOT/'runtime/d5') as directory:
            state=counter.Counter(Path(directory)/'state');state.effect('healthy',{'case_ref':counter.CASE,'kind':'healthy'})
            with patch.object(state,'released',return_value=False),patch.object(counter.time,'sleep'),patch.object(counter.time,'monotonic',side_effect=[100,100,119,121]):
                status,body=state.barrier()
            self.assertEqual(status,504);self.assertEqual(body['error'],'BARRIER_RELEASE_UNCONFIRMED');self.assertEqual(state.count,1)
            self.assertFalse((state.root/'barrier-response.json').exists())

    def test_fixture_facts_are_append_only_and_release_json_is_strict(self):
        with tempfile.TemporaryDirectory(dir=prepare.ROOT/'runtime/d5') as directory:
            path=Path(directory)/'fact.json';counter.write_new(path,{'fact':'original'});before=path.read_bytes()
            with self.assertRaises(FileExistsError):counter.write_new(path,{'fact':'replacement'})
            self.assertEqual(path.read_bytes(),before)
            for name,raw in [('duplicate',b'{"a":1,"a":2}'),('nonfinite',b'{"a":NaN}')]:
                candidate=Path(directory)/(name+'.json');candidate.write_bytes(raw)
                with self.assertRaises(ValueError):counter.read_json(candidate)

if __name__=='__main__':unittest.main(verbosity=2)
