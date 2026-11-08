# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline regression checks from actual frozen V/N/F/I archives; no new detection."""
from pathlib import Path
import ast
import copy
import hashlib
import json
import sys
import unittest
import zipfile

ROOT=Path(__file__).resolve().parents[3];KIT=ROOT/'tools/security_delivery_timing'
sys.path.insert(0,str(ROOT/'releases/d8-local-0.2.0rc2'));import artifact_contract as c
sys.path.insert(0,str(KIT));import timing,merge
BATCH=ROOT/'runtime/d8/local-windows-stage2/batch-20261025T141828Z-36fff4a5'
CASES={x['sample_id']:x for x in json.loads((BATCH/'outcome.json').read_bytes())['cases']}

def fixture(sample):
    case=CASES[sample];p=Path(case['delivery']['zip'])
    with zipfile.ZipFile(p) as z:members={n:z.read(n) for n in z.namelist()}
    return members,json.loads(members['result.json']),case['delivery']['archive_sha256']

def project(sample):
    members,result,digest=fixture(sample);return timing.build(members,result,digest),result,members

class Projection(unittest.TestCase):
    def test_V_first_round_server_field_is_078_client_field_is_047(self):
        view,result,members=project('V');row=view['rows'][0]
        self.assertEqual(timing.seconds(row['replay']['replay_age_seconds']),'0.078')
        self.assertEqual(timing.seconds(row['client_replay_age_seconds']),'0.047')
        self.assertEqual((row['logout']['sequence'],row['replay']['sequence']),(5,6))
    def test_V_report_has_distinct_062_078_recorded_times(self):
        view,result,_=project('V');raw=timing.render(view,result,'views/d8/'+view['analysis_id']+'/report.md').decode()
        self.assertIn('| 1 | 5 | 6 | 0.062 | 0.078 | 200 | active / active |',raw)
    def test_all_nine_server_pairs_copy_original_fields_by_request_id(self):
        for sample in ('V','N','F'):
            view,result,members=project(sample);events={x['request_id']:x for x in map(json.loads,members['original/session/audit.jsonl'].splitlines())}
            for row in view['rows']:
                for name in ('logout','replay'):
                    event=events[row[name+'_request_id']]
                    self.assertTrue(all(value==event[key] for key,value in row[name].items()))
    def test_repeated_client_ages_cannot_alias_round_one_to_round_two(self):
        view,result,_=project('V')
        self.assertEqual(view['rows'][0]['client_replay_age_seconds'],view['rows'][1]['client_replay_age_seconds'])
        self.assertNotEqual(view['rows'][0]['replay']['request_id'],view['rows'][1]['replay']['request_id'])
        self.assertNotEqual(view['rows'][0]['replay']['replay_age_seconds'],view['rows'][1]['replay']['replay_age_seconds'])
    def test_projection_reads_audit_instead_of_stale_cached_server_age(self):
        members,result,digest=fixture('V');result['replay_observations'][0]['server_replay_age_seconds']=result['replay_observations'][1]['server_replay_age_seconds'];members['result.json']=c.encoded(result)
        view=timing.build(members,result,digest);self.assertEqual(timing.seconds(view['rows'][0]['replay']['replay_age_seconds']),'0.078')
    def test_projection_reads_HTTP_instead_of_cached_client_age(self):
        members,result,digest=fixture('V');result['replay_observations'][0]['replay_age_seconds_from_login']=999;members['result.json']=c.encoded(result)
        view=timing.build(members,result,digest);self.assertEqual(timing.seconds(view['rows'][0]['client_replay_age_seconds']),'0.047')
    def test_I_missing_audit_stays_null_not_zero(self):
        view,result,_=project('I');self.assertEqual(result['normalized_code'],'inconclusive')
        self.assertTrue(all(row['logout'] is None and row['replay'] is None for row in view['rows']))
        text=timing.render(view,result,'views/d8/'+view['analysis_id']+'/report.md').decode();self.assertIn('| 1 | 未交付 | 未交付 | 未交付 | 未交付 | 200 | 未交付 |',text)
    def test_missing_audit_cannot_display_confirmed_finding(self):
        members,result,digest=fixture('V');del members['original/session/audit.jsonl']
        with self.assertRaises(ValueError):timing.build(members,result,digest)
    def test_empty_audit_cannot_display_confirmed_finding(self):
        members,result,digest=fixture('V');members['original/session/audit.jsonl']=b''
        with self.assertRaises(ValueError):timing.build(members,result,digest)
    def test_unknown_top_field_rejected(self):
        view,result,_=project('V');view['debug']='unknown'
        with self.assertRaises(ValueError):timing.render(view,result,'views/d8/x/report.md')
    def test_unknown_nested_server_field_rejected(self):
        view,result,_=project('V');view['rows'][0]['replay']['debug']='unknown'
        with self.assertRaises(ValueError):timing.render(view,result,'views/d8/x/report.md')
    def test_wrong_HTTP_request_binding_refused(self):
        members,result,digest=fixture('V');name='original/http/'+result['replay_observations'][0]['replay_request_id']+'/observation.json';obs=json.loads(members[name]);obs['request_id']='wrong';members[name]=c.encoded(obs)
        with self.assertRaises(ValueError):timing.build(members,result,digest)
    def test_wrong_session_fingerprint_refused(self):
        members,result,digest=fixture('V');rows=list(map(json.loads,members['original/session/audit.jsonl'].splitlines()));rows[5]['session_fp']='00'*32;members['original/session/audit.jsonl']=b''.join(c.encoded(r).replace(b'\n',b'')+b'\n' for r in rows)
        with self.assertRaises(ValueError):timing.build(members,result,digest)
    def test_unknown_client_clock_origin_refused(self):
        members,result,digest=fixture('V');name='original/http/'+result['replay_observations'][0]['replay_request_id']+'/observation.json';obs=json.loads(members[name]);obs['replay_age_origin']='server_created';members[name]=c.encoded(obs)
        with self.assertRaises(ValueError):timing.build(members,result,digest)
    def test_no_clock_subtraction_in_projection_or_rendering(self):
        tree=ast.parse((KIT/'timing.py').read_text(encoding='utf-8'))
        self.assertFalse(any(isinstance(n,ast.BinOp) and isinstance(n.op,(ast.Sub,ast.Div,ast.Mult,ast.Pow)) for n in ast.walk(tree)))
    def test_frozen_contract_matches_derived_schema_and_field_sources(self):
        contract=json.loads((KIT/'contracts.json').read_bytes())
        self.assertEqual(contract['timing_view_schema'],timing.schema());self.assertEqual(contract['timing_view_provenance'],timing.provenance())
    def test_every_binding_descriptor_matches_actual_source_bytes(self):
        for sample in ('V','N','F','I'):
            view,_,members=project(sample)
            for d in view['source_files']:
                self.assertEqual(d,merge.descriptor(d['path'],members[d['path']]))
    def test_readme_uses_real_nested_D6_D7_paths(self):
        raw=timing.readme().decode();self.assertIn('original/sources/legacy/original/sources/d6/',raw);self.assertIn('original/sources/legacy/original/sources/d7/',raw)
        self.assertLessEqual(len(raw.splitlines()),15)
    def test_readme_missing_destination_refuses(self):
        with self.assertRaises(ValueError):timing.verify_readme({'README.txt':timing.readme()})
    def test_eight_legacy_and_four_D8_mapping_edges_preserved(self):merge.validate_mapping(json.loads((KIT/'mapping.v2.json').read_bytes()))
    def test_I_never_uses_embedded_or_cached_server_evidence(self):
        members,result,digest=fixture('I');other,_,_=fixture('V');members['original/retest-baseline/original/session/audit.jsonl']=other['original/session/audit.jsonl']
        view=timing.build(members,result,digest);self.assertTrue(all(r['replay'] is None for r in view['rows']))
    def test_unknown_nested_display_metadata_refused(self):
        value={'analysis_id':'x','sample_id':'V','report_path':'views/d8/x/report.md','bindings_path':'views/d8/x/time-bindings.json','bindings_sha256':'00'*32,'debug':True}
        with self.assertRaises(ValueError):timing.validate_descriptors([value],[{'analysis_id':'x','sample_id':'V'}])
    def test_display_metadata_cannot_redirect_outside_own_view(self):
        value={'analysis_id':'x','sample_id':'V','report_path':'../../outside.md','bindings_path':'views/d8/x/time-bindings.json','bindings_sha256':'00'*32}
        with self.assertRaises(ValueError):timing.validate_descriptors([value],[{'analysis_id':'x','sample_id':'V'}])

if __name__=='__main__':unittest.main(verbosity=2)
