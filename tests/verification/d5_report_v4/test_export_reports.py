"""Real seven-bundle, in-memory producer/consumer checks; no export/VM/DB."""
import copy
from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile
from . import export_reports as export


class ExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.state=export.load_sources()
        tested=export.WORKSPACE/'runtime/d5/report-v4/components/renderer-20261024T132128Z-aa6f3aa2/tested-map.json'
        # Both the component-tested map and actual immutable delivery freeze
        # are original files. All bundle projections still remain in memory.
        tested_raw=tested.read_bytes()
        if hashlib.sha256(tested_raw).hexdigest()!='cd2d55e2f189e1da5cf46b7af179fe1b8148076c1a9055da9c5cac3c3e05f548':
            raise AssertionError('actual tested generator map changed')
        cls.renderer,cls.generator=export.load_generator(export.WORKSPACE/'runtime/d5/baselines/report-generator-0.5.0rc1.json')

    def test_default_and_unfrozen_execute_have_no_task_reads_or_writes(self):
        with patch.object(Path,'read_bytes',side_effect=AssertionError('task read')),redirect_stdout(io.StringIO()) as output:
            self.assertEqual(export.main([]),0)
        self.assertTrue(json.loads(output.getvalue())['prepared_only'])
        with patch.object(export,'GENERATOR_BASELINE_SHA',None),patch.object(Path,'read_bytes',side_effect=AssertionError('task read')),self.assertRaisesRegex(ValueError,'no task IO'):
            export.execute(None)

    def test_exact_27_originals_seven_bundles_tar_and_old46_release_are_real(self):
        state=self.state
        self.assertEqual(len(state['files']),27);self.assertEqual(len(state['packages']),7);self.assertEqual(len(state['original_release_files']),46)
        self.assertEqual(export.sha(state['input_raw']),export.INPUT_SHA)
        self.assertEqual(export.sha(state['audit_raw']),export.AUDIT_SHA)
        self.assertEqual(export.sha(state['qa_raw']),export.QA_SHA)
        self.assertEqual(len(self.generator['files']),47)
        self.assertEqual(self.generator['baseline_sha256'],'24e4975af5af7c35d94f31c8cf6c23a86c9642f8f099eb52599de78744046ab8')

    def test_real_seven_sources_render_through_actual_v4_consumer_without_evidence_change(self):
        for package in self.state['packages']:
            with self.subTest(run=package['run_id']):
                members,detail=export.project_bundle(package,self.state,self.renderer,self.generator)
                original=package['members'];context=export.decode(members['report_context.json'])
                self.assertEqual({n:v for n,v in members.items() if n.startswith('evidence/')},
                    {n:v for n,v in original.items() if n.startswith('evidence/')})
                self.assertEqual(members['original-report.md'],original['report.md'])
                self.assertEqual(members['original-report_context.json'],original['report_context.json'])
                self.assertEqual({k:v for k,v in context.items() if k not in {'pytest_selection','system_dependencies'}},package['context'])
                self.assertEqual(context['run']['execution_platform_version'],'0.4.0rc7')
                text=members['report.md'].decode('utf-8');self.assertIn('v0.5.0rc1',text);self.assertIn('v0.4.0rc7',text)
                self.assertIn('全量',text);self.assertIn('未知',text);self.assertIn('不是新运行',text)
                self.assertGreater(len(export.relative_links(text,members)),0)
                self.assertGreater(len(export.relative_links(members['original-report.md'].decode('utf-8'),members)),0)
                self.assertEqual(detail['projection']['full_upstream_pytest_collection_count'],None)
                self.assertEqual(export.sha(members['projection_sources/human-hours-clarification.json']),export.HOURS_SHA)
                self.assertEqual(detail['projection']['human_hours_clarification']['sha256'],export.HOURS_SHA)
                stream=io.BytesIO()
                with zipfile.ZipFile(stream,'w',compression=zipfile.ZIP_DEFLATED) as archive:
                    for name,value in members.items():archive.writestr(name,value)
                with zipfile.ZipFile(io.BytesIO(stream.getvalue())) as archive:
                    self.assertEqual({n:archive.read(n) for n in archive.namelist()},members)

    def test_actual_selectors_are_only_two_pytest_blocks_not_full_collection_counts(self):
        selected=[]
        for package in self.state['packages']:
            context=export.supplement(package,self.state)
            if package['entry']!='pytest':self.assertNotIn('pytest_selection',context);continue
            block=context['pytest_selection'];selected.append(package['run_id'])
            self.assertEqual(set(block),{'binding','selectors','source'})
            self.assertEqual(block['selectors'],self.state['startups'][package['project']]['pytest']['paths'])
            self.assertEqual(block['binding'],{'run_id':package['run_id'],'target_snapshot_id':package['context']['target']['snapshot_id'],
                'verification_ref':package['context']['observation']['verification_ref']})
        self.assertEqual(len(selected),2)

    def test_three_official_packages_are_environment_increment_and_local_wheels_unchanged(self):
        for package in self.state['packages']:
            context=export.supplement(package,self.state);block=context['system_dependencies']
            self.assertEqual(context['environment_sources'],package['context']['environment_sources'])
            if package['project']=='paperless':
                self.assertEqual(block['completeness'],'approved_increment_only')
                self.assertEqual({p['name'] for p in block['packages']},{'gpg','gpgconf','libassuan0'})
                self.assertTrue(all(p['source']=='upstream Debian binary package' for p in block['packages']))
                self.assertEqual(block['image_digest'],export.IMAGES['paperless'])
            else:
                self.assertEqual(block['packages'],[]);self.assertEqual(block['completeness'],'not_inventoried')
                self.assertEqual(block['image_digest'],export.IMAGES['inventree'])

    def test_wrong_target_image_environment_or_extra_package_fails_closed(self):
        selected=next(p for p in self.state['packages'] if p['project']=='paperless')
        wrong=copy.deepcopy(selected);wrong['project']='inventree'
        with self.assertRaisesRegex(ValueError,'cross-project'):export.supplement(wrong,self.state)
        for field,value in [('project_ref','inventree'),('environment_ref','environment:foreign'),('image_id',export.IMAGES['inventree'])]:
            system=copy.deepcopy(self.state['system']);system[field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):
                export.validate_system(self.state['binding'],system,self.state['package_inputs'],self.state['startups']['paperless'])
        packages=copy.deepcopy(self.state['package_inputs']);packages['packages'].append(copy.deepcopy(packages['packages'][0]))
        with self.assertRaisesRegex(ValueError,'exact approved'):export.validate_system(self.state['binding'],self.state['system'],packages,self.state['startups']['paperless'])

    def test_false_sha_escaping_paths_or_missing_source_attachments_are_rejected(self):
        with self.assertRaisesRegex(ValueError,'SHA'):export.read(export.ORIGINALS/'acquisition.json','a'*64)
        for name in ('../escape','/absolute','projection_sources/../escape','C:/private','a\\b','a/%2e'):
            with self.subTest(name=name),self.assertRaises(ValueError):export.portable(name)
        with self.assertRaisesRegex(ValueError,'missing customer relative link'):
            export.relative_links('[source](./projection_sources/missing.json)',{})

    def test_real_zip_destination_is_append_only(self):
        with tempfile.TemporaryDirectory(dir=export.WORKSPACE/'runtime/d4') as temporary:
            path=Path(temporary)/'unit-only.zip';files={'report.md':b'unit test only'}
            export.write_zip(path,files);before=path.read_bytes()
            with self.assertRaisesRegex(ValueError,'already exists'):export.write_zip(path,{'report.md':b'overwrite'})
            self.assertEqual(path.read_bytes(),before)

if __name__=='__main__':unittest.main(verbosity=2)
