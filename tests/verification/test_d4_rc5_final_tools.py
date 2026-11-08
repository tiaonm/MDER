"""Pure fixed-phase audit/collector checks; no DB, VM or network."""
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

from verification import audit_d4_rc5_final as audit
from verification import collect_d4_rc5_public as collect
from verification import test_collect_d4_final_public as old


def selection(phase='both-projects'):
 projects={}
 for ref in ('inventree','paperless') if phase=='both-projects' else ('inventree',):
  runs=[{'run_id':str(uuid4()),'entry':entry,'baseline_run_id':None} for entry in ('pytest','openapi','flow')]
  if ref=='inventree':runs.append({'run_id':str(uuid4()),'entry':'flow','baseline_run_id':runs[2]['run_id']})
  projects[ref]={'workspace_id':str(uuid4()),'scope_id':str(uuid4()),'runs':runs}
 return {'schema':'d4-rc5-final-selection/v1','phase':phase,'platform_version':audit.VERSION,'baseline_sha256':audit.BASELINE,'projects':projects}


class FinalToolsTests(unittest.TestCase):
 def test_both_defaults_are_inert_without_reading_task_files(self):
  for module,argv in ((audit,[]),(collect,['--phase','normal'])):
   with self.subTest(module=module.__name__),patch.object(Path,'read_bytes',side_effect=AssertionError('read')),redirect_stdout(io.StringIO()) as output:
    self.assertEqual(module.main(argv),0)
   self.assertEqual(json.loads(output.getvalue())['network_requests'],0)

 def test_two_exact_audit_phases_accept_only_four_or_seven_original_runs(self):
  self.assertEqual(len(audit.validate_selection(selection('first-project'))),4)
  self.assertEqual(len(audit.validate_selection(selection())),7)
  value=selection('first-project');value['projects']['inventree']['runs'].pop()
  with self.assertRaises(audit.AuditError):audit.validate_selection(value)

 def test_foreign_retest_old_baseline_or_duplicate_scope_is_rejected(self):
  for change in ('retest','version','scope','run'):
   value=selection()
   if change=='retest':value['projects']['inventree']['runs'][3]['baseline_run_id']=value['projects']['paperless']['runs'][2]['run_id']
   elif change=='version':value['platform_version']='0.4.0rc4'
   elif change=='scope':value['projects']['paperless']['scope_id']=value['projects']['inventree']['scope_id']
   else:value['projects']['paperless']['runs'][0]['run_id']=value['projects']['inventree']['runs'][0]['run_id']
   with self.subTest(change=change),self.assertRaises(audit.AuditError):audit.validate_selection(value)

 def test_auditor_rejects_hidden_terminal_run_and_wrong_original_release(self):
  class Base:
   def selection(self):return True
  value=selection('first-project');registry={'projects':{'inventree':{'config_sha256':{'startup.yaml':'a'}}}}
  cls=audit.make_audit(SimpleNamespace(Audit=Base),value,registry);instance=cls();instance.rows={}
  for run,row in audit.validate_selection(value).items():
   instance.rows[run]={'workspace_id':row['workspace_id'],'scope_id':row['scope_id'],'manifest':{
    'project_ref':row['project_ref'],'entry':row['entry'],'baseline_run_id':row['baseline_run_id'],
    'execution_platform_version':audit.VERSION,'execution_baseline_sha256':audit.BASELINE,
    'source_tree_sha256':audit.SOURCE['inventree']['tree_sha256'],'config_digests':{'startup.yaml':'a'}}}
  self.assertEqual(instance.selection()['explicit_runs'],4)
  instance.rows[str(uuid4())]={}
  with self.assertRaisesRegex(audit.AuditError,'EXTRA_OR_MISSING'):instance.selection()
  instance.rows.pop(next(reversed(instance.rows)))
  next(iter(instance.rows.values()))['manifest']['execution_platform_version']='0.4.0rc4'
  with self.assertRaisesRegex(audit.AuditError,'BASELINE_OR_RETEST'):instance.selection()

 def test_source_and_three_yaml_real_bytes_are_checked_without_project_import(self):
  with TemporaryDirectory() as directory,patch.object(audit,'ROOT',Path(directory)):
   root=Path(directory);initial={};projects={}
   for name in ('inventree','paperless'):
    source=root/'runtime/d4/projects'/name/'source';source.mkdir(parents=True);(source/'original.py').write_bytes(b'raise AssertionError("never import")\n')
    tree=audit.sha(audit.canonical({'original.py':audit.sha((source/'original.py').read_bytes())}))
    config=root/'configs'/name;config.mkdir(parents=True)
    config_hash={}
    for filename in ('startup.yaml','business_rules.yaml','identity_data.yaml'):
     (config/filename).write_bytes(b'original declaration\n');config_hash[filename]=audit.sha((config/filename).read_bytes())
    initial[name]={'folder':name,'files':1,'tree_sha256':tree,'initial_inventory_sha256':'a'*64}
    projects[name]={'source_root':str(source),'source_tree_sha256':tree,'config_dir':str(config),'config_sha256':config_hash}
   registry=root/'registry.json';registry.write_bytes(audit.canonical({'projects':projects}))
   settings={'registry_path':str(registry),'registry_sha256':audit.sha(registry.read_bytes())}
   with patch.object(audit,'SOURCE',initial):
    self.assertEqual(audit.source_check(settings,selection())[0]['inventree']['files'],1)
    (root/'configs/inventree/startup.yaml').write_bytes(b'changed')
    with self.assertRaisesRegex(audit.AuditError,'THREE_YAML_CHANGED'):audit.source_check(settings,selection())
    (root/'configs/inventree/startup.yaml').write_bytes(b'original declaration\n')
    (root/'runtime/d4/projects/inventree/source/extra.pyc').write_bytes(b'not an original source file')
    with self.assertRaisesRegex(audit.AuditError,'THIRD_PARTY_SOURCE_CHANGED'):audit.source_check(settings,selection())

 def test_collector_only_accepts_explicit_rc5_batches_and_excludes_management(self):
  good=collect.GUEST+'/acceptance/rc5/inventree/'+old.BATCH+'/result.json'
  self.assertEqual(collect.validate_result_path(good,'normal')[1],'normal/inventree/'+old.BATCH)
  for value,phase in ((good.replace('/rc5/','/rc4/'),'normal'),(good,'management'),(good.replace('/inventree/','/other/'),'normal')):
   with self.subTest(value=value),self.assertRaises(ValueError):collect.validate_result_path(value,phase)

 def test_collector_binds_original_verifier_and_baseline_without_fabricating_failed_packages(self):
  result={'schema':'d4-real-project-acceptance/v1','platform_version':collect.VERSION,'baseline_sha256':collect.BASELINE,'project_ref':'inventree','successful':False,'runs':[]}
  rows=collect.chosen_files(result,'normal');pins={row['name']:row['sha256'] for row in rows}
  self.assertEqual(pins['verifier.executed.py'],collect.VERIFIER);self.assertEqual(pins['baseline.executed.json'],collect.BASELINE)
  self.assertEqual(len(rows),3);self.assertFalse(result['successful'])
  result['platform_version']='0.4.0rc4'
  with self.assertRaises(ValueError):collect.chosen_files(result,'normal')

 def files(self):
  files=old.normal_files();files['report_context.json']=collect.encoded({'run':{'run_id':old.RUN,'execution_platform_version':collect.VERSION}});return files

 def test_rc5_zip_remains_original_with_relative_link_and_digest_qa(self):
  raw=old.pack_zip(self.files());before=collect.sha(raw);qa=collect.inspect_package(raw,'normal')
  self.assertEqual(len(qa['relative_links_verified']),2);self.assertEqual(collect.sha(raw),before)
  files=self.files();files['report_context.json']=collect.encoded({'run':{'run_id':old.RUN,'execution_platform_version':'0.4.0rc4'}})
  with self.assertRaisesRegex(ValueError,'version differs'):collect.inspect_package(old.pack_zip(files),'normal')

 def test_rc5_zip_rejects_path_escape_and_whole_nonpublic_member(self):
  with self.assertRaises(ValueError):collect.inspect_package(old.pack_zip(self.files(),extra=('../private',b'x')),'normal')
  files=self.files();files['report.md']=b'[bad](file:///C:/private)'
  with self.assertRaises(ValueError):collect.inspect_package(old.pack_zip(files),'normal')
  files=self.files();files['evidence/'+old.RUN+'/task/stdout.log']=b'PASSWORD=do-not-publish'
  with self.assertRaisesRegex(ValueError,'nonpublic_package_member'):collect.inspect_package(old.pack_zip(files),'normal')


if __name__=='__main__':unittest.main(verbosity=2)
