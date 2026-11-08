# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Pure fixed-phase audit/collector checks; no DB, VM or network."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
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

from verification import audit_d4_rc7_final as audit
from verification import collect_d4_rc7_public as collect
from verification import test_collect_d4_final_public as old


def selection(phase='both-projects'):
 projects={}
 for ref in ('inventree','paperless') if phase=='both-projects' else ('inventree',):
  runs=[{'run_id':str(uuid4()),'entry':entry,'baseline_run_id':None} for entry in ('pytest','openapi','flow')]
  if ref=='inventree':runs.append({'run_id':str(uuid4()),'entry':'flow','baseline_run_id':runs[2]['run_id']})
  projects[ref]={'workspace_id':str(uuid4()),'scope_id':str(uuid4()),'runs':runs}
 return {'schema':'d4-rc7-final-selection/v1','phase':phase,'platform_version':audit.VERSION,'baseline_sha256':audit.BASELINE,'projects':projects}


class FinalToolsTests(unittest.TestCase):
 def setUp(self):
  # Explicit synthetic frozen binding for pure fixtures; no actual release is
  # loaded, and placeholder rejection is tested separately below.
  self.bindings=[patch.object(audit,'BASELINE','a'*64),patch.object(audit,'EXPECTED_FILES',46),patch.object(collect,'BASELINE','a'*64)]
  for binding in self.bindings:binding.start();self.addCleanup(binding.stop)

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
   elif change=='version':value['platform_version']='0.4.0rc5'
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
  next(iter(instance.rows.values()))['manifest']['execution_platform_version']='0.4.0rc5'
  with self.assertRaisesRegex(audit.AuditError,'BASELINE_OR_RETEST'):instance.selection()

 def test_source_and_three_yaml_real_bytes_are_checked_without_project_import(self):
  with TemporaryDirectory() as directory,patch.object(audit,'ROOT',Path(directory)):
   root=Path(directory);initial={};projects={};input_files={}
   for name in ('inventree','paperless'):
    source=root/'runtime/d4/projects'/name/'source';source.mkdir(parents=True);(source/'original.py').write_bytes(b'raise AssertionError("never import")\n')
    tree=audit.sha(audit.canonical({'original.py':audit.sha((source/'original.py').read_bytes())}))
    config=root/'configs'/name;config.mkdir(parents=True)
    config_hash={}
    for filename in ('startup.yaml','business_rules.yaml','identity_data.yaml'):
     original=b'readiness:\n  attempts: 5\n  timeout_seconds: 5\n  interval_seconds: 2\ntimeouts:\n  run_seconds: 1800\n' if filename=='startup.yaml' else b'original declaration\n'
     raw=original.replace(b'  interval_seconds: 2\n',b'  interval_seconds: 15\n') if filename=='startup.yaml' else original
     (config/filename).write_bytes(raw);config_hash[filename]=audit.sha(raw)
     input_files[name+'/'+filename]={'original_sha256':audit.sha(original),'sha256':audit.sha(raw),'changed':filename=='startup.yaml'}
    initial[name]={'folder':name,'files':1,'tree_sha256':tree,'initial_inventory_sha256':'a'*64}
    projects[name]={'source_root':str(source),'source_tree_sha256':tree,'config_dir':str(config),'config_sha256':config_hash}
   registry=root/'registry.json';registry.write_bytes(audit.canonical({'projects':projects}))
   settings={'registry_path':str(registry),'registry_sha256':audit.sha(registry.read_bytes())}
   input_path=root/'input-baseline.json';input_path.write_bytes(audit.canonical({'schema':'d4-approved-input-revision/v1','files':input_files}))
   approval_path=root/'approval.json';approval_path.write_bytes(audit.canonical({'schema':'d4-readiness-user-approval/v1','specification_section':8,
    'old_platform_version':'0.4.0rc5','proposed_platform_version':audit.VERSION,'readiness':{'attempts':5,'timeout_seconds':5,'interval_seconds':15},'source_locks_images_oracles_unchanged':True}))
   original_startup=(root/'configs/inventree/startup.yaml').read_bytes()
   with patch.object(audit,'SOURCE',initial),patch.object(audit,'INPUT_BASELINE',input_path),patch.object(audit,'INPUT_BASELINE_SHA',audit.sha(input_path.read_bytes())),\
    patch.object(audit,'APPROVAL',approval_path),patch.object(audit,'APPROVAL_SHA',audit.sha(approval_path.read_bytes())):
    self.assertEqual(audit.source_check(settings,selection())[0]['inventree']['files'],1)
    (root/'configs/inventree/startup.yaml').write_bytes(b'changed')
    with self.assertRaisesRegex(audit.AuditError,'THREE_YAML_CHANGED'):audit.source_check(settings,selection())
    (root/'configs/inventree/startup.yaml').write_bytes(original_startup)
    (root/'runtime/d4/projects/inventree/source/extra.pyc').write_bytes(b'not an original source file')
    with self.assertRaisesRegex(audit.AuditError,'THIRD_PARTY_SOURCE_CHANGED'):audit.source_check(settings,selection())

 def test_collector_only_accepts_explicit_rc7_batches_and_excludes_management(self):
  good=collect.GUEST+'/acceptance/rc7/inventree/'+old.BATCH+'/result.json'
  self.assertEqual(collect.validate_result_path(good,'normal')[1],'normal/inventree/'+old.BATCH)
  for value,phase in ((good.replace('/rc7/','/rc5/'),'normal'),(good,'management'),(good.replace('/inventree/','/other/'),'normal')):
   with self.subTest(value=value),self.assertRaises(ValueError):collect.validate_result_path(value,phase)

 def test_collector_binds_original_verifier_and_baseline_without_fabricating_failed_packages(self):
  result={'schema':'d4-real-project-acceptance/v1','platform_version':collect.VERSION,'baseline_sha256':collect.BASELINE,'project_ref':'inventree','successful':False,'runs':[]}
  rows=collect.chosen_files(result,'normal');pins={row['name']:row['sha256'] for row in rows}
  self.assertEqual(pins['verifier.executed.py'],collect.VERIFIER);self.assertEqual(pins['baseline.executed.json'],collect.BASELINE)
  self.assertEqual(len(rows),3);self.assertFalse(result['successful'])
  result['platform_version']='0.4.0rc5'
  with self.assertRaises(ValueError):collect.chosen_files(result,'normal')

 def files(self):
  files=old.normal_files();files['report_context.json']=collect.encoded({'run':{'run_id':old.RUN,'execution_platform_version':collect.VERSION}});return files

 def test_rc7_zip_remains_original_with_relative_link_and_digest_qa(self):
  raw=old.pack_zip(self.files());before=collect.sha(raw);qa=collect.inspect_package(raw,'normal')
  self.assertEqual(len(qa['relative_links_verified']),2);self.assertEqual(collect.sha(raw),before)
  files=self.files();files['report_context.json']=collect.encoded({'run':{'run_id':old.RUN,'execution_platform_version':'0.4.0rc4'}})
  with self.assertRaisesRegex(ValueError,'version differs'):collect.inspect_package(old.pack_zip(files),'normal')

 def test_rc7_zip_rejects_path_escape_and_whole_nonpublic_member(self):
  with self.assertRaises(ValueError):collect.inspect_package(old.pack_zip(self.files(),extra=('../private',b'x')),'normal')
  files=self.files();files['report.md']=b'[bad](file:///C:/private)'
  with self.assertRaises(ValueError):collect.inspect_package(old.pack_zip(files),'normal')
  files=self.files();files['evidence/'+old.RUN+'/task/stdout.log']=b'PASSWORD=do-not-publish'
  with self.assertRaisesRegex(ValueError,'nonpublic_package_member'):collect.inspect_package(old.pack_zip(files),'normal')

 def test_placeholder_execute_rejects_before_any_task_reads_or_transport(self):
  with patch.object(Path,'read_bytes',side_effect=AssertionError('task read')),redirect_stdout(io.StringIO()):
   with patch.object(audit,'BASELINE','__RC7_BASELINE_NOT_FROZEN__'):
    self.assertEqual(audit.main(['--execute']),1)
   with patch.object(collect,'BASELINE','__RC7_BASELINE_NOT_FROZEN__'),self.assertRaisesRegex(ValueError,'not frozen'):
    collect.main(['--phase','normal','--execute'])

 def test_rc5_or_extra_run_cannot_be_relabelled_as_rc7_selection(self):
  value=selection();value['baseline_sha256']='693d28f0584d76791b518d0632a72aadf33074328d8ae955a560140703054b1e'
  with self.assertRaises(audit.AuditError):audit.validate_selection(value)
  value=selection();value['projects']['paperless']['runs'].append({'run_id':str(uuid4()),'entry':'flow','baseline_run_id':None})
  with self.assertRaises(audit.AuditError):audit.validate_selection(value)

 def test_real_approved_input_baseline_proves_exact_two_to_fifteen_byte_patch(self):
  root=Path(__file__).resolve().parents[2]
  baseline_file=root/'inputs/readiness15-v1.json'
  if not baseline_file.is_file():baseline_file=root/'runtime/d4/input-baselines/readiness15-v1.json'
  raw=baseline_file.read_bytes();self.assertEqual(audit.sha(raw),audit.INPUT_BASELINE_SHA)
  approved=audit.decode(raw)
  approval_file=root/'inputs/readiness-approval.json'
  if not approval_file.is_file():approval_file=root/'runtime/d4/approvals/readiness-v2/confirmation.json'
  approval=approval_file.read_bytes();self.assertEqual(audit.sha(approval),audit.APPROVAL_SHA)
  for project in ('inventree','paperless'):
   raws={name:(working_path(root, 'verification/projects/d4-readiness15')/project/name).read_bytes() for name in ('startup.yaml','business_rules.yaml','identity_data.yaml')}
   result=audit.approved_config(project,raws,approved)
   self.assertEqual(result,{name:audit.sha(value) for name,value in raws.items()})
   changed=deepcopy(raws);changed['startup.yaml']+=b'# unapproved extra input\n';future=deepcopy(approved)
   future['files'][project+'/startup.yaml']['sha256']=audit.sha(changed['startup.yaml'])
   with self.assertRaisesRegex(audit.AuditError,'ONLY_APPROVED_INTERVAL'):audit.approved_config(project,changed,future)
   changed=deepcopy(raws);changed['business_rules.yaml']+=b'# changed oracle\n'
   with self.assertRaisesRegex(audit.AuditError,'APPROVED_INPUT_BYTES_CHANGED'):audit.approved_config(project,changed,approved)


if __name__=='__main__':unittest.main(verbosity=2)
