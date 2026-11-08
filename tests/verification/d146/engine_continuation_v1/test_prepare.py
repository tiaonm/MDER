"""E20准备器纯例：准确四方法、原分母与新独立seal身份，不运行模型或源码。"""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from verification.d146.engine_continuation_v1 import prepare, runner as q

ROOT = Path(__file__).resolve().parents[4]


class PreparationTests(unittest.TestCase):
    def test_actual_private_producer_chain_has_new_material_HOME_but_no_execution(self):
        resource, previous, producer, base = prepare.load_base(ROOT)
        for module in (previous, producer, base):
            self.assertEqual(module.HOME, ROOT / q.STORE_REL)
            self.assertEqual(module.VERSION, '0.36.0rc5')
            self.assertEqual(module.ROLES, q.ROLES)
        self.assertEqual(q.make_coordinator(ROOT).HOME, ROOT / q.HOME_REL)

    def test_actual_rebind_keeps_original_projects_cases_and_denominators(self):
        _, previous, _, base = prepare.load_base(ROOT)
        methods = {role:{'path':'benign-'+role+'.json','bytes':0,'sha256':'0'*64} for role in q.ROLES}
        counts = {}
        for name, old_name in prepare.OLD_GROUPS.items():
            path = ROOT / q.HOME_REL / old_name / 'evaluation-scope.json'
            old = base.document(path)
            rebound = previous.rebind(base,path,methods,name if name.startswith('compat') else 'primary')
            self.assertEqual(rebound['projects'],old['projects'])
            self.assertEqual(rebound['expected_case_count'],old['expected_case_count'])
            self.assertEqual(rebound['version'],q.VERSION)
            self.assertEqual(rebound['primary_revision'],q.ROLES[name if name.startswith('compat') else 'primary'][0])
            counts[name]=rebound['expected_case_count']
        self.assertEqual(counts,{'targeted':20,'e0019-models':10,'e0018-models':8,'e0017-models':12,
            'e0016-models':25,'compat15':12,'compat14':28,'compat13':20,'independent':20})

    def test_method_inputs_reject_missing_real_refs_or_old_e19_identity(self):
        resource = q.resource_module(ROOT)
        with tempfile.TemporaryDirectory(dir=ROOT/'runtime') as temp:
            root=Path(temp); methods={}
            for role, identity in q.ROLES.items():
                p=root/(role+'.json');p.write_bytes(resource.encoded({'revision':identity[0],'rule_pack':identity[1]}))
                methods[role]=resource.reference(root,p)
            self.assertEqual(prepare.method_inputs(root,methods,resource),methods)
            with self.assertRaisesRegex(ValueError,'METHOD_ROLES'):
                prepare.method_inputs(root,{'primary':methods['primary']},resource)
            path=root/'primary.json';path.write_bytes(resource.encoded({'revision':'e0019-i3','rule_pack':q.PACK}))
            methods['primary']=resource.reference(root,path)
            with self.assertRaisesRegex(ValueError,'METHOD_IDENTITY'):prepare.method_inputs(root,methods,resource)

    def test_new_unused_seal_binds_new_method_oracle_old_seal_and_both_R3_results(self):
        resource=q.resource_module(ROOT)
        with tempfile.TemporaryDirectory(dir=ROOT/'runtime') as temp:
            root=Path(temp)
            def write(path,value):
                path=Path(path);path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(resource.encoded(value))
            def ref(path):return resource.reference(root,path)
            prior=root/'old-seal.json';oracle=root/'oracle.json';materials=root/'materials.json'
            write(oracle,{'must_not_be_read':'oracle-body'});write(materials,{'must_not_be_read':'materials-body'})
            write(prior,{'oracle_proposal_ref':ref(oracle)})
            for stamp in ('20261108-023048-6026f7','20261108-024109-f4d9ab'):
                write(root/q.HOME_REL/('run-'+stamp)/'result.json',{'phases':[]})
            base=SimpleNamespace(document=lambda p:json.loads(Path(p).read_bytes()),ref=ref,
                checked=lambda row:resource.checked_ref(root,row),put=write)
            scope={'final_seal_ref':ref(prior),'materials_ref':ref(materials),'expected_case_count':20,'projects':[{'unchanged':True}]}
            original=deepcopy(scope);methods={'primary':{'path':'new-method.json','bytes':0,'sha256':'0'*64}}
            returned=prepare.independent_seal(root,base,scope,methods,{'path':'E20-manifest.json','bytes':0,'sha256':'0'*64})
            seal=json.loads((root/returned['final_seal_ref']['path']).read_bytes())
            self.assertEqual(seal['schema'],'d146-e20-unused-holdout-seal/1')
            self.assertEqual(seal['method_ref'],methods['primary'])
            self.assertEqual(seal['prior_unused_seal_ref'],original['final_seal_ref'])
            self.assertEqual(seal['oracle_proposal_ref'],ref(oracle))
            self.assertEqual(len(seal['prior_R3_result_refs']),2)
            self.assertEqual(returned['projects'],original['projects'])
            self.assertEqual(returned['expected_case_count'],20)
            self.assertFalse(seal['new_engine_outputs_read'])
            blocked=root/q.HOME_REL/'run-20261108-030000-abcdef/result.json';write(blocked,{'phases':[{'id':'independent'}]})
            with self.assertRaisesRegex(ValueError,'HOLDOUT_ALREADY_EXECUTED'):
                prepare.independent_seal(root,base,scope,methods,seal['engine_manifest_ref'])

    def test_freeze_closure_keeps_external_contract_semantic_dependency(self):
        from verification.d146.engine_continuation_v1 import freeze
        resource=q.resource_module(ROOT)
        mapper=resource.private_module(ROOT,*q.MAPPING_SOURCE)
        row=mapper.contract_reference(ROOT);contract,_=mapper.load_contract(ROOT,row)
        inputs={};freeze.closed_inputs(ROOT,[row,contract],inputs,resource)
        self.assertIn(contract['semantic_implementation_ref']['path'],inputs)
        self.assertEqual(inputs[contract['semantic_implementation_ref']['path']],contract['semantic_implementation_ref'])
        self.assertEqual(len(inputs),8)

    def test_plan_task_inputs_closes_author_loose_member_outside_new_HOME(self):
        from verification.d146.engine_continuation_v1 import freeze
        resource=q.resource_module(ROOT)
        with tempfile.TemporaryDirectory(dir=ROOT/'runtime') as temp:
            root=Path(temp);source=root/'handoff/private_author.py';source.parent.mkdir(parents=True)
            source.write_bytes(b'benign = True\n');source_ref=resource.reference(root,source)
            task=root/q.STORE_REL/'task-inputs.json';task.parent.mkdir(parents=True)
            task.write_bytes(resource.encoded({'schema':'d146-e20-task-inputs/1','refs':[source_ref]}))
            row=resource.reference(root,task);inputs={}
            freeze.closed_inputs(root,[{'task_inputs_ref':row}],inputs,resource)
            self.assertEqual(inputs[source_ref['path']],source_ref)


if __name__ == '__main__':unittest.main()
