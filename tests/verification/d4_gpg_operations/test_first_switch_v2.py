"""Pure checks against the real first-project bindings; no service actions."""
import ast
from contextlib import redirect_stdout
import hashlib,io,json
from pathlib import Path
import unittest
from unittest.mock import patch
from . import retire_first_v2 as retire
from . import start_second_v2 as start

RUNS=['45a4c575-6d08-42e3-a309-ba6e9e173fe5','8c7f4708-e34a-46d0-9331-dc74774c7a30',
    '5ebb6c36-8e65-49c1-b053-8710f0758425','51e98ff3-b393-4782-8442-7a551dbd065b']
SCOPE='54a046a3-fa37-4113-a55b-cbbdbd5605f5'


class FirstSwitchTests(unittest.TestCase):
    def test_defaults_have_no_task_io_or_shutdown(self):
        for module in (retire,start):
            with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),redirect_stdout(io.StringIO()) as out:
                self.assertEqual(module.main([]),0)
            self.assertTrue(json.loads(out.getvalue())['prepared_only'])

    def test_actual_first_four_runs_scope_and_80_named_checks_are_preserved(self):
        retire.select_phase('first-supervisor')
        self.assertEqual(retire.EXPECTED_RUNS,RUNS);self.assertEqual(retire.EXPECTED_SCOPES,[SCOPE])
        self.assertEqual(retire.AUDIT_SHA,'3ef55ceb8fa65cf7e2fef26ed7b8b9f28a5a3369aae1154b8bbcef0c328f6a04')
        self.assertEqual(len(retire.PER_RUN_CHECKS),17);self.assertEqual(len(retire.GLOBAL_CHECKS),12)
        self.assertEqual(4*len(retire.PER_RUN_CHECKS)+len(retire.GLOBAL_CHECKS),80)
        self.assertEqual([row['role'] for row in retire.SERVICES],['supervisor-inventree'])
        self.assertEqual(retire.SERVICES[0]['handle']['id'],'f65da059fb0e6288e99544f859dfcff69a8a5cc21589a2aa2059e33b7c81d92e')
        self.assertEqual(retire.CONTROL['handle'],start.CONTROL)

    def test_final_pair_still_has_no_proof_and_refuses_before_io(self):
        with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),self.assertRaisesRegex(ValueError,'no task IO'):
            retire.select_phase('final-pair')

    def test_new_second_starter_binds_actual_first_audit_and_exact_retirement_source(self):
        self.assertEqual(start.FIRST_AUDIT_SHA,retire.PHASE_PROOFS['first-supervisor']['audit_sha256'])
        self.assertEqual(start.FIRST_RETIRER_SHA,hashlib.sha256(Path(retire.__file__).read_bytes()).hexdigest())
        path=start.ROOT+'/operator-events/20261024T120000Z-1234abcd/result.json'
        source=start.build(path,'a'*64);ast.parse(source)
        self.assertLess(source.index('completed-shutdown-intent.json'),source.index('operator.start()'))
        self.assertLess(source.index("assert read(root/'service-handles/control.json')"),source.index('operator.start()'))
        self.assertIn("role='supervisor-paperless'",source)
        self.assertNotIn('kill(',source);self.assertNotIn("['stop'",source)

    def test_actual_producer_result_schema_matches_actual_consumer_program_assertion(self):
        producer=ast.parse(Path(retire.__file__).read_bytes())
        produced=[]
        for node in ast.walk(producer):
            if (isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='save'
                    and len(node.args)>=2 and isinstance(node.args[0],ast.BinOp)
                    and isinstance(node.args[0].right,ast.Constant) and node.args[0].right.value=='result.json'
                    and isinstance(node.args[1],ast.Dict)):
                values={key.value:value for key,value in zip(node.args[1].keys,node.args[1].values) if isinstance(key,ast.Constant)}
                if 'schema' in values:produced.append(ast.literal_eval(values['schema']))
        consumer=ast.parse(Path(start.__file__).read_bytes())
        embedded=[node.value.value for node in ast.walk(consumer) if isinstance(node,ast.Assign)
            and any(isinstance(target,ast.Name) and target.id=='source' for target in node.targets)
            and isinstance(node.value,ast.Constant) and isinstance(node.value.value,str)]
        self.assertEqual(len(embedded),1)
        consumed=[]
        for node in ast.walk(ast.parse(embedded[0])):
            if (isinstance(node,ast.Compare) and isinstance(node.left,ast.Subscript)
                    and isinstance(node.left.value,ast.Name) and node.left.value.id=='record'
                    and isinstance(node.left.slice,ast.Constant) and node.left.slice.value=='schema'):
                consumed.append(ast.literal_eval(node.comparators[0]))
        self.assertEqual(len(produced),1);self.assertEqual(len(consumed),1)
        self.assertEqual(produced,consumed)

    def test_v2_changes_only_the_schema_and_exact_producer_source_pin(self):
        folder=Path(__file__).resolve().parent;history=folder/'history/first-switch-v1-unissued'
        old=(history/'retire_first.py').read_bytes()
        self.assertEqual(hashlib.sha256(old).hexdigest(),'80c9f309b02898147c1459700dfe4375a103700a6fe45e0d7ec99b40ad4abd3a')
        self.assertEqual(Path(retire.__file__).read_bytes(),old.replace(b'd4-ready-rc7-gpg-v1-gpg-v1-services-retirement/v1',b'd4-ready-rc7-gpg-v1-services-retirement/v1',1))
        old=(history/'start_second_bound.py').read_bytes()
        self.assertEqual(hashlib.sha256(old).hexdigest(),'f5389c44bed50ffe968577515921ae59f5c6d4f8f4c528b33632b9c5412be4ef')
        self.assertEqual(Path(start.__file__).read_bytes(),old.replace(b'80c9f309b02898147c1459700dfe4375a103700a6fe45e0d7ec99b40ad4abd3a',hashlib.sha256(Path(retire.__file__).read_bytes()).hexdigest().encode(),1))


if __name__=='__main__':unittest.main(verbosity=2)
