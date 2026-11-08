# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Pure guards, not real service shutdown, PostgreSQL or VM acceptance."""
import ast
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
import retire_d4_normal_rc4_services as retire


class RetirementTests(unittest.TestCase):
    def test_default_has_no_task_reads_or_shutdown(self):
        with patch.object(retire,'execute',side_effect=AssertionError('execute')),patch.object(Path,'read_bytes',side_effect=AssertionError('read')),redirect_stdout(StringIO()) as output:
            self.assertEqual(retire.main([]),0)
        self.assertEqual(json.loads(output.getvalue()),{'prepared_only':True,'task_reads':0,'task_writes':0,'shutdown_requests':0,'signals_sent':0})

    def test_actual_after_audit_and_both_baselines_are_required(self):
        path=Path(__file__).resolve().parents[2]/'runtime/d4/stopped-resolution-public/20261023T073351Z-59e3552f/originals/stopped-resolution-audits/20261023T073308Z-after-2ac37610/result.json'
        import hashlib
        raw=path.read_bytes();self.assertEqual(hashlib.sha256(raw).hexdigest(),retire.AUDIT_SHA)
        value=json.loads(raw);retire.validate_audit(value)
        for key,wrong in [('phase','before'),('run_id','wrong'),('management_baseline_sha256',retire.SOURCE),('exit_satisfied',False),('fatal_error','failure')]:
            other=deepcopy(value);other[key]=wrong
            with self.subTest(key=key),self.assertRaises(ValueError):retire.validate_audit(other)
        value['checks'][0]['status']='failed'
        with self.assertRaises(ValueError):retire.validate_audit(value)

    def test_only_actual_two_old_full_identities_and_ports_are_registered(self):
        self.assertEqual([(v['role'],v['port'],v['process']['pid'],v['process']['starttime']) for v in retire.SERVICES],
            [('control',18553,295385,2094735),('supervisor-inventree',18554,295482,2094789)])
        for value in retire.SERVICES:self.assertRegex(value['handle']['id'],r'^[0-9a-f]{64}$')
        self.assertNotIn('742144',json.dumps(retire.SERVICES,default=str))

    def test_other_listener_or_client_is_rejected_before_tls(self):
        for port,url in [(18555,'https://127.0.0.1:18555'),(18557,'https://127.0.0.1:18557'),(18553,'https://example.test:18553')]:
            with patch.object(retire.ssl,'create_default_context',side_effect=AssertionError('TLS')),self.assertRaises(ValueError):
                retire.shutdown_once({'url':url},port,100)

    def test_single_mtls_shutdown_has_no_retry_and_ack_is_only_ack(self):
        calls=[]
        context=SimpleNamespace(load_cert_chain=lambda *args:None)
        response=SimpleNamespace(status=200,read=lambda size:b'{"ok":true}')
        connection=SimpleNamespace(request=lambda *a,**k:calls.append((a,k)),getresponse=lambda:response,close=lambda:None)
        with patch.object(retire.ssl,'create_default_context',return_value=context),patch.object(retire.http.client,'HTTPSConnection',return_value=connection),patch.object(retire.time,'monotonic',return_value=10):
            result=retire.shutdown_once({'url':'https://127.0.0.1:18553','cert':'fixture','key':'fixture','ca':'fixture'},18553,25)
        self.assertEqual(len(calls),1);self.assertEqual(calls[0][0],('POST','/shutdown'))
        self.assertTrue(result['ack_only'])

    def test_source_has_no_stop_signal_force_or_database_mutation(self):
        tree=ast.parse(Path(retire.__file__).read_bytes())
        for node in ast.walk(tree):
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute):self.assertNotIn(node.func.attr,{'stop','kill','terminate','send_signal'})
            if isinstance(node,ast.Constant) and isinstance(node.value,str):
                text=node.value.lstrip().upper()
                self.assertFalse(any(text.startswith(prefix) for prefix in ('INSERT INTO','UPDATE D2.','DELETE FROM','ALTER TABLE','CREATE TABLE','TRUNCATE ')))
                self.assertNotIn(node.value,{'--force','--volumes','SIGTERM','SIGINT','SIGKILL'})
        source=Path(retire.__file__).read_text(encoding='utf-8')
        self.assertLess(source.index("gate.observe(row['role']+'-post-shutdown',baseline)"),source.index('Operator.retire(operator)'))
        self.assertLess(source.index("gate.observe('final',baseline)"),source.index('atomic_archive_noreplace(GLOBAL,'))


if __name__=='__main__':unittest.main()
