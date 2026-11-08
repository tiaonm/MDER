"""真实业务分派函数的工程接线控制；不启动HTTP、数据库或执行任务。"""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
import threading
import unittest
from product_console.security import contracts as c
from product_console.security.routes import security_routes


class Routes(unittest.TestCase):
    def invoke(self, revision=None, extra=None, schema='security-native-select-request/v2'):
        body = {'schema': schema, 'selected_rules': ['native.path']}
        if schema.endswith('/v2'): body['engine_revision'] = revision
        if extra: body.update(extra)
        server = SimpleNamespace(root=Path.cwd(), store=Mock(), stopping=False,
                                 execution_admission_lock=threading.RLock())
        handler = SimpleNamespace(command='POST', server=server, read_body=Mock(return_value=body), send_json=Mock())
        native = SimpleNamespace(readiness=Mock(return_value={'ready': False}), admit=Mock())
        manager = SimpleNamespace(native=native)
        with patch('product_console.security.routes.default_registry', return_value=Mock()), \
             patch('product_console.security.routes.SecurityProjects', return_value=Mock()), \
             patch('product_console.security.routes.manager_for', return_value=manager):
            result = security_routes(handler, '/api/security/v1/projects/ss-' + '1' * 32 + '/native-selection', {}, 'engineering')
        return result, handler, native

    def test_I3_outer_route_reaches_readiness_without_dispatch(self):
        result, handler, native = self.invoke('e0008-i3')
        self.assertTrue(result); self.assertEqual(native.readiness.call_args.args[-1], 'e0008-i3')
        handler.send_json.assert_called_once_with(200, {'ready': False}); native.admit.assert_not_called()

    def test_old_I2_route_keeps_exact_identity(self):
        _, _, native = self.invoke('e0007-i2')
        self.assertEqual(native.readiness.call_args.args[-1], 'e0007-i2')

    def test_approved_compat_is_explicit_not_default(self):
        _, _, native = self.invoke('e0008-i3-compat')
        self.assertEqual(native.readiness.call_args.args[-1], 'e0008-i3-compat')

    def test_unknown_revision_not_forwarded(self):
        with self.assertRaises(c.StoreError) as caught: self.invoke('newest')
        self.assertEqual(caught.exception.code, 'SECURITY_NATIVE_REVISION')

    def test_client_worker_path_not_allowed(self):
        with self.assertRaises(c.StoreError): self.invoke('e0008-i3', {'worker_path': 'other.py'})

    def test_v1_still_uses_default_without_revision(self):
        _, _, native = self.invoke(schema='security-native-select-request/v1')
        self.assertIsNone(native.readiness.call_args.args[-1])


if __name__ == '__main__': unittest.main()
