"""Pure no-repeat/deadline/endpoint guards for the final temporary service."""
from contextlib import redirect_stdout
import io
import unittest
from unittest.mock import patch

import shutdown_d4_final_management_control as tool


class FinalControlTests(unittest.TestCase):
    def test_default_has_no_task_io(self):
        with patch.object(tool,'execute',side_effect=AssertionError('task IO')),redirect_stdout(io.StringIO()):
            self.assertEqual(tool.main([]),0)

    def test_pending_intent_refuses_before_imports_or_new_shutdown(self):
        with patch.object(tool.sys,'platform','linux'),patch.object(tool.sys,'dont_write_bytecode',True),\
                patch.object(tool,'raw',return_value=b'locked'),patch.object(tool.Path,'exists',return_value=True),\
                patch.object(tool,'shutdown_once') as request:
            with self.assertRaisesRegex(ValueError,'prior shutdown intent'):tool.execute()
        request.assert_not_called()

    def test_wrong_normal_endpoint_and_expired_deadline_never_open_connection(self):
        with patch.object(tool.http.client,'HTTPSConnection') as connection:
            with self.assertRaises(ValueError):tool.shutdown_once({'url':'https://127.0.0.1:18553'},10**20)
            with self.assertRaises(ValueError):tool.shutdown_once({'url':'https://127.0.0.1:18555'},0)
        connection.assert_not_called()


if __name__=='__main__':unittest.main(verbosity=2)
