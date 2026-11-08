"""Pure wrapper/profile guards; no SSH, Docker, PG or signal dispatch."""
from contextlib import redirect_stdout
from io import StringIO
import ast
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import operate_d4_sigint_followup as operator


class SigintWrapperTests(unittest.TestCase):
    def start(self):
        return operator.ROOT + "/operator-events/20261023T000000Z-recovery-rc4-12345678/management-start-result.json"

    def pins(self):
        return {name: "a" * 64 for name in operator.TOOL_PINS}

    def test_both_default_phases_are_inert_even_without_start_registration_or_tools(self):
        with patch.object(operator, "run_python", side_effect=AssertionError("unexpected transport")):
            for phase in operator.PHASES:
                with self.subTest(phase=phase), redirect_stdout(StringIO()) as stream:
                    self.assertEqual(operator.main([phase]), 0)
                    result = json.loads(stream.getvalue())
                    self.assertEqual((result["task_reads"], result["task_writes"], result["network_requests"], result["signals_sent"]), (0, 0, 0, 0))

    def test_future_phase_requires_actual_fixed_profile_start_path_not_a_container_or_other_batch(self):
        self.assertEqual(operator.fixed_start_result("rc4-supervisor", self.start()), self.start())
        for value in (None, "a" * 64, self.start().replace("recovery-rc4", "recovery"), self.start().replace("operator-events", "other"),
                      self.start().replace("management-start-result.json", "handle.json"), self.start().replace("/operator-events/", "/operator-events/../operator-events/")):
            with self.subTest(value=value), self.assertRaises(ValueError):operator.fixed_start_result("rc4-supervisor", value)
        with self.assertRaises(ValueError):operator.fixed_start_result("old-managers", self.start())

    def test_unbound_or_incomplete_new_helper_bytes_fail_before_any_dispatch(self):
        with patch.object(operator, "run_python", side_effect=AssertionError("unexpected transport")):
            for pins in ({}, {"followup_d4_temporary_sigint.py": "a" * 64}, {**self.pins(), "d4_management_quiescence.py": None}):
                with self.subTest(pins=pins), self.assertRaises(ValueError):operator.build_script("old-managers", pins=pins)

    def test_old_phase_has_exact_admin_and_protected_roots_without_tls_private_material(self):
        mounts = dict(operator.static_mounts("old-managers"))
        self.assertEqual({path for path, rw in mounts.items() if rw}, {"operator-events", "service-handles"})
        self.assertFalse(mounts["preparation-secrets/rc2/db-admin.json"])
        self.assertFalse(mounts[operator.START]); self.assertFalse(mounts[operator.FAILURE])
        self.assertFalse(mounts["store/rc2/staging"]); self.assertFalse(mounts["store/rc2/evidence"])
        self.assertTrue(all(not path.endswith(".key.pem") and "grant-private" not in path for path in mounts))
        self.assertNotIn("", mounts); self.assertNotIn("control-secrets", mounts)

    def test_future_phase_adds_only_fixed_profile_and_registered_start_directory(self):
        old = dict(operator.static_mounts("old-managers")); new = dict(operator.static_mounts("rc4-supervisor", self.start()))
        self.assertEqual(set(new) - set(old), {"management-recovery/rc4-v1", "operator-events/20261023T000000Z-recovery-rc4-12345678"})
        self.assertTrue(all(new[path] is False for path in set(new) - set(old)))

    def test_tuple_mount_and_nonce_adapter_builds_parseable_bounded_scripts_for_both_phases(self):
        for phase, start in (("old-managers", None), ("rc4-supervisor", self.start())):
            with self.subTest(phase=phase):
                tree = ast.parse(operator.build_script(phase, start, pins=self.pins()))
                # Also parse the embedded worker and actual daemon-driver bodies.
                literals = [node.value for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)]
                worker = next(value for value in literals if value.startswith("import json,os,pathlib,subprocess,sys,time"))
                driver = next(value for value in literals if value.startswith("import datetime,json,os,pathlib,subprocess,sys,time"))
                ast.parse(worker); ast.parse(driver)

    def test_changed_preserved_wrapper_fails_closed_instead_of_silently_losing_mount_adapter(self):
        with patch.object(operator, "GUEST", operator.GUEST.replace("for p,rw in plan['mounts'].items()", "for changed in mounts")):
            with self.assertRaises(ValueError):operator.build_script("old-managers", pins=self.pins())


if __name__ == "__main__":
    unittest.main(verbosity=2)
