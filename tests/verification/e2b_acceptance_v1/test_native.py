"""Eight named real lifecycle methods; imports never start Docker/workers."""

import unittest


class NativeLifecycleTests(unittest.TestCase):
    def observe(self, case):
        from .run_once import execute_named_native_case
        result = execute_named_native_case(case)
        self.assertEqual(result["status"], "observed", result.get("original_error"))
        self.assertTrue(result["exit_observed"])
        self.assertTrue(result["removed"])
        self.assertFalse(result["commit_authorized"])
        return result

    def test_bm009_real_normal_worker_closeout(self):
        r = self.observe("BM009")
        self.assertEqual(r["exit_code"], 0)
        self.assertTrue(r["evidence_verified"])
        self.assertTrue(r["staging_eligible"])
        self.assertFalse(r["forced_stop"])

    def test_bm010_real_cooperative_cancel(self):
        r = self.observe("BM010")
        self.assertTrue(r["cancel_sent"])
        self.assertTrue(r["semantic_checkpoint"]["cancel_observed"])
        self.assertFalse(r["forced_stop"])
        self.assertFalse(r["staging_eligible"])

    def test_bm011_ack_without_exit_hardstop(self):
        r = self.observe("BM011")
        self.assertTrue(r["neutral_ack"]["ack"])
        self.assertTrue(r["forced_stop"])
        self.assertFalse(r["staging_eligible"])

    def test_bm012_native_no_poll_deadline(self):
        r = self.observe("BM012")
        self.assertTrue(r["forced_stop"])
        self.assertEqual(r["neutral_start"]["mode"], "native_no_poll")
        self.assertFalse(r["staging_eligible"])

    def test_bm013_eof_without_exit_unknown(self):
        r = self.observe("BM013")
        self.assertTrue(r["eof_marker"]["exit_not_observed"])
        self.assertTrue(r["forced_stop"])
        self.assertFalse(r["staging_eligible"])

    def test_bm014_nonzero_exit_no_commit(self):
        r = self.observe("BM014")
        self.assertEqual(r["exit_code"], 7)
        self.assertTrue(r["nonzero_original_preserved"])
        self.assertFalse(r["staging_eligible"])

    def test_bm015_owned_descendant_cleanup(self):
        r = self.observe("BM015")
        self.assertGreater(r["descendant"]["pid"], 0)
        self.assertNotEqual(r["descendant"]["pid"], r["descendant"]["parent"])
        self.assertTrue(r["forced_stop"])
        self.assertFalse(r["staging_eligible"])

    def test_bm016_bad_artifact_no_staging(self):
        r = self.observe("BM016")
        self.assertEqual(r["exit_code"], 0)
        self.assertTrue(r["verification_failed"])
        self.assertTrue(r["positive_control_verified"])
        self.assertTrue(r["integrity_rejection"])
        self.assertTrue(r["original_before_corruption_preserved"])
        self.assertFalse(r["staging_eligible"])
