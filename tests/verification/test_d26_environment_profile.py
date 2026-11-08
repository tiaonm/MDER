"""Optional profile cases: authored, not part of the three authorized runs."""
from pathlib import Path
import unittest
from product_console.security import semgrep_container as c


class EnvironmentProfileTests(unittest.TestCase):
    def request(self, version=None):
        value={"id":"st-"+"a"*32,"workspace":"b"*64,"specification":{}}
        if version is not None: value["specification"]["container_profile"]=version
        return value

    def test_new_home_uses_existing_private_tmpfs(self):
        self.assertEqual(c.environment(self.request(c.PROFILE))["HOME"],"/tmp")

    def test_new_environment_has_no_proxy_variables(self):
        self.assertFalse(any(k.lower().endswith("_proxy") for k in c.environment(self.request(c.PROFILE))))

    def test_old_request_keeps_old_home(self):
        self.assertEqual(c.environment(self.request())["HOME"],"/tmp/home")

    def test_old_request_keeps_old_labels(self):
        self.assertEqual(c.labels(self.request())["security.profile"],c.LEGACY_PROFILE)

    def test_unknown_profile_is_rejected(self):
        with self.assertRaises(ValueError): c.environment(self.request("unknown"))

    def test_network_and_readonly_mounts_are_not_relaxed(self):
        args=c.create_arguments(self.request(c.PROFILE),Path("C:/example"),["scan"])
        for value in ("--network=none","--read-only","--user=65532:65532","--env=HOME=/tmp"):
            self.assertIn(value,args)
        self.assertFalse(any(x.startswith("--env=HTTP_PROXY") for x in args))


if __name__=="__main__": unittest.main(verbosity=2)
