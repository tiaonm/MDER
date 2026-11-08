"""Optional repair checks, authored but not run by the assistant.

No Docker, credential helper, Windows Job, network, database or engine executes.
Temporary files below model only the platform-owned anonymous client config.
"""
import json
from pathlib import Path
import tempfile
import unittest

from product_console.security.windows_job import profile_limits, SCANNER_PROFILE, DOCKER_PROFILE
from product_console.security.docker_cli import (anonymous_config_bytes, verify_anonymous_config,
    DockerCommands, DockerCommandError, diagnostic_excerpt)


def command_result(**changes):
    value={"exit_code":0,"helper_exit_confirmed":True,"job_active_processes":0,
           "capture_complete":True,"output_truncated":False,"interrupted":None,"error":None,
           "management_directory":"synthetic-management",
           "stdout":{"path":"sample.stdout.log"},"stderr":{"path":"sample.stderr.log"},"err":b""}
    value.update(changes)
    return value


class DockerPreparationRepairTests(unittest.TestCase):
    def test_scanner_default_remains_single_process(self):
        self.assertEqual(profile_limits()["active_process_limit"],1)
        self.assertEqual(profile_limits(),profile_limits(SCANNER_PROFILE))

    def test_docker_has_its_own_bounded_profile(self):
        limits=profile_limits(DOCKER_PROFILE)
        self.assertEqual(limits["active_process_limit"],4)
        self.assertEqual(limits["memory_bytes"],768*1024*1024)
        self.assertTrue(limits["kill_on_close"])

    def test_unknown_profile_is_rejected(self):
        with self.assertRaises(ValueError): profile_limits("unbounded")

    def test_anonymous_hub_record_prevents_empty_config_fallback(self):
        value=json.loads(anonymous_config_bytes())
        self.assertEqual(value["auths"],{"https://index.docker.io/v1/":{}})
        self.assertEqual(value["credsStore"],"")
        self.assertEqual(value["credHelpers"],{})

    def test_only_exact_private_config_is_accepted(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"config.json"
            path.write_bytes(anonymous_config_bytes())
            verify_anonymous_config(path)
            for changed in (b'{}',b'{"credsStore":"wincred"}',b'{"auths":{"example":{"auth":"example"}}}'):
                path.write_bytes(changed)
                with self.assertRaises(ValueError): verify_anonymous_config(path)

    def test_docker_stderr_and_original_reference_are_visible(self):
        failure=command_result(exit_code=1,err=b'error getting credentials: Not enough quota is available')
        with self.assertRaises(DockerCommandError) as caught: DockerCommands.require(failure)
        self.assertIn('Not enough quota',str(caught.exception))
        self.assertEqual(caught.exception.diagnostic['stderr_ref'],'sample.stderr.log')

    def test_remaining_job_child_cannot_pass_preparation(self):
        with self.assertRaises(DockerCommandError): DockerCommands.require(command_result(job_active_processes=1))
        self.assertEqual(DockerCommands.require(command_result())["exit_code"],0)

    def test_diagnostic_redacts_obvious_tokens_and_url_passwords(self):
        value=diagnostic_excerpt(b'Authorization: Bearer example-token\nhttps://user:example-pass@registry.test/?token=example-query')
        for secret in ('example-token','example-pass','example-query'):
            self.assertNotIn(secret,value)
        self.assertIn('[redacted]',value)


if __name__=='__main__': unittest.main(verbosity=2)
