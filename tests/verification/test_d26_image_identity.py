"""Optional image-identity model checks; authored, not executed by the assistant.

Synthetic inspect JSON is NOT a daemon receipt. The local-only flow uses mocks
and temporary files; no Docker, subprocess, engine, network or database runs.
"""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, MagicMock
from product_console.security import semgrep_tool as tool


def model(manifest_style=False):
    value={"Id":tool.MANIFEST_DIGEST if manifest_style else tool.CONFIG_DIGEST,
           "Architecture":"amd64","Os":"linux","RepoDigests":[tool.IMAGE]}
    if manifest_style:
        value["Descriptor"]={"digest":tool.MANIFEST_DIGEST,"mediaType":"application/vnd.oci.image.manifest.v1+json"}
    return value


def raw(value):
    return json.dumps([value]).encode()


class ImageIdentityRepairTests(unittest.TestCase):
    def test_legacy_config_id_with_pinned_repo_is_accepted(self):
        value=model(); self.assertEqual(tool.validate_image(raw(value)),value)

    def test_manifest_id_requires_pinned_descriptor(self):
        value=model(True); self.assertEqual(tool.validate_image(raw(value)),value)

    def test_explicit_docker_io_is_the_same_exact_repository(self):
        value=model(True); value['RepoDigests']=['docker.io/'+tool.IMAGE]
        self.assertEqual(tool.validate_image(raw(value)),value)

    def test_unknown_image_id_is_not_accepted(self):
        value=model(); value['Id']='sha256:'+'0'*64
        with self.assertRaises(tool.ImageIdentityError) as caught: tool.validate_image(raw(value))
        self.assertIn('docker_image_id',caught.exception.diagnostic['mismatches'])

    def test_missing_or_wrong_manifest_descriptor_is_rejected(self):
        missing=model(True); missing.pop('Descriptor')
        wrong=model(True); wrong['Descriptor']['digest']='sha256:'+'0'*64
        for value in (missing,wrong):
            with self.assertRaises(tool.ImageIdentityError): tool.validate_image(raw(value))

    def test_same_digest_on_other_registry_is_rejected(self):
        value=model(True); value['RepoDigests']=['example.invalid/'+tool.IMAGE]
        with self.assertRaises(tool.ImageIdentityError): tool.validate_image(raw(value))

    def test_os_and_architecture_must_still_match(self):
        for field,changed in (('Os','windows'),('Architecture','arm64')):
            value=model(True); value[field]=changed
            with self.assertRaises(tool.ImageIdentityError): tool.validate_image(raw(value))

    def test_invalid_shape_or_multiple_images_are_rejected(self):
        for value in ({},[],[model(),model(True)]):
            with self.assertRaises(tool.ImageIdentityError): tool.validate_image(json.dumps(value).encode())

    def test_local_confirmation_does_not_issue_pull(self):
        cli=MagicMock()
        cli.command.return_value={'out':raw(model(True))}
        cli.require.side_effect=lambda value:value
        with tempfile.TemporaryDirectory() as folder, patch.object(tool,'DockerCommands',return_value=cli), patch.object(tool,'file_sha',return_value='a'*64):
            result=tool.prepare(Path(folder),local_only=True)
            self.assertTrue(result['prepared'])
            self.assertTrue(result['ready'])
            self.assertEqual(result['docker_image_id'],tool.MANIFEST_DIGEST)
        cli.command.assert_called_once_with(['image','inspect',tool.IMAGE])


if __name__=='__main__': unittest.main(verbosity=2)
