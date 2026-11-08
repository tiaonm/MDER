"""Pure preflight recipe/ownership checks, without Docker, VM or network I/O."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_d4_linux_boundary as boundary


class LinuxBoundaryRecipeTests(unittest.TestCase):
    def test_documented_recipe_is_nonroot_bounded_and_only_exact_owned_mounts(self):
        arguments = boundary.create_argv("sha256:" + "a" * 64, "owner", "worker", "owned-name", "/owned/input", "/owned/output", "none")
        for flag, value in (("--user", "10001:10001"), ("--cap-drop", "ALL"), ("--security-opt", "no-new-privileges"),
                            ("--network", "none"), ("--pids-limit", "64"), ("--memory", "256m"), ("--cpus", "1"), ("--ipc", "none")):
            self.assertEqual(arguments[arguments.index(flag)+1], value)
        self.assertIn("--read-only", arguments)
        self.assertEqual(arguments[arguments.index("--pull")+1], "never")
        self.assertEqual([arguments[i+1] for i, value in enumerate(arguments) if value == "--mount"],
                         ["type=bind,src=/owned/input,dst=/d4-input,readonly", "type=bind,src=/owned/output,dst=/run-output"])
        self.assertFalse(any(word in arguments for word in ("--privileged", "--publish", "-p", "--volume", "pull")))

    def test_tags_host_network_and_unowned_namespace_names_are_rejected(self):
        for image, network in (("python:3.12", "none"), ("sha256:" + "a"*64, "host"),
                               ("sha256:" + "a"*64, "bridge"), ("sha256:" + "a"*64, "container:foreign-name")):
            with self.subTest(image=image, network=network), self.assertRaises(ValueError):
                boundary.create_argv(image, "owner", "worker", "name", "/in", "/out", network)

    def test_owned_record_requires_full_id_creation_labels_name_and_image(self):
        record = {"id": "a"*64, "created": "2026-10-22T14:00:00Z", "name": "owned", "image": "sha256:"+"b"*64, "role": "sut"}
        inspected = {"Id": record["id"], "Created": record["created"], "Name": "/owned", "Image": record["image"],
                     "Config": {"Labels": {boundary.OWNER_LABEL: "owner", boundary.ROLE_LABEL: "sut"}}}
        self.assertTrue(boundary.owned(inspected, record, "owner"))
        for key, value in (("Id", "c"*64), ("Created", "different"), ("Name", "/foreign"), ("Image", "sha256:"+"c"*64)):
            changed = {**inspected, key: value}
            self.assertFalse(boundary.owned(changed, record, "owner"))
        changed = deepcopy(inspected); changed["Config"]["Labels"][boundary.OWNER_LABEL] = "other-batch"
        self.assertFalse(boundary.owned(changed, record, "owner"))

    def test_proc_starttime_is_not_confused_by_spaces_or_parentheses_in_comm(self):
        fields = ["S", "10", *("0" for _ in range(17)), "987654", "0"]
        parsed = boundary.proc_record("123 (name with ) parentheses) " + " ".join(fields))
        self.assertEqual(parsed, {"pid":123, "state":"S", "ppid":10, "starttime":987654})

    def test_platform_stimuli_compile_without_importing_or_running_them(self):
        for name in ("WORKER", "DESCENDANT", "SUT", "HELPER", "LISTENER"):
            compile(getattr(boundary, name), "controlled-"+name, "exec")


if __name__ == "__main__":
    unittest.main(verbosity=2)
