import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml


DISK_TASKS = Path(__file__).resolve().parents[1] / "tasks" / "create_vm_disk.yml"


class TestCreateVMDisk(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="vsonic disk ")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.base = self.directory / "base image.img"
        self.run_command("qemu-img", "create", "-f", "qcow2", str(self.base), "1G")
        self.run_command("qemu-io", "-f", "qcow2", "-c", "write -P 0x11 0 64k", str(self.base))

    def run_command(self, *arguments):
        result = subprocess.run(arguments, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def image_info(self, image):
        return json.loads(self.run_command("qemu-img", "info", "--output=json", str(image)))

    def digest(self, image):
        return hashlib.sha256(image.read_bytes()).hexdigest()

    def prepare_disks(self, images, variables=None, succeeds=True):
        values = {
            "ansible_python_interpreter": sys.executable,
            "vm_type": "vsonic",
            "hostname": "test-neighbor",
            "src_disk_image": str(self.base),
        }
        values.update(variables or {})
        play = [{
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "vars": values,
            "tasks": [{
                "include_tasks": str(DISK_TASKS),
                "loop": [str(image) for image in images],
                "vars": {"disk_image": "{{ item }}"},
            }],
        }]
        playbook = self.directory / "disks.yml"
        playbook.write_text(yaml.safe_dump(play))
        config = self.directory / "ansible.cfg"
        config.write_text("[defaults]\n")
        env = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_NOCOLOR="1")
        result = subprocess.run(
            [sys.executable, "-m", "ansible.cli.playbook", "-i", "localhost,", str(playbook)],
            capture_output=True, text=True, timeout=60, env=env, cwd=self.directory,
        )
        if succeeds:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def test_overlays_preserve_base_and_isolate_neighbor_writes(self):
        """Create isolated, reusable overlays without copying or modifying the base."""
        first = self.directory / "first neighbor.img"
        second = self.directory / "second neighbor.img"
        base_digest = self.digest(self.base)
        options = {"vsonic_use_backing_image": True}
        self.prepare_disks([first, second], options)
        for image in (first, second):
            info = self.image_info(image)
            self.assertEqual(info.get("backing-filename"), str(self.base))
            self.assertEqual(info["backing-filename-format"], "qcow2")
            self.assertEqual(info["virtual-size"], self.image_info(self.base)["virtual-size"])
            self.assertLess(image.stat().st_blocks * 512, 1024 * 1024)
        self.run_command("qemu-io", "-f", "qcow2", "-c", "write -P 0x22 0 64k", str(first))
        first_digest = self.digest(first)
        self.prepare_disks([first], options)
        self.assertEqual(self.digest(first), first_digest)
        self.assertEqual(self.digest(self.base), base_digest)
        for image, pattern in ((self.base, "0x11"), (second, "0x11"), (first, "0x22")):
            self.run_command("qemu-io", "-f", "qcow2", "-c", "read -P {} 0 64k".format(pattern), str(image))

    def test_default_and_other_vm_types_keep_independent_copies(self):
        """Preserve default copies and never apply vSONiC overlays to other VM types."""
        variants = [
            {"vm_type": "vsonic"},
            {"vm_type": "vsonic", "vsonic_use_backing_image": False},
            {"vm_type": "veos", "vsonic_use_backing_image": True},
            {"vm_type": "vcisco", "vsonic_use_backing_image": True},
        ]
        for index, options in enumerate(variants):
            with self.subTest(options=options):
                image = self.directory / "copy{}.img".format(index)
                self.prepare_disks([image], options)
                self.assertEqual(self.digest(image), self.digest(self.base))
                self.assertNotIn("backing-filename", self.image_info(image))

    def test_existing_copy_is_not_overwritten(self):
        """Retain the existing disk-cache behavior when overlays are disabled."""
        image = self.directory / "existing.img"
        image.write_bytes(b"existing neighbor state")
        self.prepare_disks([image])
        self.assertEqual(image.read_bytes(), b"existing neighbor state")

    def test_existing_wrong_disk_is_rejected_without_overwrite(self):
        """Reject full copies and overlays pointing at another base without destroying either."""
        for overlay in (False, True):
            with self.subTest(overlay=overlay):
                image = self.directory / "wrong{}.img".format(overlay)
                if overlay:
                    self.run_command(
                        "qemu-img", "create", "-f", "qcow2", "-F", "qcow2",
                        "-b", str(self.base), str(image),
                    )
                    other_base = self.directory / "other base.img"
                    self.run_command("qemu-img", "create", "-f", "qcow2", str(other_base), "1G")
                    source = other_base
                else:
                    image.write_bytes(self.base.read_bytes())
                    source = self.base
                before = self.digest(image)
                output = self.prepare_disks(
                    [image], {"vsonic_use_backing_image": True, "src_disk_image": str(source)}, succeeds=False,
                )
                self.assertIn("Existing vSONiC disk does not use the expected base", output)
                self.assertEqual(self.digest(image), before)

    def test_invalid_backing_images_are_rejected_before_creation(self):
        """Fail explicitly for relative, raw, or already-backed base images."""
        raw = self.directory / "raw.img"
        self.run_command("qemu-img", "create", "-f", "raw", str(raw), "1M")
        layered = self.directory / "layered.img"
        self.run_command("qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", str(self.base), str(layered))
        cases = [
            (self.base.name, "vSONiC backing images require an absolute path"),
            (str(raw), "vSONiC overlays require a standalone QCOW2 base image"),
            (str(layered), "vSONiC overlays require a standalone QCOW2 base image"),
        ]
        for source, expected_error in cases:
            with self.subTest(source=source):
                image = self.directory / "invalid.img"
                output = self.prepare_disks(
                    [image], {"vsonic_use_backing_image": True, "src_disk_image": source}, succeeds=False,
                )
                self.assertIn(expected_error, output)
                self.assertFalse(image.exists())


if __name__ == "__main__":
    unittest.main()
