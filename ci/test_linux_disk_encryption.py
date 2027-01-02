"""The Linux disk encryption check, run with stand-ins for the tools it asks:
it installs virt-what only where it is missing (apt holds dpkg's lock while it
runs, and another install fails meanwhile), and answers the same as before.

    python3 -m unittest discover -s ci -p 'test_linux_disk_encryption.py'
"""

import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECK = "encrypted disk disabled"
SCRIPT = os.path.join(
    ROOT, "threat model Linux", CHECK, "implementation.sh")
PLAIN_DISK = {
    "findmnt": "echo /dev/sda2",
    "swapon": "echo /dev/sda3",
    "lsblk": "echo '/dev/sda2 part'; echo '/dev/sda3 part'",
}


def published_target():
    path = os.path.join(ROOT, "threatmodel-Linux.json")
    with open(path, encoding="utf-8") as f:
        metrics = json.load(f)["metrics"]
    return next(m for m in metrics
                if m["name"] == CHECK)["implementation"]["target"]


def command(directory, name, body):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"#!/bin/sh\n{body}\n")
    os.chmod(path, 0o755)


def run(virt_what):
    """`(findings, what apt was asked)` on an x86_64 host whose virt-what
    prints `virt_what`, or that has none yet (None: it prints kvm once apt
    has installed it). Only the stand-ins and a few base tools are there."""
    with tempfile.TemporaryDirectory() as tools:
        for name in ("sh", "cat", "chmod", "grep", "awk", "head", "readlink"):
            os.symlink(shutil.which(name), os.path.join(tools, name))
        command(tools, "uname", "echo x86_64")
        for name, body in PLAIN_DISK.items():
            command(tools, name, body)
        asked = os.path.join(tools, "apt.asked")
        installed = os.path.join(tools, "virt-what")
        command(tools, "apt",
                f"echo \"$*\" >> '{asked}'\n"
                f"[ -e '{installed}' ] && exit 0\n"
                f"printf '#!/bin/sh\\necho kvm\\n' > '{installed}'\n"
                f"chmod 755 '{installed}'")
        if virt_what is not None:
            command(tools, "virt-what", f"printf '%s' '{virt_what}'")
        done = subprocess.run(
            ["/bin/sh", "-c", published_target()], env={"PATH": tools},
            capture_output=True, text=True, timeout=60)
        calls = []
        if os.path.exists(asked):
            with open(asked, encoding="utf-8") as f:
                calls = f.read().splitlines()
        return done.stdout.split(), calls


class LinuxDiskEncryption(unittest.TestCase):
    def test_apt_is_not_called_when_virt_what_is_there(self):
        self.assertEqual(run("kvm"), ([], []))
        self.assertEqual(
            run(""),
            (["root_encryption_disabled", "swap_encryption_disabled"], []))

    def test_a_missing_virt_what_is_installed_once_and_asked(self):
        self.assertEqual(run(None), ([], ["install virt-what -y"]))

    def test_the_model_holds_the_script(self):
        path = os.path.join(ROOT, "src", "cli", "import.py")
        spec = importlib.util.spec_from_file_location("import_cli", path)
        importer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(importer)
        with open(SCRIPT, encoding="utf-8") as f:
            script = f.read()
        self.assertEqual(
            importer._prepare_target_content(script, ".sh", shell="/bin/sh"),
            published_target())


if __name__ == "__main__":
    unittest.main()
