"""The two macOS disk encryption checks (the disk, and its organizational
recovery key), run with stand-ins for the tools they ask (system_profiler and
fdesetup) and judged as the client judges them: a failure is a non-zero exit
with something on stderr, an output is a finding, no output is none.

    python3 -m unittest discover -s ci -p 'test_macos_disk_encryption.py'
"""

import importlib.util
import json
import os
import stat
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECK = "encrypted disk disabled"
RECOVERY = "encrypted disk organizational recovery"
MAC = "Hardware Overview:\n\n      Model Identifier: Mac16,1\n"
VIRTUAL = "Hardware Overview:\n\n      Model Identifier: VirtualMac2,1\n"


def script(check):
    path = os.path.join(ROOT, "threat model macOS", check, "implementation.sh")
    with open(path, encoding="utf-8") as f:
        return f.read()


def published_target(check):
    path = os.path.join(ROOT, "threatmodel-macOS.json")
    with open(path, encoding="utf-8") as f:
        metrics = json.load(f)["metrics"]
    return next(m for m in metrics
                if m["name"] == check)["implementation"]["target"]


def stand_in(directory, name, stdout, stderr="", code=0):
    """A command that prints `stdout` and `stderr` and exits with `code`."""
    for stream, text in (("out", stdout), ("err", stderr)):
        with open(os.path.join(directory, f"{name}.{stream}"), "w",
                  encoding="utf-8") as f:
            f.write(text)
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"#!/bin/sh\ncat '{path}.err' >&2\ncat '{path}.out'\n"
                f"exit {code}\n")
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)


def judged(check, tools):
    """`(verdict, stderr)` of the published check, over the stand-ins."""
    run = subprocess.run(
        ["/bin/bash", "-c", published_target(check)],
        env={"PATH": f"{tools}:/usr/bin:/bin"},
        capture_output=True, text=True, timeout=60)
    if run.returncode != 0 and run.stderr:
        return "unknown", run.stderr
    return ("active" if run.stdout.strip() else "inactive"), run.stderr


def verdict(hardware, *fdesetup):
    with tempfile.TemporaryDirectory() as tools:
        stand_in(tools, "system_profiler", hardware,
                 stderr="hw.cpufamily: 0xda33d83d\n")
        stand_in(tools, "fdesetup", *fdesetup)
        return judged(CHECK, tools)


def recovery(isactive, *key):
    """fdesetup answers `isactive` to its command of that name and `key` to
    `hasinstitutionalrecoverykey`."""
    with tempfile.TemporaryDirectory() as tools:
        stand_in(tools, "fdesetup-isactive", *isactive)
        stand_in(tools, "fdesetup-hasinstitutionalrecoverykey", *key)
        path = os.path.join(tools, "fdesetup")
        with open(path, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\nexec \"$0-$1\"\n")
        os.chmod(path, 0o755)
        return judged(RECOVERY, tools)


class MacosDiskEncryption(unittest.TestCase):
    def test_the_answer_decides(self):
        self.assertEqual(verdict(MAC, "true\n")[0], "inactive")
        self.assertEqual(verdict(MAC, "false\n", "", 1)[0], "active")

    def test_a_message_beside_the_answer_changes_nothing(self):
        noise = "2026-01-05 09:12:44.101 fdesetup[512:4021] a message\n"
        self.assertEqual(verdict(MAC, "true\n", noise)[0], "inactive")
        self.assertEqual(verdict(MAC, "false\n", noise, 1)[0], "active")

    def test_without_an_answer_it_cannot_tell(self):
        for answer in (("", "Error: not permitted\n", 1), ("", "", 0),
                       ("something else\n", "", 0)):
            result, stderr = verdict(MAC, *answer)
            self.assertEqual(result, "unknown", answer)
            self.assertTrue(stderr.startswith("check could not tell: "),
                            stderr)
        self.assertIn("Error: not permitted",
                      verdict(MAC, "", "Error: not permitted\n", 1)[1])

    def test_a_virtual_machine_is_not_judged(self):
        self.assertEqual(verdict(VIRTUAL, "false\n", "", 1)[0], "inactive")


class MacosOrganizationalRecovery(unittest.TestCase):
    NOISE = "2026-01-05 09:12:44.101 fdesetup[512:4021] a message\n"

    def test_the_answer_decides_with_a_message_beside_it_or_not(self):
        for noise in ("", self.NOISE):
            on = ("true\n", noise)
            self.assertEqual(recovery(on, "true\n", noise)[0], "active")
            self.assertEqual(recovery(on, "false\n", noise)[0], "inactive")
            self.assertEqual(recovery(on, "false\n", noise, 1)[0], "inactive")

    def test_without_filevault_there_is_no_recovery_key(self):
        off = ("false\n", "", 1)
        for key in (("false\n", "", 1), ("", "Error: no volume\n", 1),
                    ("", "", 0)):
            self.assertEqual(recovery(off, *key), ("inactive", ""), key)

    def test_without_an_answer_it_cannot_tell(self):
        on = ("true\n",)
        for key in (("", "Error: This command requires root access.\n", 11),
                    ("", "", 0), ("something else\n", "", 0)):
            result, stderr = recovery(on, *key)
            self.assertEqual(result, "unknown", key)
            self.assertTrue(stderr.startswith("check could not tell: "),
                            stderr)
        self.assertIn("requires root access",
                      recovery(on, "", "Error: This command requires root "
                               "access.\n", 11)[1])


class TheModel(unittest.TestCase):
    def test_the_model_holds_the_scripts(self):
        path = os.path.join(ROOT, "src", "cli", "import.py")
        spec = importlib.util.spec_from_file_location("import_cli", path)
        importer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(importer)
        for check in (CHECK, RECOVERY):
            self.assertEqual(
                importer._prepare_target_content(script(check), ".sh"),
                published_target(check), check)


if __name__ == "__main__":
    unittest.main()
