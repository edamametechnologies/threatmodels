#!/usr/bin/env python3
"""Tests of the secret value-shape allowlist in validate-models.py.

Every client compiles `secret_content_signatures[].value_shape` with Rust's
`regex` crate. A shape the validator passes but Rust refuses makes 2.3.4+
clients refuse the whole CVE params file; a shape the two engines read
differently means something else on the client. These tests feed the
validator each refused form and each accepted form, and run the real
command on a copy of the published file with a refused shape. The last
class runs it on a copy of the agent visibility params whose transcript
store asks the tampering check to alert before that check may.

Run: python3 src/publish/test_validate_value_shapes.py (CI: test_validate.yml).
"""
import hashlib
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
VALIDATOR = ROOT / "src" / "publish" / "validate-models.py"
PARAMS = ROOT / "cve-detection-params-db.json"
VISIBILITY = ROOT / "agent-visibility-params-db.json"

spec = importlib.util.spec_from_file_location("validate_models", VALIDATOR)
validate_models = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validate_models)
problem = validate_models.secret_value_shape_problem
placeholder_problem = validate_models.secret_placeholder_pattern_problem
WINDOW = 256

ACCEPTED = [
    "",
    r"[a-z0-9_\-]{16,}",
    r"(?:[a-z0-9]{36}|[a-z0-9_]{82})(?:[^a-z0-9_]|$)",
    r"[ \t]*=?[ \t]*[\"']?[^\s\"'`$%{<=]",
    r"(?:[a-z0-9/+]|%2[bf]){40}(?:[^a-z0-9/+=%]|$)",
    r"\s*\S\d\D\w\W\t\r\n",
    r"\.\{\}\[\]\(\)\|\*\+\?\^\$\-\&\~\#",
    r"a{2,5}b{3}c{4,}d?e*f+",
    r"[a-]x[-a]y[a^]z",
    r"[\[\]\-]",
    r"(?:a|b|(?:c|d))",
]

# (shape, a word the refusal must name)
REFUSED = [
    ("(?#c)abc", "group"),
    ("(?i)abc", "group"),
    ("(?=x)x", "group"),
    ("(?!x)x", "group"),
    ("(?<=x)x", "group"),
    ("(?<name>x)", "group"),
    ("(?P<name>x)", "group"),
    ("(x)", "group"),
    ("a{,3}", "repetition"),
    ("a{3,1}", "repeats"),
    ("x{100000}", "repeats"),
    ("[a-z0-9]{2000}", "repeats"),
    ("a{x}", "repetition"),
    ("a{2", "repetition"),
    ("\\x41", "escape"),
    ("\\u0041", "escape"),
    ("\\p{l}+", "escape"),
    ("\\b", "escape"),
    ("\\A", "escape"),
    ("\\z", "escape"),
    ("\\1", "escape"),
    ("\\<", "escape"),
    ("[\\x41]", "escape"),
    ("[[:alpha:]]+", "class"),
    ("[a-z&&[^x]]", "class operator"),
    ("[a-z--x]", "class operator"),
    ("[a~~b]", "class operator"),
    ("[]", "empty class"),
    ("[a", "open"),
    ("[z-a]", "reversed"),
    ("[a-\\s]", "class escape"),
    ("a++", "quantifier"),
    ("a**", "quantifier"),
    ("a{2}+", "quantifier"),
    ("*a", "quantifier"),
    ("(?:)", "group"),
    ("(?:a", "open"),
    ("a)", "group"),
    ("a|", "alternative"),
    ("|a", "alternative"),
    ("^abc", "'^'"),
    ("a}", "'}'"),
    ("a]", "']'"),
    ("ABC", "uppercase"),
    ("a[A-Z]", "uppercase"),
    ("[a-Z]", "uppercase"),
    ("akia[A-Z0-9]{16}", "uppercase"),
    ("é", "'é'"),
    ("a\\", "backslash"),
    ("a" * 257, "longer"),
]


class ValueShapeAllowlist(unittest.TestCase):
    def test_accepted_forms(self):
        for shape in ACCEPTED:
            with self.subTest(shape=shape):
                self.assertIsNone(problem(shape, WINDOW))

    def test_published_shapes_are_accepted(self):
        data = json.loads(PARAMS.read_text())
        window = data["secret_value_shape_window_bytes"]
        for sig in data["secret_content_signatures"]:
            for field in ("value_shape", "key_shape"):
                with self.subTest(label=sig["label"], field=field):
                    self.assertIsNone(problem(sig[field], window))
            for pattern in sig["placeholder_values"]:
                with self.subTest(label=sig["label"], pattern=pattern):
                    self.assertIsNone(placeholder_problem(pattern))

    def test_placeholder_patterns(self):
        for pattern in ["your_*", "*example*", "*_here", "changeme", "*...*"]:
            with self.subTest(pattern=pattern):
                self.assertIsNone(placeholder_problem(pattern))
        for pattern in ["*abc*", "abc*", "*abc", "ab"]:
            with self.subTest(pattern=pattern):
                self.assertIsNone(placeholder_problem(pattern))
        for pattern, reason in [
            ("*", "wildcards"),
            ("**", "wildcards"),
            ("*e*", "three characters"),
            ("*ab*", "three characters"),
            ("ab*", "three characters"),
            ("*ab", "three characters"),
            ("a*b", "inside"),
            ("Changeme", "lowercase"),
            ("change me", "blanks"),
        ]:
            with self.subTest(pattern=pattern):
                self.assertIn(reason, placeholder_problem(pattern))

    def test_refused_forms_name_their_reason(self):
        for shape, reason in REFUSED:
            with self.subTest(shape=shape):
                got = problem(shape, WINDOW)
                self.assertIsNotNone(got, shape)
                self.assertIn(reason, got)

    def test_a_repetition_longer_than_the_window_is_refused(self):
        self.assertIsNone(problem("a{64}", 64))
        self.assertIsNotNone(problem("a{65}", 64))


def resigned_copy(directory, mutate):
    data = json.loads(PARAMS.read_text())
    mutate(data)
    copy = dict(data)
    copy["signature"] = ""
    data["signature"] = hashlib.sha256(json.dumps(copy, sort_keys=True).encode()).hexdigest()
    path = pathlib.Path(directory) / "cve-detection-params-db.json"
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True))
    return path


def run_validator(path):
    return subprocess.run(
        [sys.executable, str(VALIDATOR), str(path)],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )


class ValidatorCommand(unittest.TestCase):
    def test_the_published_file_validates(self):
        with tempfile.TemporaryDirectory() as directory:
            result = run_validator(resigned_copy(directory, lambda data: None))
            self.assertEqual(result.returncode, 0, result.stdout[-2000:])

    def test_a_file_with_a_refused_shape_or_field_fails(self):
        def shape(value):
            def mutate(data):
                data["secret_content_signatures"][1]["value_shape"] = value
            return mutate

        def drop(key):
            def mutate(data):
                del data["secret_content_signatures"][0][key]
            return mutate

        def field(key, value):
            def mutate(data):
                env = next(s for s in data["secret_content_signatures"] if s["label"] == "env")
                env[key] = value
            return mutate

        def shaped_without_shape(data):
            kube = next(s for s in data["secret_content_signatures"] if s["label"] == "kube")
            kube["shaped_markers"] = ["users:"]

        def window(value):
            def mutate(data):
                data["secret_value_shape_window_bytes"] = value
            return mutate

        cases = {
            "comment group": (shape("(?#c)abc"), "value_shape"),
            "uppercase": (shape("AKIA[A-Z0-9]{16}"), "uppercase"),
            "no value_shape": (drop("value_shape"), "value_shape"),
            "no requires_any_of": (drop("requires_any_of"), "requires_any_of"),
            "no key_shape": (drop("key_shape"), "key_shape"),
            "no placeholder_values": (drop("placeholder_values"), "placeholder_values"),
            "comment group in a key shape": (field("key_shape", "(?#c)x"), "key_shape"),
            "a bare wildcard placeholder": (field("placeholder_values", ["*"]), "placeholder_values"),
            "no shaped_markers": (drop("shaped_markers"), "shaped_markers"),
            "shaped markers without a shape": (shaped_without_shape, "shaped_markers"),
            "window too small": (window(63), "secret_value_shape_window_bytes"),
            "window not an integer": (window(True), "secret_value_shape_window_bytes"),
        }
        for name, (mutate, reason) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(reason, result.stdout, name)


def resigned_visibility_copy(directory, mutate):
    """The agent visibility params, edited and signed again, with the CVE
    params beside them (the validator reads the agents' signers there)."""
    data = json.loads(VISIBILITY.read_text())
    mutate(data)
    copy = dict(data)
    copy["signature"] = ""
    data["signature"] = hashlib.sha256(json.dumps(copy, sort_keys=True).encode()).hexdigest()
    directory = pathlib.Path(directory)
    (directory / "cve-detection-params-db.json").write_text(PARAMS.read_text())
    path = directory / "agent-visibility-params-db.json"
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True))
    return path


class TranscriptStoreFindingMode(unittest.TestCase):
    """A transcript store's `finding_mode` may be `alert` only once the
    tampering check is among the validator's alerting checks (an attack
    corpus entry and a security-gate trigger first); `shadow` and `off`
    validate."""

    def test_the_published_modes_validate(self):
        with tempfile.TemporaryDirectory() as directory:
            result = run_validator(resigned_visibility_copy(directory, lambda data: None))
            self.assertEqual(result.returncode, 0, result.stdout[-2000:])

    def test_alert_is_refused_for_every_store_that_could_report(self):
        stores = json.loads(VISIBILITY.read_text())["transcript_stores"]
        reporting = [agent for agent, store in stores.items() if store["finding_mode"] != "off"]
        self.assertTrue(reporting, "no store reports in shadow")
        for agent in reporting:
            def mutate(data, agent=agent):
                data["transcript_stores"][agent]["finding_mode"] = "alert"
            with self.subTest(agent=agent), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_visibility_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, agent)
                self.assertIn("agent_transcript_tampering", result.stdout, agent)


if __name__ == "__main__":
    unittest.main(verbosity=2)
