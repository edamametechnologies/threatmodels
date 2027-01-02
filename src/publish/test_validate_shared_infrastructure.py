#!/usr/bin/env python3
"""Tests of the shared-infrastructure owner validation in validate-models.py.

`shared-infrastructure-db.json` lists the AS owner keywords whose addresses
are shared by many tenants. Clients read the list strictly: an empty list or
one entry they cannot read refuses the whole file. These tests feed the
keyword rule each refused and each accepted form, and run the real command on
re-signed copies of the published file.

Run: python3 src/publish/test_validate_shared_infrastructure.py
(CI: test_validate.yml).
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
PUBLISHED = ROOT / "shared-infrastructure-db.json"

spec = importlib.util.spec_from_file_location("validate_models", VALIDATOR)
validate_models = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validate_models)
problem = validate_models.owner_keyword_problem
generic = validate_models.generic_owner_keyword_problem

ACCEPTED = ["cdn", "fastly", "amazon-02", "google llc", "ovh sas", "a.b_c&d"]

# (entry, a word the refusal must name)
REFUSED = [
    ("", "empty"),
    ("Fastly", "uppercase"),
    (" cdn", "space"),
    ("cdn ", "space"),
    ("cdn\t", "printable"),
    ("café", "printable"),
    (7, "string"),
    (None, "string"),
]


class KeywordRule(unittest.TestCase):
    def test_accepted_forms(self):
        for entry in ACCEPTED:
            with self.subTest(entry=entry):
                self.assertIsNone(problem(entry))

    def test_refused_forms_name_their_reason(self):
        for entry, word in REFUSED:
            with self.subTest(entry=entry):
                reason = problem(entry)
                self.assertIsNotNone(reason)
                self.assertIn(word, reason)

    def test_published_entries_are_accepted(self):
        data = json.loads(PUBLISHED.read_text(encoding="utf-8"))
        for entry in data["shared_infrastructure_owners"]:
            with self.subTest(entry=entry):
                self.assertIsNone(problem(entry))


# Generic words a keyword must not be made of.
REQUIRED_GENERIC = ["inc", "llc", "ltd", "net", "com", "org", "corp", "co",
                    "gmbh", "sa", "ag", "bv", "limited", "company", "group",
                    "the"]

# (keyword, a word the refusal must name), one per rule.
GENERIC = [
    ("llc", "generic"),                 # a generic word alone
    ("inc.", "generic"),                # a generic word with punctuation
    ("-net", "generic"),
    ("the group", "generic"),           # generic words only
    ("telecom-services", "generic"),
    ("co ltd", "generic"),              # generic and short words only
    ("s.a.", "generic"),                # short words only
    ("x_y_z", "generic"),
    ("ice", "generic"),                 # part of a generic word ("services")
    ("tel", "generic"),                 # part of "telecom"
    ("inter", "generic"),               # part of "international", "internet"
    ("work", "generic"),                # part of "network"
    ("roup", "generic"),                # part of "group"
    ("sys", "generic"),                 # part of "system"
    ("comm co", "generic"),             # part of "communication", and short
    ("---", "no letter or digit"),      # no word at all
    ("&.&", "no letter or digit"),
]

# A distinctive word makes a keyword, generic words beside it included; a
# generic word inside a longer word is not a generic word.
NOT_GENERIC = ["google llc", "amazon-02", "ovh sas", "akamai international",
               "netflix", "comcast", "cdn", "hetzner", "leaseweb",
               "digitalocean", "linode", "vultr"]


class GenericKeywordRule(unittest.TestCase):
    def test_the_listed_words_are_generic(self):
        for word in REQUIRED_GENERIC:
            with self.subTest(word=word):
                self.assertIn(word, validate_models.GENERIC_OWNER_WORDS)

    def test_every_generic_word_is_refused(self):
        for word in sorted(validate_models.GENERIC_OWNER_WORDS):
            with self.subTest(word=word):
                self.assertIsNotNone(generic(word))
                self.assertIsNotNone(generic(word + "."))

    def test_each_rule_refuses_and_names_its_reason(self):
        for entry, word in GENERIC:
            with self.subTest(entry=entry):
                self.assertIsNone(problem(entry), "clients read it")
                reason = generic(entry)
                self.assertIsNotNone(reason)
                self.assertIn(word, reason)

    def test_distinctive_keywords_are_accepted(self):
        for entry in NOT_GENERIC:
            with self.subTest(entry=entry):
                self.assertIsNone(generic(entry))

    def test_published_entries_are_not_generic(self):
        data = json.loads(PUBLISHED.read_text(encoding="utf-8"))
        self.assertEqual(len(data["shared_infrastructure_owners"]), 16)
        for entry in data["shared_infrastructure_owners"]:
            with self.subTest(entry=entry):
                self.assertIsNone(generic(entry))


def resigned_copy(directory, mutate):
    data = json.loads(PUBLISHED.read_text(encoding="utf-8"))
    mutate(data)
    copy = dict(data)
    copy["signature"] = ""
    data["signature"] = hashlib.sha256(json.dumps(copy, sort_keys=True).encode()).hexdigest()
    path = pathlib.Path(directory) / "shared-infrastructure-db.json"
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
        result = run_validator(PUBLISHED)
        self.assertEqual(result.returncode, 0, result.stdout[-2000:])
        with tempfile.TemporaryDirectory() as directory:
            result = run_validator(resigned_copy(directory, lambda data: None))
            self.assertEqual(result.returncode, 0, result.stdout[-2000:])

    def test_a_refused_file_fails(self):
        def owners(value):
            def mutate(data):
                data["shared_infrastructure_owners"] = value
            return mutate

        def entry(value):
            def mutate(data):
                data["shared_infrastructure_owners"].append(value)
            return mutate

        def networks(value):
            def mutate(data):
                data["shared_infrastructure_networks"] = value
            return mutate

        def drop(key):
            def mutate(data):
                del data[key]
            return mutate

        def extra(data):
            data["unexpected"] = []

        cases = {
            "an empty list": (owners([]), "empty"),
            "not a list": (owners("cdn"), "must be a list"),
            "an uppercase entry": (entry("Fastly"), "uppercase"),
            "a padded entry": (entry("cdn "), "space"),
            "a number": (entry(7), "string"),
            "a short entry": (entry("ab"), "shorter"),
            "a generic entry": (entry("llc"), "generic"),
            "an entry of generic words": (entry("the group"), "generic"),
            "an entry of short words": (entry("s.a."), "generic"),
            "an entry without a word": (entry("---"), "no letter or digit"),
            "a duplicate": (entry("fastly"), "twice"),
            "no list": (drop("shared_infrastructure_owners"), "shared_infrastructure_owners"),
            "networks not a list": (networks("8987"), "must be a list"),
            "a network by name": (networks(["AS8987"]), "not an AS number"),
            "network zero": (networks([0]), "not an AS number"),
            "a network twice": (networks([8987, 8987]), "twice"),
            "no networks": (drop("shared_infrastructure_networks"), "shared_infrastructure_networks"),
            "no date": (drop("date"), "date"),
            "an unknown key": (extra, "unexpected"),
        }
        for name, (mutate, reason) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(reason, result.stdout, name)

    def test_a_stale_signature_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            data = json.loads(PUBLISHED.read_text(encoding="utf-8"))
            data["shared_infrastructure_owners"].append("example")
            path = pathlib.Path(directory) / "shared-infrastructure-db.json"
            path.write_text(json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True))
            result = run_validator(path)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("signature", result.stdout)


if __name__ == "__main__":
    unittest.main()
