#!/usr/bin/env python3
"""Tests of the secret value-shape allowlist in validate-models.py.

Every client compiles `secret_content_signatures[].value_shape` with Rust's
`regex` crate. A shape the validator passes but Rust refuses makes 2.3.4+
clients refuse the whole CVE params file; a shape the two engines read
differently means something else on the client. These tests feed the
validator each refused form and each accepted form, and run the real
command on a copy of the published file with a refused shape. The last two
classes run the same command on refused values of the WiX Burn layout keys,
and on a copy of the agent visibility params whose transcript store asks
the tampering check to alert before that check may. The whitelist classes
run it on copies of the named whitelists with one refused or accepted
entry, and read what each domain pattern admits. `AgentStopPlans` runs it on
copies of the agent visibility params with one refused or accepted stop plan.
`AgentQuarantinePlans` does the same for the quarantine plans.
copies of the agent visibility params with one refused or accepted stop plan,
`PublishedAgents` on copies that name an agent the clients have no code for.

Run: python3 src/publish/test_validate_value_shapes.py (CI: test_validate.yml).
"""
import fnmatch
import hashlib
import importlib.util
import ipaddress
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
VALIDATOR = ROOT / "src" / "publish" / "validate-models.py"
PARAMS = ROOT / "cve-detection-params-db.json"
VISIBILITY = ROOT / "agent-visibility-params-db.json"
CATALOG = ROOT / "sensitive-paths-db.json"
WHITELISTS = ROOT / "whitelists-db.json"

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


class Repeats(unittest.TestCase):
    """A key given twice, a text twice in a list, two checks of one name."""

    def refused(self, mutate):
        with tempfile.TemporaryDirectory() as directory:
            result = run_validator(resigned_copy(directory, mutate))
            self.assertNotEqual(result.returncode, 0)
            return result.stdout

    def test_every_list_of_the_destination_history_is_read(self):
        def twice(key):
            def mutate(data):
                data["destination_history"][key].append(data["destination_history"][key][0])
            return mutate

        for key in ("rpc_provider_suffixes", "browser_process_names", "browser_process_name_prefixes",
                    "standing_refused_program_prefixes", "registrable_domain_second_level_labels"):
            with self.subTest(key=key):
                self.assertIn(f"destination_history['{key}'] has duplicates", self.refused(twice(key)))

    def test_the_classes_of_the_credential_destinations_are_read(self):
        def mutate(data):
            classes = data["credential_destinations"]["classes"]
            classes.append(classes[0])
        self.assertIn("credential_destinations['classes'] has duplicates", self.refused(mutate))

    def test_a_list_inside_a_list_of_objects_is_named_with_its_place(self):
        def mutate(data):
            markers = data["secret_content_signatures"][1]["requires_any_of"]
            markers += ["same", "same"]
        self.assertIn("'secret_content_signatures[1].requires_any_of' lists twice: ['same']", self.refused(mutate))

    def read(self, name, text):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / name
            path.write_text(text)
            return validate_models.refuse_repeats(str(path))

    def test_a_key_given_twice_is_refused_in_every_file(self):
        for name in ("whitelists-db.json", "blacklists-db.json", "threatmodel-Linux.json"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "Key given twice.*ports"):
                self.read(name, '{"a": [{"ports": [1], "ports": [2]}]}')

    def test_a_generated_list_may_repeat_and_another_may_not(self):
        text = '{"a": ["x", "y", "x"]}'
        self.assertIsNone(self.read("blacklists-db.json", text))
        self.assertIsNone(self.read("lanscan-vendor-vulns-db.json", text))
        with self.assertRaisesRegex(ValueError, r"'a' lists twice: \['x'\]"):
            self.read("whitelists-db.json", text)

    def test_an_object_given_twice_is_refused(self):
        with self.assertRaisesRegex(ValueError, "'a' lists twice"):
            self.read("whitelists-db.json", '{"a": [{"x": 1, "y": 2}, {"y": 2, "x": 1}]}')
        self.assertIsNone(self.read("whitelists-db.json", '{"a": [{"x": 1}, {"x": 2}]}'))

    def test_numbers_may_repeat(self):
        self.assertIsNone(self.read("cve-detection-params-db.json", '{"weights": [1, 1, 2]}'))

    def test_two_checks_of_one_name_are_refused(self):
        model = json.loads((ROOT / "threatmodel-Linux.json").read_text())
        model["metrics"].append(dict(model["metrics"][0], severity=1))
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "threatmodel-Linux.json"
            path.write_text(json.dumps(model))
            result = run_validator(path)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"Two checks have the name ['{model['metrics'][0]['name']}']", result.stdout)

    def test_the_published_files_repeat_nothing(self):
        for path in sorted([*ROOT.glob("*-db.json"), *ROOT.glob("threatmodel-*.json")]):
            with self.subTest(path=path.name):
                self.assertIsNone(validate_models.refuse_repeats(str(path)))


class CiRunnerJobHostKeys(unittest.TestCase):
    """The runner process whose descendants are the job: never empty, and
    every entry a runner process the relief list names."""

    def test_a_refused_job_host_value_fails(self):
        def hosts(value):
            def mutate(data):
                data["ci_runner_job_host_name_prefixes"] = value
            return mutate

        def launchers(value):
            def mutate(data):
                data["ci_runner_launcher_image_patterns"] = value
            return mutate

        for name, mutate in {
            "an upper-case launcher": launchers(["/Hosted-Compute-Agent"]),
            "a launcher with a backslash": launchers(["\\runnerservice.exe"]),
            "a launcher without a leading slash": launchers(["externals/node"]),
        }.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn("ci_runner_launcher_image_patterns", result.stdout, name)

        def provisioning(key, value):
            def mutate(data):
                data["ci_runner_provisioning_daemon"][key] = value
            return mutate

        for name, mutate in {
            "a provisioning name the runner list does not cover": provisioning("process_name_prefixes", ["agentd"]),
            "no parent names": provisioning("parent_image_names", []),
            "a parent path": provisioning("parent_image_names", ["/usr/bin/sudo"]),
            "a destination prefix with a dot": provisioning("destination_host_patterns", [{"prefix": "a.b-", "suffix": ".githubapp.com"}]),
            "a one-label suffix": provisioning("destination_host_patterns", [{"prefix": "orchestrator-", "suffix": ".com"}]),
            "no destination": provisioning("destination_host_patterns", []),
        }.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn("ci_runner_provisioning_daemon", result.stdout, name)

        cases = {
            "empty": hosts([]),
            "upper-case": hosts(["Runner.Worker"]),
            "a path": hosts(["bin/runner.worker"]),
            "not a runner process": hosts(["node"]),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn("ci_runner_job_host_name_prefixes", result.stdout, name)


class CargoInstallManagerKeys(unittest.TestCase):
    """FP-CI-35 (2.3.5): `dev_tree_markers.cargo_install_manager_basenames`,
    the file names of the program that drives a `cargo install` target. A
    non-empty list of plain names (no path, no surrounding whitespace); the
    list is strict, one bad entry refuses the file."""

    def test_the_published_list_is_cargo_and_cargo_exe(self):
        data = json.loads(PARAMS.read_text())
        self.assertEqual(data["dev_tree_markers"]["cargo_install_manager_basenames"], ["cargo", "cargo.exe"])

    def test_a_refused_manager_list_fails(self):
        def managers(value):
            def mutate(data):
                data["dev_tree_markers"]["cargo_install_manager_basenames"] = value
            return mutate

        def drop(data):
            del data["dev_tree_markers"]["cargo_install_manager_basenames"]

        cases = {
            "no manager list": drop,
            "not a list": managers("cargo"),
            "an empty list": managers([]),
            "an empty name": managers(["cargo", ""]),
            "a name with surrounding whitespace": managers(["cargo", " cargo.exe"]),
            "a path": managers(["cargo", "bin/cargo"]),
            "a Windows path": managers(["cargo", "bin\\cargo.exe"]),
            "not a string": managers(["cargo", 1]),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn("cargo_install_manager_basenames", result.stdout, name)


class ModelDependentBusWeights(unittest.TestCase):
    """The cross-engine flags of zero_weight_evidence_keys weigh 0.0. Every
    other weight keeps its range."""

    ZERO = (
        "divergence_prohibition_on_session",
        "declared_confinement_mismatch",
        "transcript_prompt_injection_hit",
        "transcript_secret_exposure_hit",
    )

    def test_the_published_weights_are_zero(self):
        data = json.loads(PARAMS.read_text())
        for key in self.ZERO:
            self.assertEqual(data["evidence_weights"][key], 0.0, key)

    def test_a_weight_other_than_zero_fails(self):
        def weigh(key, value):
            def mutate(data):
                data["evidence_weights"][key] = value
            return mutate

        for key in self.ZERO:
            for value in (0.5, -0.5):
                with self.subTest(key=key, value=value), tempfile.TemporaryDirectory() as directory:
                    result = run_validator(resigned_copy(directory, weigh(key, value)))
                    self.assertNotEqual(result.returncode, 0, key)
                    self.assertIn(key, result.stdout, key)
                    self.assertIn("must be 0.0", result.stdout, key)

    def test_the_flags_mcp_serves_stay_free(self):
        def weigh(data):
            data["evidence_weights"]["divergence_verdict_active"] = 0.5
            data["evidence_weights"]["mcp_endpoint_risk"] = 0.5

        with tempfile.TemporaryDirectory() as directory:
            result = run_validator(resigned_copy(directory, weigh))
            self.assertEqual(result.returncode, 0, result.stdout[-2000:])


class EvidenceScoreBands(unittest.TestCase):
    """What a score is worth as a grade: the bands rise, and none is empty."""

    def test_bands_out_of_order_or_range_fail(self):
        def edit(changes):
            def mutate(data):
                data["evidence_score_bands"].update(changes)
            return mutate

        for changes, message in (
            ({"high_from": 0.05}, "must rise"),
            ({"kept_from": 0.0}, "must rise"),
            ({"critical_from": 1.5}, "must rise"),
            ({"critical_min_attack_weight": -1.0}, "critical_min_attack_weight"),
            ({"kept_from": True}, "must be a number"),
            ({"medium_from": 0.2}, "medium_from"),
        ):
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, edit(changes)))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stdout)


class MatchTexts(unittest.TestCase):
    """The names and path shapes a client compares as they are: an empty one
    would match every path, one with a capital letter none."""

    def test_a_text_that_matches_everything_or_nothing_fails(self):
        def edit(value, *keys):
            def mutate(data):
                for key in keys[:-1]:
                    data = data[key]
                data[keys[-1]] = value
            return mutate

        for mutate, message in (
            (edit("", "path_shapes", "jvm_perfdata_directory_marker"), "empty or padded"),
            (edit([""], "path_shapes", "ssh_public_trust_store_segments"), "empty or padded"),
            (edit([], "path_shapes", "profile_layout_tokens"), "must be non-empty"),
            (edit(["/Usr/Bin/"], "divergence_process_places", "trusted_tool_prefixes"), "lower-case"),
            (edit(["c:\\windows\\"], "divergence_process_places", "trusted_tool_prefixes"),
             "'/' separators"),
            (edit(["a", "a"], "credential_helper_platform_shapes", "linux", "names"), "duplicate"),
            (edit({}, "credential_helper_platform_shapes", "linux"), "must have the keys"),
        ):
            with self.subTest(message=message), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, message)
                self.assertIn(message, result.stdout, message)

    def test_a_harness_scope_and_an_instruction_folder_are_known_words(self):
        def edit(value, *keys):
            def mutate(data):
                for key in keys[:-1]:
                    data = data[key]
                data[keys[-1]] = value
            return mutate

        for mutate, message in (
            (edit(["everything"], "agent_harness_confinement_scopes", "srt"), "out of"),
            (edit({}, "agent_harness_confinement_scopes"), "one entry per harness"),
            (edit({"cursor": "cursor"}, "observed_instruction_paths", "config_directories"),
             "dot folder"),
            (edit([], "observed_instruction_paths", "instruction_subdirectories"), "folder names"),
        ):
            with self.subTest(message=message), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_visibility_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, message)
                self.assertIn(message, result.stdout, message)


class ClaimedDataRoots(unittest.TestCase):
    """A data root is claimed once, in one of the two lists: a path inside
    two claims is owned by nobody."""

    def test_the_browser_channels_claim_no_root_twice(self):
        def add(root):
            def mutate(data):
                data["claimed_browser_channel_roots"].append(root)
            return mutate

        for mutate, message in (
            (add({"pattern": "/library/application support/google/chrome/", "owners": ["x"]}),
             "claim the same directory"),
            (add({"pattern": "/library/application support/vivaldi/default/", "owners": ["x"]}),
             "claim the same directory"),
            (add({"pattern": "/library/application support/example/", "owners": []}),
             "non-empty list of strings"),
        ):
            with self.subTest(message=message), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, message)
                self.assertIn(message, result.stdout, message)


class NetworkOwnerNumbers(unittest.TestCase):
    """Every owner name a published list matches a network by has its AS
    numbers: a client that reads them compares no text."""

    def test_every_agent_provider_network_has_its_numbers(self):
        numbers = json.loads(PARAMS.read_text())["network_owner_numbers"]
        visibility = (ROOT / "agent-visibility-params-db.json").read_text()
        named = {name.lower() for name in re.findall(r'"asn:([^"]+)"', visibility)}
        self.assertTrue(named)
        for name in sorted(named):
            with self.subTest(name=name):
                self.assertTrue(numbers.get(name))

    def test_a_name_without_numbers_or_a_wrong_number_fails(self):
        def drop(data):
            del data["network_owner_numbers"]["amazon"]

        def edit(name, value):
            def mutate(data):
                data["network_owner_numbers"][name] = value
            return mutate

        for mutate, message in (
            (drop, "no entry for 'Amazon'"),
            (edit("Amazon", [16509]), "lowercase"),
            (edit("amazon", [16509, 14618]), "ascending"),
            (edit("amazon", ["16509"]), "not an AS number"),
            (edit("amazon", 16509), "must be a list"),
        ):
            with self.subTest(message=message), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stdout)


class CredentialDocumentSuffixes(unittest.TestCase):
    """The endings credential documents share with a write's by-products."""

    def test_an_ending_that_is_no_document_fails(self):
        for entry in (".tmp", ".pem"):
            def add(data, entry=entry):
                data["credential_document_suffixes"].append(entry)

            with self.subTest(entry=entry), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, add))
                self.assertNotEqual(result.returncode, 0, entry)
                self.assertIn("credential_document_suffixes", result.stdout, entry)


class PlatformServiceVendorEgress(unittest.TestCase):
    """A system service that talks to Apple only is graded MEDIUM: its lists
    hold Apple's own services, never a host where anybody can publish."""

    def test_what_others_can_reach_or_run_fails(self):
        def edit(key, value):
            def mutate(data):
                data["platform_service_vendor_egress"][key] = value
            return mutate

        def add(key, value):
            def mutate(data):
                data["platform_service_vendor_egress"][key].append(value)
            return mutate

        def drop(key, value):
            def mutate(data):
                data["platform_service_vendor_egress"][key].remove(value)
            return mutate

        cases = {
            "a carrier's network": (add("as_numbers", 13335), "as_numbers"),
            "no network": (edit("as_numbers", []), "as_numbers"),
            "a public link": (add("hosts", "cvws.apple-dns.net"), "anybody"),
            "a shared album": (add("hosts", "sharedstreams.fe2.apple-dns.net"), "anybody"),
            "a relay": (add("hosts", "mask.apple-dns.net"), "anybody"),
            "app hosting": (add("hosts", "testflight.fe2.apple-dns.net"), "anybody"),
            "a whole zone": (add("hosts", ".apple-dns.net"), "whole name"),
            "another company's zone": (add("hosts", "api.example.net"), "whole name"),
            "a developer's container without a bound":
                (add("hosts", "api.apple-cloudkit.fe2.apple-dns.net"), "bounded_hosts"),
            "a public link behind a bound": (add("bounded_hosts", "cvws.apple-dns.net"), "anybody"),
            "no bound": (edit("bounded_max_outbound_bytes", 0), "bounded_max_outbound_bytes"),
            "a keychain's size": (edit("bounded_max_outbound_bytes", 800000), "bounded_max_outbound_bytes"),
            "the transfer agent": (drop("carrier_programs", "nsurlsessiond"), "carrier_programs"),
            "a program's path": (add("carrier_programs", "/usr/libexec/xpcproxy"), "carrier_programs"),
            "another store": (add("store_markers", "/.ssh/"), "store_markers"),
            "every keychain": (add("rewrite_markers", "/library/keychains/"), "rewrite_markers"),
            "a folder outside the system": (add("writable_roots", "/users/"), "writable_roots"),
            "the system itself": (add("writable_roots", "/usr/libexec/"), "writable_roots"),
        }
        for name, (mutate, field) in cases.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn("platform_service_vendor_egress", result.stdout, name)
                self.assertIn(field, result.stdout, name)


class GitHostSshSignIn(unittest.TestCase):
    """The sign-in to a Git host is graded LOW: its lists hold a plain
    connection only."""

    def test_what_is_more_than_a_sign_in_fails(self):
        def edit(key, value):
            def mutate(data):
                data["git_host_ssh_sign_in"][key] = value
            return mutate

        def add(key, value):
            def mutate(data):
                data["git_host_ssh_sign_in"][key].append(value)
            return mutate

        def host(key, value):
            def mutate(data):
                data["git_host_ssh_sign_in"]["hosts"][0][key] = value
            return mutate

        def shared_host(addresses):
            def mutate(data):
                shared = next(h for h in data["git_host_ssh_sign_in"]["hosts"] if h["shared_network"])
                shared["addresses"] = addresses
            return mutate

        cases = {
            "a command": (add("config_keys", "remotecommand"), "config_keys"),
            "a proxy": (add("config_keys", "proxyjump"), "config_keys"),
            "a shared connection": (add("config_keys", "controlpath"), "config_keys"),
            "another host": (add("config_keys", "hostname"), "config_keys"),
            "the user's agent": (add("config_keys", "forwardagent"), "config_keys"),
            "a tunnel": (add("value_options", "D"), "value_options"),
            "another configuration file": (add("value_options", "F"), "value_options"),
            "agent forwarding": (add("flag_options", "A"), "flag_options"),
            "no command, a tunnel only": (add("flag_options", "N"), "flag_options"),
            "a client anywhere": (edit("admin_root_clients", ["ssh.exe"]), "admin_root_clients"),
            "no client": (edit("admin_root_clients", []), "admin_root_clients"),
            "a host without a network": (host("as_numbers", []), "as_numbers"),
            "a host without a port": (host("ports", []), "ports"),
            "a host that is a suffix": (host("name", ".github.com"), "name"),
            "an answer that is a suffix": (host("answer_names", [".example.net"]), "host name"),
            "a carrier's network as the host's own": (host("as_numbers", [36459, 13335]), "shared_network"),
            "a network nobody described": (host("shared_network", None), "shared_network"),
            "a shared network without the host's addresses": (shared_host([]), "addresses"),
            "a cloud's block as the host's own": (shared_host(["172.64.0.0/13"]), "addresses"),
            "a name for an address": (shared_host(["gitlab.com"]), "addresses"),
            "more than a sign-in sends": (edit("max_outbound_bytes", 100000), "max_outbound_bytes"),
            "no bound": (edit("max_outbound_bytes", 0), "max_outbound_bytes"),
        }
        for name, (mutate, expected) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(expected, result.stdout, name)


class TempWriteTools(unittest.TestCase):
    """The tools that write what they were handed are named by their file name;
    a program by its ending."""

    def test_what_names_no_tool_fails(self):
        def add(key, value):
            def mutate(data):
                data["temp_write_tools"][key].append(value)
            return mutate

        def empty(key):
            def mutate(data):
                data["temp_write_tools"][key] = []
            return mutate

        cases = {
            "a path": (add("copying_tools", "usr/bin/cat"), "copying_tools"),
            "an image name": (add("copying_tools", "cat.exe"), "copying_tools"),
            "a script runtime": (add("copying_tools", "bash"), "copying_tools"),
            "a downloader by path": (add("system_downloaders", "system32/curl"), "system_downloaders"),
            "an ending without its dot": (add("program_extensions", "exe"), "program_extensions"),
            "no tool": (empty("copying_tools"), "copying_tools"),
            "no downloader": (empty("system_downloaders"), "system_downloaders"),
            "no ending": (empty("program_extensions"), "program_extensions"),
        }
        for name, (mutate, expected) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(expected, result.stdout, name)


class ProjectInstructionHosts(unittest.TestCase):
    """What a project's instructions may widen is bounded, and a line that
    forbids a host never permits it."""

    def test_a_reading_without_its_bounds_fails(self):
        def put(key, value):
            def mutate(data):
                data["project_instruction_hosts"][key] = value
            return mutate

        def drop_word(word):
            def mutate(data):
                data["project_instruction_hosts"]["negation_words"].remove(word)
            return mutate

        cases = {
            "a switch that is no boolean": (put("enabled", "yes"), "enabled"),
            "no bound on the hosts": (put("max_hosts", 0), "max_hosts"),
            "an upload of any size": (put("max_outbound_bytes", 1 << 30), "max_outbound_bytes"),
            "never": (drop_word("never"), "negation_words"),
            "not": (drop_word("not"), "negation_words"),
            "a scheme without a port": (put("scheme_ports", {"https": 0}), "scheme_ports"),
            "no scheme": (put("scheme_ports", {}), "scheme_ports"),
        }
        for name, (mutate, expected) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(expected, result.stdout, name)


class WixBurnLayoutKeys(unittest.TestCase):
    """The layout keys the WiX Burn layout grade reads: the folder's name
    wrapping, the engine directories, the executable extensions."""

    def test_the_parent_fetch_age_is_at_most_ten_minutes(self):
        # FP-WIN-56 (2.3.5): 600 s is the largest age a publication may carry
        # (the published value is 300); one second more is refused.
        for age, accepted in ((1, True), (300, True), (600, True), (601, False), (3600, False)):
            def mutate(data, age=age):
                data["wix_burn_layout"]["parent_fetch_max_age_secs"] = age
            with self.subTest(age=age), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                if accepted:
                    self.assertEqual(result.returncode, 0, result.stdout[-2000:])
                else:
                    self.assertNotEqual(result.returncode, 0, age)
                    self.assertIn("parent_fetch_max_age_secs", result.stdout, age)

    def test_the_parent_fetch_margin_is_a_quarter_of_a_second_at_least(self):
        # FP-WIN-56 (2.4.3): 250 ms, the published value, is the smallest
        # margin a publication may carry and 2 s the largest.
        for margin, accepted in ((250, True), (2000, True), (249, False), (0, False), (2001, False), (250.0, False), (True, False)):
            def mutate(data, margin=margin):
                data["wix_burn_layout"]["parent_fetch_start_margin_ms"] = margin
            with self.subTest(margin=margin), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                if accepted:
                    self.assertEqual(result.returncode, 0, result.stdout[-2000:])
                else:
                    self.assertNotEqual(result.returncode, 0, margin)
                    self.assertIn("parent_fetch_start_margin_ms", result.stdout, margin)

    def test_the_published_parent_fetch_margin(self):
        data = json.loads(PARAMS.read_text())
        self.assertEqual(data["wix_burn_layout"]["parent_fetch_start_margin_ms"], 250)

    def test_the_engine_copy_patch_bound_is_a_few_dozen_bytes(self):
        # FP-WIN-58 (2.4.0): 64 is the largest count a publication may carry
        # (the published value is 24, what WiX rewrites at most); one byte
        # more, a negative count or a fraction is refused.
        for patched, accepted in ((0, True), (24, True), (64, True), (65, False), (-1, False), (1.5, False), (True, False)):
            def mutate(data, patched=patched):
                data["wix_burn_layout"]["engine_copy_max_patched_bytes"] = patched
            with self.subTest(patched=patched), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                if accepted:
                    self.assertEqual(result.returncode, 0, result.stdout[-2000:])
                else:
                    self.assertNotEqual(result.returncode, 0, patched)
                    self.assertIn("engine_copy_max_patched_bytes", result.stdout, patched)

    def test_the_published_engine_copy_patch_bound(self):
        data = json.loads(PARAMS.read_text())
        self.assertEqual(data["wix_burn_layout"]["engine_copy_max_patched_bytes"], 24)

    def test_a_refused_layout_value_fails(self):
        def burn(key, value):
            def mutate(data):
                data["wix_burn_layout"][key] = value
            return mutate

        def drop(key):
            def mutate(data):
                del data["wix_burn_layout"][key]
            return mutate

        cases = {
            "no folder_prefix": (drop("folder_prefix"), "wix_burn_layout"),
            "empty folder_prefix": (burn("folder_prefix", ""), "folder_prefix"),
            "hex digit in folder_suffix": (burn("folder_suffix", "a}"), "folder_suffix"),
            "separator in folder_prefix": (burn("folder_prefix", "{/"), "folder_prefix"),
            "no engine_directories": (drop("engine_directories"), "wix_burn_layout"),
            "empty engine_directories": (burn("engine_directories", []), "engine_directories"),
            "engine directory not staged": (burn("engine_directories", [".cr", ".x"]), "engine_directories"),
            "no executable_extensions": (drop("executable_extensions"), "wix_burn_layout"),
            "extension without a dot": (burn("executable_extensions", ["exe"]), "executable_extensions"),
            "two extensions in one": (burn("executable_extensions", [".exe", ".tar.gz"]), "executable_extensions"),
            "no .exe": (burn("executable_extensions", [".msi"]), "executable_extensions"),
            "uppercase extension": (burn("executable_extensions", [".exe", ".PS1"]), "executable_extensions"),
            "no hash bound": (drop("executable_hash_max_bytes"), "wix_burn_layout"),
            "zero hash bound": (burn("executable_hash_max_bytes", 0), "executable_hash_max_bytes"),
            "unbounded hash": (burn("executable_hash_max_bytes", 2 ** 31), "executable_hash_max_bytes"),
            "hash bound not an integer": (burn("executable_hash_max_bytes", True), "executable_hash_max_bytes"),
            "no looks": (drop("executable_hash_looks"), "wix_burn_layout"),
            "zero looks": (burn("executable_hash_looks", 0), "executable_hash_looks"),
            "looks not an integer": (burn("executable_hash_looks", 1.5), "executable_hash_looks"),
            "no look interval": (drop("executable_hash_look_interval_ms"), "wix_burn_layout"),
            "a look interval under 50 ms": (burn("executable_hash_look_interval_ms", 10), "executable_hash_look_interval_ms"),
            "a measurement over a minute": (burn("executable_hash_looks", 100), "must not exceed 60000"),
            "no read slack": (drop("executable_hash_read_slack_ms"), "wix_burn_layout"),
            "a negative read slack": (burn("executable_hash_read_slack_ms", -1), "executable_hash_read_slack_ms"),
            "a read slack over 30 s": (burn("executable_hash_read_slack_ms", 60000), "executable_hash_read_slack_ms"),
            "no parent fetch age": (drop("parent_fetch_max_age_secs"), "wix_burn_layout"),
            "a zero parent fetch age": (burn("parent_fetch_max_age_secs", 0), "parent_fetch_max_age_secs"),
            "a parent fetch age of hours": (burn("parent_fetch_max_age_secs", 7200), "parent_fetch_max_age_secs"),
            "a parent fetch age over ten minutes": (burn("parent_fetch_max_age_secs", 601), "between 1 and 600"),
            "a parent fetch age not an integer": (burn("parent_fetch_max_age_secs", True), "parent_fetch_max_age_secs"),
            "no parent fetch margin": (drop("parent_fetch_start_margin_ms"), "wix_burn_layout"),
            "no engine copy patch bound": (drop("engine_copy_max_patched_bytes"), "wix_burn_layout"),
            "no os_program_roots": (drop("os_program_roots"), "wix_burn_layout"),
            "empty os_program_roots": (burn("os_program_roots", []), "os_program_roots"),
            "the drive's root as an OS program root": (burn("os_program_roots", ["/"]), "os_program_roots"),
            "a relative OS program root": (burn("os_program_roots", ["windows/"]), "os_program_roots"),
            "a drive letter in an OS program root": (burn("os_program_roots", ["c:/windows/"]), "os_program_roots"),
            "a backslash in an OS program root": (burn("os_program_roots", ["\\windows\\"]), "os_program_roots"),
            "an OS program root without its trailing separator": (burn("os_program_roots", ["/windows"]), "os_program_roots"),
            "an uppercase OS program root": (burn("os_program_roots", ["/Windows/"]), "os_program_roots"),
            "a parent segment in an OS program root": (burn("os_program_roots", ["/windows/../"]), "os_program_roots"),
        }
        for name, (mutate, reason) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(reason, result.stdout, name)


class OwnCheckCreatorImages(unittest.TestCase):
    """The product images that may launch the checks a file monitor takes
    over: every prefix below Program Files, every name one file name."""

    def test_an_image_outside_program_files_fails(self):
        def images(key, value):
            def mutate(data):
                data["own_check_creator_images"][key] = value
            return mutate

        def drop(key):
            def mutate(data):
                del data["own_check_creator_images"][key]
            return mutate

        def prefix(value):
            return images("windows_program_files_prefixes", [value])

        def name(value):
            return images("windows_names", [value])

        cases = {
            "no prefixes": (drop("windows_program_files_prefixes"), "own_check_creator_images"),
            "no names": (drop("windows_names"), "own_check_creator_images"),
            "empty prefixes": (images("windows_program_files_prefixes", []), "windows_program_files_prefixes"),
            "empty names": (images("windows_names", []), "windows_names"),
            "an absolute prefix": (prefix("/program files/windowsapps/x_"), "windows_program_files_prefixes"),
            "a drive in a prefix": (prefix("c:/program files/windowsapps/x_"), "windows_program_files_prefixes"),
            "a drive-relative prefix": (prefix("c:windowsapps/x_"), "windows_program_files_prefixes"),
            "a backslash in a prefix": (prefix("windowsapps\\x_"), "windows_program_files_prefixes"),
            "a parent segment in a prefix": (prefix("../users/x_"), "windows_program_files_prefixes"),
            "a parent segment later in a prefix": (prefix("windowsapps/../x_"), "windows_program_files_prefixes"),
            "a parent as the last segment": (prefix("windowsapps/.."), "windows_program_files_prefixes"),
            "an empty segment in a prefix": (prefix("windowsapps//x_"), "windows_program_files_prefixes"),
            "no whole directory first": (prefix("e"), "windows_program_files_prefixes"),
            "an uppercase prefix": (prefix("WindowsApps/x_"), "windows_program_files_prefixes"),
            "a padded prefix": (prefix(" windowsapps/x_"), "windows_program_files_prefixes"),
            "a name with a separator": (name("bin/edamame.exe"), "windows_names"),
            "a name with a drive": (name("c:edamame.exe"), "windows_names"),
            "a name that is not an executable": (name("edamame.dll"), "windows_names"),
            "an uppercase name": (name("EDAMAME.exe"), "windows_names"),
            "the extension alone": (name(".exe"), "windows_names"),
        }
        for case, (mutate, reason) in cases.items():
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, case)
                self.assertIn(reason, result.stdout, case)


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


DROP = object()


class AgentIdentityPaths(unittest.TestCase):
    """`agent_identity_paths`: a needle names one agent only, wherever it
    appears, and an agent's scope patterns are globs that name it."""

    def test_the_published_needles_are_in_no_unrelated_name(self):
        needles = json.loads(VISIBILITY.read_text())["agent_identity_paths"]["lineage_needles"]
        innocent = [
            "/usr/bin/pip", "/usr/local/bin/pip3.12 install requests", "/home/pi/projects/x",
            "/opt/api/server", "/home/dev/raspberry-pi/main.py", "/usr/bin/pipx run black",
            "/home/dev/projects/pi/main.py", "/opt/decline/bin", "/usr/bin/incline-tools",
            "c:\\users\\dev\\pi.exe", "/home/dev/paseo-de-gracia/notes.txt", "/usr/bin/python3",
            "/applications/mipaseo.app/contents/macos/mipaseo", "curl https://elpaseo.app/menu",
        ]
        for text in innocent:
            for entry in needles:
                self.assertNotIn(entry["needle"], text)

    def test_the_desktop_application_of_cline_is_attributed_to_it(self):
        # Its programs are not called like the command. Each is named with
        # the folder its installation has: a program that is only called like
        # one of them is not Cline's.
        paths = json.loads(VISIBILITY.read_text())["agent_identity_paths"]
        own = [
            "/usr/bin/cline-app", "/usr/bin/cline-cli",
            "/Applications/Cline.app/Contents/MacOS/cline-app",
            "/Users/dev/Applications/Cline.app/Contents/MacOS/cline-cli",
            "C:\\Users\\dev\\AppData\\Local\\Cline\\cline-app.exe",
            "C:\\Users\\dev\\AppData\\Local\\Cline\\cline-cli.exe",
        ]
        others = [
            "/home/dev/bin/cline-app", "/usr/bin/cline-app-notes", "/usr/local/bin/cline-cli",
            "/Applications/Not Cline.app/Contents/MacOS/cline-app",
            "C:\\Users\\dev\\AppData\\Local\\Cline Notes\\cline-app.exe",
            "C:\\Tools\\cline-cli.exe",
        ]

        def plain(text):
            return text.replace("\\", "/").lower()

        for key in ("scope_lineage_paths", "scope_parent_paths"):
            patterns = [plain(pattern) for pattern in paths[key]["cline"]]
            for text in own + others:
                self.assertEqual(
                    any(fnmatch.fnmatchcase(plain(text), pattern) for pattern in patterns),
                    text in own, f"{key}: {text}")
        needles = [entry["needle"] for entry in paths["lineage_needles"]
                   if entry["agent_type"] == "cline"]
        for text in own:
            self.assertTrue(any(needle in text.lower() for needle in needles), text)

    def test_refused_values_name_their_key(self):
        def needle(text, agent, at=None, with_store=False):
            def mutate(data):
                needles = data["agent_identity_paths"]["lineage_needles"]
                needles.insert(len(needles) if at is None else at,
                               {"needle": text, "agent_type": agent, "with_store": with_store})
            return mutate

        def runtimes(*names):
            def mutate(data):
                data["agent_identity_paths"]["title_runtimes"] = list(names)
            return mutate

        def scope(key, agent, pattern):
            def mutate(data):
                data["agent_identity_paths"][key][agent].append(pattern)
            return mutate

        def drop(key):
            def mutate(data):
                del data["agent_identity_paths"][key]
            return mutate

        cases = {
            "a two-letter needle": (needle("pi", "pi"), "too short"),
            "a two-letter path": (needle("/pi", "pi"), "too short"),
            "a bare word of an agent's name": (needle("cline", "cline"), "too short"),
            "a needle in upper case": (needle("Paseo.app", "paseo"), "lower case"),
            "an unknown agent": (needle("node_modules/other/", "other"), "not an agent"),
            "a repeated needle": (needle("pi-coding-agent", "pi"), "listed twice"),
            "a needle behind the one it contains": (
                needle("/.cline/data/", "pi"), "never reached"),
            "a bare image name on any host": (needle("image:cline", "cline"), "store only"),
            "a title on any host": (needle("title:cline", "cline"), "store only"),
            "an empty title": (needle("title:", "pi", with_store=True), "must hold a name"),
            "a script on any host": (needle("script:bin/cline", "cline"), "store only"),
            "a script of any directory": (
                needle("script:src/pi", "pi", with_store=True), "bin/ or .bin/"),
            "an interpreter as a script": (
                needle("script:bin/node", "pi", with_store=True), "agent's own name"),
            "a script without a name": (
                needle("script:bin/", "pi", with_store=True), "agent's own name"),
            "an interpreter as an image": (
                needle("image:node", "pi", with_store=True), "agent's own name"),
            "a repeated title": (needle("title:pi", "pi", with_store=True), "listed twice"),
            "a with_store that is no flag": (
                needle("some-long-needle", "pi", with_store="yes"), "true or false"),
            "a shell among the runtimes": (runtimes("node", "bash"), "JavaScript runtimes"),
            "no runtime": (runtimes(), "title_runtimes"),
            "a substring scope": (scope("scope_parent_paths", "pi", "pi"), "must start with"),
            "a scope of a two-letter name": (
                scope("scope_parent_paths", "pi", "*/pi"), "three letters"),
            "an interpreter in the lineage": (
                scope("scope_lineage_paths", "pi", "*/node"), "interpreter"),
            "a lineage path no parent path holds": (
                scope("scope_lineage_paths", "pi", "*/pi-other/*"), "parent paths"),
            "a missing list": (drop("scope_lineage_paths"), "agent_identity_paths"),
        }
        for name, (mutate, reason) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_visibility_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(reason, result.stdout, name)

    def test_the_model_traffic_names_every_agent(self):
        for agent in ("cline", "paseo", "pi"):
            def mutate(data, agent=agent):
                del data["agent_llm_traffic"][agent]
            with self.subTest(agent=agent), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_visibility_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, agent)
                self.assertIn(agent, result.stdout, agent)

    def test_an_account_endpoint_is_exact_and_declared(self):
        def edit(agent, value):
            def mutate(data):
                data["agent_account_model_endpoints"][agent] = value
            return mutate

        for mutate, message in (
            (edit("codex", ["chatgpt.example:443"]), "is not in llm_hosts"),
            (edit("codex", ["api.openai.com:443"]), "already in provider_endpoints"),
            (edit("codex", ["*.chatgpt.com:443"]), "lowercase host:port"),
            (edit("codex", ["chatgpt.com"]), "lowercase host:port"),
            (edit("codex", []), "non-empty list"),
            (edit("no_such_agent", ["chatgpt.com:443"]), "no such agent"),
        ):
            with self.subTest(message=message), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_visibility_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, message)
                self.assertIn(message, result.stdout, message)


class AgentStopPlans(unittest.TestCase):
    """`agent_stop_plans`: a plan names the programs that are stopped, so
    every way it could name a program that is not the agent's is refused,
    and the refusal names what is wrong."""

    PLATFORMS = {"linux", "macos", "windows"}

    # The platforms each agent's stop was measured on, with real installs:
    # the agent's processes were listed and nothing else, the stop ended
    # them and nothing else. A client acts on a plan only on these
    # platforms, so a change here is a measurement: this table and the
    # published file move together.
    VALIDATED = {
        "claude_code": ["linux", "macos", "windows"],
        "claude_desktop": ["macos", "windows"],
        "cline": ["linux", "macos", "windows"],
        "codex": ["linux", "macos", "windows"],
        "cursor": ["linux", "macos", "windows"],
        "grok": ["linux", "macos", "windows"],
        "hermes": ["linux", "macos", "windows"],
        "openclaw": ["linux", "macos", "windows"],
        "paseo": ["linux", "macos", "windows"],
        "pi": ["linux", "macos", "windows"],
    }

    def test_the_published_plans_validate(self):
        with tempfile.TemporaryDirectory() as directory:
            result = run_validator(resigned_visibility_copy(directory, lambda data: None))
            self.assertEqual(result.returncode, 0, result.stdout[-2000:])

    def test_the_published_plans_cover_every_agent_and_keep_the_roles_apart(self):
        plans = json.loads(VISIBILITY.read_text())["agent_stop_plans"]
        params = json.loads(PARAMS.read_text())
        self.assertEqual(set(plans), set(params["agent_process_names"]))
        runtimes = set(params["script_runtime_basenames"])
        for agent, plan in plans.items():
            by_role = {
                role: {platform for entry in plan[role] for platform in entry["platforms"]}
                for role in ("separable", "host")
            }
            self.assertFalse(by_role["separable"] & by_role["host"], agent)
            self.assertTrue(by_role["separable"] | by_role["host"], agent)
            # A plan is validated where its stop was measured and nowhere
            # else; every plan says what is still to measure, and none stops
            # a process of another account's administrator.
            self.assertEqual(plan["validated_platforms"], self.VALIDATED.get(agent, []), agent)
            self.assertTrue(plan["to_measure"], agent)
            self.assertIs(plan["include_privileged"], False, agent)
            self.assertEqual(plan["signers"], params["agent_code_signers"].get(agent, []), agent)
            for role in ("separable", "host"):
                for entry in plan[role]:
                    named = set(entry["names"]) & runtimes
                    if named:
                        self.assertEqual(named, set(entry["names"]), agent)
                        self.assertTrue(
                            entry["path_needles"] or entry["script_needles"] or entry["titles"],
                            f"{agent}: a runtime named without evidence")

    def test_the_title_pi_is_read_on_one_runtime_and_only_where_a_title_shows(self):
        # Two letters any program may choose: nothing wider than what the
        # agent really runs as.
        plan = json.loads(VISIBILITY.read_text())["agent_stop_plans"]["pi"]
        titled = [entry for entry in plan["separable"] + plan["host"] if entry["titles"]]
        self.assertEqual(titled, [{
            "names": ["node"], "platforms": ["linux", "macos"], "titles": ["pi", "pi-rpc"],
            "path_needles": [], "path_excludes": [], "script_needles": [],
        }])

    def test_hermes_is_known_by_its_own_folders(self):
        # Other programs have that name.
        plan = json.loads(VISIBILITY.read_text())["agent_stop_plans"]["hermes"]
        named = [entry for entry in plan["separable"] if entry["names"] == ["hermes"]]
        self.assertEqual(
            {name for entry in named for name in entry["platforms"]}, self.PLATFORMS)
        for entry in named:
            self.assertTrue(entry["path_needles"])
            for path in ("/usr/local/bin/hermes", "/home/u/.cargo/bin/hermes", "/usr/bin/hermes",
                         "/home/u/app/node_modules/hermes-engine/linux64-bin/hermes",
                         "c:/tools/hermes.exe"):
                self.assertFalse(any(needle in path for needle in entry["path_needles"]), path)

    def test_the_terminal_agent_of_cursor_ends_with_the_editor(self):
        # Beside the editor, not as a program of its own: a stop leaves the
        # host programs open while a separable one runs.
        plan = json.loads(VISIBILITY.read_text())["agent_stop_plans"]["cursor"]
        self.assertEqual(plan["separable"], [])
        terminal = [entry for entry in plan["host"] if entry["names"] == ["node"]]
        self.assertEqual(len(terminal), 1)
        self.assertEqual(set(terminal[0]["platforms"]), self.PLATFORMS)
        for evidence in ("path_needles", "script_needles"):
            self.assertEqual(terminal[0][evidence],
                             ["/cursor-agent/versions/", "/caskroom/cursor-cli/"])

    def test_codex_is_known_by_the_names_of_its_releases(self):
        # The vendor's releases, and WinGet's package of them, name the
        # program after the system it is for.
        entry = json.loads(VISIBILITY.read_text())["agent_stop_plans"]["codex"]["separable"][0]
        self.assertEqual(
            set(entry["names"]),
            {"codex"} | {f"codex-{cpu}-{system}" for cpu in ("aarch64", "x86_64")
                         for system in ("apple-darwin", "pc-windows-msvc", "unknown-linux-musl")})
        self.assertEqual(set(entry["platforms"]), self.PLATFORMS)

    def test_the_detection_knows_the_programs_of_codex_and_cline_a_stop_ends(self):
        # The same product under each name of its programs: one that is
        # stopped as an agent is an agent for the detection too.
        plans = json.loads(VISIBILITY.read_text())["agent_stop_plans"]
        known = json.loads(PARAMS.read_text())["agent_process_names"]
        for agent in ("cline", "codex"):
            own = {name for entry in plans[agent]["separable"] + plans[agent]["host"]
                   if not entry["script_needles"] for name in entry["names"]}
            self.assertEqual(own - set(known[agent]), set(), agent)

    def test_on_macos_a_name_alone_is_no_evidence_of_these_agents(self):
        # Their native programs are in the vendor's package or application.
        plans = json.loads(VISIBILITY.read_text())["agent_stop_plans"]
        for agent in ("cline", "hermes", "openclaw", "paseo", "pi"):
            for entry in plans[agent]["separable"] + plans[agent]["host"]:
                if "macos" in entry["platforms"] and entry["names"] not in (["hermes agent"], ["pi-coding-agent"]):
                    self.assertTrue(
                        entry["path_needles"] or entry["script_needles"] or entry["titles"],
                        f"{agent}: {entry['names']}")

    def test_the_agent_inside_an_editor_closes_no_editor(self):
        # The editor extension carries the vendor's packages (@cline/...) and
        # starts a background program from them: no evidence of the terminal
        # agent. No program that hosts it is ever stopped for it.
        plan = json.loads(VISIBILITY.read_text())["agent_stop_plans"]["cline"]
        self.assertEqual(plan["host"], [])
        inside = ("/home/u/.vscode/extensions/saoudrizwan.claude-dev-4.1.30/dist/plugin-runtime/"
                  "node_modules/@cline/core/dist/hub/daemon/entry.js")
        for entry in plan["separable"]:
            for needle in entry["path_needles"] + entry["script_needles"]:
                self.assertNotIn(needle, inside)

    def test_the_desktop_application_of_cline_is_named_in_its_own_folders(self):
        # The names alone would take any program called like them, the folders
        # alone whatever else is there: both are asked for, on each system.
        plan = json.loads(VISIBILITY.read_text())["agent_stop_plans"]["cline"]
        application = {
            entry["platforms"][0]: entry for entry in plan["separable"]
            if "cline-app" in entry["names"]}
        self.assertEqual(
            {platform: entry["path_needles"] for platform, entry in application.items()},
            {"linux": ["/usr/bin/cline-app", "/usr/bin/cline-cli"],
             "macos": ["/cline.app/contents/macos/"],
             "windows": ["/appdata/local/cline/"]})
        for entry in application.values():
            self.assertEqual(entry["names"], ["cline-app", "cline-cli"])
            self.assertEqual(len(entry["platforms"]), 1)
            self.assertFalse(entry["path_excludes"] + entry["script_needles"] + entry["titles"])

    def test_accepted_forms(self):
        def measured(data):
            plan = data["agent_stop_plans"]["hermes"]
            plan["validated_platforms"] = ["linux", "macos", "windows"]
            plan["to_measure"] = []

        def measured_in_part(data):
            data["agent_stop_plans"]["hermes"]["validated_platforms"] = ["linux"]

        def one_platform(data):
            # The editor is the host where nothing tells its agent process
            # apart, and only there.
            plan = data["agent_stop_plans"]["cursor"]
            plan["host"][0]["platforms"] = ["windows"]

        def privileged(data):
            data["agent_stop_plans"]["openclaw"]["include_privileged"] = True

        cases = {
            "a plan measured everywhere, with nothing left to measure": measured,
            "a plan measured on one platform": measured_in_part,
            "a host on one platform only": one_platform,
            "a plan that takes an administrator's process": privileged,
        }
        for name, mutate in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_visibility_copy(directory, mutate))
                self.assertEqual(result.returncode, 0, f"{name}: {result.stdout[-1500:]}")

    def test_refused_values_name_their_key(self):
        def plan(agent, change):
            def mutate(data):
                change(data["agent_stop_plans"][agent])
            return mutate

        def entry(agent, role, index, key, value):
            def mutate(data):
                data["agent_stop_plans"][agent][role][index][key] = value
            return mutate

        def set_key(key, value):
            def change(target):
                if value is DROP:
                    del target[key]
                else:
                    target[key] = value
            return change

        def drop_plan(agent):
            def mutate(data):
                del data["agent_stop_plans"][agent]
            return mutate

        def unknown_agent(data):
            data["agent_stop_plans"]["other"] = json.loads(
                json.dumps(data["agent_stop_plans"]["hermes"]))

        def drop_all(data):
            del data["agent_stop_plans"]

        def extra_entry_key(data):
            data["agent_stop_plans"]["hermes"]["separable"][0]["signal"] = "kill"

        def other_agents_signers(data):
            plans = data["agent_stop_plans"]
            plans["cline"]["signers"] = json.loads(json.dumps(plans["claude_code"]["signers"]))

        def both_roles(data):
            # The editor's extension process as the agent's own program, on
            # a platform where the editor is the host.
            data["agent_stop_plans"]["cursor"]["separable"].append({
                "platforms": ["macos"], "names": ["cursor helper (plugin)"],
                "path_needles": [], "path_excludes": [],
                "script_needles": [], "titles": [],
            })

        def host_beside_separable(data):
            # The whole application as the host of an agent that also has
            # programs of its own on the same platform.
            plans = data["agent_stop_plans"]
            plans["codex"]["host"].append({
                "platforms": ["macos"], "names": ["codex"],
                "path_needles": ["/codex.app/contents/macos/"], "path_excludes": [],
                "script_needles": [], "titles": [],
            })

        def empty_plan(data):
            plan = data["agent_stop_plans"]["hermes"]
            plan["separable"] = []
            plan["host"] = []

        def same_place(data):
            target = data["agent_stop_plans"]["claude_desktop"]["host"][0]
            target["path_excludes"] = list(target["path_needles"])

        cases = {
            "an agent without a plan": (drop_plan("pi"), "one plan per agent"),
            "a plan for no agent": (unknown_agent, "one plan per agent"),
            "no plans": (drop_all, "agent_stop_plans"),
            "a plan without a field": (
                plan("hermes", set_key("to_measure", DROP)), "must hold exactly"),
            "a plan with a field of its own": (
                plan("hermes", set_key("signal", "kill")), "must hold exactly"),
            "an entry with a field of its own": (extra_entry_key, "must hold exactly"),
            "an entry without a field": (
                entry("hermes", "separable", 0, "titles", None), "must be a list"),
            "a plan that stops nothing": (empty_plan, "at least one entry"),
            "include_privileged that is no flag": (
                plan("hermes", set_key("include_privileged", "no")), "true or false"),
            "one platform under both roles": (both_roles, "both separable and host"),
            "a host beside the agent's own programs": (
                host_beside_separable, "both separable and host"),
            "an unknown platform": (
                entry("hermes", "separable", 0, "platforms", ["ios"]), "platforms"),
            "no platform": (entry("hermes", "separable", 0, "platforms", []), "platforms"),
            "a platform listed twice": (
                entry("hermes", "separable", 0, "platforms", ["linux", "linux"]),
                "must not repeat"),
            "no name": (entry("hermes", "separable", 0, "names", []), "must not be empty"),
            "a name in upper case": (
                entry("hermes", "separable", 0, "names", ["Hermes"]), "lower case"),
            "a name with its extension": (
                entry("hermes", "separable", 0, "names", ["hermes.exe"]), "own program name"),
            "a name with a path": (
                entry("hermes", "separable", 0, "names", ["bin/hermes"]), "own program name"),
            "a one-letter name": (
                entry("hermes", "separable", 0, "names", ["h"]), "own program name"),
            "a program of ours": (
                entry("hermes", "separable", 0, "names", ["edamame_posture"]),
                "own program name"),
            "a system process": (
                entry("hermes", "separable", 0, "names", ["sshd"]), "own program name"),
            "a session root": (
                entry("hermes", "separable", 0, "names", ["gnome-shell"]), "own program name"),
            "what carries a remote session": (
                entry("hermes", "separable", 0, "names", ["sshd-session"]), "own program name"),
            "a terminal multiplexer": (
                entry("hermes", "separable", 0, "names", ["tmux"]), "own program name"),
            "a shell": (
                entry("hermes", "separable", 0, "names", ["conhost"]), "own program name"),
            "a shell as a runtime, with its evidence": (
                entry("hermes", "separable", 1, "names", ["bash"]), "own program name"),
            "a script runtime by its name alone": (
                entry("cline", "separable", 0, "names", ["python"]), "without evidence"),
            "a script runtime whose evidence is dropped": (
                entry("cline", "separable", 1, "script_needles", []), "without evidence"),
            "a script runtime beside a program": (
                entry("hermes", "separable", 1, "names", ["python", "hermes-cli"]),
                "mixes a script runtime"),
            "a script needle for a program": (
                entry("hermes", "separable", 0, "script_needles", ["/hermes-agent/"]),
                "script runtime only"),
            "a title for a runtime that sets none": (
                entry("hermes", "separable", 1, "titles", ["hermes"]), "title_runtimes"),
            "a runtime's name as a title": (
                entry("pi", "separable", 1, "titles", ["node"]), "not a title"),
            "a needle with a backslash": (
                entry("claude_desktop", "host", 1, "path_needles", ["\\anthropicclaude\\app-"]),
                "written with '/'"),
            "a needle with a wildcard": (
                entry("claude_desktop", "host", 0, "path_needles", ["/claude*.app/contents/"]),
                "without a wildcard"),
            "a needle in upper case": (
                entry("claude_desktop", "host", 0, "path_needles", ["/Claude.app/Contents/MacOS/"]),
                "lower case"),
            "a needle that is one short word": (
                entry("claude_desktop", "host", 0, "path_needles", ["/app/"]), "too short"),
            "a needle without a directory": (
                entry("hermes", "separable", 1, "script_needles", ["hermes-agent"]), "too short"),
            "a place asked for and excluded": (same_place, "excludes the same place"),
            "two agents, one program": (
                entry("claude_code", "separable", 0, "path_excludes", []),
                "two agents never share a program"),
            "two agents, one program, one platform not kept apart": (
                entry("claude_code", "separable", 0, "path_excludes",
                      ["/claude.app/contents/macos/"]),
                "two agents never share a program"),
            "two agents, one program, one of two places kept apart": (
                entry("claude_code", "separable", 0, "path_excludes",
                      ["/claude.app/contents/macos/", "/anthropicclaude/app-"]),
                "two agents never share a program"),
            "two agents, one script": (
                entry("cline", "separable", 1, "script_needles", ["node_modules/openclaw/"]),
                "two agents never share a program"),
            "signers dropped": (plan("claude_code", set_key("signers", [])), "agent_code_signers"),
            "another agent's signers": (other_agents_signers, "agent_code_signers"),
            "an unknown validated platform": (
                plan("hermes", set_key("validated_platforms", ["ios"])), "validated_platforms"),
            "nothing to measure on a plan not measured": (
                plan("hermes", lambda target: target.update(
                    validated_platforms=[], to_measure=[])), "still to measure"),
            "nothing to measure on a plan measured in part": (
                plan("hermes", lambda target: target.update(
                    validated_platforms=["linux"], to_measure=[])), "still to measure"),
            "an empty note": (plan("hermes", set_key("to_measure", ["  "])), "to_measure"),
        }
        for name, (mutate, reason) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_visibility_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(reason, result.stdout, name)

    def test_the_plans_need_the_agents_list_beside_them(self):
        with tempfile.TemporaryDirectory() as directory:
            path = resigned_visibility_copy(directory, lambda data: None)
            (path.parent / "cve-detection-params-db.json").unlink()
            result = run_validator(path)
            self.assertNotEqual(result.returncode, 0)


class McpCredentialMarkers(unittest.TestCase):
    """`mcp_credential_markers.env_key_words`: the needles that count as a
    whole word only."""

    def test_pat_is_a_word_and_stays_a_needle(self):
        markers = json.loads(VISIBILITY.read_text())["mcp_credential_markers"]
        self.assertEqual(markers["env_key_words"], ["PAT"])
        self.assertIn("PAT", markers["env_key_needles"])

    def test_refused_words(self):
        def words(value):
            def mutate(data):
                data["mcp_credential_markers"]["env_key_words"] = value
            return mutate

        def drop(data):
            del data["mcp_credential_markers"]["env_key_words"]

        cases = {
            "no needle": words(["PASS"]),
            "lowercase": words(["pat"]),
            "more than a word": words(["API_KEY"]),
            "no list": drop,
        }
        for name, mutate in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_visibility_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn("env_key_words", result.stdout, name)


class CredentialBackups(unittest.TestCase):
    """The copies an editor or a person leaves beside a credential file of
    Cline are credential files too."""

    def test_a_copy_is_named_where_the_file_is(self):
        data = json.loads((ROOT / "sensitive-paths-db.json").read_text())
        for names in (data["common_patterns"], data["labels"]["cline"]):
            files = [name for name in names if name.endswith(".json$") and "cline" in name.lower()]
            self.assertEqual(len(files), 3, files)
            for name in files:
                for ending in (".bak$", "~$", ".old$"):
                    self.assertIn(name.removesuffix("$") + ending, names)


class AgentEmbeddedHosts(unittest.TestCase):
    """`agent_embedded_hosts`: the editors an agent runs inside of are shown,
    so none of them is a program its stop plan stops."""

    def setUp(self):
        published = json.loads(VISIBILITY.read_text())
        self.plans = published["agent_stop_plans"]
        self.hosts = published["agent_embedded_hosts"]

    def refusal(self, change):
        value = json.loads(json.dumps(self.hosts))
        change(value)
        try:
            validate_models.validate_agent_embedded_hosts(value, "hosts", self.plans)
        except ValueError as error:
            return str(error)
        return None

    def test_the_published_editors(self):
        self.assertIsNone(self.refusal(lambda value: None))
        self.assertEqual(set(self.hosts), {"cline"})
        code = [editor for editor in self.hosts["cline"] if "code" in editor["names"]]
        self.assertEqual(len(code), 1)
        self.assertEqual(code[0]["platforms"], ["linux", "macos", "windows"])

    def test_what_is_refused(self):
        def field(key, items):
            return lambda value: value["cline"][0].update({key: items})

        cases = {
            "an agent without a plan": (
                lambda value: value.update(other=value["cline"]), "without a stop plan"),
            "no editor": (lambda value: value.update(cline=[]), "at least one editor"),
            "a key too many": (
                lambda value: value["cline"][0].update(titles=[]), "must hold exactly"),
            "no folder": (field("folders", []), "hosts.cline[0].folders"),
            "an unknown platform": (field("platforms", ["ios"]), "must name some of"),
            "a path as a name": (field("names", ["/usr/bin/code"]), "a program's name"),
            "a program that is stopped": (field("names", ["cline"]), "in the stop plan"),
            "a folder outside the home": (
                lambda value: value["cline"][0].update(
                    platforms=["linux"], folders=["/opt/editor/extensions/tool-*"]),
                "under the home"),
            "a folder that is every extension": (
                field("folders", ["~/.vscode/extensions/*"]), "too short"),
        }
        for name, (change, reason) in cases.items():
            with self.subTest(case=name):
                self.assertIn(reason, self.refusal(change) or "accepted")

    def test_the_command_refuses_a_file_without_the_list(self):
        def mutate(data):
            del data["agent_embedded_hosts"]

        with tempfile.TemporaryDirectory() as directory:
            result = run_validator(resigned_visibility_copy(directory, mutate))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("agent_embedded_hosts", result.stdout)


class AgentStopServices(unittest.TestCase):
    """`agent_stop_services`: a service is ended with an agent, so every way
    an entry could name another product's service is refused."""

    def setUp(self):
        published = json.loads(VISIBILITY.read_text())
        self.plans = published["agent_stop_plans"]
        self.services = published["agent_stop_services"]

    def refusal(self, change):
        value = json.loads(json.dumps(self.services))
        change(value)
        try:
            validate_models.validate_agent_stop_services(value, "services", self.plans)
        except ValueError as error:
            return str(error)
        return None

    def test_the_published_services(self):
        self.assertIsNone(self.refusal(lambda value: None))
        self.assertEqual(self.services, {"claude_desktop": [{
            "platforms": ["windows"],
            "names": ["CoworkVMService"],
            "image_needles": ["/windowsapps/claude_"],
        }]})

    def test_no_service_is_a_valid_list(self):
        self.assertIsNone(self.refusal(lambda value: value.clear()))

    def test_what_is_refused(self):
        def field(key, items):
            return lambda value: value["claude_desktop"][0].update({key: items})

        def another_agent_with_the_service(value):
            value["paseo"] = [dict(
                value["claude_desktop"][0], names=["coworkvmservice"],
                image_needles=["/paseo/paseo-svc.exe"])]

        cases = {
            "an agent without a plan": (
                lambda value: value.update(other=value["claude_desktop"]), "without a stop plan"),
            "no service": (lambda value: value.update(claude_desktop=[]), "at least one service"),
            "a key too many": (
                lambda value: value["claude_desktop"][0].update(start=True), "must hold exactly"),
            "no evidence": (field("image_needles", []), "services.claude_desktop[0].image_needles"),
            "no name": (field("names", []), "services.claude_desktop[0].names"),
            "a system without such services": (field("platforms", ["linux"]), "must name some of"),
            "a path as a name": (field("names", ["C:/cowork-svc.exe"]), "the name of a service"),
            "every service": (field("names", ["Cowork*"]), "the name of a service"),
            "a service of ours": (field("names", ["edamame_helper"]), "the name of a service"),
            "a needle in upper case": (
                field("image_needles", ["/WindowsApps/Claude_"]), "lower case"),
            "a needle with a backslash": (
                field("image_needles", ["\\windowsapps\\claude_"]), "lower case"),
            "every packaged program": (field("image_needles", ["/windowsapps/"]), "in no place"),
            "a program of the system": (
                field("image_needles", ["/windows/system32/"]), "in no place"),
            "one service, two agents": (another_agent_with_the_service, "both name the service"),
        }
        for name, (change, reason) in cases.items():
            with self.subTest(case=name):
                self.assertIn(reason, self.refusal(change) or "accepted")

    def test_an_agent_the_clients_have_no_code_for_has_none(self):
        value = {"newcomer": self.services["claude_desktop"]}
        plans = {"newcomer": self.plans["claude_desktop"]}
        with self.assertRaisesRegex(ValueError, "no code for this agent"):
            validate_models.validate_agent_stop_services(value, "services", plans)

    def test_the_command_refuses_a_file_without_the_list(self):
        def mutate(data):
            del data["agent_stop_services"]

        with tempfile.TemporaryDirectory() as directory:
            result = run_validator(resigned_visibility_copy(directory, mutate))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("agent_stop_services", result.stdout)


class AgentOpenedBrowsers(unittest.TestCase):
    """`agent_opened_browsers`: a stop of an agent leaves such a browser
    alone, so an entry that could be a program of an agent, or a browser a
    program drives, is refused."""

    def setUp(self):
        published = json.loads(VISIBILITY.read_text())
        self.plans = published["agent_stop_plans"]
        self.browsers = published["agent_opened_browsers"]

    def refusal(self, change):
        value = json.loads(json.dumps(self.browsers))
        change(value)
        try:
            validate_models.validate_agent_opened_browsers(value, "opened", self.plans)
        except ValueError as error:
            return str(error)
        return None

    def test_the_published_browsers(self):
        self.assertIsNone(self.refusal(lambda value: None))

    def test_what_is_refused(self):
        def field(key, items):
            return lambda value: value["browsers"][0].update({key: items})

        cases = {
            "no browser": (lambda value: value.update(browsers=[]), "at least one browser"),
            "a key too many": (lambda value: value.update(more=[]), "must hold exactly"),
            "a key of a browser missing": (
                lambda value: value["browsers"][0].pop("folders"), "must hold exactly"),
            "no folder": (field("folders", []), "opened.browsers[0].folders"),
            "a system that starts it itself": (field("platforms", ["macos"]), "some of"),
            "a path as a name": (field("names", ["c:/msedge.exe"]), "a program's name"),
            "a program of an agent": (field("names", ["claude"]), "stop plan of an agent"),
            "a folder of the user": (field("folders", ["/users/dev/edge/"]), "below one of"),
            "every program": (field("folders", ["/program files/"]), "below one of"),
            "a folder on the way up": (
                field("folders", ["/program files/edge/../x/"]), "below one of"),
            "a part of a name": (field("folders", ["/program files/edge"]), "below one of"),
            "a folder of the other system": (field("folders", ["/opt/edge/"]), "below one of"),
            "a browser a program drives": (
                lambda value: value["arguments"].append("--remote-debugging-pipe"),
                "not known to open a page"),
            "an argument with a value": (
                lambda value: value["arguments"].append("--user-data-dir=x"),
                "not known to open a page"),
        }
        for name, (change, reason) in cases.items():
            with self.subTest(case=name):
                self.assertIn(reason, self.refusal(change) or "accepted")

    def test_the_command_refuses_a_file_without_the_list(self):
        def mutate(data):
            del data["agent_opened_browsers"]

        with tempfile.TemporaryDirectory() as directory:
            result = run_validator(resigned_visibility_copy(directory, mutate))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("agent_opened_browsers", result.stdout)


class AgentFolders(unittest.TestCase):
    """`agent_folders`: an always-allowed folder is one no list has to name,
    so an entry that would cover somebody's own files is refused, and so is a
    tool whose arguments do not say which file was used."""

    def setUp(self):
        self.published = json.loads(VISIBILITY.read_text())["agent_folders"]

    def refusal(self, change):
        value = json.loads(json.dumps(self.published))
        change(value)
        try:
            validate_models.validate_agent_folders(value, "folders")
        except ValueError as error:
            return str(error)
        return None

    def test_the_published_folders(self):
        self.assertIsNone(self.refusal(lambda value: None))
        # Its records name no file: it is listed, and not measured.
        self.assertEqual(self.published["file_calls"]["paseo"], [])
        # A person saves files in these programs too.
        for agent in ("cursor", "cline", "claude_desktop", "paseo"):
            self.assertNotIn(agent, self.published["file_changes"])

    def test_what_is_refused(self):
        def own(folder, platform="common"):
            return lambda value: value["agent_folders"]["codex"][platform].append(folder)

        def call(**fields):
            return lambda value: value["file_calls"]["codex"][0].update(fields)

        cases = {
            "a key too many": (lambda value: value.update(other=[]), "must hold exactly"),
            "the home": (own("~"), "must be a folder below the home"),
            "the home with a slash": (own("~/"), "must be a folder below the home"),
            "everything": (own("/", "linux"), "must be a folder below the home"),
            "every folder of the home": (own("~/*"), "folders it does not name"),
            "every folder somewhere": (own("~/Work/*"), "folders it does not name"),
            "any depth": (own("~/.codex/**"), "must not hold"),
            "a way up": (own("~/.codex/../Work"), "must not hold"),
            "a person's documents": (own("~/Documents"), "not a folder of an agent"),
            "the data of every application": (
                own("~/Library/Application Support", "macos"), "not a folder of an agent"),
            "a full path for every system": (own("/opt/codex"), "must be a folder below the home"),
            "a Windows path on Linux": (own("C:/Codex", "linux"), "must be a folder below"),
            "a backslash": (own("C:\\Codex", "windows"), "must be a folder below"),
            "a variable": (own("%APPDATA%/Codex", "windows"), "must be a folder below"),
            "the same folder twice": (own("~/.codex"), "different folders"),
            "an agent without its own folders": (
                lambda value: value["agent_folders"].pop("codex"), "must name the same agents"),
            "an unknown agent": (
                lambda value: value["file_calls"].update(newcomer=[]), "no reader for this agent"),
            "a shell": (call(tools=["shell"]), "names no folder"),
            "no tool": (call(tools=[]), "a list of different texts"),
            "an unknown kind of argument": (call(names="url"), "must be file, folder"),
            "an unknown act": (call(act="open"), "must be read, change or remove"),
            "a patch that reads": (call(act="read"), "a patch changes files"),
            "changes of an unknown agent": (
                lambda value: value["file_changes"].append("newcomer"), "not in file_calls"),
            "a mount without a session": (
                lambda value: value["machine_mounts"].update(claude_desktop="/sessions/mnt"),
                "one '*'"),
            "no temporary folder on a system": (
                lambda value: value["temporary_folders"].update(linux=[]), "no folder on linux"),
        }
        for name, (change, reason) in cases.items():
            with self.subTest(case=name):
                self.assertIn(reason, self.refusal(change) or "accepted")

    def test_the_command_refuses_a_file_without_them(self):
        def mutate(data):
            del data["agent_folders"]

        with tempfile.TemporaryDirectory() as directory:
            result = run_validator(resigned_visibility_copy(directory, mutate))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("agent_folders", result.stdout)


class AgentQuarantinePlans(unittest.TestCase):
    """`agent_quarantine_plans`: a plan names the files whose execute
    permission is taken away, so every way it could name a program that is
    not the agent's is refused, and the refusal names what is wrong."""

    KEY = "agent_quarantine_plans"

    # The platforms each agent's quarantine was measured on, with real
    # installs. A client locks nothing on the others, so a change here is a
    # measurement: this table and the published file move together.
    VALIDATED = {
        "claude_code": ["linux", "macos", "windows"],
        "claude_desktop": ["macos", "windows"],
        "cline": ["linux", "macos", "windows"],
        "codex": ["linux", "macos", "windows"],
        "cursor": ["linux", "macos", "windows"],
        "grok": ["linux", "macos", "windows"],
        "hermes": ["linux", "macos", "windows"],
        "paseo": ["linux", "macos"],
        "pi": ["linux", "macos"],
    }

    @classmethod
    def setUpClass(cls):
        cls.published = json.loads(VISIBILITY.read_text())
        cls.params = json.loads(PARAMS.read_text())

    def refusal(self, mutate, own=("qtool",)):
        """What the validator says of the published plans, as measured nowhere,
        after `mutate`, where the stop plan of pi names the programs `own`
        without more evidence."""
        plans = json.loads(json.dumps(self.published[self.KEY]))
        for plan in plans.values():
            plan["validated_platforms"] = []
        mutate(plans)
        stops = json.loads(json.dumps(self.published["agent_stop_plans"]))
        stops["pi"]["separable"].append(
            {"names": list(own), "script_needles": [], "titles": []})
        try:
            validate_models.validate_agent_quarantine_plans(plans, self.KEY, self.params, stops)
        except ValueError as error:
            return str(error)
        return None

    def refusal_of_entry(self, **fields):
        """What it says of one entry of a plan of its own, on Linux."""
        entry = {"platforms": ["linux"], "paths": [], "commands": [],
                 "needles": ["/qtool/versions/"], **fields}

        def mutate(plans):
            plans["pi"]["entries"] = [entry]
        return self.refusal(mutate)

    def test_the_published_plans_and_folders_validate(self):
        with tempfile.TemporaryDirectory() as directory:
            result = run_validator(resigned_visibility_copy(directory, lambda data: None))
            self.assertEqual(result.returncode, 0, result.stdout[-2000:])

    def test_the_published_plans_cover_the_agents_that_can_be_stopped(self):
        plans = self.published[self.KEY]
        self.assertEqual(set(plans), set(self.published["agent_stop_plans"]))
        for agent, plan in plans.items():
            self.assertEqual(plan["validated_platforms"], self.VALIDATED.get(agent, []), agent)
            self.assertTrue(plan["to_measure"], agent)
            self.assertIs(plan["lock_images"], True, agent)
            platforms = {name for entry in plan["entries"] for name in entry["platforms"]}
            self.assertLessEqual({"linux", "macos"}, platforms, agent)
            # A platform without an entry is one the notes speak of.
            if "windows" not in platforms:
                self.assertTrue(
                    any("Windows has no entry" in note for note in plan["to_measure"]), agent)

    def test_the_desktop_application_of_cline_is_locked_in_its_own_folders(self):
        plan = self.published[self.KEY]["cline"]
        entries = {entry["platforms"][0]: entry for entry in plan["entries"]
                   if any("cline-app" in path for path in entry["paths"])}
        self.assertEqual(
            {platform: entry["needles"] for platform, entry in entries.items()},
            {"linux": ["/usr/bin/cline-app", "/usr/bin/cline-cli"],
             "macos": ["/cline.app/contents/macos/"],
             "windows": ["/appdata/local/cline/"]})
        for entry in entries.values():
            self.assertEqual(entry["commands"], [])
            self.assertEqual({path.rsplit("/", 1)[1].removesuffix(".exe") for path in entry["paths"]},
                             {"cline-app", "cline-cli"})

    def test_a_file_bun_keeps_twice_is_listed_twice(self):
        # A file with a name the plan does not know is not locked.
        for agent, package in (("claude_code", "@anthropic-ai/claude-code"), ("codex", "@openai/codex")):
            for platform in ("linux", "windows"):
                paths = [path for entry in self.published[self.KEY][agent]["entries"]
                         if platform in entry["platforms"] for path in entry["paths"]]
                for folder in ("global/node_modules/", "cache/"):
                    self.assertTrue(any(path.startswith(f"~/.bun/install/{folder}{package}")
                                        for path in paths), f"{agent} {platform} {folder}")

    # Programs of the quarantine plans the stop plan does not name: each is a
    # script, or starts one, and what runs is the program of another place.
    STARTERS = {
        ("codex", "codex.js"), ("cursor", "cursor-agent"), ("cursor", "grok-build"), ("pi", "pi"),
    }

    def test_every_program_that_is_locked_is_one_the_stop_plan_names(self):
        # What is locked and never stopped would go on running.
        used = set()
        for agent, plan in self.published[self.KEY].items():
            stop = self.published["agent_stop_plans"][agent]
            for entry in plan["entries"]:
                for platform in entry["platforms"]:
                    names = {name for role in ("separable", "host") for other in stop[role]
                             if platform in other["platforms"] for name in other["names"]}
                    for path in entry["paths"] + entry["commands"]:
                        name = path.rsplit("/", 1)[-1].lower().removesuffix(".exe")
                        if name in names or "*" in name:
                            continue
                        self.assertIn((agent, name), self.STARTERS, f"{agent} {platform}: {path}")
                        used.add((agent, name))
        self.assertEqual(used, self.STARTERS)

    def test_the_command_refuses_a_file_without_its_keys_or_with_a_wrong_one(self):
        def drop(key):
            def mutate(data):
                del data[key]
            return mutate

        def a_runtime(data):
            data[self.KEY]["pi"]["entries"][0]["commands"] = ["node"]

        def a_relative_folder(data):
            data["agent_quarantine_command_folders"]["linux"][0] = "bin"

        cases = {
            "no plans": (drop(self.KEY), self.KEY),
            "no folders": (drop("agent_quarantine_command_folders"),
                           "agent_quarantine_command_folders"),
            "a runtime as a command": (a_runtime, "an agent's own program"),
            "a folder that is no full path": (a_relative_folder, "must be a full path"),
        }
        for name, (mutate, reason) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_visibility_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(reason, result.stdout, name)

    def test_accepted_forms(self):
        def measured(plans):
            plans["codex"]["validated_platforms"] = ["linux", "macos", "windows"]
            plans["codex"]["to_measure"] = []

        def measured_in_part(plans):
            plans["codex"]["validated_platforms"] = ["windows"]

        def no_images(plans):
            plans["codex"]["lock_images"] = False

        for name, mutate in {
            "a plan measured everywhere, with nothing left to measure": measured,
            "a plan measured on one platform": measured_in_part,
            "a plan that does not follow the running programs": no_images,
        }.items():
            with self.subTest(case=name):
                self.assertIsNone(self.refusal(mutate))
        for fields in (
            {"commands": ["qtool"]},
            {"commands": ["QTool-agent"]},
            {"paths": ["~/.local/share/qtool/versions/*"]},
            {"paths": ["~/a/*/lib/qtool-*/qtool"]},
            {"paths": ["/opt/QTool/qtool"]},
            {"platforms": ["macos"], "paths": ["/Applications/QTool.app/Contents/MacOS/QTool"]},
            {"platforms": ["windows"], "paths": ["C:/Program Files/QTool/QTool.exe"]},
            {"paths": ["/usr/share/qtool/bin/qtool"], "needles": ["/usr/share/qtool/"]},
            {"paths": ["/usr/bin/qtool"], "needles": ["/usr/bin/qtool"]},
            {"paths": ["/usr/local/bin/qtool"]},
            {"paths": ["/usr/lib/node_modules/qtool/bin/qtool"]},
        ):
            with self.subTest(fields=fields):
                self.assertIsNone(self.refusal_of_entry(**fields))

    def test_refused_plans_name_their_key(self):
        def plan(agent, **fields):
            return lambda plans: plans[agent].update(fields)

        def drop_field(plans):
            del plans["pi"]["to_measure"]

        def drop_entry_field(plans):
            del plans["pi"]["entries"][0]["commands"]

        def extra_entry_field(plans):
            plans["pi"]["entries"][0]["names"] = ["pi"]

        def unknown_agent(plans):
            plans["other"] = json.loads(json.dumps(plans["pi"]))

        cases = {
            "an agent without a plan": (lambda plans: plans.pop("pi"), "one plan per agent"),
            "a plan for no agent": (unknown_agent, "one plan per agent"),
            "a plan without a field": (drop_field, "must hold exactly"),
            "a plan with a field of its own": (plan("pi", signers=[]), "must hold exactly"),
            "an entry without a field": (drop_entry_field, "must hold exactly"),
            "an entry with a field of its own": (extra_entry_field, "must hold exactly"),
            "a plan that locks nothing": (plan("pi", entries=[]), "at least one entry"),
            "lock_images that is no flag": (plan("pi", lock_images="no"), "true or false"),
            "an unknown validated platform": (
                plan("codex", validated_platforms=["ios"]), "validated_platforms"),
            "validated where the plan has no entry": (
                plan("pi", validated_platforms=["windows"]), "validated_platforms"),
            "nothing to measure on a plan not measured": (
                plan("codex", to_measure=[]), "still to measure"),
            "nothing to measure on a plan measured in part": (
                plan("codex", to_measure=[], validated_platforms=["linux"]), "still to measure"),
            "an empty note": (plan("pi", to_measure=["  "]), "to_measure"),
        }
        for name, (mutate, reason) in cases.items():
            with self.subTest(case=name):
                self.assertIn(reason, self.refusal(mutate) or "accepted")
        with self.assertRaisesRegex(ValueError, "beside this file"):
            validate_models.validate_agent_quarantine_plans(
                self.published[self.KEY], self.KEY, None, self.published["agent_stop_plans"])

    def test_an_entry_that_could_name_another_program_is_refused(self):
        def each(field, reason, items):
            return [({field: [item]}, reason) for item in items]

        needle = lambda reason, items: [
            ({"commands": ["qtool"], "needles": ["/qtool/versions/", item]}, reason)
            for item in items]
        cases = [
            ({}, "neither a place nor a command"),
            ({"commands": ["qtool"], "needles": []}, "must not be empty"),
            ({"commands": ["qtool"], "platforms": []}, "must not be empty"),
            ({"commands": ["qtool"], "platforms": ["ios"]}, "platforms"),
            ({"commands": ["qtool", "qtool"]}, "must not repeat"),
            ({"commands": [""]}, "empty item"),
            ({"commands": "qtool"}, "list of strings"),
        ]
        # A runtime, a shell, a package manager, a tool of the user's work, a
        # system or session program, one of ours; a path or a pattern.
        cases += each("commands", "an agent's own program", [
            "node", "node22", "Python3.12", "bun", "deno", "ruby", "java-17", "sh", "bash", "zsh",
            "cmd", "sudo", "tmux", "npm", "npx", "uv", "git", "code", "electron", "systemd",
            "gnome-shell", "edamame", "edamame_posture", "a", "../qtool", "bin/qtool", "qt*l",
            "qtool.exe", " qtool", "~qtool",
        ])
        cases += each("paths", "a runtime, a shell", [
            "~/.local/bin/node", "/usr/local/bin/python3", "/opt/x/bash", "~/qtool/node-v22",
        ])
        cases += each("paths", "full path", ["qtool", "bin/qtool", "~qtool"])
        cases += each("paths", "without a step up", [
            "~/a/../qtool", "/opt//qtool", "/opt/./qtool", "/opt/qtool/", "/opt/a\\qtool", "~/",
        ])
        cases += each("paths", "too many wildcards", [
            "/*/bin/qtool", "~/*/qtool", "/a/*/b/*/c/*/qtool",
        ])
        cases += each("paths", "is a Windows path", ["C:/Program Files/QTool/QTool.exe"])
        cases += each("paths", "EDAMAME", ["/opt/edamame/qtool"])
        cases += each("paths", "place of the operating system", [
            "/usr/bin/qtool", "/usr/share/qtool/qtool", "/usr/sbin/qtool", "/bin/qtool",
            "/etc/qtool/qtool", "/lib/qtool/qtool",
        ])
        cases += [
            ({"platforms": ["windows"], "paths": ["/opt/qtool/qtool"]}, "is no Windows path"),
            ({"platforms": ["windows"], "paths": ["C:/Windows/System32/qtool.exe"]},
             "place of the operating system"),
            ({"platforms": ["macos"], "paths": ["/System/Applications/QTool"]},
             "place of the operating system"),
            # A folder of a Linux package is the system's on macOS.
            ({"platforms": ["macos"], "paths": ["/usr/share/qtool/qtool"],
              "needles": ["/usr/share/qtool/"]}, "place of the operating system"),
            # Evidence of one packaged program says nothing of another.
            ({"paths": ["/usr/bin/qtool-other"], "needles": ["/usr/bin/qtool"]},
             "place of the operating system"),
        ]
        cases += needle("lower case", ["/QTool/", " /qtool/x"])
        cases += needle("must start with '/'", ["qtool", "qtool/versions/", "/qt*l/", "/a/../qtool/"])
        cases += needle("many products share", [
            "/", "/bin/", "/node_modules/", "/node_modules/.bin/", "/versions/", "/versions/1.2.3/",
            "/applications/", "/contents/macos/", "/app/", "/pi/", "/usr/local/bin/",
        ])
        cases += needle("EDAMAME", ["/opt/edamame/"])
        # What a Linux package installs is named in full.
        cases += needle("below /usr", [
            "/usr/share/qtool", "/usr/lib/node/qtool/", "/usr/lib/python3.12/qtool/",
            "/usr/lib/x86_64-linux-gnu/qtool/", "/usr/lib/systemd/qtool/", "/usr/lib/jvm/qtool/",
            "/usr/lib/git-core/", "/usr/lib/1.2.3/qtool/", "/usr/lib/bin/qtool/",
            "/usr/bin/python3", "/usr/bin/bash", "/usr/bin/qtool/", "/usr/bin/qtool/tool",
            "/usr/sbin/qtool", "/usr/include/qtool/", "/usr/qtool/",
        ])
        for fields, reason in cases:
            with self.subTest(fields=fields):
                self.assertIn(reason, self.refusal_of_entry(**fields) or "accepted")

    def test_a_program_beside_the_systems_is_named_by_the_agents_stop_plan(self):
        """In /usr/bin and /usr/local/bin the folder says nothing of whose a
        file is: only a name the agent's stop plan gives on its own does."""
        reason = "of /usr/bin or /usr/local/bin"

        def entry(agent, **fields):
            def mutate(plans):
                plans[agent]["entries"] = [{
                    "platforms": ["linux", "macos"], "paths": [], "commands": ["qtool"],
                    "needles": ["/qtool/versions/"], **fields}]
            return self.refusal(mutate) or "accepted"

        for needle in ("/usr/bin/qtool", "/usr/local/bin/qtool", "/local/bin/qtool",
                       "/bin/qtool", "/qtool"):
            with self.subTest(needle=needle):
                self.assertEqual(entry("pi", needles=[needle]), "accepted")
                # The same evidence for an agent whose plan does not name it.
                self.assertIn(reason, entry("codex", needles=[needle]))
        for name in ("cat", "dpkg", "mount", "dbus-daemon", "xorg", "qtool-other"):
            for folder in ("/usr/bin/", "/usr/local/bin/"):
                with self.subTest(name=name, folder=folder):
                    self.assertIn(reason, entry("pi", needles=[folder + name]))
        self.assertIn(reason, entry("pi", paths=["/usr/local/bin/cat"]))
        self.assertIn(reason, entry("pi", paths=["/usr/local/bin/*"]))

        # What a stop plan names with a script or a title is not the agent's
        # on its own: OpenClaw's names its runtime that way.
        openclaw = self.published["agent_stop_plans"]["openclaw"]["separable"]
        self.assertTrue(any("node" in item["names"] and item["script_needles"]
                            for item in openclaw))
        for name in ("node", "bun", "python", "python3"):
            for folder in ("/usr/bin/", "/usr/local/bin/"):
                with self.subTest(runtime=name, folder=folder):
                    self.assertNotEqual(entry("openclaw", needles=[folder + name]), "accepted")
        own = validate_models.agents_own_names({"host": [], "separable": [
            {"names": ["one"], "script_needles": [], "titles": []},
            {"names": ["two"], "script_needles": ["/two/"], "titles": []},
            {"names": ["three"], "script_needles": [], "titles": ["three"]}]})
        self.assertEqual(own, {"one"})

    def test_two_agents_never_share_a_program(self):
        def claim(**fields):
            entry = {"platforms": ["linux"], "paths": [], "commands": [],
                     "needles": ["/qtool/versions/"], **fields}

            def mutate(plans):
                plans["pi"]["entries"] = [entry]
            return mutate

        def one_place(plans):
            # A link both would follow: its own path is no evidence.
            for agent, needle in (("pi", "/qtool/versions/"), ("hermes", "/other-tool/")):
                plans[agent]["entries"] = [{
                    "platforms": ["linux"], "paths": ["/opt/links/tool"], "commands": [],
                    "needles": [needle]}]

        cases = {
            "one command": claim(commands=["codex"]),
            "one place": one_place,
            "a place of another's": claim(paths=["~/.openclaw/bin/openclaw"]),
            "the same evidence": claim(commands=["qtool"], needles=["/node_modules/openclaw/"]),
            "evidence inside another's": claim(
                commands=["qtool"], needles=["/node_modules/openclaw/bin/"]),
            "a place with another's evidence": claim(
                paths=["/opt/x/node_modules/openclaw/bin/qtool"]),
            "a program of another's package": claim(
                commands=["qtool"], needles=["/usr/share/cursor/bin/"]),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name):
                self.assertIn("two agents never share a program", self.refusal(mutate) or "accepted")
        # On another platform it is another program.
        self.assertIsNone(self.refusal(claim(platforms=["windows"], commands=["openclaw"])))

    def test_the_folders_of_the_commands(self):
        folders = self.published["agent_quarantine_command_folders"]

        def refusal(change):
            value = json.loads(json.dumps(folders))
            change(value)
            try:
                validate_models.validate_agent_quarantine_command_folders(value, "folders")
            except ValueError as error:
                return str(error)
            return None

        self.assertIsNone(refusal(lambda value: None))
        cases = {
            "a platform is missing": (lambda value: value.pop("linux"), "must hold exactly"),
            "a platform is unknown": (lambda value: value.update(ios=["~/bin"]), "must hold exactly"),
            "no folder": (lambda value: value.update(linux=[]), "must not be empty"),
            "a folder twice": (
                lambda value: value.update(linux=["~/bin", "~/bin"]), "must not repeat"),
            "a trailing separator": (
                lambda value: value.update(linux=["~/bin/"]), "an empty folder"),
            "a Windows folder elsewhere": (
                lambda value: value.update(linux=["C:/tools"]), "is a Windows path"),
            "a Unix folder on Windows": (
                lambda value: value.update(windows=["/usr/bin"]), "is no Windows path"),
        }
        for name, (change, reason) in cases.items():
            with self.subTest(case=name):
                self.assertIn(reason, refusal(change) or "accepted")
class AgentConfigurationPlaces(unittest.TestCase):
    """`agent_configuration_places`: where an agent the clients have no code
    for keeps its MCP servers and its instruction files. A client looks at
    these places on every device, so each is in the product's own folder."""

    AGENT = "example_agent"
    MARKERS = {
        "common": [".example/bin/example"],
        "macos": ["Library/Application Support/Example/state.json"],
        "linux": [".config/example/state.json"],
        "windows": ["AppData/Roaming/Example/state.json"],
    }

    @staticmethod
    def places(*common, **platforms):
        return {"common": list(common), "macos": [], "linux": [], "windows": [], **platforms}

    def entry(self):
        return {
            "mcp_servers": [
                {"files": self.places(
                    macos=["Library/Application Support/Example/mcp.json"],
                    linux=[".config/example/mcp.json"],
                    windows=["AppData/Roaming/Example/mcp.json"]),
                 "format": "json", "key": ["tools", "mcp.servers"]},
                {"files": self.places(".example/config.toml"), "format": "toml",
                 "key": ["mcp_servers"]},
                {"files": self.places(".example/profiles/*/config.yaml"), "format": "yaml",
                 "key": ["mcp_servers"]},
            ],
            "instruction_roots": self.places(".example"),
            "instruction_files": [
                {"places": self.places(".example/steering"), "kind": "rule"}],
        }

    def refusal(self, change=lambda entry: None, agent=AGENT, markers=None):
        entry = self.entry()
        value = {"agents": {agent: change(entry) or entry}}
        known = {self.AGENT: markers or self.MARKERS}
        directories = json.loads(VISIBILITY.read_text())["observed_instruction_paths"]
        try:
            validate_models.validate_agent_configuration_places(
                value, "described", known, directories["config_directories"])
        except ValueError as error:
            return str(error)
        return None

    def test_a_description_is_taken(self):
        self.assertIsNone(self.refusal())

    def test_grok_is_described_as_it_was_measured(self):
        # With Grok 1.0.122 on Linux, macOS and Windows: what its own report
        # names as read. Another agent comes once it is measured too.
        described = json.loads(VISIBILITY.read_text())["agent_configuration_places"]["agents"]
        self.assertEqual(list(described), ["grok"])

        grok = described["grok"]
        self.assertEqual(
            [(servers["files"]["common"], servers["format"], servers["key"])
             for servers in grok["mcp_servers"]],
            [([".grok/config.toml", ".grok/managed_config.toml", ".grok/requirements.toml"],
              "toml", ["mcp_servers"]),
             ([".grok/installed-plugins/*/.mcp.json", ".grok/plugins/*/.mcp.json"],
              "json", ["mcpServers"])])
        documents = {item["kind"]: item["places"] for item in grok["instruction_files"]}
        # Agents.md is another file on Linux.
        self.assertEqual(
            documents["instruction"],
            self.places(".grok/AGENT.md", ".grok/AGENTS.md", ".grok/CLAUDE.local.md",
                        ".grok/CLAUDE.md", linux=[".grok/Agents.md"]))
        self.assertEqual(documents["rule"], self.places(".grok/rules"))
        for kind, folder in {"skill": "skills", "command": "commands", "subagent": "agents"}.items():
            self.assertEqual(documents[kind], self.places(
                f".grok/{folder}", f".grok/installed-plugins/*/{folder}",
                f".grok/plugins/*/{folder}"))
        # Its whole folder is not taken: it also holds its keys, its sessions
        # and its memory.
        self.assertEqual(grok["instruction_roots"], self.places())
        self.assertNotRegex(json.dumps(grok), "auth|credentials|sessions|memory")

    def test_a_place_is_in_the_folder_of_the_product(self):
        markers = [marker for markers in self.MARKERS.values() for marker in markers]

        def problem(place):
            return validate_models.agent_place_problem(self.AGENT, place, markers, {".other": "other"})

        for place in [
            ".example", ".example/mcp.json", ".example/bin/settings.toml",
            ".example/profiles/*/mcp.json", ".example/*/*/mcp.json", ".config/example/mcp.json",
            "Library/Application Support/Example/User/mcp.json",
        ]:
            self.assertIsNone(problem(place), place)
        for place, reason in {
            "": "must be a text", 7: "must be a text",
            "/etc/example/mcp.json": "below the home", "~/.example/mcp.json": "below the home",
            "C:/Users/x/.example/mcp.json": "not the name of a file",
            ".example\\mcp.json": "not the name of a file",
            ".example/mcp.json:stream": "not the name of a file",
            ".example/mcp.json.": "not the name of a file",
            ".example/folder /mcp.json": "not the name of a file",
            ".example/*.json": "not the name of a file",
            ".example/**/mcp.json": "not the name of a file",
            "../other/.example/mcp.json": "not the name of a file",
            ".example/*/../../.ssh/x": "not the name of a file",
            ".example//mcp.json": "no empty name",
            ".example/*//mcp.json": "no empty name",
            ".example/a\nb": "no control character",
            ".example/*/a\nb": "no control character",
            "mcp.json": "not in the folder of the product",
            ".example2/mcp.json": "not in the folder of the product",
            ".local/share/example/mcp.json": "not in the folder of the product",
            ".aws/credentials": "not in the folder of the product",
            ".config/mcp.json": "not in the folder of the product",
            ".ssh/config": "names no product",
            "Documents/example/mcp.json": "nothing is looked for",
            ".claude/mcp.json": "another agent writes",
            ".example/.other/mcp.json": "keeps its instructions",
            "*/mcp.json": "text without outer spaces", ".config/*/mcp.json": "names no product",
            ".example/*": "must not end with", ".example/*/*/*/mcp.json": "more than 2 times",
            ".example/a/b/c/d/e/f/g/h/i/j": "longer than",
            ".example/" + "a" * 200: "longer than",
        }.items():
            self.assertIn(reason, problem(place) or "accepted", repr(place))

    def test_what_is_refused(self):
        def servers(index=0, **fields):
            return lambda entry: entry["mcp_servers"][index].update(fields)

        def roots(**lists):
            return lambda entry: entry["instruction_roots"].update(lists)

        def documents(**fields):
            return lambda entry: entry["instruction_files"][0].update(fields)

        nothing = {"mcp_servers": [], "instruction_roots": self.places(), "instruction_files": []}
        cases = {
            "a key missing": (lambda entry: entry.pop("instruction_roots") and None, "exactly"),
            "a command": (lambda entry: entry.update(command=["example", "mcp", "list"]), "exactly"),
            "nothing": (lambda entry: nothing, "describes nothing"),
            "another format": (servers(format="ini"), "must be one of"),
            "an expression as a key": (servers(key="$.mcp.servers"), "a list of 1 to 3 names"),
            "no key": (servers(key=[]), "a list of 1 to 3 names"),
            "a long way to the list": (servers(key=["a", "b", "c", "d"]), "a list of 1 to 3 names"),
            "a quoted key of TOML": (servers(1, key=["mcp.servers"]), "one without quotes"),
            "two keys of YAML": (servers(2, key=["a", "b"]), "a list of 1 to 1 names"),
            "one list more than is read": (
                lambda entry: entry["mcp_servers"].extend(entry["mcp_servers"][:2]), "4 at most"),
            "a thousand places": (
                roots(linux=[f".example/{i}" for i in range(1000)]), "8 places at most"),
            "a platform left out": (
                lambda entry: entry["instruction_roots"].pop("linux") and None, "exactly"),
            "a place twice": (roots(linux=[".Example", ".example"]), ""),
            "another kind": (documents(kind="melody"), "must be one of"),
            "a place outside the home": (roots(linux=["/etc/example"]), "below the home"),
            "credentials": (
                documents(places=self.places(".example/.ssh/notes")), "credentials are kept"),
            "a folder of this product on another platform": (
                roots(windows=[".config/example"]), "on windows"),
        }
        for name, (change, reason) in cases.items():
            with self.subTest(case=name):
                self.assertIn(reason, self.refusal(change) or "accepted")
                self.assertIsNotNone(self.refusal(change))
        self.assertIn("agent_install_markers", self.refusal(agent="other_agent"))
        self.assertIn("agent_install_markers", self.refusal(agent="cursor"))
        only_linux = self.places(linux=[".config/example", ".example"])
        self.assertIn("has no marker on this platform", self.refusal(markers=only_linux))

    def test_an_instruction_document_is_not_a_place_of_credentials(self):
        # The list of the sensitive paths holds both.
        def documents(*places):
            return lambda entry: entry["instruction_files"][0].update(places=self.places(*places))

        for document in ["AGENTS.md", "CLAUDE.md", ".cursorrules"]:
            self.assertIsNone(self.refusal(documents(f".example/{document}")), document)
        for place in ["mcp.json", ".ssh/AGENTS.md", ".aws/credentials", ".env"]:
            self.assertIn("credentials are kept",
                          self.refusal(documents(f".example/{place}")) or "accepted", place)

    def test_two_spellings_are_two_files_on_linux_alone(self):
        def documents(**platforms):
            places = self.places(".example/AGENTS.md", **platforms)
            return lambda entry: entry["instruction_files"][0].update(places=places)

        self.assertIsNone(self.refusal(documents(linux=[".example/Agents.md"])))
        for platform, spelling in {"linux": "AGENTS.md", "macos": "Agents.md", "windows": "Agents.md"}.items():
            self.assertIn(f"twice on {platform}", self.refusal(
                documents(**{platform: [f".example/{spelling}"]})) or "accepted")

    def test_the_command_refuses_a_file_without_the_key(self):
        def mutate(data):
            del data["agent_configuration_places"]

        with tempfile.TemporaryDirectory() as directory:
            result = run_validator(resigned_visibility_copy(directory, mutate))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("agent_configuration_places", result.stdout)


class PublishedAgents(unittest.TestCase):
    """An agent the clients have no code for (`agent_install_markers`): it is
    taken with its names, its places and its plans, and every way it could
    stop, lock or report something else is refused."""

    # The agents published so. One joins this list in the change that
    # publishes it, and its stop is measured in a later one (the table
    # VALIDATED of AgentStopPlans).
    PUBLISHED = {"grok"}

    AGENT = "example_agent"
    PLATFORMS = ["linux", "macos", "windows"]

    def params(self, data):
        """What the CVE params hold of the agent."""
        data["agent_process_names"][self.AGENT] = ["example-agent"]
        data["agent_code_signers"][self.AGENT] = []
        data["agent_runtime_switches"][self.AGENT] = []
        data["agent_interpreter_script_entries"][self.AGENT] = {
            "interpreters": ["node"], "script_path_fragments": ["node_modules/example-agent/"]}

    def visibility(self, data):
        """What the agent visibility params hold of it."""
        data["workspace_attribution"]["agent_labels"][self.AGENT] = "Example Agent"
        data["agent_install_markers"][self.AGENT] = {
            "common": [".example-agent/config.json"],
            "macos": ["Library/Application Support/Example Agent/config.json"],
            "linux": [".config/example-agent/config.json"],
            "windows": ["AppData/Roaming/Example Agent/config.json"],
        }
        data["agent_stop_plans"][self.AGENT] = {
            "separable": [{
                "platforms": self.PLATFORMS, "names": ["example-agent"],
                "path_needles": ["/.example-agent/bin/", "/node_modules/example-agent/"],
                "path_excludes": [], "script_needles": [], "titles": [],
            }, {
                "platforms": self.PLATFORMS, "names": ["node"],
                "path_needles": [], "path_excludes": [],
                "script_needles": ["/node_modules/example-agent/"], "titles": [],
            }],
            "host": [], "signers": [], "include_privileged": False,
            "validated_platforms": [],
            "to_measure": ["A stop on a real install, on every platform."],
        }

    def quarantine(self, data, agents):
        """A quarantine plan for each of `agents` the clients have no code
        for, in a file that holds these plans: it holds one per agent."""
        for agent in agents if "agent_quarantine_plans" in data else []:
            if agent not in data["agent_quarantine_plans"]:
                name = agent.replace("_", "-")
                data["agent_quarantine_plans"][agent] = {
                    "entries": [{
                        "platforms": self.PLATFORMS, "paths": [f"~/.{name}/bin/{name}"],
                        "commands": [name], "needles": [f"/.{name}/bin/"]}],
                    "lock_images": True, "validated_platforms": [],
                    "to_measure": ["A quarantine of a real install, on every platform."],
                }

    def run_with(self, change=None, change_params=None):
        with tempfile.TemporaryDirectory() as directory:
            def mutate_params(data):
                self.params(data)
                if change_params:
                    change_params(data)

            def mutate(data):
                self.visibility(data)
                if change:
                    change(data)
                params = json.loads(PARAMS.read_text())
                mutate_params(params)
                self.quarantine(data, params["agent_process_names"])

            path = resigned_visibility_copy(directory, mutate)
            params = resigned_copy(directory, mutate_params)
            return run_validator(path), run_validator(params)

    def test_the_published_agents(self):
        self.assertEqual(
            set(json.loads(VISIBILITY.read_text())["agent_install_markers"]), self.PUBLISHED)
        self.assertEqual(
            set(json.loads(PARAMS.read_text())["agent_process_names"]),
            validate_models.AGENTS_THE_CLIENTS_KNOW | self.PUBLISHED)

    def test_an_agent_nobody_coded_for_is_taken(self):
        for name, change in {
            "as it is first published": None,
            "once its stop is measured": lambda data: data["agent_stop_plans"][self.AGENT].update(
                validated_platforms=["linux"]),
            "with markers on one platform only": lambda data: data["agent_install_markers"].update(
                {self.AGENT: {"common": [], "macos": [".example-agent"], "linux": [], "windows": []}}),
        }.items():
            with self.subTest(case=name):
                visibility, params = self.run_with(change)
                self.assertEqual(visibility.returncode, 0, visibility.stdout[-1500:])
                self.assertEqual(params.returncode, 0, params.stdout[-1500:])

    def test_a_marker_is_a_place_of_one_product_below_the_home(self):
        for marker in [
            ".example/config.json", ".example", ".config/example/settings.json",
            "Library/Application Support/Example/config.json",
            "AppData/Roaming/Example/config.json", ".local/share/example",
            ".local/share/example/sessions", "Documents-example/state.json",
        ]:
            self.assertIsNone(validate_models.agent_marker_problem(marker), marker)
        for marker, reason in {
            "": "text", " .example": "outer spaces", 7: "text",
            "/etc/example": "below the home", "~/.example": "below the home",
            "~other/.example": "below the home", "C:/Users/me/.example": "below the home",
            ".example\\config.json": "below the home",
            "../example": "no '..'", ".example/../../other": "no '..'", "./example": "no '.'",
            ".example//config.json": "empty name", ".example/": "empty name",
            ".example/*.json": "wildcard", ".example/config?.json": "wildcard",
            ".example/\x07": "control character",
            # A shared directory is on every device.
            ".config": "names no product", ".local/share": "names no product",
            ".cache": "names no product", ".npm": "names no product",
            "Library": "names no product", "Library/Application Support": "names no product",
            "AppData/Roaming": "names no product", ".vscode/extensions": "names no product",
            ".agents/skills": "names no product", ".gitconfig": "names no product",
            ".ssh/config": "names no product",
            # An ordinary program's.
            ".config/google-chrome": "names no product",
            ".config/Code/User/settings.json": "names no product",
            "Library/Application Support/Slack": "names no product",
            # What a person keeps.
            "Documents": "nothing is looked for", "Documents/example/config.json": "nothing is looked for",
            "Desktop/example": "nothing is looked for", "Downloads/example-installer": "nothing is looked for",
            # What macOS keeps for each application, or from the cloud.
            "Library/Containers/com.example.agent/Data/state.json": "nothing is looked for",
            "Library/Group Containers/example.agent/state.json": "nothing is looked for",
            "library/CloudStorage/example/state.json": "nothing is looked for",
            # Another agent's.
            ".claude/example.json": "another agent", ".cursor": "another agent",
            ".CODEX/example.json": "another agent",
            "Library/Application Support/Claude/x-example": "another agent",
        }.items():
            problem = validate_models.agent_marker_problem(marker)
            self.assertIsNotNone(problem, marker)
            self.assertIn(reason, problem, marker)

    def test_a_place_names_a_product_or_says_nothing(self):
        for place in [
            "/.example/", "/example.app/contents/macos/", "/.local/share/example/versions/",
            "node_modules/@example/cli/", "/node_modules/example-agent/", "/opt/example",
            "/appdata/local/programs/example/app-", "/google chrome.app/example/",
        ]:
            self.assertTrue(validate_models.names_a_product(place), place)
        for place in [
            "", "/", "/usr/bin/", "/usr/local/bin/", "/applications/", "/contents/macos/",
            "/library/application support/", "/program files (x86)/", "/appdata/local/programs/",
            "node_modules/", "/node_modules/.bin/", "/.config/",
            "/.nvm/versions/node/v18.2.0/bin/", "/usr/bin/python3.12", "/bin/node",
            "/homebrew/bin/",
            # A name the text cuts off may be a shared one.
            "/usr/l", "ules/bin/", "/program fil", "/applications/google chro",
            # An ordinary program's own place.
            "/google chrome.app/contents/macos/", "/slack.app/", "/firefox/firefox",
            "/visual studio code.app/contents/", "/usr/share/code/", "/1password.app/",
            "/2.1.4/", "/ab/",
        ]:
            self.assertFalse(validate_models.names_a_product(place), place)

    def test_refused_values_say_why(self):
        agent = self.AGENT

        def markers(**lists):
            def change(data):
                data["agent_install_markers"][agent].update(lists)
            return change

        def named(slug):
            def change(data):
                data["agent_install_markers"][slug] = data["agent_install_markers"].pop(agent)
            return change

        def add(slug, **lists):
            def change(data):
                entry = {"common": [], "macos": [], "linux": [], "windows": []}
                entry.update(lists)
                data["agent_install_markers"][slug] = entry
                data["workspace_attribution"]["agent_labels"][slug] = slug
                data["agent_stop_plans"][slug] = json.loads(
                    json.dumps(data["agent_stop_plans"][agent]))
                for item in data["agent_stop_plans"][slug]["separable"]:
                    item["names"] = [name.replace("example", "other") for name in item["names"]]
                    for key in ("path_needles", "script_needles"):
                        item[key] = [text.replace("example", "other") for text in item[key]]
            return change

        def add_params(slug):
            def change(data):
                data["agent_process_names"][slug] = ["other-agent"]
                data["agent_code_signers"][slug] = []
                data["agent_runtime_switches"][slug] = []
                data["agent_interpreter_script_entries"][slug] = {
                    "interpreters": [], "script_path_fragments": []}
            return change

        def many(data):
            for index in range(validate_models.MAX_PUBLISHED_AGENTS):
                data["agent_install_markers"][f"example_{index}"] = {
                    "common": [f".example-{index}/x"], "macos": [], "linux": [], "windows": []}

        def stop(index, **fields):
            def change(data):
                data["agent_stop_plans"][agent]["separable"][index].update(fields)
            return change

        def privileged(data):
            data["agent_stop_plans"][agent]["include_privileged"] = True

        def as_host(data):
            plan = data["agent_stop_plans"][agent]
            plan["host"], plan["separable"] = plan["separable"], []
            plan["host"][0]["path_needles"] = []

        def no_label(data):
            del data["workspace_attribution"]["agent_labels"][agent]

        def no_list(data):
            del data["agent_install_markers"][agent]["linux"]

        def browser_params(data):
            data["agent_process_names"][agent] = ["example-agent", "firefox"]

        cases = {
            "no key": (lambda data: data.pop("agent_install_markers"), None, "agent_install_markers"),
            "a list in place of the agents": (
                lambda data: data.update(agent_install_markers=[]), None, "must be an object"),
            "more agents than a client takes": (many, None, "16 at most"),
            "a name that is no agent type": (named("Example"), None, "an agent type is"),
            "a type with a dash": (named("example-agent"), None, "an agent type is"),
            "the device itself": (named("host"), None, "an agent type is"),
            "an agent the clients know": (named("cursor"), None, "the clients have code"),
            "an agent without programs": (named("other_agent"), None, "agent_process_names"),
            "no name to show": (no_label, None, "agent_labels"),
            "a platform left out": (no_list, None, "must hold exactly"),
            "a text in place of a list": (markers(linux=".example"), None, "must be a list"),
            "no marker at all": (
                markers(common=[], macos=[], linux=[], windows=[]), None, "at least one marker"),
            "too many markers": (
                markers(linux=[f".example/{i}" for i in range(9)]), None, "8 markers at most"),
            "a marker twice": (
                markers(linux=[".example-agent/config.json"]), None, "a marker twice on linux"),
            "a shared directory": (markers(linux=[".config"]), None, "names no product"),
            "an absolute path": (markers(linux=["/etc/example"]), None, "below the home"),
            "one marker for two agents": (
                add("other_agent", linux=[".config/Example-Agent/config.json"]),
                add_params("other_agent"), "too ("),
            "a marker above another agent's": (
                add("other_agent", common=[".example-agent"]),
                add_params("other_agent"), "too ("),
            "a stop by name alone": (stop(0, path_needles=[]), None, "asks for no evidence"),
            "a host by name alone": (as_host, None, "asks for no evidence"),
            "a stop of what runs from a shared directory": (
                stop(0, path_needles=["/.example-agent/bin/", "/usr/local/bin/"]), None,
                "'/usr/local/bin/' names no product"),
            "a stop of every script": (
                stop(1, script_needles=["/node_modules/"]), None, "names no product"),
            "a stop by a runtime's tool as the title": (
                stop(1, script_needles=[], titles=["npm"]), None, "names no product"),
            "a stop of a browser": (
                stop(0, names=["google chrome"]), None, "a program of everyday use"),
            "a stop of a browser's helper": (
                stop(0, names=["google chrome helper (renderer)"]), None,
                "a program of everyday use"),
            "a stop of a password manager": (
                stop(0, names=["example-agent", "1password"]), None, "a program of everyday use"),
            "a stop of what guards the device": (
                stop(0, names=["falcond"]), None, "a program of everyday use"),
            "a stop of a system account's process": (
                privileged, None, "include_privileged' must be false"),
            "a browser among its process names": (
                None, browser_params, "a program of everyday use"),
        }
        for name, (change, change_params, reason) in cases.items():
            with self.subTest(case=name):
                result, _ = self.run_with(change, change_params)
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(reason, result.stdout, name)

    def test_a_quarantine_locks_no_ordinary_program(self):
        def problem(agents=(self.AGENT, "cursor"), **fields):
            entry = {"platforms": self.PLATFORMS, "paths": ["~/.example-agent/bin/example-agent"],
                     "commands": ["example-agent"], "needles": ["/.example-agent/"]}
            entry.update(fields)
            plans = {agent: {"entries": [json.loads(json.dumps(entry))]} for agent in agents}
            data = {"agent_stop_plans": {}, "agent_quarantine_plans": plans}
            try:
                validate_models.validate_plans_of_published_agents(data, {})
            except ValueError as refusal:
                self.assertIn(f"agent_quarantine_plans.{self.AGENT}.entries[0]", str(refusal))
                return str(refusal)
            return None

        self.assertIsNone(problem())
        for fields, reason in [
            ({"needles": []}, "asks for no evidence"),
            ({"needles": ["/.example-agent/", "/usr/bin/"]}, "names no product"),
            ({"needles": ["/google chrome.app/"]}, "names no product"),
            ({"commands": ["example-agent", "code"]}, "'code' is a program of everyday use"),
            ({"commands": ["Slack.exe"]}, "'slack' is a program of everyday use"),
            ({"paths": ["/usr/bin/firefox"]}, "'firefox' is a program of everyday use"),
            ({"paths": ["~\\AppData\\Local\\Slack\\slack.exe"]}, "'slack' is a program"),
        ]:
            with self.subTest(fields=fields):
                self.assertIn(reason, problem(**fields) or "")
                # The plan of an agent the clients know is not held to this.
                self.assertIsNone(problem(agents=["cursor"], **fields))

    def test_an_agent_the_clients_know_is_held_to_what_it_was(self):
        # Its entries may name a program by its name alone, and its plan
        # may take an administrator's process: both stay valid.
        def privileged(data):
            data["agent_stop_plans"]["openclaw"]["include_privileged"] = True
        result, _ = self.run_with(privileged)
        self.assertEqual(result.returncode, 0, result.stdout[-1500:])


class CredentialOpenFiles(unittest.TestCase):
    """`credential_opens.cold_files`: each is in a catalog label, whose
    pattern is a part of the path, or its end when it ends with `$`."""

    def test_a_token_file_is_in_a_label(self):
        for pattern, listed in [
            ("/.tool/token.json", True),
            ("/.tool/token.json$", True),
            ("/.tool/$", False),
            ("/.tool/token$", False),
        ]:
            data = json.loads(CATALOG.read_text())
            data["labels"]["cline"].append(pattern)
            data["credential_opens"]["cold_files"].append("/.tool/token.json")
            data["signature"] = ""
            data["signature"] = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
            with self.subTest(pattern=pattern), tempfile.TemporaryDirectory() as directory:
                path = pathlib.Path(directory) / CATALOG.name
                path.write_text(json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True))
                result = run_validator(path)
                self.assertEqual("is in no catalog label" in result.stdout, not listed, result.stdout)
                self.assertEqual(result.returncode == 0, listed, result.stdout)


class CallerCheckParams(unittest.TestCase):
    """The check on the local RPC callers: a mode the client parses (never
    `off`), refusal severities that alert, the unidentified and correlation
    grades below alertable, bounded cooldowns, tool-name lists, and the
    interpreter entries of exactly the agents the lineage knows."""

    def test_the_published_values(self):
        data = json.loads(PARAMS.read_text())
        self.assertIn(data["caller_check_mode"], ("record", "enforce"))
        # Both modes are published as `record` until the evidence for
        # `enforce` is in; the helper's minimum gates nothing yet.
        self.assertEqual(data["caller_check_mode"], "record")
        self.assertEqual(data["caller_check_helper_mode"], "record")
        self.assertEqual(data["caller_check_helper_minimum_peer_version"], "0.0.0")
        validate_models.validate_caller_check_params(data)

    def test_refused_values_name_their_key(self):
        def setter(path, value):
            def mutate(data):
                target = data
                for key in path[:-1]:
                    target = target[key]
                if value is DROP:
                    del target[path[-1]]
                else:
                    target[path[-1]] = value
            return mutate

        cases = {
            "mode off": (("caller_check_mode",), "off", "caller_check_mode"),
            "mode uppercase": (("caller_check_mode",), "ENFORCE", "caller_check_mode"),
            "mode boolean": (("caller_check_mode",), True, "caller_check_mode"),
            "refusal below alertable": (
                ("caller_check_refusal_severity", "degrading"), "LOW",
                "caller_check_refusal_severity"),
            "refusal class missing": (
                ("caller_check_refusal_severity", "human_act"), DROP,
                "caller_check_refusal_severity"),
            "unidentified alerts": (
                ("caller_check_unidentified_severity",), "HIGH",
                "caller_check_unidentified_severity"),
            "correlation alerts": (
                ("caller_check_relay_correlation_severity",), "HIGH",
                "caller_check_relay_correlation_severity"),
            "window zero": (
                ("caller_check_relay_correlation_window_secs",), 0,
                "caller_check_relay_correlation_window_secs"),
            "window boolean": (
                ("caller_check_relay_correlation_window_secs",), True,
                "caller_check_relay_correlation_window_secs"),
            "cooldown negative": (
                ("caller_check_cooldown_secs", "refusal_finding"), -1,
                "caller_check_cooldown_secs"),
            "cooldown below a minute": (
                ("caller_check_cooldown_secs", "unidentified_notification"), 0,
                "caller_check_cooldown_secs"),
            "helper mode off": (("caller_check_helper_mode",), "off", "caller_check_helper_mode"),
            "helper mode missing": (("caller_check_helper_mode",), DROP, "caller_check_helper_mode"),
            "minimum version two parts": (
                ("caller_check_helper_minimum_peer_version",), "2.3",
                "caller_check_helper_minimum_peer_version"),
            "minimum version leading zero": (
                ("caller_check_helper_minimum_peer_version",), "2.03.4",
                "caller_check_helper_minimum_peer_version"),
            "minimum version a number": (
                ("caller_check_helper_minimum_peer_version",), 234,
                "caller_check_helper_minimum_peer_version"),
            "minimum version missing": (
                ("caller_check_helper_minimum_peer_version",), DROP,
                "caller_check_helper_minimum_peer_version"),
            "container runtimes empty on linux": (
                ("caller_check_container_runtimes", "linux"), [],
                "caller_check_container_runtimes"),
            "container runtime with a path": (
                ("caller_check_container_runtimes", "linux"), ["/usr/bin/runc"],
                "caller_check_container_runtimes"),
            "cooldown missing": (
                ("caller_check_cooldown_secs", "unidentified_notification"), DROP,
                "caller_check_cooldown_secs"),
            "relay with exe": (
                ("caller_check_launchers_and_relays", "windows"), ["schtasks.exe"],
                "caller_check_launchers_and_relays"),
            "relay platform missing": (
                ("caller_check_launchers_and_relays", "linux"), DROP,
                "caller_check_launchers_and_relays"),
            "interpreter agent missing": (
                ("agent_interpreter_script_entries", "codex"), DROP,
                "agent_interpreter_script_entries"),
            "fragment with backslash": (
                ("agent_interpreter_script_entries", "codex", "script_path_fragments"),
                ["node_modules\\@openai\\codex\\"], "agent_interpreter_script_entries"),
            "fragment shared by two agents": (
                ("agent_interpreter_script_entries", "openclaw", "script_path_fragments"),
                ["node_modules/@openai/codex/"], "agent_interpreter_script_entries"),
            "interpreters without fragments": (
                ("agent_interpreter_script_entries", "hermes", "interpreters"), ["python3"],
                "agent_interpreter_script_entries"),
            "key missing": (("caller_check_mode",), DROP, "caller_check_mode"),
        }
        for name, (path, value, reason) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, setter(path, value)))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(reason, result.stdout, name)


class WriterJoinAndLineageParams(unittest.TestCase):
    """The time-bounded writer join, the inline command shells, the
    precommand wrappers, the index download's shape and the credential
    classes' own clients."""

    def test_the_published_values(self):
        data = json.loads(PARAMS.read_text())
        self.assertEqual(data["fim_writer_band_window_secs"], 300)
        self.assertNotIn("fim_transient_lifetime_tolerance_ms", data)
        self.assertEqual(data["package_index_download_inbound_ratio"], 2)
        self.assertNotIn("crates.io", data["package_index_hosts"])
        self.assertIn("index.crates.io", data["package_index_hosts"])
        for shell in ("sh", "yash", "rbash", "oksh", "loksh", "posh", "hush"):
            self.assertIn(shell, data["inline_command_shells"]["posix"])
        self.assertEqual(data["inline_command_shells"]["cmd"], ["cmd"])
        wrappers = {name for entry in data["precommand_wrappers"] for name in entry["names"]}
        for name in ("timeout", "gtimeout", "env", "nohup", "sudo", "doas", "busybox", "xargs", "lockf",
                     "nice", "ionice", "stdbuf", "script", "su", "wsl", "chroot", "exec", "command"):
            self.assertIn(name, wrappers)
        self.assertNotIn("ssh", wrappers)
        for label, entry in data["credential_native_services"].items():
            self.assertIn("client_images", entry, label)
            self.assertIn("client_argv", entry, label)
        ssh = data["credential_native_services"]["ssh"]
        self.assertIn("/usr/bin/ssh", ssh["client_images"])
        self.assertEqual(ssh["client_argv"]["refused_options"], ["A", "F", "R"])
        self.assertIn("forwardagent", ssh["client_argv"]["refused_config_keys"])

    def test_refused_values_name_their_key(self):
        def top(key, value):
            def mutate(data):
                data[key] = value
            return mutate

        def drop(key):
            def mutate(data):
                del data[key]
            return mutate

        def drop_dialect(data):
            del data["inline_command_shells"]["cmd"]

        def shells(dialect, value):
            def mutate(data):
                data["inline_command_shells"][dialect] = value
            return mutate

        def clients(label, value):
            def mutate(data):
                data["credential_native_services"][label]["client_images"] = value
            return mutate

        def no_clients(label):
            def mutate(data):
                del data["credential_native_services"][label]["client_images"]
            return mutate

        def wrapper_entry(drop_key=None, **fields):
            def mutate(data):
                entry = {"names": ["probe-wrapper"], "value_options": [], "leading_operands": 0,
                         "command_string_options": [], "operands": "command"}
                entry.update(fields)
                if drop_key:
                    del entry[drop_key]
                data["precommand_wrappers"].append(entry)
            return mutate

        def interpreter_entry(**fields):
            def mutate(data):
                entry = {"names": ["probe-interpreter"], "code_options": ["-c"], "value_options": [],
                         "calls": ["system"], "backtick_commands": False}
                entry.update(fields)
                data["inline_code_interpreters"].append(entry)
            return mutate

        def argv_entry(drop=False, **fields):
            def mutate(data):
                ssh = data["credential_native_services"]["ssh"]
                if drop:
                    del ssh["client_argv"]
                else:
                    ssh["client_argv"].update(fields)
            return mutate

        cases = {
            "window missing": (drop("fim_writer_band_window_secs"), "fim_writer_band_window_secs"),
            "window zero": (top("fim_writer_band_window_secs", 0), "fim_writer_band_window_secs"),
            "window above a day": (top("fim_writer_band_window_secs", 86401), "fim_writer_band_window_secs"),
            "window a boolean": (top("fim_writer_band_window_secs", True), "fim_writer_band_window_secs"),
            "a retired key": (top("fim_transient_lifetime_tolerance_ms", 500), "fim_transient_lifetime_tolerance_ms"),
            "ratio missing": (drop("package_index_download_inbound_ratio"), "package_index_download_inbound_ratio"),
            "ratio zero": (top("package_index_download_inbound_ratio", 0), "package_index_download_inbound_ratio"),
            "ratio a float": (top("package_index_download_inbound_ratio", 2.5), "package_index_download_inbound_ratio"),
            "ssh as a shell": (shells("posix", ["sh", "ssh"]), "inline_command_shells"),
            "wrappers missing": (drop("precommand_wrappers"), "precommand_wrappers"),
            "no wrapper": (top("precommand_wrappers", []), "precommand_wrappers"),
            "ssh as a wrapper": (wrapper_entry(names=["ssh"]), "precommand_wrappers"),
            "a shell as a wrapper": (wrapper_entry(names=["bash"]), "precommand_wrappers"),
            "eval as a wrapper": (wrapper_entry(names=["eval"]), "precommand_wrappers"),
            "a wrapper with a path": (wrapper_entry(names=["/usr/bin/env"]), "precommand_wrappers"),
            "a wrapper listed twice": (wrapper_entry(names=["timeout"]), "precommand_wrappers"),
            "an option without a dash": (wrapper_entry(value_options=["u"]), "precommand_wrappers"),
            "an option listed twice": (wrapper_entry(value_options=["-c"], command_string_options=["-c"]), "precommand_wrappers"),
            "too many leading operands": (wrapper_entry(leading_operands=4), "precommand_wrappers"),
            "an unknown operands kind": (wrapper_entry(operands="script"), "precommand_wrappers"),
            "a wrapper key missing": (wrapper_entry(drop_key="operands"), "precommand_wrappers"),
            "a mount with a path": (top("macos_user_temp_app_mount_directories", ["t/apptranslocation"]), "macos_user_temp_app_mount_directories"),
            "interpreters missing": (drop("inline_code_interpreters"), "inline_code_interpreters"),
            "no interpreter": (top("inline_code_interpreters", []), "inline_code_interpreters"),
            "a shell as an interpreter": (interpreter_entry(names=["bash"]), "inline_code_interpreters"),
            "an interpreter with a version": (interpreter_entry(names=["probe3"]), "inline_code_interpreters"),
            "an interpreter listed twice": (interpreter_entry(names=["perl"]), "inline_code_interpreters"),
            "a call with its module": (interpreter_entry(calls=["os.system"]), "inline_code_interpreters"),
            "an interpreter without calls": (interpreter_entry(calls=[]), "inline_code_interpreters"),
            "a code option listed twice": (interpreter_entry(value_options=["-c"]), "inline_code_interpreters"),
            "client argv missing": (argv_entry(drop=True), "client_argv"),
            "a long client option": (argv_entry(flag_options=["AA"]), "client_argv"),
            "a client option in both lists": (argv_entry(value_options=["A", "o"]), "client_argv"),
            "a refused option outside the grammar": (argv_entry(refused_options=["Z"]), "client_argv"),
            "a config option that takes no value": (argv_entry(config_option="A"), "client_argv"),
            "an uppercase config key": (argv_entry(refused_config_keys=["ForwardAgent"]), "client_argv"),
            "a parent with an extension": (argv_entry(band_flow_parents=["git.exe"]), "client_argv"),
            "client images without a grammar": (argv_entry(flag_options=[], value_options=[], refused_options=[],
                                                           config_option="", refused_config_keys=[],
                                                           config_off_values=[]), "client_argv"),
            "shells missing": (drop("inline_command_shells"), "inline_command_shells"),
            "a dialect missing": (drop_dialect, "inline_command_shells"),
            "no posix shell": (shells("posix", []), "inline_command_shells"),
            "a shell with a path": (shells("posix", ["/bin/sh"]), "inline_command_shells"),
            "a shell with an extension": (shells("cmd", ["cmd.exe"]), "inline_command_shells"),
            "an uppercase shell": (shells("powershell", ["PowerShell"]), "inline_command_shells"),
            "a shell in two dialects": (shells("cmd", ["sh"]), "inline_command_shells"),
            "client images missing": (no_clients("ssh"), "credential_native_services"),
            "a relative client image": (clients("ssh", ["usr/bin/ssh"]), "client_images"),
            "an uppercase client image": (clients("ssh", ["/usr/bin/SSH"]), "client_images"),
            "a backslash client image": (clients("ssh", ["c:\\windows\\system32\\openssh\\ssh.exe"]), "client_images"),
            "a parent segment in a client image": (clients("ssh", ["/usr/bin/../ssh"]), "client_images"),
            "a directory as a client image": (clients("ssh", ["/usr/bin/"]), "client_images"),
            "a repeated client image": (clients("ssh", ["/usr/bin/ssh", "/usr/bin/ssh"]), "client_images"),
        }
        for name, (mutate, reason) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(reason, result.stdout, name)


class EvaluatorCheckoutRootMarkers(unittest.TestCase):
    """The entry a repository checkout creates at the root of the tree it
    lays down (evaluator integrity, 2.3.4): bare lower-case names."""

    def test_the_published_values(self):
        data = json.loads(PARAMS.read_text())
        self.assertEqual(data["evaluator_checkout_root_markers"], [".git"])

    def test_refused_values_name_their_key(self):
        key = "evaluator_checkout_root_markers"

        def top(value):
            def mutate(data):
                data[key] = value
            return mutate

        def drop(data):
            del data[key]

        cases = {
            "missing": drop,
            "empty": top([]),
            "not a list": top(".git"),
            "not a string": top([1]),
            "an empty name": top([""]),
            "an uppercase name": top([".GIT"]),
            "a path": top(["repo/.git"]),
            "a backslash path": top(["repo\\.git"]),
            "padded": top([" .git"]),
            "a parent segment": top([".."]),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(key, result.stdout, name)


class MeasurementOutputsAndCheckouts(unittest.TestCase):
    """What the evaluator-integrity check leaves out: the trees a build tool
    fills itself, files a build or a test run produces, and the plugin
    checkouts of an agent harness (2.4.1)."""

    def test_refused_values_name_their_key(self):
        trees = "measurement_build_tree_segments"
        outputs = "measurement_output_filename_suffixes"
        checkouts = "measurement_third_party_checkout_roots"

        def top(key, value):
            def mutate(data):
                data[key] = value
            return mutate

        def drop(key):
            def mutate(data):
                del data[key]
            return mutate

        cases = {
            "trees missing": (trees, drop(trees)),
            "trees not a list": (trees, top(trees, ".build")),
            "a tree with its parent": (trees, top(trees, ["swift/.build"])),
            "an uppercase tree": (trees, top(trees, ["DerivedData"])),
            "outputs missing": (outputs, drop(outputs)),
            "outputs not a list": (outputs, top(outputs, ".o")),
            "an extension without its dot": (outputs, top(outputs, ["o"])),
            "an uppercase extension": (outputs, top(outputs, [".O"])),
            "an empty extension": (outputs, top(outputs, [""])),
            "a test source's extension": (outputs, top(outputs, [".py"])),
            "a harness file's extension": (outputs, top(outputs, [".yml"])),
            "checkouts missing": (checkouts, drop(checkouts)),
            "a single directory": (checkouts, top(checkouts, ["/plugins/"])),
            "a relative root": (checkouts, top(checkouts, ["plugins/cache/"])),
            "an unclosed root": (checkouts, top(checkouts, ["/plugins/cache"])),
            "a backslash root": (checkouts, top(checkouts, ["\\plugins\\cache\\"])),
        }
        for name, (key, mutate) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(key, result.stdout, name)


class GitSourceApiHosts(unittest.TestCase):
    """The API hosts a package manager asks about a git repository before it
    fetches it (2.4.1): each under its git host, none a customer can rent."""

    def test_refused_values_name_their_key(self):
        key = "git_source_api_hosts"

        def top(value):
            def mutate(data):
                data[key] = value
            return mutate

        def drop(data):
            del data[key]

        cases = {
            "missing": drop,
            "not a list": top("github.com"),
            "a git host alone": top([["github.com"]]),
            "a host twice": top([["github.com", "github.com"]]),
            "an uppercase host": top([["github.com", "API.github.com"]]),
            "a URL": top([["github.com", "https://api.github.com"]]),
            "a wildcard": top([["github.com", "*.github.com"]]),
            "another service": top([["github.com", "api.example.com"]]),
            "a look-alike": top([["github.com", "apigithub.com"]]),
            "a git host twice": top([["github.com", "api.github.com"],
                                     ["github.com", "uploads.github.com"]]),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(key, result.stdout, name)


class CredentialDestinations(unittest.TestCase):
    """What is recorded of the services the readers of a credential file
    reach: published in shadow (recorded and counted only), a closed set of
    modes, classes of the catalog, days in their bounds."""

    def test_it_is_published_in_shadow(self):
        learned = json.loads(PARAMS.read_text())["credential_destinations"]
        self.assertEqual(learned["mode"], "shadow")
        self.assertLessEqual(learned["settle_min_age_days"], learned["retention_days"])

    def test_a_refused_value_fails(self):
        def field(key, value):
            def mutate(data):
                data["credential_destinations"][key] = value
            return mutate

        def drop(key):
            return lambda data: data["credential_destinations"].pop(key)

        cases = {
            "a mode outside the set": (field("mode", "alert"), "mode"),
            "no mode": (drop("mode"), "mode"),
            "no class": (field("classes", []), "classes"),
            "a class that is no credential label": (field("classes", ["instruction"]), "classes"),
            "an uppercase class": (field("classes", ["AWS"]), "classes"),
            "no age": (field("settle_min_age_days", 0), "settle_min_age_days"),
            "an age that is no integer": (field("settle_min_age_days", True), "settle_min_age_days"),
            "an age past the retention": (
                lambda data: data["credential_destinations"].update(settle_min_age_days=40, retention_days=30),
                "settle_min_age_days",
            ),
            "too many destinations": (field("max_destinations_per_class", 513), "max_destinations_per_class"),
            "another field": (field("enabled", True), "enabled"),
        }
        for name, (mutate, reason) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(reason, result.stdout, name)


class OwnershipListEntries(unittest.TestCase):
    """The two lists the whitelist learner reads as host ownership facts:
    `shared_hosting_public_suffixes` and
    `destination_history.registrable_domain_second_level_labels`. The
    learner reads them as guards and reads the policy as unread when one
    entry is not a lower-case host name or label, so both lists are strict:
    one bad entry refuses the file."""

    def test_the_published_lists_are_host_names_and_labels(self):
        data = json.loads(PARAMS.read_text())
        host = r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+"
        suffixes = data["shared_hosting_public_suffixes"]
        self.assertTrue(suffixes)
        for entry in suffixes:
            self.assertRegex(entry, "^" + host + "$")
        for entry in ("app.github.dev", "azurecr.io", "devtunnels.ms", "dfs.core.windows.net",
                      "file.core.windows.net", "queue.core.windows.net", "servicebus.windows.net",
                      "table.core.windows.net", "vault.azure.net"):
            self.assertIn(entry, suffixes)
        for label in data["destination_history"]["registrable_domain_second_level_labels"]:
            self.assertRegex(label, "^[a-z]+$")

    def test_a_refused_suffix_entry_fails(self):
        def suffixes(value):
            def mutate(data):
                data["shared_hosting_public_suffixes"] = value
            return mutate

        published = json.loads(PARAMS.read_text())["shared_hosting_public_suffixes"]
        cases = {
            "an empty list": suffixes([]),
            "a wildcard": suffixes(published + ["*.queue.core.windows.net"]),
            "an empty label": suffixes(published + ["queue..core.windows.net"]),
            "a leading dot": suffixes(published + [".queue.core.windows.net"]),
            "an uppercase letter": suffixes(published + ["Queue.core.windows.net"]),
            "surrounding whitespace": suffixes(published + ["queue.core.windows.net "]),
            "a path": suffixes(published + ["example.net/x"]),
            "a port": suffixes(published + ["example.net:443"]),
            "one label": suffixes(published + ["net"]),
            "not a string": suffixes(published + [1]),
            "a duplicate": suffixes(published + [published[0]]),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn("shared_hosting_public_suffixes", result.stdout, name)

    def test_a_refused_second_level_label_fails(self):
        def labels(value):
            def mutate(data):
                data["destination_history"]["registrable_domain_second_level_labels"] = value
            return mutate

        published = json.loads(PARAMS.read_text())["destination_history"]["registrable_domain_second_level_labels"]
        cases = {
            "an empty list": labels([]),
            "two labels": labels(published + ["co.uk"]),
            "an uppercase label": labels(published + ["CO"]),
            "an empty label": labels(published + [""]),
            "surrounding whitespace": labels(published + [" ne"]),
            "a wildcard": labels(published + ["*"]),
            "a hyphen": labels(published + ["n-e"]),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_copy(directory, mutate))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn("registrable_domain_second_level_labels", result.stdout, name)


def resigned_whitelists_copy(directory, mutate, with_params=True):
    """A re-signed copy of the whitelists, with the published
    cve-detection params beside it (the validator reads the shared hosting
    suffixes there)."""
    data = json.loads(WHITELISTS.read_text())
    mutate(data)
    copy = dict(data)
    copy["signature"] = ""
    data["signature"] = hashlib.sha256(json.dumps(copy, sort_keys=True).encode()).hexdigest()
    path = pathlib.Path(directory) / "whitelists-db.json"
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True))
    if with_params:
        (pathlib.Path(directory) / PARAMS.name).write_text(PARAMS.read_text())
    return path


class WhitelistEndpoints(unittest.TestCase):
    """The named whitelists, through the validator command: an entry that
    names no destination admits every destination on its port (only UDP on
    port 123 may); an entry that names a network owner and no name or address
    applies only to destinations without a name; that restriction on an entry
    that names a destination is a contradiction; an AS number is an integer
    clients can read (JSON true is a Python int, AS 0 is reserved); a blank
    owner name names no owner. Nothing opens a list to more than one owner: no
    domain pattern whose names change owner (WhitelistDomainPatterns), no
    network wider than an IPv4 /8 or an IPv6 /16, no IPv6 network that admits
    more than an IPv4 /8 of the addresses a translation or tunnelling range
    carries (WhitelistNetworks), no entry keyed on a country alone. Two known
    wide patterns hold, each in its own list only. A list name is used once:
    clients keep the last list of a name."""

    @staticmethod
    def with_entry(entry, list_name="builder"):
        def mutate(data):
            target = next(w for w in data["whitelists"] if w["name"] == list_name)
            target["endpoints"].append(entry)
        return mutate

    def run_with_entry(self, entry, list_name="builder"):
        with tempfile.TemporaryDirectory() as directory:
            return run_validator(resigned_whitelists_copy(directory, self.with_entry(entry, list_name)))

    def test_the_published_file_validates(self):
        with tempfile.TemporaryDirectory() as directory:
            result = run_validator(resigned_whitelists_copy(directory, lambda data: None))
            self.assertEqual(result.returncode, 0, result.stdout[-2000:])

    def test_accepted_entries(self):
        cases = {
            "NTP over UDP": {"port": 123, "protocol": "udp"},
            "an owner on one network": {"as_number": 8075, "ip": "20.0.0.0/8", "port": 443},
            "an owner without a name, flagged": {"as_number": 8075, "port": 443, "unresolved_only": True},
            "an owner with its country": {"as_number": 8075, "as_country": "US", "port": 443, "unresolved_only": True},
            "an owner name with its country": {"as_owner": "MICROSOFT-CORP-MSN-AS-BLOCK", "as_country": "US", "port": 443, "unresolved_only": True},
            "an address in a country": {"ip": "20.0.0.0/8", "as_country": "US", "port": 443},
            "a list of names": {"domains": ["a.example.net", "b.example.net"], "port": 443},
            "a name with the flag unset": {"domain": "example.net", "port": 443, "unresolved_only": None},
            "an IPv4 /8": {"ip": "10.0.0.0/8", "port": 443},
            "an IPv6 /16": {"ip": "2a00::/16", "port": 443},
            "an IPv4 /8 behind the NAT64 well-known prefix": {"ip": "64:ff9b::1400:0/104", "port": 443},
            "an IPv4 /8 behind the NAT64 local-use prefix": {"ip": "64:ff9b:1::1400:0/104", "port": 443},
            "an IPv4 /8 behind 6to4": {"ip": "2002:1400::/24", "port": 443},
            "a Teredo client /8": {"ip": "2001:0:1400::eb00:0/104", "port": 443},
            # Clients never match an IPv4 session against an IPv6 network.
            "the IPv4-compatible network": {"ip": "::/64", "port": 443},
            "a family span that completes no shared suffix": {"domain": "foo.x<chars>.windows.net", "port": 443},
            "a wildcard over a two-label domain": {"domain": "*.example.com", "port": 443},
            "a wildcard over a service's own name under a shared suffix": {"domain": "*.service.blob.core.windows.net", "port": 443},
            "a wildcard left of one owner's label": {"domain": "*cdn.example.com", "port": 443},
            "a wildcard right of a prefix, left of one owner's label": {"domain": "foo*.example.com", "port": 443},
            "a partial-label wildcard in a list": {"domains": ["a.example.net", "node-*.example.net", "*-api.example.net"], "port": 443},
            "a family span below one owner": {"domain": "node-<chars>.example.com", "port": 443},
        }
        for name, entry in cases.items():
            with self.subTest(case=name):
                result = self.run_with_entry(entry)
                self.assertEqual(result.returncode, 0, f"{name}: {result.stdout[-1000:]}")

    def test_the_known_wide_patterns_hold_only_in_their_own_list(self):
        known = {
            "builder": {"domain": "*.amazonaws.com", "port": 443},
            "github_ubuntu": {"domain": "umsa*.blob.core.windows.net", "port": 443},
        }
        reasons = {
            "builder": "shared hosting suffix 'amazonaws.com'",
            "github_ubuntu": "in the label left of the shared hosting suffix 'blob.core.windows.net'",
        }
        lists = ("edamame", "builder", "github", "github_macos", "github_ubuntu", "github_windows")
        for owner, entry in known.items():
            for list_name in lists:
                with self.subTest(pattern=entry["domain"], list=list_name):
                    result = self.run_with_entry(entry, list_name)
                    if list_name == owner:
                        self.assertEqual(result.returncode, 0, result.stdout[-1000:])
                    else:
                        self.assertNotEqual(result.returncode, 0, list_name)
                        self.assertIn(reasons[owner], result.stdout, list_name)
        # Another pattern over the same suffix is not the known wide entry.
        result = self.run_with_entry({"domain": "*.*.amazonaws.com", "port": 443}, "builder")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("shared hosting suffix 'amazonaws.com'", result.stdout)

    def test_the_whitelists_need_the_published_suffixes_beside_them(self):
        with tempfile.TemporaryDirectory() as directory:
            result = run_validator(resigned_whitelists_copy(directory, lambda data: None, with_params=False))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("shared_hosting_public_suffixes", result.stdout)

    def test_refused_entries_name_their_reason(self):
        cases = {
            "a port alone": ({"port": 443}, "names no destination"),
            "NTP over TCP": ({"port": 123, "protocol": "TCP"}, "names no destination"),
            "NTP on any protocol": ({"port": 123}, "names no destination"),
            "a port and a process": ({"port": 443, "process": "curl"}, "names no destination"),
            "every IPv4 address": ({"ip": "0.0.0.0/0", "port": 443}, "shorter than /8"),
            "half of the IPv4 addresses": ({"ip": "0.0.0.0/1", "port": 443}, "shorter than /8"),
            "an IPv4 /7": ({"ip": "20.0.0.0/7", "port": 443}, "shorter than /8"),
            "an IPv6 /15": ({"ip": "2000::/15", "port": 443}, "shorter than /16"),
            "the NAT64 well-known prefix": ({"ip": "64:ff9b::/96", "port": 443}, "overlaps the NAT64 well-known prefix 64:ff9b::/96"),
            "a NAT64 /103": ({"ip": "64:ff9b::1400:0/103", "port": 443}, "shorter than /104"),
            "the NAT64 local-use prefix": ({"ip": "64:ff9b:1::/48", "port": 443}, "overlaps the NAT64 local-use prefix 64:ff9b:1::/48"),
            "a NAT64 local-use /103": ({"ip": "64:ff9b:1::1400:0/103", "port": 443}, "shorter than /104"),
            # The operator's own prefix: it fixes none of the address in the /56, /64 and /96 layouts.
            "a NAT64 local-use operator /64": ({"ip": "64:ff9b:1:ab::/64", "port": 443}, "shorter than /104"),
            "the 6to4 range": ({"ip": "2002::/16", "port": 443}, "overlaps the 6to4 range 2002::/16"),
            "a 6to4 /23": ({"ip": "2002:1400::/23", "port": 443}, "shorter than /24"),
            "the Teredo range": ({"ip": "2001::/32", "port": 443}, "overlaps the Teredo range 2001::/32"),
            "a Teredo /103": ({"ip": "2001:0:1400::eb00:0/103", "port": 443}, "shorter than /104"),
            "a Teredo server /8": ({"ip": "2001:0:1400::/40", "port": 443}, "shorter than /104"),
            "an IPv6 /16 that holds the Teredo range": ({"ip": "2001::/16", "port": 443}, "overlaps the Teredo range 2001::/32"),
            "an owner on every IPv4 address": ({"as_number": 8075, "ip": "0.0.0.0/0", "port": 443}, "shorter than /8"),
            "an owner on every IPv4 address, flagged": ({"as_number": 8075, "ip": "0.0.0.0/0", "port": 443, "unresolved_only": True}, "shorter than /8"),
            "an owner on every IPv6 address": ({"as_number": 8075, "ip": "::/0", "port": 443}, "shorter than /16"),
            "a country alone": ({"as_country": "US", "port": 443, "unresolved_only": True}, "'as_country'"),
            "AS number 0": ({"as_number": 0, "port": 443, "unresolved_only": True}, "as_number"),
            "an empty owner name": ({"as_owner": "", "port": 443, "unresolved_only": True}, "'as_owner' in"),
            "an empty owner name with a country": ({"as_owner": "", "as_country": "US", "port": 443, "unresolved_only": True}, "'as_owner' in"),
            "an empty owner name with an AS number": ({"as_owner": "", "as_number": 8075, "port": 443, "unresolved_only": True}, "'as_owner' in"),
            "a blank owner name": ({"as_owner": "  ", "port": 443, "unresolved_only": True}, "'as_owner' in"),
            "every name": ({"domain": "*", "port": 443}, "admits names of every owner"),
            "every name in a list": ({"domains": ["a.example.net", "*"], "port": 443}, "admits names of every owner"),
            "stars and dots": ({"domain": "*.*", "port": 443}, "no label but wildcards"),
            "a dot and a star": ({"domain": ".*", "port": 443}, "empty label"),
            "a wildcard over a top-level domain": ({"domain": "*.com", "port": 443}, "single label"),
            "two wildcard labels over a top-level domain": ({"domain": "*.*.com", "port": 443}, "single label"),
            "a wildcard over a shared hosting suffix": ({"domain": "*.blob.core.windows.net", "port": 443}, "shared hosting suffix 'blob.core.windows.net'"),
            "a wildcard over a shared hosting suffix, in capitals": ({"domain": "*.CloudFront.NET", "port": 443}, "shared hosting suffix 'cloudfront.net'"),
            "a wildcard over a shared hosting suffix, in a list": ({"domains": ["a.example.net", "*.github.io"], "port": 443}, "shared hosting suffix 'github.io'"),
            "a wildcard over a shared hosting suffix, with a trailing dot": ({"domain": "*.blob.core.windows.net.", "port": 443}, "ends in a dot: it matches no host name"),
            "a name with a trailing dot": ({"domain": "example.net.", "port": 443}, "ends in a dot: it matches no host name"),
            "a name in Unicode": ({"domain": "*.\u516c\u53f8.cn", "port": 443}, "holds a non-ASCII character: it matches no host name"),
            "a family span that can complete a shared hosting suffix": ({"domain": "foo.<chars>.windows.net", "port": 443}, "can complete the shared hosting suffix 'database.windows.net'"),
            "a wildcard over a parent of a shared hosting suffix": ({"domain": "*.core.windows.net", "port": 443}, "a parent of the shared hosting suffix"),
            "a wildcard over a public suffix": ({"domain": "*.co.uk", "port": 443}, "public suffix 'co.uk'"),
            "a wildcard over a shared hosting suffix the snapshot alone holds": ({"domain": "*.duckdns.org", "port": 443}, "shared hosting suffix 'duckdns.org'"),
            "a wildcard over a public suffix the snapshot alone holds": ({"domain": "*.co.id", "port": 443}, "public suffix 'co.id'"),
            "a name under every top-level domain": ({"domain": "example.*", "port": 443}, "every top-level domain"),
            "a wildcard inside the first label": ({"domain": "*example.com", "port": 443}, "in the label left of the top-level domain 'com'"),
            "a wildcard in the registrable label under a shared suffix": ({"domain": "a*.blob.core.windows.net", "port": 443}, "in the label left of the shared hosting suffix 'blob.core.windows.net'"),
            "an owner without a name": ({"as_owner": "MICROSOFT-CORP-MSN-AS-BLOCK", "port": 443}, "unresolved_only"),
            "a name with the flag": ({"domain": "example.net", "port": 443, "unresolved_only": True}, "unresolved_only"),
            "a name with the flag false": ({"domain": "example.net", "port": 443, "unresolved_only": False}, "unresolved_only"),
            "names with the flag": ({"domains": ["a.example.net"], "port": 443, "unresolved_only": True}, "unresolved_only"),
            "an AS number that is true": ({"as_number": True, "port": 443, "unresolved_only": True}, "as_number"),
            "an AS number that is a string": ({"as_number": "8075", "port": 443, "unresolved_only": True}, "as_number"),
            "an AS number beyond 32 bits": ({"as_number": 4294967296, "port": 443, "unresolved_only": True}, "as_number"),
            "a port that is true": ({"domain": "example.net", "port": True}, "'port'"),
            "a name and names": ({"domain": "example.net", "domains": ["a.example.net"], "port": 443}, "'domain' and 'domains'"),
            "an empty list of names": ({"domains": [], "port": 443}, "'domains'"),
            "a list of names with an empty one": ({"domains": ["a.example.net", " "], "port": 443}, "'domains'"),
        }
        for name, (entry, reason) in cases.items():
            with self.subTest(case=name):
                result = self.run_with_entry(entry)
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(reason, result.stdout, name)

    def test_adversarial_cases(self):
        """Adversarial cases, each written as a submitter would:
        one entry added to one list of a copy of the published file."""
        cases = [
            ("github", {"domain": "*.core.windows.net", "port": 443}, "a parent of the shared hosting suffix 'blob.core.windows.net'"),
            ("github", {"domain": "*.windows.net", "port": 443}, "a parent of the shared hosting suffix"),
            # 'googleapis.com' is itself a suffix of the Public Suffix List (round 3).
            ("github", {"domain": "*.googleapis.com", "port": 443}, "is a wildcard over the shared hosting suffix 'googleapis.com'"),
            ("github", {"domain": "*.azure.com", "port": 443}, "a parent of the shared hosting suffix 'cloudapp.azure.com'"),
            ("github", {"domain": "*.web.core.windows.net", "port": 443}, "shared hosting suffix 'web.core.windows.net'"),
            ("github", {"domain": "*.azurefd.net", "port": 443}, "shared hosting suffix 'azurefd.net'"),
            ("github", {"domain": "*.t-msedge.net", "port": 443}, "shared hosting suffix 't-msedge.net'"),
            ("edamame", {"domain": "*.mixpanel.com", "port": 443}, None),
            ("github", {"domain": "*.trafficmanager.net", "port": 443}, "shared hosting suffix 'trafficmanager.net'"),
            # 's3.amazonaws.com' is itself a suffix of the Public Suffix List (round 3).
            ("github", {"domain": "*.s3.amazonaws.com", "port": 443}, "is a wildcard over the shared hosting suffix 's3.amazonaws.com'"),
            ("github", {"domain": "*.co.uk", "port": 443}, "public suffix 'co.uk'"),
            ("github", {"domain": "foo*.com", "port": 443}, "in the label left of the top-level domain 'com'"),
            ("github", {"domain": "api.*example.com", "port": 443}, "in the label left of the top-level domain 'com'"),
            ("github", {"domain": "*-api.example.com", "port": 443}, None),
            ("github", {"domain": "*cdn.example.com", "port": 443}, None),
            ("github", {"domain": "*.local", "port": 5353, "protocol": "UDP"}, "single label"),
            # The known wide entry: names are compared in lower case.
            ("builder", {"domain": "*.AMAZONAWS.COM", "port": 443}, None),
            # Clients match no name with the space; read without it, it is the known wide entry.
            ("builder", {"domain": " *.amazonaws.com", "port": 443}, None),
            # Clients match no name with a trailing dot (refused since round 2).
            ("github", {"domain": "*.amazonaws.com.", "port": 443}, "ends in a dot: it matches no host name"),
            ("github", {"domain": "*.blob.core.windows.net.", "port": 443}, "ends in a dot: it matches no host name"),
            # Not a domain pattern: the network rule reads the prefix length only.
            ("github", {"ip": "::ffff:0:0/96", "port": 443}, None),
            ("github", {"as_owner": "", "port": 443, "unresolved_only": True}, "'as_owner' in"),
            ("github", {"as_country": "US", "as_owner": "", "port": 443, "unresolved_only": True}, "'as_owner' in"),
            ("github", {"domain": "*.blob.core.windows.net", "port": 443}, "shared hosting suffix 'blob.core.windows.net'"),
            ("github", {"domain": "a*.blob.core.windows.net", "port": 443}, "in the label left of the shared hosting suffix 'blob.core.windows.net'"),
            ("github", {"domain": "x*.amazonaws.com", "port": 443}, "in the label left of the shared hosting suffix 'amazonaws.com'"),
            ("github", {"domain": "a*.github.io", "port": 443}, "in the label left of the shared hosting suffix 'github.io'"),
            ("github", {"domain": "*.*.blob.core.windows.net", "port": 443}, "shared hosting suffix 'blob.core.windows.net'"),
            ("builder", {"domain": "*.amazonaws.com", "port": 443}, None),
        ]
        self.assertEqual(len(cases), 29)
        for list_name, entry, reason in cases:
            with self.subTest(list=list_name, entry=entry):
                result = self.run_with_entry(entry, list_name)
                if reason is None:
                    self.assertEqual(result.returncode, 0, result.stdout[-1000:])
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(reason, result.stdout)

    def test_a_list_name_is_used_once(self):
        def add_list(name, endpoints):
            def mutate(data):
                data["whitelists"].append({"name": name, "endpoints": endpoints})
            return mutate
        cases = [
            ("github", [{"domain": "example.net", "port": 443}], "has the name 'github' of an earlier list"),
            # The second list would not reach the first's known wide entry: its name is refused first.
            ("builder", [{"domain": "*.amazonaws.com", "port": 443}], "has the name 'builder' of an earlier list"),
            ("another", [{"domain": "example.net", "port": 443}], None),
        ]
        for name, endpoints, reason in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_whitelists_copy(directory, add_list(name, endpoints)))
                if reason is None:
                    self.assertEqual(result.returncode, 0, result.stdout[-1000:])
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(reason, result.stdout)


class PublicSuffixListSnapshot(unittest.TestCase):
    """The whitelists are validated with the Public Suffix List snapshot
    beside the validator; without it, or with a file that is not one, the
    validation fails instead of reading fewer suffixes."""

    SNAPSHOT = VALIDATOR.parent / "public_suffix_list.dat"
    # The snapshot's sha256. The loader cannot see rules deleted inside
    # intact sections; this pin does. A reviewed refresh of the snapshot
    # updates it in the same commit.
    SNAPSHOT_SHA256 = "0907e7d7aadac7a58895734e14e75c4691efc622aa5d9393ef12a605e15c5944"

    def run_beside(self, snapshot_text):
        """The validator, copied into a directory with `snapshot_text` as its
        snapshot (None: no snapshot), run over the published whitelists."""
        with tempfile.TemporaryDirectory() as directory:
            validator = pathlib.Path(directory) / "validate-models.py"
            shutil.copyfile(VALIDATOR, validator)
            if snapshot_text is not None:
                (pathlib.Path(directory) / "public_suffix_list.dat").write_text(snapshot_text, encoding="utf-8")
            with tempfile.TemporaryDirectory() as data:
                whitelists = resigned_whitelists_copy(data, lambda data: None)
                return subprocess.run([sys.executable, str(validator), str(whitelists)],
                                      cwd=ROOT, capture_output=True, text=True)

    def test_the_snapshot_is_the_published_list(self):
        text = self.SNAPSHOT.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("// This Source Code Form is subject to the terms of the Mozilla Public\n"
                                        "// License, v. 2.0."))
        self.assertIn("\n// VERSION: ", text)
        psl = validate_models.load_public_suffix_list()
        self.assertEqual(set(psl), {"icann", "private"})
        for section in psl.values():
            self.assertTrue(section["names"])
        self.assertTrue(psl["icann"]["wildcards"] and psl["private"]["wildcards"])

    def test_the_snapshot_is_the_pinned_file(self):
        self.assertEqual(hashlib.sha256(self.SNAPSHOT.read_bytes()).hexdigest(), self.SNAPSHOT_SHA256,
                         "public_suffix_list.dat is not the pinned snapshot: a reviewed refresh of the "
                         "snapshot updates SNAPSHOT_SHA256 in the same commit")

    def test_a_copy_of_the_snapshot_validates(self):
        result = self.run_beside(self.SNAPSHOT.read_text(encoding="utf-8"))
        self.assertEqual(result.returncode, 0, result.stdout[-1000:])

    def test_without_the_snapshot_the_validation_fails(self):
        result = self.run_beside(None)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("the Public Suffix List snapshot", result.stdout)
        self.assertIn("cannot be read", result.stdout)

    def test_a_snapshot_without_both_sections_fails(self):
        text = self.SNAPSHOT.read_text(encoding="utf-8")
        cases = {
            "no private section": text[:text.index("// ===BEGIN PRIVATE DOMAINS===")],
            "an empty file": "",
            "not the list": "<html>not found</html>\n",
        }
        for name, snapshot in cases.items():
            with self.subTest(case=name):
                result = self.run_beside(snapshot)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("the Public Suffix List snapshot", result.stdout)

    def test_a_snapshot_with_a_byte_order_mark_fails(self):
        result = self.run_beside("\ufeff" + self.SNAPSHOT.read_text(encoding="utf-8"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("starts with a byte-order mark", result.stdout)


class WhitelistNetworks(unittest.TestCase):
    """An IPv6 network that overlaps a range whose addresses carry an IPv4
    address can admit more than an IPv4 /8 of the destinations reached through
    it unless it fixes at least 8 bits of the embedded address."""

    def problem(self, network):
        return validate_models.whitelist_ipv6_embedded_ipv4_problem(ipaddress.ip_network(network, strict=False))

    # (range name, first prefix accepted, a network inside it at that prefix)
    FLOORS = [
        ("NAT64 well-known prefix", 104, "64:ff9b::1400:0"),
        ("NAT64 local-use prefix", 104, "64:ff9b:1::1400:0"),
        ("6to4 range", 24, "2002:1400::"),
        ("Teredo range", 104, "2001:0:1400::eb00:0"),
    ]

    def test_each_range_holds_the_ipv4_floor(self):
        for name, floor, address in self.FLOORS:
            with self.subTest(range=name):
                self.assertIsNone(self.problem(f"{address}/{floor}"))
                self.assertIsNone(self.problem(f"{address}/128"))
                problem = self.problem(f"{address}/{floor - 1}")
                self.assertIsNotNone(problem)
                self.assertIn(f"overlaps the {name}", problem)
                self.assertIn(f"a prefix shorter than /{floor} can admit more than an IPv4 /8", problem)

    def test_the_local_use_prefix_holds_the_floor_in_every_layout(self):
        """Inside 64:ff9b:1::/48 the operator chooses the RFC 6052 prefix
        length (/48, /56, /64 or /96), which puts the IPv4 address at bit 48,
        56, 72 or 96. A network at the operator's own prefix fixes none of the
        address; a /104 fixes 8 bits of it in the /96 layout and all of it in
        the others."""
        refused = ("64:ff9b:1:ab00::/56", "64:ff9b:1:ab::/64", "64:ff9b:1::/96", "64:ff9b:1::/103",
                   "64:ff9b:1:1400::/56")
        for network in refused:
            with self.subTest(network=network):
                problem = self.problem(network)
                self.assertIsNotNone(problem)
                self.assertIn("at bit 48, 56, 72 or 96", problem)
                self.assertIn("a prefix shorter than /104", problem)
        # 1.2.3.4 in the /56, /64 and /96 layouts (RFC 6052 section 2.2), and a /104 of the /96 layout.
        for network in ("64:ff9b:1:ab01:2:304::/104", "64:ff9b:1:ab:1:203:400:0/104", "64:ff9b:1::102:304/128",
                        "64:ff9b:1::1400:0/104"):
            with self.subTest(network=network):
                self.assertIsNone(self.problem(network))

    def test_a_network_that_holds_a_range_is_refused(self):
        cases = {
            "64:ff9b::/64": "NAT64 well-known prefix",
            "64:ff9b::/47": "NAT64 well-known prefix",
            "64:ff9b:1::/47": "NAT64 well-known prefix",
            "64:ff9b:1::/48": "NAT64 local-use prefix",
            "2002::/16": "6to4 range",
            "2001::/16": "Teredo range",
            "2001::/31": "Teredo range",
        }
        for network, name in cases.items():
            with self.subTest(network=network):
                problem = self.problem(network)
                self.assertIsNotNone(problem)
                self.assertIn(f"overlaps the {name}", problem)

    def test_other_networks_pass(self):
        for network in ("::ffff:0:0/96", "::/64", "::/96", "2001:db8::/32", "2001:1::/32", "2003::/16",
                        "2a00::/16", "64:ff9b:2::/48", "10.0.0.0/8", "20.0.0.0/8"):
            with self.subTest(network=network):
                self.assertIsNone(self.problem(network))


class WhitelistDomainPatterns(unittest.TestCase):
    """What a domain pattern admits, read as clients read it: a '*' is any
    non-empty text, dots included; a family span is part of one label. The
    owner of a name is the label left of the longest shared hosting or public
    suffix it ends with, or of its top-level label: the rules of the Public
    Suffix List snapshot, the published shared hosting suffixes and the
    validator's own. A pattern is refused when
    the names it admits can have more than one owner, or when it matches no
    host name (clients compare a trailing dot as written, and no name they
    compare ends in one; they compare ASCII names, an internationalised label
    in its xn-- form); each refusal says which, and what the pattern
    admits."""

    SHARED = validate_models.whitelist_suffixes(
        json.loads(PARAMS.read_text())["shared_hosting_public_suffixes"])

    def problem(self, pattern, list_name="github"):
        return validate_models.whitelist_domain_pattern_problem(pattern, list_name, self.SHARED)

    ACCEPTED = [
        ("github", "api.github.com"),
        ("github", "amazonaws.com"),
        ("github", "*.example.com"),
        ("github", "*.example.co.uk"),
        ("github", "*cdn.example.com"),
        ("github", "*-api.example.com"),
        ("github", "foo*.example.com"),
        ("github", "api.*.example.com"),
        ("github", "node-*.example.net"),
        ("github", "a*.b*.example.com"),
        ("github", "hosted-compute-*.githubapp.com"),
        ("github", "*.service.blob.core.windows.net"),
        ("github", "*.actions.githubusercontent.com"),
        # Left of a parent of shared suffixes, but no shared suffix there ends
        # in 'cdn' or 'x': the names stay under 'windows.net'.
        ("github", "*cdn.core.windows.net"),
        ("github", "*x.windows.net"),
        ("github", "node-<chars>.example.com"),
        ("github", "store<digits:1-2>.example.com"),
        # A span in the first label can spell a suffix, but no label is left
        # of it to name a customer.
        ("github", "<chars>.core.windows.net"),
        # No suffix one label longer than 'windows.net' or 'core.windows.net'
        # has a first label of digits, or of 'x' and more, or of 'b', digits
        # and 'b'.
        ("github", "foo.<digits:1-3>.windows.net"),
        ("github", "foo.x<chars>.windows.net"),
        ("github", "x.b<digits:1-9>b.core.windows.net"),
        # Spells the suffix itself: no label is left of it.
        ("github", "blob.c<chars>.windows.net"),
        # 'blob.core.windows.net' would need 'blob' where 'foo' stands.
        ("github", "a.foo.c<chars>.windows.net"),
        # Ends like a suffix whose customers sit below the provider's labels,
        # but not at a label boundary.
        ("github", "*.foo.myamazonaws.com"),
        ("builder", "*.amazonaws.com"),
        ("builder", "*.AMAZONAWS.COM"),
        # Under the top-level label 'evil', whatever the labels left of it spell.
        ("github", "*.amazonaws.com.evil"),
        # An exception rule of the snapshot ('!city.kobe.jp', '!www.ck') makes
        # its name a registrable name under a wildcard rule.
        ("github", "*.city.kobe.jp"),
        ("github", "*.www.ck"),
        ("github_ubuntu", "umsa*.blob.core.windows.net"),
        # Below the customer's own label under the validator's extra suffixes.
        ("github", "*.myserver.database.windows.net"),
        ("github", "*.tenant.privatelink.blob.core.windows.net"),
        ("github", "*.acme.okta.com"),
        # An internationalised name in its ASCII form.
        ("github", "*.xn--bcher-kva.example"),
    ]

    REFUSED = [
        # No host name.
        ("github", "", "has no label: it matches no name"),
        ("github", ".", "ends in a dot: it matches no host name"),
        ("github", "example.com.", "ends in a dot: it matches no host name"),
        ("github", "example.com..", "ends in a dot: it matches no host name"),
        ("github", "*.example.com.", "ends in a dot: it matches no host name"),
        ("builder", "*.amazonaws.com.", "ends in a dot: it matches no host name"),
        ("github", "a..example.com", "has an empty label: it matches no host name"),
        ("github", ".example.com", "has an empty label: it matches no host name"),
        ("github", ".*", "has an empty label: it matches no host name"),
        ("github", "<chars><chars>.example.com", "is not a family form clients read"),
        ("github", "*<chars>.example.com", "is not a family form clients read"),
        ("github", "<digits:1-0>.example.com", "is not a family form clients read"),
        ("github", "<digits:1-64>.example.com", "is not a family form clients read"),
        ("github", "<x>.example.com", "is not a family form clients read"),
        ("github", "a>b.example.com", "is not a family form clients read"),
        # Clients compare ASCII names: an internationalised label arrives in its xn-- form.
        ("github", "b\u00fccher.example", "holds a non-ASCII character: it matches no host name. Write the name in its ASCII (xn--) form"),
        ("github", "*.\u516c\u53f8.cn", "holds a non-ASCII character"),
        # Python's lower() maps U+212A KELVIN SIGN onto 'k'; clients lower ASCII letters only.
        ("github", "\u212a8s.example.com", "holds a non-ASCII character"),
        ("github", "example.com\u00a0", "holds a non-ASCII character"),
        # No fixed owner at all.
        ("github", "*", "has no label but wildcards: it admits names of every owner"),
        ("github", "**", "has no label but wildcards: it admits names of every owner"),
        ("github", "*.*", "has no label but wildcards: it admits names of every owner"),
        ("github", "example.*", "ends in a wildcard label: it admits names under every top-level domain, of every owner"),
        ("github", "foo*", "has a wildcard in its last label: it admits names under more than one top-level domain"),
        ("github", "example.co*", "has a wildcard in its last label"),
        ("github", "example.<chars>", "has a family span in its last label"),
        # A whole-label wildcard over a suffix.
        ("github", "*.com", "is a wildcard over a single label: it admits names of every owner under 'com'"),
        ("github", "*.*.com", "is a wildcard over a single label"),
        ("github", "*.local", "is a wildcard over a single label"),
        ("github", "*.amazonaws.com", "is a wildcard over the shared hosting suffix 'amazonaws.com': it admits the names of every customer of it"),
        ("builder", "*.*.amazonaws.com", "is a wildcard over the shared hosting suffix 'amazonaws.com'"),
        ("github", "*.CloudFront.NET", "is a wildcard over the shared hosting suffix 'cloudfront.net'"),
        ("github", "*.azurefd.net", "is a wildcard over the shared hosting suffix 'azurefd.net'"),
        ("github", "*.trafficmanager.net", "is a wildcard over the shared hosting suffix 'trafficmanager.net'"),
        ("github", "*.t-msedge.net", "is a wildcard over the shared hosting suffix 't-msedge.net'"),
        ("github", "*.web.core.windows.net", "is a wildcard over the shared hosting suffix 'web.core.windows.net'"),
        ("github", "*.co.uk", "is a wildcard over the public suffix 'co.uk': it admits the names of every owner under it"),
        ("github", "*.com.au", "is a wildcard over the public suffix 'com.au'"),
        ("github", "*.ne.jp", "is a wildcard over the public suffix 'ne.jp'"),
        # A whole-label wildcard over a parent of a suffix.
        ("github", "*.core.windows.net", "is a wildcard over 'core.windows.net', a parent of the shared hosting suffix 'blob.core.windows.net': it admits the names of every customer of 'blob.core.windows.net'"),
        ("github", "*.windows.net", "is a wildcard over 'windows.net', a parent of the shared hosting suffix"),
        ("github", "*.googleapis.com", "is a wildcard over the shared hosting suffix 'googleapis.com'"),
        ("github", "*.azure.com", "a parent of the shared hosting suffix 'cloudapp.azure.com'"),
        ("github", "*.*.core.windows.net", "a parent of the shared hosting suffix 'blob.core.windows.net'"),
        # A wildcard or span in the registrable label.
        ("github", "foo*.com", "has a wildcard in the label left of the top-level domain 'com': it admits names of more than one owner under it"),
        ("github", "api.*example.com", "has a wildcard in the label left of the top-level domain 'com'"),
        ("github", "*example.com", "has a wildcard in the label left of the top-level domain 'com'"),
        ("github", "x.*.com", "has a wildcard in the label left of the top-level domain 'com'"),
        ("github", "x*.co.uk", "has a wildcard in the label left of the public suffix 'co.uk': it admits names of more than one owner under it"),
        ("github", "x*.amazonaws.com", "has a wildcard in the label left of the shared hosting suffix 'amazonaws.com': it admits names of more than one customer of it"),
        ("github", "a*.blob.core.windows.net", "has a wildcard in the label left of the shared hosting suffix 'blob.core.windows.net'"),
        ("github", "a*.github.io", "has a wildcard in the label left of the shared hosting suffix 'github.io'"),
        ("builder", "umsa*.blob.core.windows.net", "has a wildcard in the label left of the shared hosting suffix 'blob.core.windows.net'"),
        ("github", "umsa*.blob.core.windows.net", "has a wildcard in the label left of the shared hosting suffix 'blob.core.windows.net'"),
        ("github", "<chars>.com", "has a family span in the label left of the top-level domain 'com'"),
        ("github", "store<digits:1-2>.blob.core.windows.net", "has a family span in the label left of the shared hosting suffix 'blob.core.windows.net'"),
        # A wildcard that completes a suffix of which the fixed labels are a parent.
        ("github", "x*.core.windows.net", "has a wildcard left of 'core.windows.net' that can complete the shared hosting suffix 'blob.core.windows.net'"),
        ("github", "*blob.core.windows.net", "that can complete the shared hosting suffix 'blob.core.windows.net'"),
        ("github", "*ob.core.windows.net", "that can complete the shared hosting suffix 'blob.core.windows.net'"),
        ("github", "foo*.windows.net", "has a wildcard left of 'windows.net' that can complete the shared hosting suffix"),
        # A family span whose label, with the labels fixed around it, can
        # make a shared hosting suffix, with a fixed label left of it.
        ("github", "foo.<chars>.windows.net", "has a family span that can complete the shared hosting suffix 'database.windows.net': it admits names of a customer of 'database.windows.net' and names of other owners"),
        ("github", "acme.<chars>.salesforce.com", "can complete the shared hosting suffix 'my.salesforce.com'"),
        ("github", "o1.<chars>.sentry.io", "can complete the shared hosting suffix 'ingest.sentry.io'"),
        ("github", "x.b<chars>b.core.windows.net", "can complete the shared hosting suffix 'blob.core.windows.net'"),
        # 'googleapis.com' is itself a suffix: the span is in the registrable label.
        ("github", "x.st<chars>e.googleapis.com", "has a family span in the label left of the shared hosting suffix 'googleapis.com'"),
        ("github", "x.st<digits:1-9>e.googleapis.com", "has a family span in the label left of the shared hosting suffix 'googleapis.com'"),
        ("github", "foo.<chars>.github.dev", "can complete the shared hosting suffix 'app.github.dev'"),
        ("github", "foo.<chars>.azure.net", "can complete the shared hosting suffix 'storage.azure.net'"),
        ("github", "foo.<chars>.core.windows.net", "can complete the shared hosting suffix 'blob.core.windows.net'"),
        ("github", "blob.<chars>.windows.net", "can complete the shared hosting suffix 'database.windows.net'"),
        ("github", "foo.blob.<chars>.windows.net", "can complete the shared hosting suffix 'blob.core.windows.net'"),
        ("github", "foo.blob.c<chars>.windows.net", "can complete the shared hosting suffix 'blob.core.windows.net'"),
        ("github", "foo.ingest.u<chars>.sentry.io", "can complete the shared hosting suffix 'ingest.us.sentry.io'"),
        # Suffixes the Public Suffix List snapshot holds and the published list
        # does not: its private section, its ICANN section, its wildcard rules
        # ('*.x' makes every 'label.x' a suffix) of both sections.
        ("github", "*.duckdns.org", "is a wildcard over the shared hosting suffix 'duckdns.org': it admits the names of every customer of it"),
        ("github", "*-x.duckdns.org", "has a wildcard in the label left of the shared hosting suffix 'duckdns.org'"),
        ("github", "*.map.fastly.net", "is a wildcard over the shared hosting suffix 'map.fastly.net'"),
        ("github", "*.eu.ngrok.io", "is a wildcard over the shared hosting suffix 'eu.ngrok.io'"),
        ("github", "*.co.id", "is a wildcard over the public suffix 'co.id': it admits the names of every owner under it"),
        ("github", "x*.com.my", "has a wildcard in the label left of the public suffix 'com.my'"),
        ("github", "*.xn--55qx5d.cn", "is a wildcard over the public suffix 'xn--55qx5d.cn'"),
        # A wildcard rule's root is a suffix too ('*.r.appspot.com' makes 'r.appspot.com' one).
        ("github", "*.r.appspot.com", "is a wildcard over the shared hosting suffix 'r.appspot.com'"),
        ("github", "<chars>.0emm.com", "has a family span in the label left of the shared hosting suffix '0emm.com'"),
        ("github", "*foo.r.appspot.com", "has a wildcard in the label left of the shared hosting suffix 'r.appspot.com'"),
        ("github", "*.amazonaws.com.cn", "a parent of the shared hosting suffix"),
        ("github", "foo.<chars>.compute.amazonaws.com", "has a family span in the label left of the shared hosting suffix 'compute.amazonaws.com'"),
        ("github", "*.x.compute.amazonaws.com", "is a wildcard over the shared hosting suffix 'x.compute.amazonaws.com'"),
        ("github", "*.sch.uk", "is a wildcard over the public suffix 'sch.uk'"),
        ("github", "*.x.ck", "is a wildcard over the public suffix 'x.ck'"),
        ("github", "foo.<chars>.kobe.jp", "has a family span in the label left of the public suffix 'kobe.jp': it admits names of more than one owner under it"),
        ("github", "<chars>.kobe.jp", "has a family span in the label left of the public suffix 'kobe.jp'"),
        ("github", "x*y.kobe.jp", "has a wildcard in the label left of the public suffix 'kobe.jp'"),
        # Under a suffix whose customers sit below the provider's own labels.
        ("github", "*.foo.amazonaws.com", "has a wildcard under the shared hosting suffix 'amazonaws.com'"),
        ("github", "x*.foo.amazonaws.com", "has a wildcard under the shared hosting suffix 'amazonaws.com'"),
        ("github", "*.westeurope.cloudapp.azure.com", "has a wildcard under the shared hosting suffix 'cloudapp.azure.com'"),
        ("github", "*.z01.azurefd.net", "has a wildcard under the shared hosting suffix 'azurefd.net'"),
        ("github", "*.z13.web.core.windows.net", "has a wildcard under the shared hosting suffix 'web.core.windows.net'"),
        ("github", "*.svc.a.run.app", "has a wildcard under the shared hosting suffix 'run.app'"),
        ("github", "*.scm.azurewebsites.net", "has a wildcard under the shared hosting suffix 'azurewebsites.net'"),
        ("github", "<chars>.foo.amazonaws.com", "has a family span under the shared hosting suffix 'amazonaws.com'"),
        # The snapshot names these provider labels itself.
        ("github", "*.s3.amazonaws.com", "is a wildcard over the shared hosting suffix 's3.amazonaws.com'"),
        ("github", "x*.s3.amazonaws.com", "has a wildcard in the label left of the shared hosting suffix 's3.amazonaws.com'"),
        ("github", "<chars>.s3.amazonaws.com", "has a family span in the label left of the shared hosting suffix 's3.amazonaws.com'"),
        ("github", "*.a.run.app", "is a wildcard over the shared hosting suffix 'a.run.app'"),
        # Namespaces neither the snapshot nor the published list holds: the
        # validator's extra suffixes (a customer's label next) ...
        ("github", "*.database.windows.net", "is a wildcard over the shared hosting suffix 'database.windows.net'"),
        ("github", "*.privatelink.database.windows.net", "is a wildcard over the shared hosting suffix 'privatelink.database.windows.net'"),
        ("github", "*.openai.azure.com", "is a wildcard over the shared hosting suffix 'openai.azure.com'"),
        ("github", "*.privatelink.openai.azure.com", "is a wildcard over the shared hosting suffix 'privatelink.openai.azure.com'"),
        ("github", "*.documents.azure.com", "is a wildcard over the shared hosting suffix 'documents.azure.com'"),
        ("github", "*.privatelink.documents.azure.com", "is a wildcard over the shared hosting suffix 'privatelink.documents.azure.com'"),
        ("github", "*.privatelink.blob.core.windows.net", "is a wildcard over the shared hosting suffix 'privatelink.blob.core.windows.net'"),
        ("github", "*.ingest.de.sentry.io", "is a wildcard over the shared hosting suffix 'ingest.de.sentry.io'"),
        ("github", "*.functions.supabase.co", "is a wildcard over the shared hosting suffix 'functions.supabase.co'"),
        ("github", "*.jfrog.io", "is a wildcard over the shared hosting suffix 'jfrog.io'"),
        ("github", "*.okta.com", "is a wildcard over the shared hosting suffix 'okta.com'"),
        ("github", "acme-<chars>.okta.com", "has a family span in the label left of the shared hosting suffix 'okta.com'"),
        # ... and its deep suffixes (the provider's labels next).
        ("github", "*.blob.storage.azure.net", "has a wildcard under the shared hosting suffix 'storage.azure.net'"),
        ("github", "*.management.azure-api.net", "has a wildcard under the shared hosting suffix 'azure-api.net'"),
        ("github", "*.westus.data.azurecr.io", "has a wildcard under the shared hosting suffix 'azurecr.io'"),
        ("github", "*.euw.devtunnels.ms", "has a wildcard under the shared hosting suffix 'devtunnels.ms'"),
        ("github", "*.lightning.force.com", "has a wildcard under the shared hosting suffix 'force.com'"),
        ("github", "*.sandbox.my.salesforce.com", "has a wildcard under the shared hosting suffix 'my.salesforce.com'"),
        ("github", "*.apps.googleusercontent.com", "has a wildcard under the shared hosting suffix 'googleusercontent.com'"),
    ]

    def test_accepted_patterns(self):
        for list_name, pattern in self.ACCEPTED:
            with self.subTest(list=list_name, pattern=pattern):
                self.assertIsNone(self.problem(pattern, list_name))

    def test_refused_patterns_say_what_they_admit(self):
        for list_name, pattern, reason in self.REFUSED:
            with self.subTest(list=list_name, pattern=pattern):
                problem = self.problem(pattern, list_name)
                self.assertIsNotNone(problem)
                self.assertIn(reason, problem)
                self.assertTrue(": it admits " in problem or ": it can admit " in problem
                                or ": it matches " in problem, problem)

    def test_a_trailing_dot_is_refused_before_any_other_rule(self):
        patterns = [(list_name, pattern) for list_name, pattern in self.ACCEPTED] \
            + [(list_name, pattern) for list_name, pattern, _ in self.REFUSED if pattern]
        for list_name, pattern in patterns:
            for suffix in ('.', '..'):
                with self.subTest(list=list_name, pattern=pattern + suffix):
                    self.assertEqual(self.problem(pattern + suffix, list_name),
                                     "ends in a dot: it matches no host name")

    def test_a_family_span_completes_a_suffix_only_with_text_of_its_class(self):
        shared = validate_models.WhitelistSuffixes({"s3.example.net", "a_b.example.net"})
        cases = {
            "foo.s<digits:1-2>.example.net": "'s3.example.net'",
            "foo.<chars>.example.net": "'a_b.example.net'",
            "foo.a<chars>.example.net": "'a_b.example.net'",
            "foo.<digits:1-2>.example.net": None,
            "foo.s<digits:1-2>x.example.net": None,
            "foo.s3<chars>.example.net": None,
        }
        for pattern, parent in cases.items():
            with self.subTest(pattern=pattern):
                problem = validate_models.whitelist_domain_pattern_problem(pattern, "github", shared)
                if parent is None:
                    self.assertIsNone(problem)
                else:
                    self.assertIsNotNone(problem)
                    self.assertIn(f"can complete the shared hosting suffix {parent}", problem)

    def test_a_wildcard_can_complete_a_wildcard_rule(self):
        """A wildcard rule's '*' stands for any label, so a wildcard left of
        its root can complete it. Under the snapshot the root is a suffix
        itself and the registrable rule refuses first ('*foo.r.appspot.com',
        'x*y.kobe.jp' in REFUSED); the completion check refuses when the
        root is a name, as an exception rule that names it makes it."""
        empty = {"names": frozenset(), "wildcards": frozenset(), "exceptions": frozenset()}
        suffixes = validate_models.WhitelistSuffixes(set(), {
            "icann": empty,
            "private": {"names": frozenset(), "wildcards": frozenset({"x.example"}),
                        "exceptions": frozenset({"x.example"})},
        })
        cases = {
            "*foo.x.example": "has a wildcard left of 'x.example' that can complete the shared hosting suffix '*.x.example'",
            "x*y.x.example": "has a wildcard left of 'x.example' that can complete the shared hosting suffix '*.x.example'",
            "*.x.example": "is a wildcard over 'x.example', a parent of the shared hosting suffix '*.x.example'",
            "*foo.y.example": None,
        }
        for pattern, reason in cases.items():
            with self.subTest(pattern=pattern):
                problem = validate_models.whitelist_domain_pattern_problem(pattern, "github", suffixes)
                if reason is None:
                    self.assertIsNone(problem)
                else:
                    self.assertIsNotNone(problem)
                    self.assertIn(reason, problem)

    def test_the_longest_suffix_names_the_owner(self):
        nested = validate_models.WhitelistSuffixes({"sentry.io", "ingest.sentry.io"})
        problem = validate_models.whitelist_domain_pattern_problem("*.ingest.sentry.io", "github", nested)
        self.assertIsNotNone(problem)
        self.assertIn("shared hosting suffix 'ingest.sentry.io'", problem)
        for pattern in ("o1.ingest.sentry.io", "*.o1.ingest.sentry.io", "*.example.sentry.io"):
            with self.subTest(pattern=pattern):
                self.assertIsNone(validate_models.whitelist_domain_pattern_problem(pattern, "github", nested))

    def test_the_known_wide_patterns_hold_only_in_their_own_list(self):
        for owner, pattern in sorted(validate_models.WHITELIST_KNOWN_WIDE_PATTERNS):
            for list_name in ("edamame", "builder", "github", "github_macos", "github_ubuntu", "github_windows"):
                with self.subTest(pattern=pattern, list=list_name):
                    if list_name == owner:
                        self.assertIsNone(self.problem(pattern, list_name))
                    else:
                        self.assertIsNotNone(self.problem(pattern, list_name))

    def test_the_validator_lists_are_lowercase_host_names(self):
        host = r'[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+'
        for name in ("WHITELIST_EXTRA_SHARED_SUFFIXES", "WHITELIST_DEEP_SHARED_SUFFIXES"):
            entries = getattr(validate_models, name)
            self.assertTrue(entries, name)
            for entry in entries:
                with self.subTest(list=name, entry=entry):
                    self.assertRegex(entry, f"^{host}$")
        # An extra entry the snapshot holds is one too many: the snapshot is
        # refreshed, the extra list is not.
        psl = validate_models.load_public_suffix_list()
        for entry in validate_models.WHITELIST_EXTRA_SHARED_SUFFIXES:
            self.assertNotIn(entry, psl["private"]["names"] | psl["icann"]["names"], entry)
        for _, pattern in validate_models.WHITELIST_KNOWN_WIDE_PATTERNS:
            self.assertEqual(pattern, pattern.strip().lower())
            self.assertFalse(pattern.endswith('.'), pattern)

    # The second-level zones the validator listed itself until it read the
    # Public Suffix List snapshot: each is a public suffix of the snapshot's
    # ICANN section.
    PUBLIC_SUFFIXES_ONCE_LISTED = [
        f"{zone}.{tld}"
        for tld, zones in (
            ('ar', 'com edu gob net org'),
            ('au', 'asn com edu gov id net org'),
            ('br', 'com edu gov net org'),
            ('cn', 'ac com edu gov net org'),
            ('hk', 'com edu gov net org'),
            ('il', 'ac co gov net org'),
            ('in', 'ac co edu gov net org'),
            ('jp', 'ac ad co ed go gr lg ne or'),
            ('kr', 'ac co go ne or re'),
            ('mx', 'com edu gob net org'),
            ('nz', 'ac co govt net org'),
            ('sg', 'com edu gov net org'),
            ('tr', 'com edu gov net org'),
            ('tw', 'com edu gov net org'),
            ('uk', 'ac co gov ltd me net nhs org plc'),
            ('za', 'ac co gov net org'),
        )
        for zone in zones.split()
    ]

    def test_the_public_suffixes_once_listed_are_in_the_snapshot(self):
        self.assertEqual(len(self.PUBLIC_SUFFIXES_ONCE_LISTED), 93)
        icann = validate_models.load_public_suffix_list()["icann"]["names"]
        for suffix in self.PUBLIC_SUFFIXES_ONCE_LISTED:
            with self.subTest(suffix=suffix):
                self.assertIn(suffix, icann)
                self.assertEqual(self.problem(f"*.{suffix}"),
                                 f"is a wildcard over the public suffix '{suffix}': "
                                 f"it admits the names of every owner under it")

    def test_the_published_patterns_are_accepted(self):
        data = json.loads(WHITELISTS.read_text())
        for whitelist in data["whitelists"]:
            for endpoint in whitelist["endpoints"]:
                patterns = ([endpoint["domain"]] if endpoint.get("domain") else []) + (endpoint.get("domains") or [])
                for pattern in patterns:
                    with self.subTest(list=whitelist["name"], pattern=pattern):
                        self.assertIsNone(self.problem(pattern, whitelist["name"]))


class AndroidPatchAge(unittest.TestCase):
    """Android's latest-OS check names how old the security patches may be:
    2.4.0 and later clients cannot tell without it."""

    def problem(self, target=None, summary=None):
        metrics = json.loads((ROOT / "threatmodel-Android.json").read_text(encoding="utf-8"))["metrics"]
        check = next(metric for metric in metrics if metric["name"] == "latest os")
        if target is not None:
            check["implementation"]["target"] = target
        if summary is not None:
            check["description"][0]["summary"] = summary
        return validate_models.android_patch_age_problem(metrics)

    def test_the_published_model_names_it(self):
        self.assertIsNone(self.problem())

    def test_a_target_without_a_usable_age_is_refused(self):
        for target in ("latestos_check", "latestos_check --max-patch-age-days",
                       "latestos_check --max-patch-age-days 0", "latestos_check --max-patch-age-days +120",
                       "latestos_check --max-patch-age-days 3651", "latestos_check  --max-patch-age-days 120",
                       "screenlock_check"):
            with self.subTest(target=target):
                self.assertIsNotNone(self.problem(target))

    def test_a_summary_that_states_another_number_is_refused(self):
        for summary in ("Your patches are old.", "Your patches are more than 90 days old."):
            with self.subTest(summary=summary):
                self.assertIn("does not state 120 days", self.problem(summary=summary))


if __name__ == "__main__":
    unittest.main(verbosity=2)
