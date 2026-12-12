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
the tampering check to alert before that check may. The whitelist class
runs it on copies of the named whitelists with one refused or accepted
entry.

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
    """The named whitelists: an entry that names no destination admits every
    destination on its port (only UDP on port 123 may); an entry that names a
    network owner and no name or address applies only to destinations without
    a name; that restriction on an entry that names a destination is a
    contradiction; an AS number is an integer clients can read (JSON true is
    a Python int, AS 0 is reserved). Nothing opens a list to every owner: no
    pattern that matches every name, no wildcard over a single label or over
    a published shared hosting suffix (builder's AWS wildcard is the one
    known wide entry), no network wider than an IPv4 /8 or an IPv6 /16, no
    entry keyed on a country alone."""

    @staticmethod
    def with_entry(entry, list_name="builder"):
        def mutate(data):
            target = next(w for w in data["whitelists"] if w["name"] == list_name)
            target["endpoints"].append(entry)
        return mutate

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
            "an address in a country": {"ip": "20.0.0.0/8", "as_country": "US", "port": 443},
            "a list of names": {"domains": ["a.example.net", "b.example.net"], "port": 443},
            "a name with the flag unset": {"domain": "example.net", "port": 443, "unresolved_only": None},
            "an IPv4 /8": {"ip": "10.0.0.0/8", "port": 443},
            "an IPv6 /16": {"ip": "2001::/16", "port": 443},
            "a wildcard over a two-label domain": {"domain": "*.example.com", "port": 443},
            "a wildcard over a service's own name under a shared suffix": {"domain": "*.service.blob.core.windows.net", "port": 443},
            "a partial-label wildcard under a shared suffix": {"domain": "umsa*.blob.core.windows.net", "port": 443},
            "a partial-label wildcard in a list": {"domains": ["a.example.net", "node-*.example.net"], "port": 443},
        }
        for name, entry in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_whitelists_copy(directory, self.with_entry(entry)))
                self.assertEqual(result.returncode, 0, f"{name}: {result.stdout[-1000:]}")

    def test_builder_keeps_its_aws_wildcard_and_no_other_list_may(self):
        entry = {"domain": "*.amazonaws.com", "port": 443}
        with tempfile.TemporaryDirectory() as directory:
            result = run_validator(resigned_whitelists_copy(directory, self.with_entry(entry, "builder")))
            self.assertEqual(result.returncode, 0, result.stdout[-1000:])
        for list_name in ("edamame", "github", "github_ubuntu"):
            with self.subTest(list=list_name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_whitelists_copy(directory, self.with_entry(entry, list_name)))
                self.assertNotEqual(result.returncode, 0, list_name)
                self.assertIn("shared hosting suffix 'amazonaws.com'", result.stdout, list_name)
        # Another pattern over the same suffix is not the known wide entry.
        with tempfile.TemporaryDirectory() as directory:
            result = run_validator(resigned_whitelists_copy(
                directory, self.with_entry({"domain": "*.*.amazonaws.com", "port": 443}, "builder")))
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
            "an owner on every IPv4 address": ({"as_number": 8075, "ip": "0.0.0.0/0", "port": 443}, "shorter than /8"),
            "an owner on every IPv4 address, flagged": ({"as_number": 8075, "ip": "0.0.0.0/0", "port": 443, "unresolved_only": True}, "shorter than /8"),
            "an owner on every IPv6 address": ({"as_number": 8075, "ip": "::/0", "port": 443}, "shorter than /16"),
            "a country alone": ({"as_country": "US", "port": 443, "unresolved_only": True}, "'as_country'"),
            "AS number 0": ({"as_number": 0, "port": 443, "unresolved_only": True}, "as_number"),
            "every name": ({"domain": "*", "port": 443}, "matches every name"),
            "every name in a list": ({"domains": ["a.example.net", "*"], "port": 443}, "matches every name"),
            "stars and dots": ({"domain": "*.*", "port": 443}, "matches every name"),
            "a dot and a star": ({"domain": ".*", "port": 443}, "matches every name"),
            "a wildcard over a top-level domain": ({"domain": "*.com", "port": 443}, "single label"),
            "two wildcard labels over a top-level domain": ({"domain": "*.*.com", "port": 443}, "single label"),
            "a wildcard over a shared hosting suffix": ({"domain": "*.blob.core.windows.net", "port": 443}, "shared hosting suffix 'blob.core.windows.net'"),
            "a wildcard over a shared hosting suffix, in capitals": ({"domain": "*.CloudFront.NET", "port": 443}, "shared hosting suffix 'cloudfront.net'"),
            "a wildcard over a shared hosting suffix, in a list": ({"domains": ["a.example.net", "*.github.io"], "port": 443}, "shared hosting suffix 'github.io'"),
            "a name under every top-level domain": ({"domain": "example.*", "port": 443}, "every top-level domain"),
            "a wildcard inside the first label": ({"domain": "*example.com", "port": 443}, "inside its first label"),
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
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                result = run_validator(resigned_whitelists_copy(directory, self.with_entry(entry)))
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(reason, result.stdout, name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
