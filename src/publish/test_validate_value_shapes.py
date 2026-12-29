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

Run: python3 src/publish/test_validate_value_shapes.py (CI: test_validate.yml).
"""
import hashlib
import importlib.util
import ipaddress
import json
import pathlib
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
        "claude_desktop": ["macos"],
        "codex": ["linux", "macos", "windows"],
        "cursor": ["linux", "macos", "windows"],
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
                entry("hermes", "separable", 0, "names", ["python"]), "without evidence"),
            "a script runtime whose evidence is dropped": (
                entry("hermes", "separable", 1, "script_needles", []), "without evidence"),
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
                plan("hermes", set_key("to_measure", [])), "still to measure"),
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
