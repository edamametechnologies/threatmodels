"""The model tests' reading of a check that measured nothing: an error, unless
ignore-tests.yaml says that these machines have nothing to measure.

    python3 -m unittest discover -s ci -p 'test_metric_could_not_tell.py'
"""

import logging
import os
import subprocess
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src", "test"))
import metric  # noqa: E402

NAME = "too slow or disabled screensaver lock"
LISTED = [{"metric_name": NAME, "tests": ["could_not_tell"]}]
NO_TOOL = "check could not tell: gsettings is not installed\n"


class CouldNotTell(unittest.TestCase):
    def run_check(self, ignore_list, stdout="", stderr="", code=1):
        """The report after the check alone gave this answer."""
        info = {"name": NAME,
                "implementation": {"class": "cli", "target": "x"}}
        logger = mock.Mock(spec=logging.Logger)
        logger.ok = mock.Mock()
        under_test = metric.Metric(info, "Linux", logger, ignore_list, "user")
        answer = subprocess.CompletedProcess(["x"], code, stdout, stderr)
        with mock.patch.object(metric, "record_progress"), \
                mock.patch.object(metric.subprocess, "run",
                                  return_value=answer):
            passed = under_test.run_all_tests(implementation_only=True)
        report = under_test.get_report()
        return passed, report["error_count"], report["warning_count"]

    def test_a_listed_check_that_could_not_tell_is_a_warning(self):
        self.assertEqual(self.run_check(LISTED, stderr=NO_TOOL), (False, 0, 1))

    def test_a_check_no_list_names_is_an_error(self):
        for ignored in ([], None,
                        [{"metric_name": NAME, "tests": ["remediation"]}],
                        [{"metric_name": "other", "tests": ["could_not_tell"]}]):
            with self.subTest(ignored=ignored):
                self.assertEqual(self.run_check(ignored, stderr=NO_TOOL),
                                 (False, 1, 0))

    def test_any_other_failure_of_a_listed_check_is_an_error(self):
        for stdout, stderr in (
                ("", "gsettings: command not found\n"),
                ("", "sh: line 3: syntax error\n" + NO_TOOL),
                ("", NO_TOOL + "sh: line 3: syntax error\n"),
                ("GNOME lock disabled", NO_TOOL)):
            with self.subTest(stdout=stdout, stderr=stderr):
                self.assertEqual(
                    self.run_check(LISTED, stdout=stdout, stderr=stderr),
                    (False, 1, 0))

    def test_a_listed_check_that_answers_is_read_as_before(self):
        self.assertEqual(self.run_check(LISTED, code=0), (True, 0, 0))
        self.assertEqual(
            self.run_check(LISTED, stdout="GNOME lock disabled", code=0),
            (True, 0, 0))


if __name__ == "__main__":
    unittest.main()
