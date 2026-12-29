#!/usr/bin/env python3
"""Tests of build-blacklists.py. They read no network.

Every client downloads the list this builder writes, and a session with a
listed address raises the severity of a finding. The tests hold what may be
published (the credit, the fields clients accept, the exclusions) and that a
source which is missing, cut short or implausible leaves yesterday's files.

Run: python3 src/iplists/test_build_blacklists.py (CI: test_validate.yml).
"""
import contextlib
import datetime
import importlib.util
import io
import ipaddress
import json
import os
import pathlib
import shutil
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = load("build_blacklists", HERE / "build-blacklists.py")

NOW = datetime.datetime(2026, 12, 28, 1, 0, tzinfo=datetime.timezone.utc)
COPYRIGHT = "(c) 2026 The Spamhaus Project SLU"
# The fields of flodbadd's BlacklistInfo, which refuses any other.
CLIENT_FIELDS = {"name", "description", "last_updated", "source_url", "ip_ranges"}


def drop(networks=None, **metadata):
    """A DROP download: 1,100 made-up /19 ranges unless told otherwise."""
    if networks is None:
        networks = [str(n) for n in list(ipaddress.ip_network("5.0.0.0/8").subnets(new_prefix=19))[:1100]]
    meta = {"type": "metadata", "timestamp": int(NOW.timestamp()) - 3600, "size": 1,
            "records": len(networks), "copyright": COPYRIGHT,
            "terms": "https://www.spamhaus.org/drop/terms/"}
    meta.update(metadata)
    meta = {key: value for key, value in meta.items() if value is not None}
    lines = [json.dumps({"cidr": n, "sblid": "SBL1", "rir": "arin"}) for n in networks]
    return "\n".join(lines + [json.dumps(meta)]) + "\n"


def covered(ip_ranges, address):
    address = ipaddress.ip_address(address)
    return any(address in ipaddress.ip_network(r) for r in ip_ranges)


def answer(status, text=""):
    response = builder.requests.Response()
    response.status_code = status
    response._content = text.encode()
    return response


class Build(unittest.TestCase):
    def build(self, text=None, reserved=(), exclusions=()):
        with contextlib.redirect_stdout(io.StringIO()):
            return builder.build_blacklist(text or drop(), list(reserved), list(exclusions), NOW)

    def test_the_credit_the_date_and_the_copyright_line_stay_with_the_data(self):
        description = self.build()["description"]
        self.assertIn("The Spamhaus Project", description)
        self.assertIn(f"Spamhaus DROP List 2026/12/28 - {COPYRIGHT}", description)
        self.assertIn("https://www.spamhaus.org/drop/", description)

    def test_the_description_does_not_pass_the_list_off_as_firehols(self):
        entry = self.build()
        self.assertEqual(entry["name"], "firehol_level1")
        self.assertIn("Not FireHOL's list", entry["description"])
        self.assertNotIn("firehol", entry["source_url"])

    def test_no_field_that_a_released_client_refuses(self):
        self.assertEqual(set(self.build()), CLIENT_FIELDS)

    def test_ranges_are_merged_sorted_and_hold_the_reserved_ones(self):
        ranges = self.build(reserved=builder.load_reserved(ROOT / builder.RESERVED_FILE))["ip_ranges"]
        networks = [ipaddress.ip_network(r) for r in ranges]
        self.assertEqual(networks, sorted(ipaddress.collapse_addresses(networks)))
        self.assertLess(len(ranges), 1100)
        for address in ("5.0.0.1", "5.137.127.255", "203.0.113.7", "198.51.100.55", "192.0.2.1"):
            self.assertTrue(covered(ranges, address), address)
        self.assertFalse(covered(ranges, "5.137.128.0"))

    def test_an_excluded_range_is_cut_out_of_the_range_that_holds_it(self):
        ranges = self.build(exclusions=[ipaddress.ip_network("5.0.1.0/24")])["ip_ranges"]
        self.assertFalse(covered(ranges, "5.0.1.9"))
        self.assertTrue(covered(ranges, "5.0.0.9"))
        self.assertTrue(covered(ranges, "5.0.2.9"))


class Refusals(unittest.TestCase):
    def refused(self, text, reason):
        with self.assertRaisesRegex(builder.SourceError, reason):
            builder.parse_drop(text, NOW)

    def test_a_download_cut_short(self):
        lines = drop().splitlines()
        self.refused("\n".join(lines[:-1]), "no metadata line")
        self.refused("\n".join(lines[:500] + lines[-1:]), "announces 1100 records and holds 500")

    def test_a_page_that_is_not_the_list(self):
        self.refused("<html><body>Just a moment...</body></html>", "line 1 is not a record")
        self.refused("", "no metadata line")
        self.refused('"text"\n', "line 1 is not a record")
        self.refused('{"range": "5.0.0.0/19"}\n', "line 1 is not a record")

    def test_a_list_too_small(self):
        self.refused(drop(["5.0.0.0/19"] * 999), "fewer than 1000")
        self.refused(drop([f"5.0.{i // 256}.{i % 256}/32" for i in range(1100)]), "covers 1100 addresses")

    def test_a_list_too_wide(self):
        base = [f"5.{i // 8}.{i % 8 * 32}.0/19" for i in range(1100)]
        self.refused(drop(base + ["64.0.0.0/2"]), "wider than a /10")
        self.refused(drop(base + ["0.0.0.0/0"]), "wider than a /10")
        wide = [str(n) for n in ipaddress.ip_network("32.0.0.0/3").subnets(new_prefix=14)][:1100]
        self.refused(drop(wide + base), "outside")

    def test_addresses_that_are_not_public(self):
        base = [f"5.{i // 8}.{i % 8 * 32}.0/19" for i in range(1100)]
        for local in ("10.0.0.0/16", "192.168.0.0/24", "127.0.0.0/24", "100.64.0.0/16", "169.254.0.0/24"):
            self.refused(drop(base + [local]), "not public address space")
        # Wider than the local range it holds: clients would keep it.
        for around in ("192.160.0.0/12", "172.0.0.0/11", "100.64.0.0/10", "224.0.0.0/16"):
            self.refused(drop(base + [around]), "not public address space")

    def test_an_ipv6_range_or_host_bits(self):
        self.refused(drop(["2a14:c380:11::/48"]), "line 1 is not a record")
        self.refused(drop(["5.0.0.1/19"]), "line 1 is not a record")

    def test_a_list_too_old_or_undated(self):
        self.refused(drop(timestamp=int(NOW.timestamp()) - 15 * 86400), "more than 14 days ago")
        self.refused(drop(timestamp=None), "no readable date")
        builder.parse_drop(drop(timestamp=int(NOW.timestamp()) - 13 * 86400), NOW)

    def test_nothing_to_credit(self):
        self.refused(drop(copyright=None), "no copyright line")
        self.refused(drop(copyright="  "), "no copyright line")


class Files(unittest.TestCase):
    """main() in a copy of the repository's lists."""

    def setUp(self):
        self.directory = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.directory)
        lists = self.directory / "src/iplists"
        lists.mkdir(parents=True)
        for name in ("blacklist-exclusions.json", "reserved-ranges.json"):
            shutil.copy(HERE / name, lists)
        (self.directory / "blacklists-db.json").write_text("yesterday")
        (self.directory / "blacklists-db.sig").write_text("yesterday's signature")
        previous = os.getcwd()
        os.chdir(self.directory)
        self.addCleanup(os.chdir, previous)

    def run_main(self, fetch):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as errors:
            status = builder.main(fetch=fetch, now=NOW)
        return status, errors.getvalue()

    def files(self):
        return sorted(p.name for p in self.directory.iterdir() if p.is_file())

    def test_the_written_file_passes_the_repositorys_validation(self):
        urls = []
        status, _ = self.run_main(lambda url: urls.append(url) or drop())
        self.assertEqual(status, 0)
        self.assertEqual(urls, ["https://www.spamhaus.org/drop/drop_v4.json"])
        validator = load("validate_models", ROOT / "src/publish/validate-models.py")
        with contextlib.redirect_stdout(io.StringIO()):
            validator.validate_blacklist("blacklists-db.json")
        data = json.loads((self.directory / "blacklists-db.json").read_text())
        self.assertEqual(data["date"], "December 28th 2026")
        self.assertEqual([b["name"] for b in data["blacklists"]], ["firehol_level1"])
        self.assertEqual(self.files(), ["blacklists-db.json", "blacklists-db.sig"])

    def test_a_refused_or_missing_source_leaves_yesterdays_files(self):
        def unreachable(_url):
            raise builder.requests.ConnectionError("no route")

        def missing(_url):
            answer(404).raise_for_status()

        cut_short = "\n".join(drop().splitlines()[:-1])
        for fetch in (unreachable, missing, lambda _url: cut_short):
            status, errors = self.run_main(fetch)
            self.assertEqual(status, 1)
            self.assertIn("blacklists-db.json was not changed", errors)
            self.assertEqual((self.directory / "blacklists-db.json").read_text(), "yesterday")
            self.assertEqual((self.directory / "blacklists-db.sig").read_text(), "yesterday's signature")
            self.assertEqual(self.files(), ["blacklists-db.json", "blacklists-db.sig"])

    def test_a_missing_or_cut_short_list_of_the_repository_leaves_yesterdays_files(self):
        for name in ("blacklist-exclusions.json", "reserved-ranges.json"):
            path = self.directory / "src/iplists" / name
            whole = path.read_text()
            for damage in (path.unlink, lambda: path.write_text(whole[:100]), lambda: path.write_text("")):
                damage()
                status, errors = self.run_main(lambda _url: drop())
                self.assertEqual(status, 1, name)
                self.assertIn("blacklists-db.json was not changed", errors)
                self.assertEqual((self.directory / "blacklists-db.json").read_text(), "yesterday")
            path.write_text(whole)


class Download(unittest.TestCase):
    def download(self, *answers):
        with mock.patch.object(builder.requests, "get", side_effect=answers) as get, \
                mock.patch.object(builder.time, "sleep") as sleep, \
                contextlib.redirect_stdout(io.StringIO()):
            try:
                return builder.download("https://example.org/list"), get.call_count
            finally:
                self.waits = sleep.call_count

    def test_a_server_or_network_error_is_tried_again(self):
        lost = builder.requests.ConnectionError("reset")
        self.assertEqual(self.download(lost, answer(503), answer(200, "list")), ("list", 3))
        self.assertEqual(self.waits, 2)

    def test_it_gives_up_after_three(self):
        with self.assertRaises(builder.requests.HTTPError):
            self.download(answer(503), answer(503), answer(503))
        with self.assertRaises(builder.requests.Timeout):
            self.download(*[builder.requests.Timeout("slow")] * 3)

    def test_a_refusal_is_final(self):
        with self.assertRaises(builder.requests.HTTPError):
            self.download(answer(403))
        self.assertEqual(self.waits, 0)


class CheckedInFiles(unittest.TestCase):
    def test_reserved_ranges_are_not_public_and_not_local(self):
        for network in builder.load_reserved(ROOT / builder.RESERVED_FILE):
            self.assertFalse(network.is_global, network)
            self.assertFalse(any(network.overlaps(local) for local in builder.LOCAL_RANGES), network)

    def test_a_range_some_machines_use_for_themselves_is_not_listed(self):
        reserved = [str(n) for n in builder.load_reserved(ROOT / builder.RESERVED_FILE)]
        for address, user in (("192.0.0.2", "an IPv6-only access network's host"),
                              ("198.18.0.5", "a proxy's placeholder address"),
                              ("198.19.249.2", "a local container"),
                              ("198.19.0.10", "a cloud desktop's management interface")):
            self.assertFalse(covered(reserved, address), user)

    def test_the_exclusions_load(self):
        self.assertIn(ipaddress.ip_network("85.203.46.0/24"),
                      builder.load_exclusions(ROOT / builder.EXCLUSIONS_FILE))


if __name__ == "__main__":
    unittest.main()
