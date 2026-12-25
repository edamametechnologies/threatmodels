#!/usr/bin/env python3
"""Tests of build-vendor-vulns-db.py and cve_list.py.

The builder decides which CVE records a device's vendor is shown, and a list of
ten records makes the device's criticality Medium. These tests hold the rules
that decision rests on: which form of a table name is its key, which declared
vendors are that vendor, and that a source which yields nothing stops the build
instead of leaving a green run and an old database, as the retired keyword
search did for eleven months.

Run: python3 src/cve/test_build_vendor_vulns.py (CI: test_validate.yml).
"""
import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cve_list  # noqa: E402

_spec = importlib.util.spec_from_file_location("build_vendor_vulns", HERE / "build-vendor-vulns-db.py")
builder = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(builder)


def record(name, vendors, description="A flaw.", state="PUBLISHED"):
    return {
        "cveMetadata": {"cveId": name, "state": state},
        "containers": {"cna": {
            "descriptions": [{"lang": "en", "value": description}],
            "affected": [{"vendor": vendor, "product": "p"} for vendor in vendors],
        }},
    }


def archive(directory, records):
    path = pathlib.Path(directory) / "cves.zip"
    with zipfile.ZipFile(path, "w") as cves:
        cves.writestr("cves/deltaLog.json", "[]")
        for entry in records:
            name = entry["cveMetadata"]["cveId"]
            cves.writestr("cves/{}/0xxx/{}.json".format(name.split("-")[1], name), json.dumps(entry))
    return str(path)


class Names(unittest.TestCase):
    def test_the_client_walk_is_mirrored(self):
        # flodbadd src/vendor_vulns.rs, parent_vendor_name and its tests.
        self.assertEqual(builder.parent("Apple, Inc."), "Apple")
        self.assertEqual(builder.parent("Sonos, Inc."), "Sonos")
        self.assertEqual(builder.parent("HP Inc."), "HP")
        self.assertEqual(builder.parent("Tp-Link Technologies Co.,Ltd."), "Tp-Link Technologies")
        self.assertEqual(builder.parent("Apple"), "")

    def test_identity_sets_legal_forms_brackets_and_case_aside(self):
        self.assertEqual(builder.identity("Apple, Inc."), "apple")
        self.assertEqual(builder.identity("TP-LINK CORPORATION LIMITED"), "tplink")
        self.assertEqual(builder.identity("Hewlett Packard Enterprise (HPE)"), "hewlettpackardenterprise")
        self.assertEqual(builder.identity("D-Link （Shanghai）Limited Corp."), "dlink")

    def test_generic_words_are_dropped_from_the_end_only(self):
        self.assertEqual(builder.identities("TP-Link Systems Inc."), {"tplinksystems", "tplink"})
        self.assertEqual(builder.identities("Samsung Mobile"), {"samsungmobile", "samsung"})
        self.assertEqual(builder.identities("Systems Engineering"), {"systemsengineering"})
        self.assertEqual(builder.identities("n/a"), set())

    def test_the_key_is_the_shortest_form_the_records_declare(self):
        declared = {"cisco", "samsung", "deltaelectronics"}
        self.assertEqual(builder.key_of("Cisco Systems, Inc", declared), "Cisco")
        self.assertEqual(builder.key_of("Samsung Electronics Co.,Ltd", declared), "Samsung")
        # No record declares "Delta": the name keeps its own form.
        self.assertEqual(builder.key_of("Delta Electronics, Inc.", declared), "Delta Electronics")
        # A word that is neither a legal form nor generic is never dropped.
        self.assertIsNone(builder.key_of("Cisco Meraki", declared))
        self.assertIsNone(builder.key_of("Linux Automation GmbH", {"linux"}))
        # A generic word the client cannot drop alone still names the vendor.
        self.assertEqual(builder.key_of("Voltronic Power Technology(Shenzhen) Co., Ltd.", {"voltronicpower"}),
                         "Voltronic Power Technology(Shenzhen)")
        self.assertEqual(builder.forms("Samsung Electronics Co.,Ltd"),
                         ["Samsung Electronics Co.,Ltd", "Samsung Electronics", "Samsung"])
        self.assertEqual(builder.forms("Hitachi Energy Germany AG"),
                         ["Hitachi Energy Germany AG", "Hitachi Energy Germany"])

    def test_a_key_is_spelled_as_the_client_reaches_it(self):
        for name in ("Cisco Systems, Inc", "Tp-Link Technologies Co.,Ltd.", "zte corporation",
                     "Hitachi,Ltd.", "LG Electronics (Mobile Communications)"):
            key = builder.key_of(name, {"cisco", "tplink", "zte", "hitachi", "lg"})
            self.assertEqual(builder.resolve(name, {key: None}), key, name)


class Build(unittest.TestCase):
    NAMES = {
        "Cisco Systems, Inc", "Cisco Meraki", "Tp-Link Technologies Co.,Ltd.",
        "Delta Electronics, Inc.", "Delta Tau Data Systems, Inc.", "Delta Corp",
        "Hewlett Packard", "Hewlett Packard Enterprise", "VIM technology CO., LTD.",
        "Private", "Code Corporation", "Access Co., Ltd.",
    }
    RECORDS = [
        ("CVE-2025-0002", "Two.", ["Cisco"]),
        ("CVE-2024-0001", "One.", ["cisco", "n/a"]),
        ("CVE-2025-0003", 'A "quoted" word.', ["TP-Link Systems Inc."]),
        ("CVE-2025-0004", "Four.", ["TP-Link"]),
        ("CVE-2025-0005", "Five.", ["Delta Electronics"]),
        ("CVE-2025-0006", "Six.", ["HP Inc."]),
        ("CVE-2025-0007", "Seven.", ["Hewlett Packard Enterprise (HPE)"]),
        ("CVE-2025-0008", "Eight.", ["vim"]),
        ("CVE-2025-0009", "The private key leaks through an access code.", ["Unknown"]),
        ("CVE-2025-0010", "Ten.", []),
    ]

    def setUp(self):
        self.entries = {entry["vendor"]: entry for entry in builder.build(self.NAMES, self.RECORDS)}

    def names(self, key):
        return [row["name"] for row in self.entries[key]["vulnerabilities"]]

    def read(self, name):
        key = builder.resolve(name, self.entries)
        return self.names(key) if key else []

    def test_a_vendor_lists_the_records_that_declare_it(self):
        self.assertEqual(self.read("Cisco Systems, Inc"), ["CVE-2024-0001", "CVE-2025-0002"])
        self.assertEqual(self.entries["Cisco"]["count"], 2)
        # A division the records do not declare reads its parent's list.
        self.assertEqual(self.read("Cisco Meraki"), ["CVE-2024-0001", "CVE-2025-0002"])

    def test_a_declared_name_with_a_generic_word_is_the_same_vendor(self):
        self.assertEqual(self.read("Tp-Link Technologies Co.,Ltd."), ["CVE-2025-0003", "CVE-2025-0004"])

    def test_a_word_in_a_description_lists_nothing(self):
        for name in ("Private", "Code Corporation", "Access Co., Ltd."):
            self.assertEqual(self.read(name), [], name)

    def test_a_shared_first_word_is_not_the_same_vendor(self):
        self.assertEqual(self.read("Delta Electronics, Inc."), ["CVE-2025-0005"])
        self.assertEqual(self.read("Delta Tau Data Systems, Inc."), [])
        # No record declares "Delta": a company of that name is not Delta Electronics.
        self.assertEqual(self.read("Delta Corp"), [])

    def test_names_the_two_sources_spell_differently(self):
        self.assertEqual(self.read("Hewlett Packard"), ["CVE-2025-0006"])
        self.assertEqual(self.read("Hewlett Packard Enterprise"), ["CVE-2025-0007"])

    def test_a_name_two_companies_share_lists_nothing(self):
        self.assertEqual(self.read("VIM technology CO., LTD."), [])

    def test_the_entry_is_what_a_client_parses(self):
        entry = self.entries["Tp-Link"]
        self.assertEqual(set(entry), {"vendor", "count", "vulnerabilities"})
        self.assertEqual(entry["vulnerabilities"][0], {"name": "CVE-2025-0003", "description": "A 'quoted' word."})

    def test_every_key_is_reached_by_a_name_of_the_table(self):
        reached = {builder.resolve(name, self.entries) for name in self.NAMES}
        self.assertEqual(set(self.entries), reached - {None})


class Sources(unittest.TestCase):
    def test_a_result_that_lists_nothing_is_refused(self):
        present = {"vulnerabilities": [{"vendor": "Cisco", "vulnerabilities": [{}] * 40}]}
        with self.assertRaises(builder.BuildError):
            builder.check_size([], present, accept_large_change=True)
        small = [{"vendor": "Cisco", "count": 3, "vulnerabilities": [{}] * 3}]
        with self.assertRaises(builder.BuildError):
            builder.check_size(small, present, accept_large_change=False)
        builder.check_size(small, present, accept_large_change=True)

    def test_a_table_that_is_not_the_table_is_refused(self):
        with self.assertRaises(builder.BuildError):
            builder.read_table("<html>not found</html>")
        rows = "".join("00:00:{:02X}\tVendor {}\n".format(i % 256, i) for i in range(builder.TABLE_FLOOR))
        self.assertEqual(len(builder.read_table("pub static OUI_DB: &str = r###\"\n" + rows)), builder.TABLE_FLOOR)

    def test_the_archive_is_read_by_year_state_and_language(self):
        with tempfile.TemporaryDirectory() as directory:
            path = archive(directory, [
                record("CVE-2025-0001", ["Cisco"], "A  flaw\nin two lines."),
                record("CVE-2025-0002", ["Cisco"], state="REJECTED"),
                record("CVE-2019-0001", ["Cisco"]),
                {"cveMetadata": {"cveId": "CVE-2025-0003", "state": "PUBLISHED"},
                 "containers": {"cna": {"descriptions": [{"lang": "fr", "value": "Une faille."}]}}},
            ])
            floor, cve_list.YEAR_FLOOR = cve_list.YEAR_FLOOR, 0
            try:
                read = list(cve_list.records(path, 2025, 2026))
            finally:
                cve_list.YEAR_FLOOR = floor
        self.assertEqual(read, [("CVE-2025-0001", "A flaw in two lines.", ["Cisco"])])

    def test_a_vendor_named_in_the_product_only_is_declared(self):
        def affected(*pairs):
            return {"containers": {"cna": {"affected": [{"vendor": v, "product": p} for v, p in pairs]}}}
        self.assertEqual(cve_list.declared_vendors(affected(("n/a", "Intel(R) PROSet/Wireless WiFi software"))),
                         ["Intel"])
        self.assertEqual(cve_list.declared_vendors(affected(("n/a", "Intel NUC BIOS firmware"))), ["Intel"])
        # The product of another vendor, and a name that only starts alike.
        self.assertEqual(cve_list.declared_vendors(affected(("ASRock", "Intel 500 Series"))), ["ASRock"])
        self.assertEqual(cve_list.declared_vendors(affected(("n/a", "Intelbras RX 1500"))), ["n/a"])
        self.assertEqual(cve_list.declared_vendors(affected(("n/a", "n/a"), ("Cisco", "IOS"))), ["Cisco", "n/a"])

    def test_an_incomplete_archive_stops_the_build(self):
        with tempfile.TemporaryDirectory() as directory:
            path = archive(directory, [record("CVE-2024-0001", ["Cisco"])])
            with self.assertRaises(cve_list.CveListError):
                list(cve_list.records(path, 2024, 2027))
            empty = archive(directory, [])
            floor, cve_list.YEAR_FLOOR = cve_list.YEAR_FLOOR, 0
            try:
                with self.assertRaises(cve_list.CveListError):
                    list(cve_list.records(empty, 2024, 2027))
            finally:
                cve_list.YEAR_FLOOR = floor

    def test_a_release_archive_that_is_not_one_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            outer = pathlib.Path(directory) / "all_cves.zip"
            with zipfile.ZipFile(outer, "w") as release:
                release.writestr("something-else.txt", "x")
            with self.assertRaises(cve_list.CveListError):
                cve_list.unpack(str(outer), directory)


if __name__ == "__main__":
    unittest.main()
