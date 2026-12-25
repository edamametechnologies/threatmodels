#!/usr/bin/env python3
"""Build lanscan-vendor-vulns-db.json: the CVE records of the vendors a client looks up.

A client reads a device's vendor from its MAC address (flodbadd's oui_db.rs)
and looks that name up here by its exact spelling. When the name is no key, it
drops the name's last word, and the punctuation left at the end, and looks
again (flodbadd src/vendor_vulns.rs, parent_vendor_name). A key is therefore a
vendor name of that table, or what is left of one once words are dropped from
its end, spelled as the client spells it.

A key lists the CVE records that declare that vendor
(containers.cna.affected[].vendor). A name of the table and a declared vendor
are the same vendor when they spell the same once case, punctuation, text in
brackets and legal forms (Inc, Ltd, GmbH...) are set aside, and either may end
in words that say nothing of who the company is (GENERIC): "Cisco Systems, Inc"
in the table is "Cisco" in a record. SAME_VENDOR holds the names the registry
and the records spell differently, OTHER_VENDOR the names two companies share.
A shorter form stands for a declared vendor only where a record declares that
form too.

Which form of a name is the key: the shortest one the records themselves use
as a vendor's name. "Cisco Systems, Inc" gives "Cisco", which "Cisco Meraki"
reads too; "Delta Electronics, Inc." gives "Delta Electronics", which "Delta
Tau Data Systems" does not read. A name none of whose forms the records use
has no key.

Until 2.4.0 a key listed the records whose description held the vendor's name
as a word, found through cve.mitre.org's keyword search. That search is gone
(cve_list.py), and the same match over the whole list gives 670,000 rows, most
of them under names that are also words ("That", "Access", "Code", "Data").

Limits. A key captures every name of the table that starts with it: "HP
Tuners" reads the list of "HP". A vendor the table spells with a place first
("Beijing ...") or that a record declares under a product or a division is not
matched unless SAME_VENDOR says so. A record that declares no vendor is in no
list, but for the publisher that names itself in the product instead
(cve_list.VENDOR_IN_PRODUCT).
"""

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import urllib.request
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cve_list  # noqa: E402

DATABASE = "./lanscan-vendor-vulns-db.json"
# A record is kept while its year is at most this many years back.
entry_year_limit = 3

# The vendor table the clients look a device's MAC address up in, built from
# the IEEE's public listings (flodbadd's update-oui.sh). A vendor is matched by
# its exact spelling, so its names are taken from there.
VENDOR_TABLE_URL = "https://raw.githubusercontent.com/edamametechnologies/flodbadd/main/src/oui_db.rs"
VENDOR_ROW = re.compile(r"^[0-9A-F]{2}(?::[0-9A-F]{2}){2,5}(?:/\d+)?\t")
# The fewest names a complete table holds (34,287 on 2026-12-25).
TABLE_FLOOR = 25000

# Legal forms: never part of who the vendor is.
LEGAL = frozenset("""ltd limited corp corporation incorporated inc gmbh sa nv llc sas ag bv
    pvt pte pty sdn bhd ltda srl spa spzoo llp plc co kg oy ab as""".split())
# Words a company name ends in that say nothing of who the company is.
GENERIC = frozenset("""system systems technology technologies electronic electronics
    network networks communication communications device devices computer mobile
    international group company""".split())
# What a record writes when it declares no vendor.
NO_VENDOR = frozenset(["", "na", "unknown", "none", "unspecified", "notapplicable",
                       "various", "multiple", "tbd"])
# The table's name -> the name the records declare, both as identity() writes
# them, where the two spell one vendor differently. Each was checked against
# the table and the list on 2026-12-25 (README.md, "Vendor Vulnerability
# Database").
SAME_VENDOR = {
    "hewlettpackard": "hp",
    "asustek": "asus",
    "hangzhouhikvisiondigital": "hikvision",
    "zhejiangdahua": "dahua",
    "newh3c": "h3c",
    "siliconlaboratories": "siliconlabs",
    "raspberrypitrading": "raspberrypi",
    "raspberrypifoundation": "raspberrypi",
}

# Names of the table that are another company than the vendor the records
# declare under the same name, as identity() writes them: "VIM technology" is
# not the editor, "Checkpoint Systems" not Check Point. Read on 2026-12-25 from
# the products the records list under every one-word key of 10 records or more.
OTHER_VENDOR = frozenset("""aces century checkpoint coder cursor eclipse everest git kde
    meta nable nks outline priority qt quest softlab vim""".split())

BRACKETED = re.compile(r"\([^)]*\)|（[^）]*）")
WORD = re.compile(r"[a-z0-9]+")

# A rebuild that lists fewer than this share of the present vendors or rows is
# a decision, not a rebuild (--accept-large-change).
LARGE_CHANGE = 0.5


class BuildError(Exception):
    """A source that is not what it should be, or a result that is not a rebuild."""


def words(text):
    return WORD.findall(text.lower())


def identity(name):
    """Who a name says the vendor is: its words without brackets and legal forms."""
    return "".join(word for word in words(BRACKETED.sub(" ", name)) if word not in LEGAL)


def identities(name):
    """identity(name), and what is left of it as generic words are dropped from its end."""
    kept = [word for word in words(BRACKETED.sub(" ", name)) if word not in LEGAL]
    found = set()
    while kept:
        found.add("".join(kept))
        if len(kept) == 1 or kept[-1] not in GENERIC:
            break
        kept.pop()
    return found - NO_VENDOR


def parent(name):
    """The name the client looks up next (flodbadd parent_vendor_name)."""
    cut = name.rfind(" ")
    return name[:cut].rstrip(",.;:").rstrip() if cut >= 0 else ""


def forms(name):
    """`name` and each shorter name the client reaches from it that is still that vendor.

    A step drops one word and is taken while the word is a legal form or a
    generic word: "Samsung Electronics Co.,Ltd", "Samsung Electronics",
    "Samsung".
    """
    found = [name]
    while True:
        shorter = parent(name)
        if not shorter or not identity(shorter) or any(
                word not in LEGAL and word not in GENERIC for word in words(name[len(shorter):])):
            return found
        found.append(shorter)
        name = shorter


def vendors_of(form):
    """The declared vendors a form of a table name may be, as identity() writes them."""
    same = identities(form)
    same.update(SAME_VENDOR[who] for who in list(same) if who in SAME_VENDOR)
    return same - OTHER_VENDOR


def key_of(name, declared):
    """The form of `name` that is its key, or None; `declared` holds the vendors the records name.

    The shortest form that is a declared vendor: "Cisco" for "Cisco Systems,
    Inc", and "Delta Electronics" for "Delta Electronics, Inc." while no record
    declares a vendor "Delta".
    """
    for form in reversed(forms(name)):
        if vendors_of(form) & declared:
            return form
    return None


def resolve(name, keys):
    """The key the client finds for a name, or None."""
    while name:
        if name in keys:
            return name
        name = parent(name)
    return None


def read_table(text):
    """The vendor names of flodbadd's table: one "<MAC prefix><tab><name>" row per block."""
    names = {line.split("\t", 1)[1].strip() for line in text.splitlines() if VENDOR_ROW.match(line)}
    names.discard("")
    if len(names) < TABLE_FLOOR:
        raise BuildError("the vendor table holds {} names, a complete one at least {}".format(
            len(names), TABLE_FLOOR))
    return names


def load_table(source):
    if re.match(r"^https?://", source):
        with urllib.request.urlopen(source, timeout=120) as response:
            return read_table(response.read().decode("utf-8"))
    with open(source, encoding="utf-8") as table:
        return read_table(table.read())


def build(names, records):
    """The database's vendor entries.

    `names` are the table's vendor names; `records` yields
    (CVE name, description, declared vendors).
    """
    descriptions = {}
    naming = []                       # (CVE name, the vendors it declares)
    declared = set()                  # the vendors the records name
    for cve, description, vendors in records:
        descriptions[cve] = description
        naming.append((cve, vendors))
        declared.update(identity(vendor) for vendor in vendors)
    declared -= NO_VENDOR
    # A shorter form of a declared name stands for it only where a record
    # declares that form too: "TP-Link Systems" is "TP-Link", and "Delta
    # Electronics" is not every company called Delta.
    sharing = {}                      # a declared vendor -> the records of its longer forms too
    for cve, vendors in naming:
        for vendor in vendors:
            for who in identities(vendor) & declared:
                sharing.setdefault(who, set()).add(cve)
    found = {}                        # key -> CVE names
    for name in names:
        key = key_of(name, declared)
        if key is None or key in found:
            continue
        found[key] = set().union(*(sharing.get(who, ()) for who in vendors_of(key)))
    # A key no name of the table reaches holds nothing a client reads.
    reached = {resolve(name, found) for name in names}
    entries = []
    for key in sorted((key for key in found if key in reached), key=lambda key: (key.lower(), key)):
        listed = sorted(found[key], key=cve_order)
        entries.append({
            "vendor": key,
            "count": len(listed),
            "vulnerabilities": [{"name": cve, "description": descriptions[cve].replace('"', "'")}
                                for cve in listed],
        })
    return entries


def cve_order(name):
    year, number = name.split("-")[1:3]
    return int(year), int(number)


def ordinal(day):
    if 10 <= day % 100 <= 20:
        return "th"
    return {1: "st", 2: "nd", 3: "rd"}.get(day % 10, "th")


def content_hash(data):
    unsigned = dict(data, signature="")
    return hashlib.sha256(json.dumps(unsigned, sort_keys=True).encode("utf-8")).hexdigest()


def check_size(entries, present, accept_large_change):
    """Refuse a result that lists far less than the database it replaces."""
    was = present.get("vulnerabilities", [])
    for what, now, before in (
            ("vendors", len(entries), len(was)),
            ("rows", sum(entry["count"] for entry in entries),
             sum(len(entry["vulnerabilities"]) for entry in was))):
        if now == 0 or now < before * LARGE_CHANGE:
            message = "{} {} where the present database lists {}".format(now, what, before)
            if now == 0 or not accept_large_change:
                raise BuildError(message + " (--accept-large-change takes a result that is not empty)")
            print("Accepted: " + message)


def write(entries, present, path, today):
    data = {"date": present.get("date", ""), "signature": "", "vulnerabilities": entries}
    if not present.get("signature") or present["signature"] != content_hash(data):
        print("Content changed - updating date.")
        data["date"] = today.strftime("%B {}{} %Y".format(today.day, ordinal(today.day)))
    else:
        print("Content unchanged - keeping original date.")
    data["signature"] = content_hash(data)
    with open(path, "w") as database:
        json.dump(data, database, indent=4, sort_keys=True)
    with open(path.removesuffix(".json") + ".sig", "w") as signature:
        signature.write(data["signature"])


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--database", default=DATABASE)
    parser.add_argument("--vendor-table", default=VENDOR_TABLE_URL,
                        help="flodbadd's oui_db.rs: an address or a file")
    parser.add_argument("--cve-archive", help="cves.zip of a CVE List release, already downloaded")
    parser.add_argument("--accept-large-change", action="store_true")
    args = parser.parse_args()

    try:
        with open(args.database) as database:
            present = json.load(database)
    except FileNotFoundError:
        print("No existing database found. Creating a new one.")
        present = {}

    today = datetime.now()
    try:
        names = load_table(args.vendor_table)
        print("Loaded {} vendor names.".format(len(names)))
        with tempfile.TemporaryDirectory() as scratch:
            archive = args.cve_archive or cve_list.download(scratch)
            entries = build(names, cve_list.records(
                archive, today.year - entry_year_limit, today.year + 1))
        check_size(entries, present, args.accept_large_change)
    except (BuildError, cve_list.CveListError) as error:
        sys.exit("Vendor vulnerabilities not rebuilt: {}".format(error))
    print("{} vendors, {} rows.".format(len(entries), sum(entry["count"] for entry in entries)))
    write(entries, present, args.database, today)
    print("Database update completed.")


if __name__ == "__main__":
    main()
