"""What the two vulnerability databases share: their notice, their size check, how they are written."""

import hashlib
import json

# MITRE lets a copy of CVE's text be published on one condition: the copy
# carries its copyright designation and this licence (cve_list.py says where
# they were read; README.md, "CVE data", holds the same text). Both databases
# copy names and descriptions, so both carry it as a root key. A client does
# not read it: its parser ignores a key it does not know.
CVE_NOTICE = (
    "Copyright © 1999-2026, The MITRE Corporation. CVE is a trademark and the CVE logo is a "
    "registered trademark of The MITRE Corporation. CVE Usage: MITRE hereby grants you a "
    "perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license "
    "to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, "
    "and distribute Common Vulnerabilities and Exposures (CVE™). Any copy you make for such "
    "purposes is authorized provided that you reproduce MITRE's copyright designation and this "
    "license in any such copy."
)

# A rebuild that lists fewer than this share of what the present database
# lists is a decision, not a rebuild (--accept-large-change).
LARGE_CHANGE = 0.5


class BuildError(Exception):
    """A source that is not what it should be, or a result that is not a rebuild."""


def check_size(what, now, before, accept_large_change):
    """Refuse a result that lists far less than the database it replaces."""
    if now == 0 or now < before * LARGE_CHANGE:
        message = "{} {} where the present database lists {}".format(now, what, before)
        if now == 0 or not accept_large_change:
            raise BuildError(message + " (--accept-large-change takes a result that is not empty)")
        print("Accepted: " + message)


def cve_order(name):
    year, number = name.split("-")[1:3]
    return int(year), int(number)


def row(cve, description):
    """A record as a client parses it."""
    return {"name": cve, "description": description.replace('"', "'")}


def ordinal(day):
    if 10 <= day % 100 <= 20:
        return "th"
    return {1: "st", 2: "nd", 3: "rd"}.get(day % 10, "th")


def content_hash(data):
    unsigned = dict(data, signature="")
    return hashlib.sha256(json.dumps(unsigned, sort_keys=True).encode("utf-8")).hexdigest()


def read(path):
    """The present database, or {} when there is none."""
    try:
        with open(path) as database:
            return json.load(database)
    except FileNotFoundError:
        print("No existing database found. Creating a new one.")
        return {}


def write(entries, present, path, today):
    """Write a database and its .sig; the date moves only when the content does."""
    data = {"date": present.get("date", ""), "notice": CVE_NOTICE, "signature": "",
            "vulnerabilities": entries}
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
