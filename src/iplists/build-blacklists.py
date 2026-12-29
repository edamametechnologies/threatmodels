#!/usr/bin/env python3
"""Build blacklists-db.json, the list of dangerous addresses every client downloads.

Sources, each with terms that allow use in a commercial product:

- Spamhaus DROP: networks hijacked or leased by spammers and cybercriminals.
  Free of charge for any use. Spamhaus asks, when the list is used in a
  product, for credit to The Spamhaus Project, and that the list's date and
  copyright line stay with the data: both go into the published description.
  https://www.spamhaus.org/blocklists/do-not-route-or-peer/
  https://www.spamhaus.org/drop/terms/
  It is read from Spamhaus itself, not from a mirror: the mirrors drop the
  copyright line and the record count checked below. Spamhaus asks for one
  download a day at most.
- src/iplists/reserved-ranges.json: ranges IANA reserves and no public host
  uses (public domain).

The ranges of src/iplists/blacklist-exclusions.json are then removed.

A source or a list that is missing, cut short, too small, too wide or too old
stops the build and leaves the published files as they were: yesterday's list
is better than a broken one, which every client would load.

Run: python3 src/iplists/build-blacklists.py (from the repository root)
Tests: python3 src/iplists/test_build_blacklists.py
"""

import datetime
import hashlib
import ipaddress
import json
import os
import sys
import time

import requests

OUTPUT_FILE = "blacklists-db.json"
EXCLUSIONS_FILE = "src/iplists/blacklist-exclusions.json"
RESERVED_FILE = "src/iplists/reserved-ranges.json"
DROP_URL = "https://www.spamhaus.org/drop/drop_v4.json"

# The name clients show on a session (`blacklist:firehol_level1`) and keep in
# their history. The list used to be FireHOL's level 1. The name stays so that
# a session flagged before and after the change reads the same; the description
# says what the list holds.
LIST_NAME = "firehol_level1"

# What a plausible DROP list looks like. In December 2026 it held 1,768
# records, 15.1 million addresses, no range wider than a /12, and was at most
# a day or two old.
DROP_MIN_RECORDS = 1_000
DROP_MIN_ADDRESSES = 5_000_000
DROP_MAX_ADDRESSES = 60_000_000
DROP_WIDEST_PREFIX = 10
DROP_MAX_AGE = datetime.timedelta(days=14)

# Address space machines use inside their own network. Clients drop a listed
# range that lies inside one of these (flodbadd, LOCAL_IPV4_RANGES_TO_FILTER),
# but keep a wider one that holds it: 192.160.0.0/12 would flag every home
# network.
LOCAL_RANGES = [ipaddress.ip_network(r) for r in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4")]


class SourceError(Exception):
    """A source that must not be published."""


def load_exclusions(path=EXCLUSIONS_FILE):
    """The ranges removed from every published list (see the file's comment)."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return [ipaddress.ip_network(e["range"], strict=False) for e in data.get("exclusions", [])]


def apply_exclusions(ip_ranges, exclusions):
    """Remove the excluded ranges from a list of CIDR / address strings: a
    listed range inside an exclusion is dropped, one that contains an
    exclusion is split into the parts outside it. Returns (ranges, removed)."""
    if not exclusions:
        return ip_ranges, 0
    out, removed = [], 0
    for text in ip_ranges:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            out.append(text)
            continue
        pieces = [network]
        for excl in exclusions:
            if excl.version != network.version:
                continue
            next_pieces = []
            for piece in pieces:
                if piece.subnet_of(excl):
                    removed += 1
                elif excl.subnet_of(piece):
                    next_pieces.extend(piece.address_exclude(excl))
                    removed += 1
                else:
                    next_pieces.append(piece)
            pieces = next_pieces
        if pieces == [network]:
            out.append(text)
        else:
            out.extend(str(piece) for piece in sorted(pieces))
    return out, removed


def load_reserved(path=RESERVED_FILE):
    """The IANA reserved ranges (see the file's comment)."""
    with open(path, encoding="utf-8") as f:
        ranges = [ipaddress.ip_network(entry["range"]) for entry in json.load(f)["ranges"]]
    if not ranges:
        raise SourceError(f"{path} lists no range")
    return ranges


def download(url, attempts=3, wait_seconds=30):
    """The text at url. Tries again after a network error or a server error;
    an answer the server means (404, 403) is final."""
    for attempt in range(1, attempts + 1):
        try:
            response = requests.get(url, timeout=(10, 60))
            if response.status_code < 500 or attempt == attempts:
                response.raise_for_status()
                return response.text
            problem = f"HTTP {response.status_code}"
        except (requests.ConnectionError, requests.Timeout) as error:
            if attempt == attempts:
                raise
            problem = type(error).__name__
        print(f"{url}: {problem}, trying again in {wait_seconds} s")
        time.sleep(wait_seconds)


def parse_drop(text, now):
    """Spamhaus DROP as published in JSON: one object a line, a record per
    network, then one metadata object. Returns (networks, credit line) or
    raises SourceError."""
    networks, metadata = [], None
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
            if entry.get("type") == "metadata":
                metadata = entry
                continue
            networks.append(ipaddress.IPv4Network(entry["cidr"]))
        except (ValueError, KeyError, AttributeError) as error:
            raise SourceError(f"DROP line {number} is not a record: {error!r}") from error

    if metadata is None:
        raise SourceError("DROP has no metadata line: the download is cut short, or the format changed")
    if metadata.get("records") != len(networks):
        raise SourceError(f"DROP announces {metadata.get('records')} records and holds {len(networks)}")
    if len(networks) < DROP_MIN_RECORDS:
        raise SourceError(f"DROP holds {len(networks)} records, fewer than {DROP_MIN_RECORDS}")
    for network in networks:
        if network.prefixlen < DROP_WIDEST_PREFIX:
            raise SourceError(f"DROP lists {network}, wider than a /{DROP_WIDEST_PREFIX}")
        if not network.is_global or any(network.overlaps(local) for local in LOCAL_RANGES):
            raise SourceError(f"DROP lists {network}, which is not public address space")
    addresses = sum(n.num_addresses for n in ipaddress.collapse_addresses(networks))
    if not DROP_MIN_ADDRESSES <= addresses <= DROP_MAX_ADDRESSES:
        raise SourceError(f"DROP covers {addresses} addresses, outside "
                          f"{DROP_MIN_ADDRESSES} to {DROP_MAX_ADDRESSES}")

    # The date and the copyright line must stay with the data.
    copyright_line = metadata.get("copyright")
    if not isinstance(copyright_line, str) or not copyright_line.strip():
        raise SourceError("DROP carries no copyright line to credit")
    try:
        published = datetime.datetime.fromtimestamp(metadata["timestamp"], datetime.timezone.utc)
    except (KeyError, TypeError, ValueError, OverflowError, OSError) as error:
        raise SourceError(f"DROP carries no readable date: {error!r}") from error
    if now - published > DROP_MAX_AGE:
        raise SourceError(f"DROP dates from {published:%Y-%m-%d}, more than {DROP_MAX_AGE.days} days ago")
    return networks, f"Spamhaus DROP List {published:%Y/%m/%d} - {copyright_line.strip()}"


def build_blacklist(drop_text, reserved, exclusions, now):
    """The published list, as clients read it. They refuse a field they do not
    know, in every release: the credit has no field of its own and stays in
    the description."""
    networks, credit = parse_drop(drop_text, now)
    merged = [str(n) for n in ipaddress.collapse_addresses(networks + reserved)]
    ip_ranges, removed = apply_exclusions(merged, exclusions)
    if exclusions:
        print(f"{removed} range(s) removed or trimmed by {EXCLUSIONS_FILE}")
    return {
        "name": LIST_NAME,
        "description": (
            "Networks run by spammers and cybercriminals, from The Spamhaus Project's DROP list "
            f"({credit}, https://www.spamhaus.org/drop/), and address ranges reserved by IANA that no "
            "public host uses. EDAMAME merges the ranges and removes a few "
            "(src/iplists/blacklist-exclusions.json). Not FireHOL's list: only the name is kept, "
            "for continuity."
        ),
        "last_updated": now.strftime("%Y-%m-%d"),
        "source_url": DROP_URL,
        "ip_ranges": ip_ranges,
    }


def get_ordinal_suffix(day):
    """Get the ordinal suffix for a day number (1st, 2nd, 3rd, 4th, etc.)"""
    if 10 <= day % 100 <= 20:
        return "th"
    return {1: "st", 2: "nd", 3: "rd"}.get(day % 10, "th")


def database(blacklists, now):
    """The published file: its date, and its signature over everything else."""
    data = {
        "date": now.strftime(f"%B {now.day}{get_ordinal_suffix(now.day)} %Y"),
        "blacklists": blacklists,
        "signature": "",
    }
    data["signature"] = hashlib.sha256(json.dumps(data, sort_keys=True).encode("utf-8")).hexdigest()
    return data


def write_files(data, output_file=OUTPUT_FILE):
    """The database and its .sig sidecar, each replaced whole."""
    contents = {
        output_file: json.dumps(data, indent=2, sort_keys=True),
        output_file.removesuffix(".json") + ".sig": data["signature"],
    }
    for path, content in contents.items():
        with open(path + ".tmp", "w", encoding="utf-8") as f:
            f.write(content)
    for path in contents:
        os.replace(path + ".tmp", path)


def main(fetch=download, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        blacklist = build_blacklist(fetch(DROP_URL), load_reserved(), load_exclusions(), now)
    except (SourceError, requests.RequestException, OSError, ValueError, KeyError) as error:
        print(f"ERROR: {type(error).__name__}: {error}", file=sys.stderr)
        print(f"{OUTPUT_FILE} was not changed.", file=sys.stderr)
        return 1
    write_files(database([blacklist], now))
    print(f"Created {OUTPUT_FILE}: {blacklist['name']}, {len(blacklist['ip_ranges'])} ranges")
    return 0


if __name__ == "__main__":
    sys.exit(main())
