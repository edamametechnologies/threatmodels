"""The CVE List, read from the CVE Program's bulk download.

The builders used to ask cve.mitre.org's keyword search one question per vendor
and per port. That search was retired: its address now answers with the cve.org
search page, which holds no result, so every lookup found nothing while the run
stayed green (the vendor list was last rebuilt in January 2026, the port list in
April). The CVE Program publishes every record at
https://github.com/CVEProject/cvelistV5; each of its releases carries the whole
list as one archive, read here once and searched locally.

Terms of use, as read on 2026-12-25. https://www.cve.org/Legal/TermsOfUse is
drawn by a script, so the text read is the page's source
(github.com/CVEProject/cve-website, src/views/Legal/TermsOfUse.vue): MITRE
grants a perpetual, worldwide, royalty-free licence to reproduce, prepare
derivative works of and distribute CVE, provided a copy reproduces MITRE's
copyright designation and that licence. README.md ("CVE data") carries both
for the databases built from the list.
"""

import json
import os
import re
import shutil
import urllib.request
import zipfile

LATEST_RELEASE = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest"
# The asset that holds every record ("<date>_all_CVEs_at_midnight.zip.zip"); the
# other assets of a release are the changes since midnight.
WHOLE_LIST = re.compile(r"_all_CVEs_at_midnight\.zip")
RECORD = re.compile(r"^cves/(\d{4})/[^/]+/(CVE-\d{4}-\d+)\.json$")

# The fewest published records a complete archive holds for a year that is
# over. The list only grows; 2023, the smallest year read on 2026-12-25, holds
# 30,683.
YEAR_FLOOR = 20000


# A publisher that leaves the vendor empty and starts the product's name with
# it: Intel's records say vendor "n/a", product "Intel(R) PROSet/Wireless WiFi
# software" (883 of the 906 Intel records of 2023 to 2026).
VENDOR_IN_PRODUCT = re.compile(r"(Intel)(?:\(R\))? ")


class CveListError(Exception):
    """An archive that is not the CVE List, or not all of it."""


def _open(url, accept):
    request = urllib.request.Request(url, headers={
        "Accept": accept,
        "User-Agent": "cve-list-reader",
    })
    # The API allows an address 60 anonymous requests an hour, and a hosted
    # runner shares its address: a workflow passes its own token.
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        request.add_header("Authorization", "Bearer " + token)
    return urllib.request.urlopen(request, timeout=120)


def download(directory):
    """Download the latest whole list into `directory`; the path of cves.zip."""
    with _open(LATEST_RELEASE, "application/vnd.github+json") as response:
        release = json.load(response)
    assets = [a for a in release.get("assets", []) if WHOLE_LIST.search(a.get("name", ""))]
    if len(assets) != 1:
        raise CveListError("release {}: {} whole-list asset(s), expected one".format(
            release.get("tag_name"), len(assets)))
    os.makedirs(directory, exist_ok=True)
    outer = os.path.join(directory, "all_cves.zip")
    with _open(assets[0]["browser_download_url"], "application/octet-stream") as response, \
            open(outer, "wb") as out:
        shutil.copyfileobj(response, out)
    if os.path.getsize(outer) != assets[0]["size"]:
        raise CveListError("{}: {} bytes, the release lists {}".format(
            assets[0]["name"], os.path.getsize(outer), assets[0]["size"]))
    print("Downloaded {} ({}).".format(assets[0]["name"], release.get("tag_name")))
    return unpack(outer, directory)


def unpack(outer, directory):
    """The release's archive holds one archive, cves.zip: write it out."""
    with zipfile.ZipFile(outer) as archive:
        if archive.namelist() != ["cves.zip"]:
            raise CveListError("{}: expected one member, cves.zip".format(outer))
        inner = os.path.join(directory, "cves.zip")
        with archive.open("cves.zip") as source, open(inner, "wb") as out:
            shutil.copyfileobj(source, out)
    os.remove(outer)
    return inner


def english_description(record):
    """The record's description in English, on one line; "" when it has none."""
    for description in record.get("containers", {}).get("cna", {}).get("descriptions") or []:
        if str(description.get("lang", "")).lower().startswith("en"):
            return " ".join(str(description.get("value", "")).split())
    return ""


def declared_vendors(record):
    """The vendors the record's publisher names as affected, as it spells them."""
    affected = record.get("containers", {}).get("cna", {}).get("affected") or []
    vendors = set()
    for entry in affected:
        if not isinstance(entry, dict):
            continue
        vendor = str(entry.get("vendor") or "").strip()
        named = VENDOR_IN_PRODUCT.match(str(entry.get("product") or ""))
        if named and vendor.lower() in ("", "n/a"):
            vendor = named.group(1)
        if vendor:
            vendors.add(vendor)
    return sorted(vendors)


def declared_names(record):
    """The vendors and the products the record's publisher names as affected, as it spells them."""
    affected = record.get("containers", {}).get("cna", {}).get("affected") or []
    products = {str(entry.get("product") or "").strip() for entry in affected if isinstance(entry, dict)}
    return sorted(products.union(declared_vendors(record)) - {""})


def records(archive, first_year, last_year, declared=declared_vendors):
    """Yield (name, description, what `declared` reads) of the published records of the years asked.

    A year is the one in the record's name, as the builders count age. Raises
    once the archive is read when a year that is over holds fewer records than
    a complete archive does: a caller writes nothing before the last record.
    """
    counts = {year: 0 for year in range(first_year, last_year + 1)}
    with zipfile.ZipFile(archive) as cves:
        for member in cves.namelist():
            match = RECORD.match(member)
            if not match or int(match.group(1)) not in counts:
                continue
            record = json.loads(cves.read(member))
            metadata = record.get("cveMetadata", {})
            if metadata.get("state") != "PUBLISHED" or metadata.get("cveId") != match.group(2):
                continue
            description = english_description(record)
            if not description:
                continue
            counts[int(match.group(1))] += 1
            yield match.group(2), description, declared(record)
    # The last two years asked are the present one and the next, whose names
    # are already given out.
    short = {year: count for year, count in counts.items()
             if year < last_year - 1 and count < YEAR_FLOOR}
    if short or not any(counts.values()):
        raise CveListError("{}: incomplete, records per year {}".format(archive, counts))
    print("Read {} records: {}.".format(sum(counts.values()), counts))
