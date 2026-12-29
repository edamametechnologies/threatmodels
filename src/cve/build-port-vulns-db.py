#!/usr/bin/env python3
"""Build lanscan-port-vulns-db.json: the TCP ports a client looks at, their names and their CVE records.

A client reads this file for five things (flodbadd src/port_vulns.rs): the
ports a LAN scan probes, how it probes each ("protocol"), the name of a
session's service, the text shown beside an open port, and the CVE records of
that port. The records weigh most: one port with 8 of them, or three ports with
one each, make a device's criticality High.

Names and descriptions come from IANA's Service Name and Transport Protocol
Port Number Registry, which IANA publishes under CC0 1.0. A port has the name
registered for TCP; where there is none, the one registered without a
transport, then the one registered for UDP (a client names a UDP session from
the same list). UNREGISTERED holds the few ports in wide use that IANA does not
list, each from its own product's documentation.

Records come from the CVE Program's list (cve_list.py). A record has no field
for a port, so the port is read in its English description, and a wrong link is
a false alert on a user's device. A record is listed under a port when all of
this holds:

1. The description writes the port as a TCP port: "TCP port 445", "TCP ports
   139 and 445", "port 445/tcp", "445/TCP", "port 445 (TCP)". "Port 445" alone
   is not enough: many of those are a URL in an example, a UDP port or a
   setting. For 80 and 443 the web service beside the port says as much:
   "HTTP service (port 80)", "webserver listening on ports 80 and 443".
   Ranges, port 0 and the ports from 49152 up are no service's port.
2. Its sentence is about a service that others reach on that port. It is not
   when it speaks of the loopback address, of the client's or the source port,
   of a connection the product makes (SSRF, outbound), or of what is not
   affected, and when the attacker is the server.
3. The port is the one of the service the record is about, because a client
   shows the record under the port's registered name: the description also
   names that service, by its registered name or a usual one (SPOKEN). A port
   nobody registered has no name to contradict; there the sentence has to say
   that a service is reached on it.
4. A port other than 80 and 443 lists its newest records, at most
   LISTED_ELSEWHERE. Only an open web server makes a device High by itself.

What this leaves out, on purpose: a record that names a port without "TCP", a
product's record that names no port ("a flaw in OpenSSH"), and a product on a
port registered to something else (a NAS on 8080 that the record does not call
a web interface).
"""

import argparse
import csv
import io
import json
import os
import re
import sys
import tempfile
import urllib.request
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cve_list  # noqa: E402
import vulns_db  # noqa: E402
from vulns_db import BuildError  # noqa: E402

DATABASE = "./lanscan-port-vulns-db.json"
PROFILES = "./lanscan-profiles-db.json"
# A record is kept while its year is at most this many years back.
entry_year_limit = 3

# IANA's registry. Terms read on 2026-12-28, https://www.iana.org/help/licensing-terms:
# the registries are made available under CC0 1.0 (public domain dedication).
REGISTRY_URL = ("https://www.iana.org/assignments/service-names-port-numbers/"
                "service-names-port-numbers.csv")
REGISTRY_COLUMNS = {"Service Name", "Port Number", "Transport Protocol", "Description"}
# The fewest named ports a complete registry holds (6,325 on 2026-12-28).
REGISTRY_FLOOR = 5500
TRANSPORTS = ("tcp", "", "udp")      # in the order a port's name is taken
# A second row repeats a name in the characters allowed today, with this note.
REPLACES = re.compile(r"\s*IANA assigned this well-formed service name as a replacement for .*$")
# Where the registry's first name of a port is not the one in use.
IN_USE = {465: "submissions", 1701: "l2tp"}

# Ports in wide use that IANA does not register: (name, description). Each was
# read on 2026-12-28 in the product's own documentation or source.
UNREGISTERED = {
    # tigervnc.org/doc/Xvnc.html: "5900 plus the display number".
    5901: ("rfb-1", "Remote Framebuffer (VNC), display 1"),
    5902: ("rfb-2", "Remote Framebuffer (VNC), display 2"),
    # teamviewer.com, "Ports and URLs used by TeamViewer".
    5938: ("teamviewer", "TeamViewer remote control"),
    # bittorrent.org/beps/bep_0003.html.
    6881: ("bittorrent", "BitTorrent peer"),
    # home-assistant.io/integrations/http.
    8123: ("home-assistant", "Home Assistant"),
    # manual.mikrotik.com, "Services".
    8291: ("winbox", "MikroTik RouterOS WinBox"),
    8728: ("routeros-api", "MikroTik RouterOS API"),
    8729: ("routeros-api-ssl", "MikroTik RouterOS API over TLS"),
    # github.com/bitcoin/bitcoin, src/kernel/chainparams.cpp.
    8333: ("bitcoin", "Bitcoin peer"),
    18333: ("bitcoin-testnet", "Bitcoin peer, test network"),
    # kubernetes.io/docs/reference/networking/ports-and-protocols.
    10250: ("kubelet", "Kubernetes kubelet API"),
    # rabbitmq.com/docs/networking.
    15672: ("rabbitmq-mgmt", "RabbitMQ management interface"),
    25672: ("rabbitmq-dist", "RabbitMQ inter-node communication"),
    # minecraft.wiki/w/Server.properties, "server-port".
    25565: ("minecraft", "Minecraft server"),
    # mongodb.com/docs/manual/reference/default-mongodb-port.
    27018: ("mongodb-shard", "MongoDB shard server"),
    27019: ("mongodb-config", "MongoDB config server"),
    # Yeelight WiFi Light Inter-Operation Specification.
    55443: ("yeelight", "Yeelight local control"),
    # github.com/libimobiledevice/libimobiledevice, src/lockdown.c.
    62078: ("lockdownd", "Apple device pairing and sync (iPhone, iPad)"),
}

# How a client probes a port: "http" and "https" ports are asked for a page,
# and one that answers something else is not reported as open. The registry's
# text says which are web ports; these are, and it does not say so.
WEB = {
    631: "http",      # IPP is carried over HTTP (RFC 8010).
    8000: "http",
    8888: "http",
    10000: "https",   # Webmin.
}

# Words a description uses for a port's service besides its registered name.
WEB_WORDS = r"https?|httpd|web|webserver|soap"
SPOKEN = {
    20: "ftp", 21: "ftps?|sftp", 22: "sshd?|openssh|dropbear|sftp", 23: "telnetd?", 25: "smtp|exim",
    53: "dns", 69: "tftp", 80: WEB_WORDS, 102: r"s7|cotp|mms|iso.on.tcp", 110: "pop3?",
    111: "rpcbind|portmapper", 135: r"ms.?rpc|dcom", 139: "netbios|smb|samba", 143: "imap4?",
    389: "ldap", 443: WEB_WORDS + "|tls|ssl", 445: "smb[0-9]?|cifs|samba", 502: "modbus",
    515: "lp[dr]", 548: "afp|netatalk|dsi", 554: "rtsp", 631: "ipps?|cups", 636: "ldaps?",
    873: "rsyncd?", 1099: "rmi", 1433: "mssql|sql server|tds", 1521: "oracle", 1723: "pptp",
    1883: "mqtt", 1935: "rtmp", 2049: "nfsd?", 2375: "docker", 2376: "docker",
    3306: "mysql|mariadb", 3389: "rdp|remote desktop", 5060: "sip", 5061: "sips?", 5222: "xmpp",
    5432: "postgres(?:ql)?", 5672: "amqp", 5900: "vnc|rfb", 6379: "redis",
    7547: r"cwmp|tr-?0?69", 8008: WEB_WORDS, 8080: WEB_WORDS, 8883: "mqtt",
    9100: "pjl|printer job language|jetdirect", 9418: "git", 11211: "memcached?",
    27017: "mongo(?:db)?",
}

# The first port of the dynamic range (RFC 6335): no service's own.
DYNAMIC = 49152
# A client grades a device High from one port that lists this many records.
HIGH = 8
WEB_SERVERS = (80, 443)
LISTED_ELSEWHERE = HIGH - 1
# A client takes a scan of more ports than this for a sweep of the whole range,
# and allows such a device four times as many open ports before it calls the
# result an anomaly (flodbadd device_info.rs, DEEP_PROBE_BREADTH_THRESHOLD).
MOST_PORTS = 8192

# A port number: not a part of a version or an address ("4.0.0"), nor a range.
NUMBER = r"(?<![\d.])\d{1,5}(?!\d|\.\d|\s*(?:-|–|to|through)\s*\d)"
TRANSPORT = r"(?:tcp|udp|sctp)"
# "TCP ports 139, 445 and 5000", "port 445/tcp", "ports TCP 80 and UDP 53".
PORTS = re.compile(
    rf"\b(?P<before>{TRANSPORT}(?:\s*(?:/|and|or)\s*{TRANSPORT})?[ /-]+)?ports?\b"
    rf"(?P<between>\s*(?:numbers?\s*)?(?:\(\s*)?(?:(?:by )?default,?[: ]*)?(?:{TRANSPORT}[ /:]*)?)"
    rf"(?P<list>{NUMBER}(?:/{TRANSPORT}(?:/{TRANSPORT})?)?"
    rf"(?:(?:\s*,\s*(?:and\s+|or\s+)?|\s+(?:and|or)\s+|\s*&\s*|\s*/\s*)"
    rf"(?:{TRANSPORT}[ /:]*)?(?:ports?\s+)?{NUMBER}(?:/{TRANSPORT}(?:/{TRANSPORT})?)?)*)"
    rf"(?P<after>\s*\(?{TRANSPORT}\b)?", re.I)
LISTED = re.compile(rf"(?P<before>{TRANSPORT}[ /:]*)?(?:ports?\s+)?(?P<port>{NUMBER})(?P<after>(?:/{TRANSPORT})*)", re.I)
# "TCP/445", "445/tcp". Not "TCP 4": that is a product's version.
SHORT = re.compile(rf"\b(?P<before>{TRANSPORT})/(?P<port>{NUMBER})|(?P<port2>{NUMBER})/(?P<after>{TRANSPORT})\b", re.I)
# "HTTP port 80", "HTTP service (port 80)", "webserver listening on ports 80
# and 443", "port 80 (HTTP)". Not "over HTTPS on port 443", which is as often a
# connection the product makes, nor "HTTPS URLs with port 80".
WEB_PORTS = re.compile(
    rf"\b(?:https?|web ?server|web)(?:\s+(?:server|service|interface|rest|api)){{0,2}}"
    rf"\s*(?:\(|(?:listening|running|exposed|reachable|requests)\s+(?:on|to)\s+)?"
    rf"ports?\s+(?P<list>{NUMBER}(?:(?:\s*,\s*|\s+and\s+|\s+or\s+){NUMBER})*)"
    rf"|\bports?\s+(?P<list2>{NUMBER})\s*\(https?\)", re.I)

SENTENCE = re.compile(r"(?<=[.!?;])\s+(?=[A-Z0-9\"'(`*])")
NOT_REACHED = re.compile(
    r"\blocal[- ]?host\b|\bloopback\b|\b127\.0\.0\.\d|::1\b"
    r"|\boutbound\b|\bSSRF\b|\bserver-side request"
    r"|\b(?:source|src|client|peer|remote|ephemeral) ports?\b"
    r"|\bnot (?:affected|present|required|vulnerable)\b|\bother than\b|\brather than\b"
    r"|\bNOTE:"
    r"|\b(?:malicious|rogue|hostile|attacker-controlled)\s+(?:[\w/-]+\s+){0,3}(?:servers?|brokers?)\b"
    r"|\bmonitored network\b", re.I)
REACHED = re.compile(
    r"\blisten(?:s|ing|er)?\b|\bservices?\b|\bexpos(?:es|ed|ing)\b|\bservers?\b|\bdaemon\b"
    r"|\binterface\b|\bendpoints?\b|\bbinds?\b|\bbound\b|\breachable\b", re.I)


def read_registry(text):
    """port -> every (name, description) registered for its first transport of TRANSPORTS."""
    rows = csv.DictReader(io.StringIO(text, newline=""))
    if not REGISTRY_COLUMNS <= set(rows.fieldnames or ()):
        raise BuildError("the port registry has not the expected columns: {}".format(rows.fieldnames))
    found = {}
    for row in rows:
        name, transport = row["Service Name"], row["Transport Protocol"]
        ports = re.fullmatch(r"(\d+)(?:-(\d+))?", row["Port Number"] or "")
        if not name or not ports or transport not in TRANSPORTS:
            continue
        description = REPLACES.sub("", " ".join((row["Description"] or "").split()))
        for port in range(int(ports.group(1)), int(ports.group(2) or ports.group(1)) + 1):
            found.setdefault(port, {}).setdefault(transport, []).append((name, description))
    if len(found) < REGISTRY_FLOOR:
        raise BuildError("the port registry names {} ports, a complete one at least {}".format(
            len(found), REGISTRY_FLOOR))
    return {port: next(names[transport] for transport in TRANSPORTS if transport in names)
            for port, names in found.items()}


def load_registry(source):
    if re.match(r"^https?://", source):
        request = urllib.request.Request(source, headers={"User-Agent": "port-registry-reader"})
        with urllib.request.urlopen(request, timeout=120) as response:
            return read_registry(response.read().decode("utf-8"))
    with open(source, encoding="utf-8", newline="") as registry:
        return read_registry(registry.read())


def service(port, registry):
    """(name, description) of a port; ("", "") when nobody names it.

    The first registered name that has a description, and the name itself where
    no row has one: a client takes an empty description for a port without a
    service.
    """
    if port not in registry:
        return UNREGISTERED.get(port, ("", ""))
    names = registry[port]
    name, description = next(
        (row for row in names if row[0] == IN_USE.get(port)),
        next((row for row in names if row[1]), names[0]))
    return name, (description or name).replace('"', "'")


def protocol(port, description):
    if port in WEB:
        return WEB[port]
    for web in ("http", "https"):
        if re.search(rf"\b{web}\b", description, re.I):
            return web
    return "tcp"


def tcp_ports(description):
    """Yield (port, start, end) of each port the text writes as a TCP port."""
    def is_tcp(*tags):
        """The nearest tag that names a transport decides."""
        for tag in tags:
            if tag and re.search(TRANSPORT, tag, re.I):
                return "tcp" in tag.lower()
        return False
    for match in PORTS.finditer(description):
        for item in LISTED.finditer(match.group("list")):
            last = item.end() == len(match.group("list"))
            if is_tcp(item.group("after"), item.group("before"),
                      match.group("after") if last else None,
                      match.group("between"), match.group("before")):
                yield int(item.group("port")), match.start(), match.end()
    for match in SHORT.finditer(description):
        if is_tcp(match.group("before"), match.group("after")):
            yield int(match.group("port") or match.group("port2")), match.start(), match.end()
    for match in WEB_PORTS.finditer(description):
        for port in re.findall(r"\d+", match.group("list") or match.group("list2")):
            if int(port) in WEB_SERVERS:
                yield int(port), match.start(), match.end()


def sentence(text, start, end):
    """The sentence of `text` that holds the characters from start to end."""
    first = 0
    for cut in SENTENCE.finditer(text):
        if cut.start() >= end:
            return text[first:cut.start()]
        if cut.end() <= start:
            first = cut.end()
    return text[first:]


def says(word):
    """A pattern for a registered name as a text may write it: "ms-wbt-server", "MS WBT Server"."""
    letters = re.findall(r"[a-z0-9]", word.lower())
    return r"[\W_]?".join(letters) if len(letters) > 1 else None


def names_service(port, registry, description):
    """Whether the text names the service registered for the port."""
    words = [says(name) for name, _ in registry[port]] + [SPOKEN.get(port)]
    return any(re.search(rf"(?<![a-z0-9])(?:{word})(?![a-z0-9])", description, re.I)
               for word in words if word)


def ports_of(description, vendors, registry):
    """The ports a record is listed under (the rule at the head of this file)."""
    # The kernel's records quote commands and traces, not services.
    if set(vendors) == {"Linux"}:
        return set()
    found = set()
    for port, start, end in tcp_ports(description):
        if port in found or not 0 < port < DYNAMIC:
            continue
        said = sentence(description, start, end)
        if NOT_REACHED.search(said):
            continue
        if names_service(port, registry, description) if port in registry else REACHED.search(said):
            found.add(port)
    return found


def build(registry, records, profile_ports=()):
    """The database's port entries.

    `registry` is read_registry's; `records` yields (CVE name, description,
    declared vendors); `profile_ports` are the ports the device profiles read,
    which a scan has to probe.
    """
    descriptions = {}
    listed = {}                       # port -> CVE names
    for cve, description, vendors in records:
        for port in ports_of(description, vendors, registry):
            descriptions[cve] = description
            listed.setdefault(port, []).append(cve)
    entries = []
    for port in sorted(set(registry) | set(UNREGISTERED) | set(listed) | set(profile_ports)):
        if port == 0:
            continue
        name, text = service(port, registry)
        cves = sorted(listed.get(port, ()), key=vulns_db.cve_order)
        if port not in WEB_SERVERS:
            cves = cves[-LISTED_ELSEWHERE:]
        entries.append({
            "port": port,
            "name": name,
            "description": text,
            "protocol": protocol(port, text),
            "count": len(cves),
            "vulnerabilities": [vulns_db.row(cve, descriptions[cve]) for cve in cves],
        })
    return entries


def profile_ports(profiles):
    """The ports the device profiles look for."""
    found = set()
    pending = [profiles]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            found.update(value.get("open_ports") or ())
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
    return found


def check(entries, present, accept_large_change):
    """Refuse a result a client would read wrongly, or one that lost most of the present one."""
    was = present.get("vulnerabilities", [])
    vulns_db.check_size("ports", len(entries), len(was), accept_large_change)
    # Ports, not rows: one publisher can write half of a year's rows (2023 has
    # 69 on port 80 alone), and they all leave when that year does.
    vulns_db.check_size("ports with records", sum(1 for entry in entries if entry["count"]),
                        sum(1 for entry in was if entry["vulnerabilities"]), accept_large_change)
    if len(entries) > MOST_PORTS:
        raise BuildError("{} ports: a client takes more than {} for a sweep of the whole range".format(
            len(entries), MOST_PORTS))
    counts = {entry["port"]: entry["count"] for entry in entries}
    if counts.get(80, 0) < HIGH:
        raise BuildError("port 80 lists {} records: an open web server no longer makes a device "
                         "High".format(counts.get(80, 0)))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--database", default=DATABASE)
    parser.add_argument("--profiles", default=PROFILES)
    parser.add_argument("--registry", default=REGISTRY_URL,
                        help="IANA's service-names-port-numbers.csv: an address or a file")
    parser.add_argument("--cve-archive", help="cves.zip of a CVE List release, already downloaded")
    parser.add_argument("--accept-large-change", action="store_true")
    args = parser.parse_args()

    present = vulns_db.read(args.database)
    today = datetime.now()
    try:
        with open(args.profiles) as profiles:
            wanted = profile_ports(json.load(profiles))
        registry = load_registry(args.registry)
        print("Loaded the names of {} ports.".format(len(registry)))
        with tempfile.TemporaryDirectory() as scratch:
            archive = args.cve_archive or cve_list.download(scratch)
            entries = build(registry, cve_list.records(
                archive, today.year - entry_year_limit, today.year + 1), wanted)
        check(entries, present, args.accept_large_change)
    except (BuildError, cve_list.CveListError) as error:
        sys.exit("Port vulnerabilities not rebuilt: {}".format(error))
    print("{} ports, {} of them with records, {} rows.".format(
        len(entries), sum(1 for entry in entries if entry["count"]),
        sum(entry["count"] for entry in entries)))
    vulns_db.write(entries, present, args.database, today)
    print("Database update completed.")


if __name__ == "__main__":
    main()
