#!/usr/bin/env python3
"""Tests of build-port-vulns-db.py and vulns_db.py.

A client probes the ports of this database, shows their names and CVE records,
and makes a device's criticality High from eight records on one port or from
three ports with one each: a record under a port it is not about is a false
alert. These tests hold the rule that links the two (most of the texts are cut
from real records), where the names come from, which ports are left out and how
many may be listed, that a source which yields nothing stops the build, and
what the published files carry.

Run: python3 src/cve/test_build_port_vulns.py (CI: test_validate.yml).
"""
import contextlib
import importlib.util
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
VALIDATOR = ROOT / "src" / "publish" / "validate-models.py"
PORTS = ROOT / "lanscan-port-vulns-db.json"
VENDORS = ROOT / "lanscan-vendor-vulns-db.json"
sys.path.insert(0, str(HERE))
import vulns_db  # noqa: E402

_spec = importlib.util.spec_from_file_location("build_port_vulns", HERE / "build-port-vulns-db.py")
builder = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(builder)

HEADER = ("Service Name,Port Number,Transport Protocol,Description,Assignee,Contact,"
          "Registration Date,Modification Date,Reference\n")
ROWS = """\
ftp-data,20,tcp,File Transfer [Default Data],
ssh,22,tcp,The Secure Shell (SSH) Protocol,
ssh,22,sctp,SSH,
telnet,23,tcp,Telnet,
http,80,tcp,World Wide Web HTTP,
www,80,tcp,World Wide Web HTTP,
http,80,udp,World Wide Web HTTP,
iso-tsap,102,tcp,ISO-TSAP Class 0,
https,443,tcp,http protocol over TLS/SSL,
microsoft-ds,445,tcp,Microsoft-DS,
urd,465,tcp,URL Rendezvous Directory for SSM,
submissions,465,tcp,Message Submission over TLS protocol,
netconfsoaphttp,832,tcp,NETCONF for SOAP over HTTPS,
rmiregistry,1099,tcp,RMI Registry,
veritas-pbx,1556,tcp,VERITAS Private Branch Exchange IANA assigned this well-formed service name as a replacement for veritas_pbx.,
veritas_pbx,1556,tcp,VERITAS Private Branch Exchange,
shilp,2049,tcp,,
nfs,2049,tcp,Network File System - Sun Microsystems,
hbci,3000,tcp,HBCI,
xiip,1924,tcp,XIIP,
flex-lm,27000-27002,,FLEX LM (1-10),
x11,6000-6002,tcp,X Window System,
commplex-main,5000,tcp,,
irdmi,8000,tcp,iRDMI,
http-alt,8080,tcp,HTTP Alternate (see port 80),
secure-mqtt,8883,tcp,Secure MQTT,
quoted,9998,tcp,"A ""quoted"" text",
cslistener,9000,tcp,CSlistener,
nat-t-ike,4501,udp,A UDP service,
,4502,tcp,Unassigned,
only-sctp,4503,sctp,An SCTP service,
ms-sql-s,1433,tcp,Microsoft-SQL-Server,
swarm,2377,tcp,RPC interface for Docker Swarm,,[A],2016-01-05,,
squid-other,3128,tcp,Active API Server Port,,[B],,,
ddi-tcp-1,8888,tcp,NewsEDGE server TCP (TCP 1),,[C],,,
xmltec-xmlmail,9091,tcp,xmltec-xmlmail,,[D],,,
ndmp,10000,tcp,Network Data Management Protocol,,[E],,,
pcsync-https,8443,tcp,PCsync HTTPS,,[F],,,
"""
# Ports nobody is likely to answer on, and beside each a port that stays.
OLD = """\
discard,9,tcp,Discard,,,,,
msp,18,tcp,Message Send Protocol (historic),,[A],,,
hassle,375,tcp,Hassle,,,,,
kept-no-tcp,4601,udp,A UDP service,,[A],2010-01-01,,
kept-no-transport,4602,,A range,,[A],2010-01-01,,
nobody,4610,tcp,Nobody to contact,,,,,
nobody-dated,4611,tcp,Nobody to contact,,,2004-03-01,,
nobody-changed,4612,tcp,Nobody to contact,,,,2011-03-01,
nobody-rfc,4613,tcp,Nobody to contact,,,,,[RFC5804]
nobody-assigned,4614,tcp,An assignee only,[Someone],,,,
run-1,4620,tcp,First of a run,,[Jane],,,
run-2,4621,tcp,Second of a run,,[Jane],,,
run-3,4622,tcp,Third of a run,,[Jane],2004-03-01,,
other,4623,tcp,Another registrant,,[John],,,
acme-lm,4630,tcp,Acme,,[Ann],,,
acme,4632,tcp,Acme License Manager,,[Ann],,,
acme-dated-lm,4634,tcp,Acme License Manager,,[Ann],2004-03-01,,
film,4636,tcp,Film archive,,[Ann],,,
"""


def registry(rows=ROWS):
    with mock.patch.multiple(builder, REGISTRY_FLOOR=0, REGISTRY_END=0):
        return builder.read_registry(HEADER + rows)


REGISTRY = registry()


# What a record declares as affected: with these, its text alone decides.
OWNERS = ("OpenSSH", "Samba", "Siemens", "Docker", "Squid", "Webmin", "Dahua", "Network Data Management Protocol")


def ports(description, declared=OWNERS):
    return sorted(builder.ports_of(description, list(declared), REGISTRY))


class Names(unittest.TestCase):
    def service(self, port):
        return builder.service(port, REGISTRY)

    def test_the_tcp_registration_names_a_port(self):
        self.assertEqual(self.service(22), ("ssh", "The Secure Shell (SSH) Protocol"))
        self.assertEqual(self.service(80), ("http", "World Wide Web HTTP"))

    def test_a_port_without_tcp_has_its_other_name(self):
        self.assertEqual(self.service(27001), ("flex-lm", "FLEX LM (1-10)"))
        self.assertEqual(self.service(4501), ("nat-t-ike", "A UDP service"))

    def test_a_range_names_each_of_its_ports(self):
        self.assertEqual([self.service(port)[0] for port in (6000, 6001, 6002)], ["x11"] * 3)

    def test_the_description_is_never_empty_and_never_the_registrys_note(self):
        self.assertEqual(self.service(20)[1], "File Transfer [Default Data]")
        self.assertEqual(self.service(9091)[1], builder.SERVICES[9091].text)
        self.assertEqual(builder.registered(5000, REGISTRY), ("commplex-main", "commplex-main"))
        self.assertEqual(self.service(2049)[0], "nfs")
        self.assertEqual(self.service(1556), ("veritas-pbx", "VERITAS Private Branch Exchange"))
        self.assertEqual(self.service(9998)[1], "A 'quoted' text")

    def test_the_name_in_use_wins_over_the_first_one(self):
        self.assertEqual(self.service(465), ("submissions", "Message Submission over TLS protocol"))

    def test_unassigned_and_other_transports_name_nothing(self):
        self.assertEqual(self.service(4502), ("", ""))
        self.assertEqual(self.service(4503), ("", ""))

    def test_unregistered_ports_in_use_have_a_name(self):
        self.assertEqual(self.service(62078)[0], "lockdownd")
        self.assertEqual(self.service(8291)[0], "winbox")

    def test_how_a_port_is_probed(self):
        def protocol(port):
            return builder.protocol(port, REGISTRY)
        self.assertEqual(protocol(80), "http")
        self.assertEqual(protocol(8080), "http")
        self.assertEqual(protocol(832), "https")
        self.assertEqual(protocol(8000), "http")     # IANA's text does not say it.
        # A probe for a page would miss these: they answer something else.
        self.assertEqual(protocol(62078), "tcp")
        self.assertEqual(protocol(22), "tcp")

    def test_our_name_replaces_an_unhelpful_one_and_nothing_else(self):
        self.assertEqual(self.service(8000), ("http-alt", "HTTP alternate"))
        self.assertEqual(self.service(10000), ("webmin", "Webmin, or NDMP backup"))
        # An empty name or text leaves the registry's.
        self.assertEqual(self.service(445), ("microsoft-ds", "SMB file sharing (Microsoft-DS)"))
        self.assertEqual(self.service(1099), ("rmiregistry", "RMI Registry"))
        # The registry's text still says how the port is probed ("PCsync HTTPS"),
        # ours does not ("HTTP proxy"), and a record may use the registered name.
        self.assertEqual(builder.protocol(8443, REGISTRY), "https")
        self.assertEqual(builder.protocol(3128, REGISTRY), "tcp")
        self.assertEqual(ports("The NDMP service listens on TCP port 10000."), [10000])

    def test_each_of_our_names_has_its_source(self):
        for port, ours in builder.SERVICES.items():
            for address in ours.source.split(" "):
                self.assertRegex(address, r"^https://[^ /]+/", port)


class LeftOut(unittest.TestCase):
    REGISTRY = registry(ROWS + OLD)

    def test_what_nobody_is_likely_to_answer_on(self):
        reasons = {port: builder.left_out(port, self.REGISTRY) for port in self.REGISTRY}
        for port, reason in ((4601, "not registered for TCP"), (4602, "not registered for TCP"),
                             (9, "discard, reserved or historic"), (18, "discard, reserved or historic"),
                             (4610, "undated, nobody to contact"),
                             (4621, "undated, continues its registrant's run of ports"),
                             (4630, "undated, a licence manager"), (4632, "undated, a licence manager")):
            self.assertEqual(reasons[port], reason, port)
        for port in (375, 4611, 4612, 4613, 4614, 4620, 4622, 4623, 4634, 4636):
            self.assertIsNone(reasons[port], port)

    def listed(self, records=(), profile_ports=()):
        return {entry["port"] for entry in builder.build(self.REGISTRY, records, profile_ports)}

    def test_they_are_not_listed(self):
        listed = self.listed()
        self.assertFalse({9, 18, 4501, 4601, 4602, 4610, 4621, 4630, 4632} & listed)
        self.assertLessEqual({375, 4611, 4612, 4613, 4614, 4620, 4622, 4623, 4634, 4636}, listed)

    def test_a_port_in_use_is_never_left_out(self):
        # Undated in this registry, and in IANA's.
        self.assertEqual(builder.left_out(1433, self.REGISTRY), "undated, nobody to contact")
        self.assertLessEqual({1433, 465} | set(builder.SERVICES) | set(builder.WEB) | set(builder.SPOKEN),
                             self.listed())
        self.assertIn(4610, self.listed(profile_ports={4610}))
        record = ("CVE-2026-0001", "The nobody service listens on TCP port 4610.", ["Nobody"])
        self.assertIn(4610, self.listed([record]))


class Link(unittest.TestCase):
    def test_the_ways_a_tcp_port_is_written(self):
        for text in (
                "The specific flaw exists within the ssh service, which listens on TCP port 22 by default.",
                "Requests to the SSH service on port 22/tcp crash the device.",
                "An attacker brute-forces the SSH login via TCP/22.",
                "The SSH service (TCP port 22) accepts any password.",
                "The SSH service is open on port 22 (TCP).",
                "The SSH service on TCP ports 22, 23 and 445 is not checked."):
            self.assertEqual(ports(text), [22], text)

    def test_every_port_of_a_list_is_read(self):
        self.assertEqual(ports("The lighttpd webserver listening on TCP ports 80 and 443 crashes."), [80, 443])
        self.assertEqual(ports("The HTTP service (TCP port 80), the HTTPS service (TCP port 443) leak data."),
                         [80, 443])

    def test_a_port_without_a_transport_is_not_enough(self):
        self.assertEqual(ports("The SSH protocol by default uses port 22."), [])
        self.assertEqual(ports("NETGEAR has JDWP listening on port 11611."), [])

    def test_a_web_service_beside_80_or_443_is(self):
        self.assertEqual(ports("Access to the HTTPS service (port 443) or HTTP service (port 80)."), [80, 443])
        self.assertEqual(ports("Requests made to the lighttpd webserver listening on ports 80 and 443."), [80, 443])
        self.assertEqual(ports("Unenforced encryption due to port 80 (HTTP) being open."), [80])
        # What a product connects to, and an address, are no service of the device.
        self.assertEqual(ports("The server connects to selected hosts over HTTPS on port 443."), [])
        self.assertEqual(ports("HTTPS URLs with port 80 give the same authority as HTTP URLs."), [])
        self.assertEqual(ports("The HTTP service (port 8080) crashes."), [])

    def test_the_word_for_what_uses_a_port_by_default(self):
        for text, found in (
                ("It lacks protection on port 2377/TCP, which allows to sniff the Docker information.", [2377]),
                ("The non-transparent proxy on TCP port 3128 forwards requests.", [3128]),
                ("The web service listens on TCP port 8000 by default.", [8000]),
                ("An attacker can authenticate to the web interface (default port 8443).", [8443]),
                ("Anyone who can reach the HTTP port (8888 by default) can write files.", [8888]),
                ("Attackers log in over HTTP on port 10000 to gain full Webmin access.", [10000])):
            self.assertEqual(ports(text), found, text)

    def test_that_word_is_needed_in_the_sentence_and_over_tcp(self):
        for text in (
                "The device exposes a service on port 8888 by default.",
                "The web interface is slow. An attacker must be able to access port 8000 of the system.",
                "The devices of the drone expose a service on the port 10000.",
                "Webmin allows a traffic loop via spoofed UDP packets on port 10000.",
                "The QUIC/HTTP3 server speaks HTTP on the default port 8443.",
                "The web interface on localhost port 8443 accepts any password.",
                "RK512 commands to the listener on TCP port 9000.",
                "The dashcam gives its recordings to anyone via port 9091.",
                "The data transmission on port 9091 is not encrypted."):
            self.assertEqual(ports(text), [], text)

    def test_udp_is_not_tcp(self):
        self.assertEqual(ports("Close the VXLAN port (by default, UDP port 4789) to incoming traffic."), [])
        self.assertEqual(ports("The ssh service on UDP port 22 and TCP port 23 of the telnet service."), [23])

    def test_a_version_an_address_and_a_range_are_not_ports(self):
        self.assertEqual(ports("The listener in FreeRTOS-Plus-TCP 4.0.0 crashes."), [])
        self.assertEqual(ports("The service listens on TCP port 11000-12000."), [])
        self.assertEqual(ports("The service listens on TCP ports 11000 to 12000."), [])
        self.assertEqual(ports("The service at TCP port 4.0.0 crashes."), [])

    def test_port_0_and_dynamic_ports_are_no_service(self):
        self.assertEqual(ports("A TCP packet to the service with TCP port 0 crashes the kernel."), [])
        self.assertEqual(ports("The RMI interface, which listens on TCP port 51099 by default."), [])

    def test_a_service_nobody_reaches_from_outside(self):
        for text in (
                "The service runs with authentication disabled on localhost on port 5599/TCP.",
                "The service is bound to the loopback interface and is listening on TCP port 7050.",
                "The service listens on 127.0.0.1 TCP port 5599.",
                "The service opens an outbound connection to TCP port 5599 of a server.",
                "This SSRF uses a Web service (HTTP TCP port 80) SOAP request.",
                "Packets with TCP source port 22 pass the filter in front of the SSH service.",
                "Services on ports other than TCP port 22 are exposed over SSH.",
                "A malicious MQTT broker on TCP port 8883 crashes the MQTT client."):
            self.assertEqual(ports(text), [], text)

    def test_another_service_on_a_registered_port(self):
        # A client shows the record under the registered name.
        self.assertEqual(ports("The cluster HTTP API, which listens on TCP port 1924 when enabled."), [])
        self.assertEqual(ports("RK512 commands to the listener on TCP port 9000."), [])
        self.assertEqual(ports("The management interface, which listens on TCP port 22 by default."), [])

    def test_the_usual_words_for_a_service(self):
        self.assertEqual(ports("A valid S7 protocol Disconnect Request on TCP port 102."), [102])
        self.assertEqual(ports("Crafted packets to the SMB service on TCP port 445."), [445])
        self.assertEqual(ports("The httpd service, which listens on TCP port 80 by default."), [80])

    def test_a_port_only_we_name_needs_a_service(self):
        self.assertNotIn(37777, REGISTRY)
        self.assertEqual(ports("The recorder's service, which listens on TCP port 37777 by default."), [37777])
        self.assertEqual(ports("Code runs on a client's machine via a crafted packet on TCP port 37777."), [])
        self.assertEqual(ports("The recorder's service, which listens on UDP port 37777 by default."), [])

    def test_the_kernels_own_records_are_not_services(self):
        text = "The ssh service listening on TCP port 22 is closed by the trace."
        self.assertEqual(ports(text, ["Linux"]), [])
        self.assertEqual(ports(text, ["OpenSSH"]), [22])


class WhatAnswers(unittest.TestCase):
    """A client knows that a port is open, not whose product opened it."""

    def linked(self, port, text, *declared):
        return builder.ports_of(text.format(port), list(declared), REGISTRY) == {port}

    def test_one_makers_flaw_is_not_every_hosts(self):
        text = "Crafted packets to the SMB service on TCP port {}."
        self.assertFalse(self.linked(445, text, "MikroTik", "RouterOS"))
        self.assertFalse(self.linked(445, text, "n/a"))
        self.assertFalse(self.linked(445, text))
        self.assertTrue(self.linked(445, text, "Samba"))
        self.assertTrue(self.linked(445, text, "Microsoft", "Windows 11 version 26H1"))
        text = "The ssh service, which listens on TCP port {} by default, has a fixed password."
        self.assertFalse(self.linked(22, text, "ChargePoint", "Home Flex"))
        self.assertTrue(self.linked(22, text, "OpenBSD", "OpenSSH"))

    def test_the_name_a_client_shows_says_whose_port_it_is(self):
        text = "The Docker daemon exposes the swarm API on TCP port {}."
        self.assertTrue(self.linked(2377, text, "Docker", "Docker Engine"))
        self.assertFalse(self.linked(2377, text, "Brocade", "SANnav"))
        # Whole words, and not a name that any text may hold.
        self.assertFalse(self.linked(2377, text, "Dock"))
        self.assertFalse(self.linked(2377, text, "for"))

    def test_a_port_several_products_share_says_nothing(self):
        for port, text, product in (
                (9000, "The cslistener service of ClickHouse listens on TCP port {}.", "ClickHouse"),
                (9091, "The xmltec-xmlmail service of Milvus listens on TCP port {}.", "Milvus"),
                (81, "The web service listens on TCP port {}.", "Nginx Proxy Manager")):
            self.assertIn(product, builder.SERVICES[port].text)
            self.assertFalse(self.linked(port, text, product), port)

    def test_a_port_nobody_names_lists_nothing(self):
        text = "The DICOM service, which listens on TCP port {} by default."
        self.assertFalse(self.linked(11122, text, "Sante", "PACS Server PG"))

    def test_where_every_maker_answers_any_record_counts(self):
        for port, text in ((80, "The httpd service, which listens on TCP port {} by default."),
                           (8080, "The HTTP API answers anyone on TCP port {}."),
                           (23, "The telnet service listens on TCP port {}.")):
            self.assertTrue(self.linked(port, text, "Example", "Router"), port)

    def test_what_a_record_declares(self):
        def record(*affected):
            return {"containers": {"cna": {"affected": list(affected)}}}
        names = builder.cve_list.declared_names
        self.assertEqual(names(record({"vendor": "Exim", "product": "Exim"})), ["Exim"])
        self.assertEqual(names(record({"vendor": "OpenBSD", "product": "OpenSSH"}, {"product": " Dropbear "}, "x")),
                         ["Dropbear", "OpenBSD", "OpenSSH"])
        self.assertEqual(names({}), [])


class Build(unittest.TestCase):
    RECORDS = [("CVE-2025-{:04}".format(n), 'The "ssh" service listens on TCP port 22.', ["OpenSSH"])
               for n in range(1, 21)]
    RECORDS += [("CVE-2026-{:04}".format(n), "The HTTP service on TCP port 80.", ["A"]) for n in range(1, 21)]

    def setUp(self):
        self.entries = {entry["port"]: entry
                        for entry in builder.build(REGISTRY, self.RECORDS, profile_ports={7777, 0})}

    def test_the_entry_is_what_a_client_parses(self):
        self.assertEqual(set(self.entries[22]),
                         {"port", "name", "description", "protocol", "count", "vulnerabilities"})
        self.assertEqual(self.entries[22]["vulnerabilities"][0]["description"],
                         "The 'ssh' service listens on TCP port 22.")
        self.assertEqual(list(self.entries), sorted(self.entries))

    def test_only_web_servers_list_enough_to_grade_high_alone(self):
        self.assertEqual(self.entries[80]["count"], 20)
        self.assertEqual(self.entries[22]["count"], builder.HIGH - 1)
        self.assertEqual([row["name"] for row in self.entries[22]["vulnerabilities"]],
                         ["CVE-2025-{:04}".format(n) for n in range(14, 21)])

    def test_a_port_a_profile_reads_is_probed(self):
        self.assertEqual(self.entries[7777]["name"], "")
        self.assertNotIn(0, self.entries)

    def test_profile_ports_are_found_at_any_depth(self):
        self.assertEqual(builder.profile_ports(
            {"profiles": [{"conditions": [{"Node": {"sub_conditions": [{"Leaf": {"open_ports": [8060]}}]}},
                                          {"Leaf": {"open_ports": [22, 80], "vendors": None}}]}]}), {22, 80, 8060})


class Sources(unittest.TestCase):
    def test_a_registry_that_is_not_the_registry_is_refused(self):
        with self.assertRaisesRegex(vulns_db.BuildError, "columns"):
            builder.read_registry("<html>not found</html>")
        with self.assertRaisesRegex(vulns_db.BuildError, "a complete one"):
            builder.read_registry(HEADER + ROWS)
        rows = "".join("name-{0},{0},tcp,Text,,,,,\n".format(port) for port in range(1, 6001))
        with self.assertRaisesRegex(vulns_db.BuildError, "ends at port 6000"):
            builder.read_registry(HEADER + rows)
        self.assertEqual(len(builder.read_registry(HEADER + rows + "last,49150,tcp,Text,,,,,\n")), 6001)

    def test_a_result_that_is_not_a_rebuild_is_refused(self):
        def entries(linked, web=8, ports=100):
            """`ports` ports: 80 with `web` records, and `linked` others with one."""
            found = [{"port": 80, "count": web, "vulnerabilities": [{}] * web}]
            for port in range(1001, 1000 + ports):
                rows = int(port <= 1000 + linked)
                found.append({"port": port, "count": rows, "vulnerabilities": [{}] * rows})
            return found
        present = {"vulnerabilities": entries(40, web=90)}
        with contextlib.redirect_stdout(io.StringIO()):
            builder.check(entries(30), present, False)
            # A year leaves the list with most of its rows, on one port.
            builder.check(entries(40, web=10), present, False)
            for few, said in (([], "0 ports"), (entries(40, ports=45), "45 ports where"),
                              (entries(10), "11 ports with records")):
                with self.assertRaisesRegex(vulns_db.BuildError, said):
                    builder.check(few, present, False)
            builder.check(entries(10), present, True)
            with self.assertRaisesRegex(vulns_db.BuildError, "0 ports"):
                builder.check([], present, True)
            with self.assertRaisesRegex(vulns_db.BuildError, "at most 5099"):
                builder.check(entries(40, ports=builder.MOST_PORTS + 1), present, True)
            builder.check(entries(40, ports=builder.MOST_PORTS), present, True)
            # An open web server grades a device High; a rebuild does not end that.
            with self.assertRaisesRegex(vulns_db.BuildError, "port 80"):
                builder.check(entries(40, web=7), present, True)

    def test_a_rebuild_says_which_ports_begin_to_count(self):
        def entry(port, rows):
            return {"port": port, "name": "x{}".format(port), "count": rows, "vulnerabilities": [{}] * rows}
        present = {"vulnerabilities": [entry(22, 1), entry(80, 9), entry(445, 0)]}
        for now, said in (([entry(22, 2), entry(80, 9), entry(445, 1), entry(548, 1)], "445 x445, 548 x548."),
                          ([entry(22, 2), entry(80, 9), entry(445, 0)], "none.")):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                builder.check(now, present, False)
            self.assertIn("first record: " + said, out.getvalue())

    def test_the_date_moves_only_when_the_content_does(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
            path = str(pathlib.Path(directory) / "db.json")
            vulns_db.write([{"port": 1}], {}, path, datetime(2026, 12, 21))
            first = vulns_db.read(path)
            self.assertEqual(first["notice"], vulns_db.CVE_NOTICE)
            vulns_db.write([{"port": 1}], first, path, datetime(2027, 1, 2))
            self.assertEqual(vulns_db.read(path), first)
            vulns_db.write([{"port": 2}], first, path, datetime(2027, 1, 2))
            second = vulns_db.read(path)
            self.assertEqual((first["date"], second["date"]), ("December 21st 2026", "January 2nd 2027"))
            self.assertEqual(pathlib.Path(path[:-5] + ".sig").read_text(), second["signature"])


class Run(unittest.TestCase):
    """The program from its sources to its files, as the monthly workflow starts it."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.directory = pathlib.Path(scratch.name)
        (self.directory / "registry.csv").write_text(HEADER + ROWS)
        (self.directory / "profiles.json").write_text('{"profiles": [{"open_ports": [7777]}]}')
        self.records = [("CVE-2026-{:04}".format(n), "The HTTP service on TCP port 80.", "Acme", "Router")
                        for n in range(1, 10)]
        self.records += [("CVE-2026-0100", "The SSH service on TCP port 22 crashes.", "Acme", "OpenSSH"),
                         ("CVE-2026-0101", "The SMB service on TCP port 445 crashes.", "Acme", "Router")]

    def run_builder(self):
        with zipfile.ZipFile(self.directory / "cves.zip", "w") as cves:
            for name, text, vendor, product in self.records:
                cves.writestr("cves/2026/0xxx/{}.json".format(name), json.dumps({
                    "cveMetadata": {"cveId": name, "state": "PUBLISHED"},
                    "containers": {"cna": {"affected": [{"vendor": vendor, "product": product}],
                                           "descriptions": [{"lang": "en", "value": text}]}}}))
        arguments = ["build", "--database", str(self.directory / "db.json"),
                     "--profiles", str(self.directory / "profiles.json"),
                     "--registry", str(self.directory / "registry.csv"),
                     "--cve-archive", str(self.directory / "cves.zip")]
        with mock.patch.multiple(builder, REGISTRY_FLOOR=0, REGISTRY_END=0), \
                mock.patch.object(builder.cve_list, "YEAR_FLOOR", 0), \
                mock.patch.object(builder, "datetime", mock.Mock(now=lambda: datetime(2026, 12, 29))), \
                mock.patch.object(sys, "argv", arguments), contextlib.redirect_stdout(io.StringIO()):
            builder.main()

    def test_a_record_is_listed_by_the_product_it_declares(self):
        self.run_builder()
        data = json.loads((self.directory / "db.json").read_text())
        counts = {entry["port"]: entry["count"] for entry in data["vulnerabilities"]}
        self.assertEqual((counts[80], counts[22], counts[445], counts[7777]), (9, 1, 0, 0))
        self.assertEqual((self.directory / "db.sig").read_text(), data["signature"])
        self.assertEqual(data["signature"], vulns_db.content_hash(data))

    def test_a_build_that_stops_leaves_the_files(self):
        self.run_builder()
        before = [(self.directory / name).read_bytes() for name in ("db.json", "db.sig")]
        self.records = self.records[:3]
        with self.assertRaisesRegex(SystemExit, "not rebuilt"):
            self.run_builder()
        self.assertEqual([(self.directory / name).read_bytes() for name in ("db.json", "db.sig")], before)


class Published(unittest.TestCase):
    """The two files as they are in this repository."""

    @classmethod
    def setUpClass(cls):
        cls.ports = json.loads(PORTS.read_text())
        cls.vendors = json.loads(VENDORS.read_text())
        cls.by_port = {entry["port"]: entry for entry in cls.ports["vulnerabilities"]}

    def test_both_carry_the_cve_notice_of_the_readme(self):
        self.assertEqual(self.ports["notice"], vulns_db.CVE_NOTICE)
        self.assertEqual(self.vendors["notice"], vulns_db.CVE_NOTICE)
        readme = " ".join(line.lstrip("> ") for line in (ROOT / "README.md").read_text().splitlines()
                          if line.startswith(">"))
        self.assertIn(vulns_db.CVE_NOTICE, " ".join(readme.split()))

    def test_the_ports_the_profiles_read_are_probed(self):
        wanted = builder.profile_ports(json.loads((ROOT / "lanscan-profiles-db.json").read_text()))
        self.assertGreater(len(wanted), 20)
        self.assertEqual(wanted - set(self.by_port), set())

    def test_a_scan_is_not_longer_than_it_was(self):
        self.assertLessEqual(len(self.by_port), 5099)
        self.assertEqual(builder.MOST_PORTS, 5099)

    def test_the_open_ports_of_the_sample_devices_are_probed(self):
        devices = json.loads((ROOT / "src" / "profiles" / "test_devices.json").read_text())
        wanted = {port["port"] for device in devices for port in device["input"]["open_ports"]}
        self.assertGreater(len(wanted), 40)
        self.assertEqual(wanted - set(self.by_port), set())

    def test_every_service_in_common_use_is_probed_under_our_name(self):
        for port, ours in builder.SERVICES.items():
            self.assertEqual(self.by_port[port]["name"], ours.name or self.by_port[port]["name"])
            self.assertEqual(self.by_port[port]["description"], ours.text or self.by_port[port]["description"])
        self.assertLessEqual(set(builder.SPOKEN) | set(builder.WEB) | set(builder.IN_USE), set(self.by_port))
        self.assertEqual({port for port, entry in self.by_port.items() if entry["description"] == ""}
                         & {port for port, entry in self.by_port.items() if not entry["count"]}, set())

    def test_only_web_servers_grade_a_device_high_alone(self):
        high = {port for port, entry in self.by_port.items() if entry["count"] >= builder.HIGH}
        self.assertIn(80, high)
        self.assertLessEqual(high, {80, 443})

    # Ports that usual devices of a home or an office have open together.
    USUAL = {
        "Mac sharing files, its screen and a login": [22, 88, 445, 548, 3283, 5000, 5900, 7000],
        "Raspberry Pi with Samba, MQTT and printing": [22, 111, 139, 445, 631, 1883, 8883, 9091],
        "Home Assistant": [22, 139, 445, 1883, 5353, 8123],
        "Windows sharing files, with RDP": [135, 139, 445, 2869, 3389, 5357, 5985, 7680],
        "network storage without a web page on 80 or 443": [22, 111, 139, 445, 548, 873, 2049, 3260, 5000, 5001],
        "database server": [22, 1433, 1521, 3306, 5432, 6379, 9000, 11211, 27017],
        "router without a web page": [22, 23, 53, 445, 2000, 7547, 8291, 8728],
        "development tools": [22, 3000, 4200, 5432, 6006, 8081, 9003, 9090, 9095, 9902],
        "television": [7000, 8001, 8002, 8008, 8009, 8443, 38400],
        "printer without a web page": [515, 631, 9100, 9220],
    }

    def test_a_usual_device_without_a_web_server_is_not_high(self):
        # A client: eight records on one port, or three ports with one each.
        for device, ports_open in self.USUAL.items():
            listed = {port: self.by_port[port]["count"] for port in ports_open
                      if self.by_port.get(port, {"count": 0})["count"]}
            self.assertLess(max(listed.values(), default=0), builder.HIGH, device)
            self.assertLess(len(listed), 3, (device, listed))

    def test_ports_devices_have_open_are_probed(self):
        # Recorders, cameras, routers and smart plugs, development tools, and what an intruder leaves.
        for port in (81, 1524, 4200, 4713, 5678, 6006, 6053, 6080, 8111, 8161, 8384, 9527, 9530, 9999, 10554,
                     12345, 12346, 31337, 32764, 34567, 37215, 50000, 59777):
            self.assertTrue(self.by_port[port]["name"], port)

    def validate(self, name, change):
        """The validator on a copy of a published file, signed again after `change`."""
        data = json.loads((ROOT / name).read_text())
        change(data)
        data["signature"] = vulns_db.content_hash(data)
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / name
            path.write_text(json.dumps(data, indent=4, sort_keys=True))
            path.with_suffix(".sig").write_text(data["signature"])
            return subprocess.run([sys.executable, str(VALIDATOR), str(path)], capture_output=True, text=True)

    def test_the_validator_asks_for_the_notice(self):
        for name in (PORTS.name, VENDORS.name):
            self.assertEqual(self.validate(name, lambda data: None).returncode, 0, name)
            for change in (lambda data: data.pop("notice"),
                           lambda data: data.update(notice=""),
                           lambda data: data.update(note="x")):
                self.assertNotEqual(self.validate(name, change).returncode, 0, name)

    def test_the_validator_refuses_what_a_client_would_misread(self):
        def entry(data, port):
            return next(entry for entry in data["vulnerabilities"] if entry["port"] == port)

        def eight(data):
            rows = entry(data, 80)["vulnerabilities"][:8]
            entry(data, 22).update(vulnerabilities=rows, count=8)
        for change, said in (
                (lambda data: entry(data, 22).update(port=0), "port"),
                (lambda data: entry(data, 22).update(port=80), "port"),
                (lambda data: entry(data, 22).update(protocol="udp"), "protocol"),
                (lambda data: entry(data, 22).update(count=1), "count"),
                (lambda data: data.update(vulnerabilities=data["vulnerabilities"] * 2), "at most 5099"),
                (eight, "port 22 lists 8 records")):
            done = self.validate(PORTS.name, change)
            self.assertNotEqual(done.returncode, 0, said)
            self.assertIn(said, done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
