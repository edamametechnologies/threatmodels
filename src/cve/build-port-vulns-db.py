#!/usr/bin/env python3
"""Build lanscan-port-vulns-db.json: the TCP ports a client looks at, their names and their CVE records.

A client reads this file for five things (flodbadd src/port_vulns.rs): the
ports a LAN scan probes, how it probes each ("protocol"), the name of a
session's service, the text shown beside an open port, and the CVE records of
that port. The records weigh most: one port with 8 of them, or three ports with
one each, make a device's criticality High.

Names and descriptions come from IANA's Service Name and Transport Protocol
Port Number Registry, which IANA publishes under CC0 1.0. SERVICES is our own
table for the ports whose well-known service the registry does not name, or
names in a way that does not help a reader ("iRDMI" for 8000). Each of its
entries was written from the page of the product or protocol whose address
stands beside it; the service files of nmap and Wireshark were neither consulted
nor copied.

A LAN scan probes every port listed here on every host, so the list has a limit,
MOST_PORTS, and a port nobody is likely to answer on is left out (left_out):
one without a TCP registration; one registered as discard, reserved or
historic; and, among the user ports registered before IANA kept dates and
untouched since, one with nobody to contact, one that only continues the run of
ports of the same registrant, and a licence manager's. A port of a service in
common use (IN_USE, SERVICES, WEB, SPOKEN), a port a device profile reads and a
port with a CVE record are never left out.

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
   shows the record under the port's name: the description also names that
   service, by its registered name or a usual one (SPOKEN), or by one of the
   words SERVICES gives for what uses the port by default. With such a word in
   the same sentence, "port 8443" is enough without "TCP" (rule 1), unless the
   sentence speaks of UDP or QUIC. A port only SERVICES names has no
   registered name; there the sentence has to say that a service is reached on it.
4. The record is about a product that generally answers on the port (answers).
   A client knows that a port is open, not which product opened it: one router's
   SMB flaw under 445 would rate every computer that shares files, and three
   such ports make a device High. The products are those the record declares as
   affected. One of them has to be named by what a client shows for the port
   ("TrueConf Videoconference Service"), or to be a usual implementation of its
   protocol (IMPLEMENTATIONS). On the ports of EVERY_MAKER it may be any: what
   answers there is each maker's own web interface, console or stream. A port
   without a name, or whose name several products share ("http-alt"), says
   nothing of the product and lists no record.
5. A port other than 80 and 443 lists its newest records, at most
   LISTED_ELSEWHERE. Only an open web server makes a device High by itself.

What this leaves out, on purpose: a record that names a port without "TCP", a
product's record that names no port ("a flaw in OpenSSH"), a record that
declares no product, and one maker's product on a port that others use or that
nothing here says is its own.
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
from collections import Counter
from datetime import datetime
from typing import NamedTuple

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
REGISTRY_COLUMNS = {"Service Name", "Port Number", "Transport Protocol", "Description", "Assignee",
                    "Contact", "Registration Date", "Modification Date", "Reference"}
# The fewest named ports a complete registry holds (6,325 on 2026-12-28), and
# a port its last rows are above: it is sorted by port, and a copy cut short
# would still name enough of them (49,150 was the last one named that day).
REGISTRY_FLOOR = 5500
REGISTRY_END = 48000
TRANSPORTS = ("tcp", "", "udp")      # in the order a port's name is taken
# A second row repeats a name in the characters allowed today, with this note.
REPLACES = re.compile(r"\s*IANA assigned this well-formed service name as a replacement for .*$")
# Where the registry's first name of a port is not the one in use.
IN_USE = {465: "submissions", 1701: "l2tp"}

# The pages several entries of SERVICES share.
APPLE = "https://support.apple.com/en-us/103229"
MICROSOFT = ("https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/"
             "service-overview-and-network-port-requirements")
BITCOIN = "https://github.com/bitcoin/bitcoin/blob/master/src/kernel/chainparams.cpp"
DMTF = "https://www.dmtf.org/sites/default/files/standards/documents/DSP0200_1.4.0.pdf"
ELASTIC = "https://www.elastic.co/docs/reference/elasticsearch/configuration-reference/networking-settings"
FRR = "https://github.com/FRRouting/frr/blob/master/doc/user/setup.rst"
JELLYFIN = "https://jellyfin.org/docs/general/post-install/networking/"
KUBERNETES = "https://kubernetes.io/docs/reference/networking/ports-and-protocols/"
MIKROTIK = "https://manual.mikrotik.com/docs/system-information-and-utilities/services/"
MONGODB = "https://www.mongodb.com/docs/manual/reference/default-mongodb-port/"
MYTHTV = ("https://github.com/MythTV/mythtv/blob/master/mythtv/programs/mythtv-setup/"
          "backendsettings.cpp")
RABBITMQ = "https://www.rabbitmq.com/docs/networking"
SYNOLOGY = "https://kb.synology.com/en-us/DSM/tutorial/What_network_ports_are_used_by_Synology_services"
TIGERVNC = "https://tigervnc.org/doc/Xvnc.html"
TOR = "https://2019.www.torproject.org/docs/tor-manual.html.en"
WEBLOGIC = "https://docs.oracle.com/en/middleware/fusion-middleware/12.2.1.4/asadm/port-numbers.html"


class Service(NamedTuple):
    """What a client shows for a port; an empty name or text leaves the registry's."""
    name: str
    text: str
    source: str       # The page of the product or protocol that gives the port.
    words: str = ""   # How a record names what uses the port by default (rule 3).


WEB_WORDS = r"https?|httpd|web|webserver|soap"

# Our names for well-known services, see the head of this file. The pages were
# read on 2026-12-28 and 2026-12-29. An entry changes what a client shows and
# keeps the port in the list; how the port is probed (WEB, protocol) and the
# registered names a record may use do not depend on it.
SERVICES = {
    # Not registered: 81.
    81: Service("http-alt", "HTTP alternate (Nginx Proxy Manager)", "https://nginxproxymanager.com/guide/"),
    111: Service("rpcbind", "ONC RPC port mapper (rpcbind)", "https://www.rfc-editor.org/rfc/rfc1833"),
    113: Service("ident", "Identification Protocol (ident)", "https://www.rfc-editor.org/rfc/rfc1413"),
    135: Service("ms-rpc", "Microsoft RPC endpoint mapper", MICROSOFT),
    445: Service("", "SMB file sharing (Microsoft-DS)", MICROSOFT),
    548: Service("afp", "Apple Filing Protocol (AFP)", APPLE),
    1099: Service("", "", "https://docs.oracle.com/en/java/javase/17/docs/api/java.rmi/java/rmi/registry/Registry.html"),
    1400: Service("sonos", "Sonos player",
                  "https://support.sonos.com/en-us/article/configure-your-firewall-to-work-with-sonos"),
    1521: Service("oracle", "Oracle Database listener",
                  "https://docs.oracle.com/en/database/oracle/oracle-database/19/netag/"
                  "configuring-and-administering-oracle-net-listener.html"),
    1524: Service("ingreslock", "Ingres lock, or a shell left by an intruder",
                  "https://docs.rapid7.com/metasploit/metasploitable-2-exploitability-guide/"),
    1935: Service("rtmp", "Real-Time Messaging Protocol (RTMP)", "https://ffmpeg.org/ffmpeg-protocols.html"),
    2103: Service("", "Microsoft Message Queuing", MICROSOFT),
    2181: Service("zookeeper", "Apache ZooKeeper", "https://zookeeper.apache.org/doc/r3.9.4/zookeeperStarted.html"),
    2377: Service("", "", "https://docs.docker.com/engine/swarm/swarm-tutorial/", "docker"),
    2601: Service("zebra", "Routing daemon console (zebra)", FRR),
    2602: Service("ripd", "Routing daemon console (RIP)", FRR),
    2603: Service("ripngd", "Routing daemon console (RIPng)", FRR),
    2604: Service("ospfd", "Routing daemon console (OSPF)", FRR),
    2605: Service("bgpd", "Routing daemon console (BGP)", FRR),
    3000: Service("http-alt", "HTTP alternate (Grafana)",
                  "https://grafana.com/docs/grafana/latest/setup-grafana/configure-grafana/"),
    3001: Service("http-alt", "HTTP alternate (Uptime Kuma)", "https://github.com/louislam/uptime-kuma"),
    3128: Service("http-proxy", "HTTP proxy (Squid)", "https://www.squid-cache.org/Doc/config/http_port/",
                  "squid|proxy|proxies"),
    3268: Service("", "", MICROSOFT),
    3283: Service("", "Apple Remote Desktop", APPLE),
    3389: Service("", "Remote Desktop (RDP)", MICROSOFT),
    4190: Service("", "", "https://www.rfc-editor.org/rfc/rfc5804"),
    4200: Service("http-alt", "HTTP alternate (Angular development server)", "https://angular.dev/cli/serve"),
    4444: Service("selenium", "Selenium Grid (WebDriver)",
                  "https://www.selenium.dev/documentation/grid/getting_started/", "selenium|web ?driver"),
    4713: Service("pulseaudio", "PulseAudio sound server",
                  "https://www.freedesktop.org/wiki/Software/PulseAudio/Documentation/User/Network/"),
    4848: Service("", "GlassFish administration", "https://glassfish.org/docs/latest/quick-start-guide.html"),
    5000: Service("http-alt", "HTTP alternate (Synology DSM), AirPlay", SYNOLOGY + " " + APPLE),
    5001: Service("https-alt", "HTTPS alternate (Synology DSM)", SYNOLOGY),
    5201: Service("iperf3", "iPerf3 network test", "https://software.es.net/iperf/invoking.html"),
    5555: Service("adb", "Android Debug Bridge (ADB)", "https://developer.android.com/tools/adb"),
    5601: Service("kibana", "Kibana",
                  "https://www.elastic.co/docs/reference/kibana/configuration-reference/general-settings"),
    5678: Service("http-alt", "HTTP alternate (n8n)",
                  "https://docs.n8n.io/hosting/configuration/environment-variables/deployment/"),
    # Not registered: 5800, 5901 and 5902 (5903 is, for another service).
    5800: Service("vnc-web", "VNC viewer in a web page (TightVNC)",
                  "https://www.tightvnc.com/doc/win/TightVNC_for_Windows-Installation_and_Getting_Started.pdf"),
    5900: Service("vnc", "VNC remote desktop", "https://www.rfc-editor.org/rfc/rfc6143"),
    5901: Service("vnc", "VNC remote desktop, display 1", TIGERVNC),
    5902: Service("vnc", "VNC remote desktop, display 2", TIGERVNC),
    5903: Service("vnc", "VNC remote desktop, display 3", TIGERVNC),
    5938: Service("teamviewer", "TeamViewer remote control",
                  "https://www.teamviewer.com/en/global/support/knowledge-base/teamviewer-classic/troubleshooting/"
                  "ports-used-by-teamviewer/"),
    5988: Service("", "", DMTF),
    5989: Service("", "", DMTF),
    # 6006 and 6053 are in the range registered for X11's displays, which seldom listen today.
    6006: Service("http-alt", "HTTP alternate (TensorBoard, Storybook)",
                  "https://github.com/tensorflow/tensorboard/blob/master/README.md "
                  "https://storybook.js.org/docs/api/cli-options"),
    6053: Service("esphome", "ESPHome device API", "https://esphome.io/components/api.html"),
    6080: Service("http-alt", "HTTP alternate (noVNC)",
                  "https://github.com/novnc/noVNC/blob/master/utils/novnc_proxy"),
    6443: Service("kubernetes", "Kubernetes API server", KUBERNETES),
    6543: Service("mythtv", "MythTV backend", MYTHTV),
    6544: Service("mythtv", "MythTV backend, status page", MYTHTV),
    6667: Service("irc", "Internet Relay Chat (IRC)", "https://www.rfc-editor.org/rfc/rfc7194"),
    6789: Service("ceph", "Ceph monitor",
                  "https://github.com/ceph/ceph/blob/main/doc/rados/configuration/network-config-ref.rst", "ceph"),
    6881: Service("bittorrent", "BitTorrent peer", "https://www.bittorrent.org/beps/bep_0003.html"),
    7000: Service("airplay", "AirPlay", APPLE),
    7001: Service("weblogic", "Oracle WebLogic Server", WEBLOGIC),
    7002: Service("weblogic", "Oracle WebLogic Server over TLS", WEBLOGIC),
    8000: Service("http-alt", "HTTP alternate", "https://docs.python.org/3/library/http.server.html", WEB_WORDS),
    8009: Service("ajp", "Apache JServ Protocol (Tomcat), or Google Cast",
                  "https://github.com/apache/tomcat/blob/9.0.x/conf/server.xml "
                  "https://chromium.googlesource.com/chromium/src/+/main/components/media_router/common/discovery/"
                  "media_sink_internal.h"),
    8060: Service("roku", "Roku External Control Protocol",
                  "https://developer.roku.com/docs/developer-program/dev-tools/external-control-api.md"),
    8081: Service("http-alt", "HTTP alternate (Nexus Repository)",
                  "https://help.sonatype.com/en/configuring-the-runtime-environment.html"),
    8086: Service("influxdb", "InfluxDB", "https://docs.influxdata.com/influxdb/v2/reference/config-options/"),
    # Not registered: 8089, 8096, 8123, 8291, 8333, 8728, 8729 and 8920.
    8089: Service("splunkd", "Splunk management port",
                  "https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.2/"
                  "start-splunk-enterprise-and-perform-initial-tasks/change-default-values"),
    8096: Service("jellyfin", "Jellyfin media server", JELLYFIN),
    8111: Service("http-alt", "HTTP alternate (TeamCity)",
                  "https://www.jetbrains.com/help/teamcity/configure-server-installation.html"),
    8123: Service("home-assistant", "Home Assistant", "https://www.home-assistant.io/integrations/http/"),
    8161: Service("http-alt", "HTTP alternate (ActiveMQ console)",
                  "https://activemq.apache.org/components/classic/documentation/web-console"),
    8200: Service("http-alt", "HTTP alternate (MiniDLNA, HashiCorp Vault)",
                  "https://github.com/azatoth/minidlna/blob/master/minidlna.conf "
                  "https://developer.hashicorp.com/vault/docs/configuration/listener/tcp"),
    8291: Service("winbox", "MikroTik RouterOS WinBox", MIKROTIK),
    8333: Service("bitcoin", "Bitcoin peer", BITCOIN),
    8384: Service("syncthing", "Syncthing web interface", "https://docs.syncthing.net/users/firewall.html"),
    8443: Service("https-alt", "HTTPS alternate", "https://tomcat.apache.org/tomcat-9.0-doc/ssl-howto.html",
                  WEB_WORDS),
    8501: Service("http-alt", "HTTP alternate (Streamlit)",
                  "https://docs.streamlit.io/develop/api-reference/configuration/config.toml"),
    8728: Service("routeros-api", "MikroTik RouterOS API", MIKROTIK),
    8729: Service("routeros-api-ssl", "MikroTik RouterOS API over TLS", MIKROTIK),
    8888: Service("http-alt", "HTTP alternate (Jupyter)",
                  "https://github.com/jupyter/notebook/blob/main/docs/source/notebook.md", WEB_WORDS + "|jupyter"),
    8920: Service("jellyfin", "Jellyfin media server over TLS", JELLYFIN),
    9000: Service("http-alt", "Portainer, MinIO, SonarQube, Graylog or ClickHouse",
                  "https://docs.portainer.io/start/install-ce/server/docker/linux "
                  "https://github.com/minio/minio/blob/master/README.md "
                  "https://docs.sonarsource.com/sonarqube-server/10.8/setup-and-upgrade/install-the-server/"
                  "installing-sonarqube-from-docker/ "
                  "https://github.com/Graylog2/graylog2-server/blob/master/misc/graylog.conf "
                  "https://clickhouse.com/docs/guides/sre/network-ports"),
    9050: Service("tor", "Tor SOCKS proxy", TOR),
    9051: Service("tor", "Tor control port", TOR),
    9090: Service("http-alt", "HTTP alternate (Cockpit, Prometheus)",
                  "https://cockpit-project.org/running.html https://prometheus.io/docs/introduction/first_steps/"),
    9091: Service("http-alt", "HTTP alternate (Transmission, Pushgateway, Milvus)",
                  "https://github.com/transmission/transmission/blob/main/docs/Editing-Configuration-Files.md "
                  "https://github.com/prometheus/pushgateway/blob/master/README.md "
                  "https://github.com/milvus-io/milvus/blob/master/configs/milvus.yaml"),
    9092: Service("kafka", "Apache Kafka", "https://kafka.apache.org/quickstart"),
    9100: Service("printer", "Raw printing (AppSocket, HP JetDirect)", "https://www.cups.org/doc/network.html"),
    9200: Service("elasticsearch", "Elasticsearch HTTP API", ELASTIC),
    # Not registered; HP's own record of a printer flaw gives the port.
    9220: Service("hp-ggw", "HP printer, general-purpose gateway", "https://www.cve.org/CVERecord?id=CVE-2024-1869"),
    9300: Service("elasticsearch", "Elasticsearch, between nodes", ELASTIC),
    9443: Service("https-alt", "HTTPS alternate (Portainer)",
                  "https://docs.portainer.io/start/install-ce/server/docker/linux"),
    # Not registered: 9527 and 9530, consoles in the firmware of many recorders and cameras.
    9527: Service("dvr-console", "Video recorder, maker's console", "https://github.com/tothi/pwn-hisilicon-dvr"),
    9530: Service("dvr-console", "Video recorder, maker's console", "https://habr.com/en/articles/486856/"),
    9999: Service("tplink-kasa", "TP-Link smart home device",
                  "https://github.com/softScheck/tplink-smartplug/blob/master/README.md"),
    10000: Service("webmin", "Webmin, or NDMP backup", "https://webmin.com/docs/modules/webmin-configuration/",
                   "webmin"),
    # Not registered, from here to the end.
    10243: Service("wmp-sharing", "Windows Media Player network sharing",
                   "https://learn.microsoft.com/en-us/previous-versions/windows/desktop/wmp/"
                   "firewall-port-registry-settings"),
    10250: Service("kubelet", "Kubernetes kubelet API", KUBERNETES),
    10554: Service("rtsp-alt", "RTSP alternate (IP cameras)",
                   "https://pierrekim.github.io/blog/2017-03-08-camera-goahead-0day.html"),
    12346: Service("netbus", "NetBus back door", "https://en.wikipedia.org/wiki/NetBus"),
    15672: Service("rabbitmq-mgmt", "RabbitMQ management interface", RABBITMQ),
    18333: Service("bitcoin-testnet", "Bitcoin peer, test network", BITCOIN),
    25565: Service("minecraft", "Minecraft server", "https://minecraft.wiki/w/Server.properties"),
    25672: Service("rabbitmq-dist", "RabbitMQ inter-node communication", RABBITMQ),
    27018: Service("mongodb-shard", "MongoDB shard server", MONGODB),
    27019: Service("mongodb-config", "MongoDB config server", MONGODB),
    32764: Service("router-backdoor", "Test interface left in routers",
                   "https://www.cve.org/CVERecord?id=CVE-2014-0659"),
    37215: Service("huawei-hg532", "Remote management of Huawei home routers",
                   "https://www.cve.org/CVERecord?id=CVE-2017-17215"),
    37777: Service("dahua", "Dahua video recorder",
                   "https://www.dahuatech.com/asset/upload/uploads/soft/20181107/"
                   "Dahua-Network-Video-Server-Users-Manual-V1.1.1.pdf"),
    49152: Service("upnp", "UPnP device (portable UPnP SDK)",
                   "https://github.com/pupnp/pupnp/blob/branch-1.14.x/upnp/src/genlib/miniserver/miniserver.c"),
    50000: Service("jenkins-agent", "Jenkins, connection of its agents",
                   "https://github.com/jenkinsci/docker/blob/master/README.md"),
    55443: Service("yeelight", "Yeelight local control",
                   "https://www.yeelight.com/download/Yeelight_Inter-Operation_Spec.pdf"),
    59777: Service("es-explorer", "ES File Explorer (Android)", "https://www.cve.org/CVERecord?id=CVE-2019-6447"),
    62078: Service("lockdownd", "Apple device pairing and sync (iPhone, iPad)", APPLE),
}

# How a client probes a port: "http" and "https" ports are asked for a page,
# and one that answers something else is not reported as open. The registry's
# text says which are web ports; these are, and it does not say so.
WEB = {
    631: "http",      # IPP is carried over HTTP (RFC 8010).
    5800: "http",
    8000: "http",
    8096: "http",
    8888: "http",
    8920: "https",
    10000: "https",   # Webmin.
}

# Words a description uses for a port's service besides its registered name.
SPOKEN = {
    20: "ftp", 21: "ftps?|sftp", 22: "sshd?|openssh|dropbear|sftp", 23: "telnetd?", 25: "smtp|exim",
    53: "dns", 69: "tftp", 80: WEB_WORDS, 102: r"s7|cotp|mms|iso.on.tcp", 110: "pop3?",
    111: "rpcbind|portmapper", 135: r"ms.?rpc|dcom", 139: "netbios|smb|samba", 143: "imap4?",
    389: "ldap", 443: WEB_WORDS + "|tls|ssl", 445: "smb[0-9]?|cifs|samba", 502: "modbus",
    515: "lp[dr]", 548: "afp|netatalk|dsi", 554: "rtsp", 631: "ipps?|cups", 636: "ldaps?",
    873: "rsyncd?", 1433: "mssql|sql server|tds", 1521: "oracle", 1723: "pptp",
    1883: "mqtt", 1935: "rtmp", 2049: "nfsd?", 2375: "docker", 2376: "docker",
    3306: "mysql|mariadb", 3389: "rdp|remote desktop", 5060: "sip", 5061: "sips?", 5222: "xmpp",
    5432: "postgres(?:ql)?", 5672: "amqp", 5900: "vnc|rfb", 6379: "redis",
    7547: r"cwmp|tr-?0?69", 8008: WEB_WORDS, 8080: WEB_WORDS, 8883: "mqtt",
    9100: "pjl|printer job language|jetdirect", 9418: "git", 11211: "memcached?",
    27017: "mongo(?:db)?",
}

# Where what answers is, on every device, its maker's own program: the web
# interface, the telnet console, a camera's stream, a printer's raw port. There
# a record of any maker is about the kind of service a client finds.
EVERY_MAKER = {23, 80, 443, 554, 8000, 8080, 8443, 8888, 9100}
# The programs that generally answer on a port whose name is a protocol's. They
# are looked for in the vendors and the products a record declares as affected.
IMPLEMENTATIONS = {
    22: "openssh|dropbear", 25: "exim|postfix|sendmail", 53: "bind|dnsmasq|unbound",
    102: "siemens", 139: "microsoft|samba", 445: "microsoft|samba", 548: "netatalk",
    631: "cups", 1883: "mosquitto", 2375: "moby", 2376: "moby", 2377: "moby",
    3306: "mysql|mariadb", 3389: "microsoft|xrdp",
    5900: "tigervnc|tightvnc|ultravnc|realvnc|x11vnc|libvncserver", 8883: "mosquitto",
    11211: "memcached",
}

# The first port of the dynamic range (RFC 6335): no service's own.
DYNAMIC = 49152
# A client grades a device High from one port that lists this many records.
HIGH = 8
WEB_SERVERS = (80, 443)
LISTED_ELSEWHERE = HIGH - 1
# A client probes every listed port on every host, within a time that grows with
# their number: the list is not to become longer than the one clients had in 2026.
MOST_PORTS = 5099

# IANA's registrations carry a date since 2002, and the ports below 1024 were
# assigned by a stricter procedure: age says nothing against those.
SYSTEM = 1024
UNUSED = re.compile(r"^discard$|\breserved\b|\(historic\)", re.I)
LICENCE_MANAGER = re.compile(r"\blicen[sc]e\b|elmd\b|licman\b|lmgr\b|(?:^|[-_ ])s?lmd?\b", re.I)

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

# QUIC runs over UDP.
OVER_UDP = re.compile(r"\b(?:udp|quic|dtls)\b", re.I)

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


class Registration(NamedTuple):
    name: str
    description: str
    transport: str
    contact: str
    dated: bool       # It has a date, or a document that defines it.


def read_registry(text):
    """port -> the registrations of its first transport of TRANSPORTS."""
    rows = csv.DictReader(io.StringIO(text, newline=""))
    if not REGISTRY_COLUMNS <= set(rows.fieldnames or ()):
        raise BuildError("the port registry has not the expected columns: {}".format(rows.fieldnames))
    found = {}
    for row in rows:
        ports = re.fullmatch(r"(\d+)(?:-(\d+))?", row["Port Number"] or "")
        if not row["Service Name"] or not ports or row["Transport Protocol"] not in TRANSPORTS:
            continue
        registration = Registration(
            row["Service Name"], REPLACES.sub("", " ".join((row["Description"] or "").split())),
            row["Transport Protocol"], (row["Contact"] or row["Assignee"] or "").strip(),
            any(row[field] for field in ("Registration Date", "Modification Date", "Reference")))
        for port in range(int(ports.group(1)), int(ports.group(2) or ports.group(1)) + 1):
            found.setdefault(port, {}).setdefault(registration.transport, []).append(registration)
    if len(found) < REGISTRY_FLOOR:
        raise BuildError("the port registry names {} ports, a complete one at least {}".format(
            len(found), REGISTRY_FLOOR))
    if max(found) < REGISTRY_END:
        raise BuildError("the port registry ends at port {}: it is not complete".format(max(found)))
    return {port: next(names[transport] for transport in TRANSPORTS if transport in names)
            for port, names in found.items()}


def left_out(port, registry):
    """Why a registered port is not worth a probe on every host, or None (see the head of this file)."""
    names = registry[port]
    if names[0].transport != "tcp":
        return "not registered for TCP"
    if all(UNUSED.search(name.name) or UNUSED.search(name.description) for name in names):
        return "discard, reserved or historic"
    if port < SYSTEM or any(name.dated for name in names):
        return None
    if not names[0].contact:
        return "undated, nobody to contact"
    before = registry.get(port - 1, names)[0]
    if port - 1 in registry and before.transport == "tcp" and before.contact == names[0].contact:
        return "undated, continues its registrant's run of ports"
    if any(LICENCE_MANAGER.search(name.name) or LICENCE_MANAGER.search(name.description) for name in names):
        return "undated, a licence manager"
    return None


def load_registry(source):
    if re.match(r"^https?://", source):
        request = urllib.request.Request(source, headers={"User-Agent": "port-registry-reader"})
        with urllib.request.urlopen(request, timeout=120) as response:
            return read_registry(response.read().decode("utf-8"))
    with open(source, encoding="utf-8", newline="") as registry:
        return read_registry(registry.read())


def registered(port, registry):
    """(name, description) of a port in the registry; ("", "") when it is not there.

    The first registered name that has a description, and the name itself where
    no row has one: a client takes an empty description for a port without a
    service.
    """
    if port not in registry:
        return "", ""
    names = registry[port]
    found = next((row for row in names if row.name == IN_USE.get(port)),
                 next((row for row in names if row.description), names[0]))
    return found.name, (found.description or found.name).replace('"', "'")


def service(port, registry):
    """(name, description) a client shows for a port: ours, or the registry's."""
    name, description = registered(port, registry)
    ours = SERVICES.get(port)
    return (ours.name or name, ours.text or description) if ours else (name, description)


def protocol(port, registry):
    if port in WEB:
        return WEB[port]
    description = registered(port, registry)[1]
    for web in ("http", "https"):
        if re.search(rf"\b{web}\b", description, re.I):
            return web
    return "tcp"


def written_ports(description):
    """Yield (port, start, end, tcp) of each port the text writes; tcp is None where no transport is said."""
    def is_tcp(*tags):
        """The nearest tag that names a transport decides."""
        for tag in tags:
            if tag and re.search(TRANSPORT, tag, re.I):
                return "tcp" in tag.lower()
        return None
    for match in PORTS.finditer(description):
        for item in LISTED.finditer(match.group("list")):
            last = item.end() == len(match.group("list"))
            yield (int(item.group("port")), match.start(), match.end(),
                   is_tcp(item.group("after"), item.group("before"),
                          match.group("after") if last else None,
                          match.group("between"), match.group("before")))
    for match in SHORT.finditer(description):
        yield (int(match.group("port") or match.group("port2")), match.start(), match.end(),
               is_tcp(match.group("before"), match.group("after")))
    for match in WEB_PORTS.finditer(description):
        for port in re.findall(r"\d+", match.group("list") or match.group("list2")):
            if int(port) in WEB_SERVERS:
                yield int(port), match.start(), match.end(), True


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


def has_word(words, text):
    return any(re.search(rf"(?<![a-z0-9])(?:{word})(?![a-z0-9])", text, re.I) for word in words if word)


def default_words(port):
    """How a record names what uses the port by default, "" where SERVICES does not say."""
    return SERVICES[port].words if port in SERVICES else ""


def names_service(port, registry, description):
    """Whether the text names the service of the port."""
    return has_word([says(row.name) for row in registry[port]] + [SPOKEN.get(port), default_words(port)],
                    description)


def plain(text):
    """The words of a text, for one name to be looked for in another."""
    return " ".join(re.findall(r"[a-z0-9]+", text.lower()))


def answers(port, registry, declared):
    """Whether one of the names a record declares is of what generally answers on the port (rule 4)."""
    if port in EVERY_MAKER:
        return True
    name, text = service(port, registry)
    if not name or name.endswith("-alt"):
        return False
    shown = " {} ".format(plain(" ".join((name, text) + registered(port, registry))))
    for maker in map(plain, declared):
        # Shorter names ("n/a", "HP") are found in too many texts.
        if len(maker) > 3 and " {} ".format(maker) in shown:
            return True
        if has_word([IMPLEMENTATIONS.get(port)], maker):
            return True
    return False


def ports_of(description, declared, registry):
    """The ports a record is listed under (the rule at the head of this file).

    `declared` are the vendors and the products the record says are affected.
    """
    # The kernel's records quote commands and traces, not services.
    if set(declared) == {"Linux"}:
        return set()
    found = set()
    for port, start, end, tcp in written_ports(description):
        if port in found or not 0 < port < DYNAMIC:
            continue
        said = sentence(description, start, end)
        if NOT_REACHED.search(said):
            continue
        if tcp is None:
            linked = has_word([default_words(port)], said) and not OVER_UDP.search(said)
        elif port in registry:
            linked = tcp and names_service(port, registry, description)
        else:
            linked = tcp and REACHED.search(said)
        if linked and answers(port, registry, declared):
            found.add(port)
    return found


def build(registry, records, profile_ports=()):
    """The database's port entries.

    `registry` is read_registry's; `records` yields (CVE name, description,
    declared vendors and products); `profile_ports` are the ports the device
    profiles read, which a scan has to probe.
    """
    kept = {port for port in registry if not left_out(port, registry)}
    descriptions = {}
    listed = {}                       # port -> CVE names
    for cve, description, declared in records:
        for port in ports_of(description, declared, registry):
            descriptions[cve] = description
            listed.setdefault(port, []).append(cve)
    entries = []
    kept |= set(IN_USE) | set(SERVICES) | set(WEB) | set(SPOKEN)
    for port in sorted(kept | set(listed) | set(profile_ports)):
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
            "protocol": protocol(port, registry),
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
        raise BuildError("{} ports: a client probes each of them on every host, at most {}".format(
            len(entries), MOST_PORTS))
    # Each of these makes a device that has the port open Medium at least.
    before = {entry["port"] for entry in was if entry["vulnerabilities"]}
    print("Ports that list their first record: {}.".format(", ".join(
        "{} {}".format(entry["port"], entry["name"]) for entry in entries
        if entry["count"] and entry["port"] not in before) or "none"))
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
        print("Loaded the names of {} ports. Left out unless in use:".format(len(registry)))
        for reason, ports in Counter(filter(None, (left_out(port, registry) for port in registry))).items():
            print("  {:5} {}".format(ports, reason))
        with tempfile.TemporaryDirectory() as scratch:
            archive = args.cve_archive or cve_list.download(scratch)
            entries = build(registry, cve_list.records(
                archive, today.year - entry_year_limit, today.year + 1, cve_list.declared_names), wanted)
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
