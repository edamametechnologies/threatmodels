# EDAMAME Endpoint Threat Models

## Table of Contents
- [Overview](#overview)
- [Database Generation and Management](#database-generation-and-management)
  - [Port Vulnerability Database](#port-vulnerability-database)
  - [Vendor Vulnerability Database](#vendor-vulnerability-database)
  - [CVE data](#cve-data)
  - [Device Profile Database](#device-profile-database)
  - [Whitelist Database](#whitelist-database)
  - [Sensitive Path Database](#sensitive-path-database)
  - [Blacklist Database](#blacklist-database)
  - [Database Integrity and Updates](#database-integrity-and-updates)
- [Threat Dimensions](#threat-dimensions)
- [Naming Conventions](#naming-conventions)
- [Model Structure](#model-structure)
  - [JSON Format](#json-format)
  - [Key Fields](#key-fields)
- [Implementation Types](#implementation-types)
  - [System Checks](#system-checks)
  - [Command Line Checks](#command-line-checks)
  - [Business Rules](#business-rules)
- [How to Develop and Test Threat Models](#how-to-develop-and-test-threat-models)
- [Platform Coverage](#platform-coverage)
- [Security Assessment](#security-assessment)
  - [Severity Classification](#severity-classification)
  - [Compliance Frameworks](#compliance-frameworks)
- [Privacy Protection](#privacy-protection)
  - [Important Note on Business Rules](#important-note-on-business-rules)
- [Additional Features](#additional-features)
  - [Internationalization](#internationalization)
  - [Implementation Details](#implementation-details)
  - [Remediation Guidance](#remediation-guidance)
- [Score Calculator](#score-calculator)
- [EDAMAME Ecosystem](#edamame-ecosystem)

## Overview

This repository contains the threat models used by the EDAMAME Security application to compute its Security Score. These models are based on industry-standard benchmarks including NIST and CIS, as well as other authoritative sources.

The EDAMAME Security platform leverages these models to provide comprehensive security posture assessment while ensuring user privacy and preventing administrative overreach.

## Database Generation and Management

EDAMAME Security relies on several specialized databases that power its detection capabilities. These databases are maintained through a combination of automated scripts and manual curation to ensure accuracy and relevance.

### Port Vulnerability Database

`lanscan-port-vulns-db.json` lists the TCP ports a client looks at. A client reads it for the ports a LAN scan probes and how it probes each (`protocol`), for the name of a session's service (`name`), for the text shown beside an open port (`description`), and for the CVE records of that port. One port with eight records, or three ports with one each, make a device's criticality High.

`src/cve/build-port-vulns-db.py` builds it from two sources:

1. **The names**: IANA's [Service Name and Transport Protocol Port Number Registry](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml), its CSV, which IANA makes available under [CC0 1.0](https://www.iana.org/help/licensing-terms) (terms read on 2026-12-28), and `SERVICES` in the script, our own table for the well-known services IANA does not list, or lists under a name that does not help a reader ("iRDMI" for 8000). Each entry was written from the page of the product or protocol whose address stands beside it; the service files of nmap and Wireshark were neither consulted nor copied.
2. **The CVE List**: the CVE Program's bulk download (`src/cve/cve_list.py`), from which it keeps the published records of the last three years.

A LAN scan probes every listed port on every host, so the list holds at most 5,099 ports (`MOST_PORTS`), as many as it had before the names came from IANA. Left out are the ports nobody is likely to answer on:

| Left out (December 29th 2026) | ports |
|---|---|
| not registered for TCP (registered for UDP only, or without a transport) | 365 |
| registered as discard, reserved or historic | 2 |
| registered before IANA kept dates and untouched since, port 1024 or above: | |
| – with nobody to contact | 586 |
| – that only continues the run of ports of the same registrant | 276 |
| – for a licence manager | 146 |

A port of a service in common use (the script's tables), a port a device profile reads and a port with a CVE record are listed all the same.

A record has no field for a port, so the port is read in its description, and a record is listed under a port only when:

1. the description writes it as a TCP port ("TCP port 445", "port 445/tcp", "445 (TCP)"); for 80 and 443 the web service beside the port says as much ("HTTP service (port 80)");
2. its sentence is about a service that others reach on that port: not on the loopback address, not a source or client port, not a connection the product makes, not a malicious server;
3. the record is about the service the port is registered for, because a client shows it under that name: the description names it, by its registered name or a usual one (`SPOKEN`), or by a word `SERVICES` gives for what uses the port by default (Webmin for 10000). With such a word in the same sentence, "port 10000" is enough without "TCP", unless the sentence speaks of UDP or QUIC. For a port only `SERVICES` names, the sentence says that a service is reached on it;
4. the record is about a product that generally answers on that port, because a client knows that a port is open and not which product opened it. One of the vendors or products the record declares as affected is named by what a client shows for the port ("TrueConf Videoconference Service"), or is a usual implementation of its protocol (`IMPLEMENTATIONS`: Samba and Windows for 445, OpenSSH for 22). One maker's flaw in its own SMB or SSH service says nothing of the other computers that share files, and is not listed. On the ports of `EVERY_MAKER` (the web's 80, 443, 8000, 8080, 8443 and 8888, telnet, RTSP, raw printing) what answers is each maker's own program, and a record of any maker counts. A port without a name, or that several products share (`http-alt`), lists no record;
5. on a port other than 80 and 443, it is one of the seven newest: only an open web server makes a device High by itself.

The rule chooses precision over coverage. A record that names a port without "TCP" (but for the web and the words of `SERVICES`), that names no port at all, that declares no product, or that is about one maker's product on a port others use is in no list. The build prints the ports that list their first record.

| | April 2026 | December 29th 2026 |
|---|---|---|
| ports | 5,099 | 5,021 |
| ports with records | 77 | 15 (12 of the 77, and 548, 1069 and 4307) |
| records, one row per port | 154 | 180 (143 of them on 80 and 443) |

All links but the web's were read one by one, and the web's by their form. The build stops, and changes nothing, when the registry or the CVE archive is not complete, when the result holds less than half the ports, or half the ports with records, of the database it replaces, when port 80 lists fewer than eight records, or when the list holds more than 5,099 ports.

The database is rebuilt **monthly** by `.github/workflows/update_vulns_db.yml`. Tests: `python3 src/cve/test_build_port_vulns.py`.

### Vendor Vulnerability Database

`lanscan-vendor-vulns-db.json` lists, for a hardware vendor, the CVE records that name it as the vendor. A client reads a device's vendor from its MAC address and shows that list; a vendor with ten records or more makes the device's criticality Medium.

`src/cve/build-vendor-vulns-db.py` builds it from two sources:

1. **The vendor names**: the table the clients look a MAC address up in (`oui_db.rs` in flodbadd, built from the IEEE's public listings). A client looks a name up by its exact spelling and, when it is no key, drops the last word and looks again, so a key is a name of that table or a shorter form of one.
2. **The CVE List**: the CVE Program's bulk download (`src/cve/cve_list.py`), from which it keeps the published records of the last three years and the vendors each record declares (`affected[].vendor`).

A name of the table and a declared vendor are the same vendor when they spell the same once case, punctuation, text in brackets and legal forms are set aside; either may end in a generic word (Systems, Technologies, Networks...), provided a record declares the shorter name too. The key is the shortest form of the table's name that the records use: "Cisco Systems, Inc" gives the key "Cisco", which "Cisco Meraki" reads as well.

Three lists in the script hold what no rule decides:

| List | Holds | Entries (2026-12-25) |
|---|---|---|
| `GENERIC` | words a company name ends in that say nothing of who it is | 17 |
| `SAME_VENDOR` | a table name and the declared name of the same vendor, spelled differently | Hewlett Packard and HP, ASUSTek and ASUS, Hangzhou Hikvision Digital and Hikvision, Zhejiang Dahua and Dahua, New H3C and H3C, Silicon Laboratories and Silicon Labs |
| `OTHER_VENDOR` | a name two companies share, the table's and the records' | 18, among them VIM (not the editor), QT, Git, KDE, Checkpoint (not Check Point), Quest, Meta |

Limits: a key captures every table name that starts with it ("HP Tuners" reads HP's list); a vendor the table spells with a place first, or that records declare under a division or a product, is matched only through `SAME_VENDOR`; a record that declares no vendor is in no list, but for Intel's, which name the vendor at the start of the product (`VENDOR_IN_PRODUCT` in `cve_list.py`). The shared names were read from the one-word keys of ten records or more; the others were not reviewed one by one.

The build stops, and changes nothing, when the vendor table or the CVE archive is not complete, or when the result lists less than half the vendors or rows of the database it replaces. Until 2.4.0 the script asked `cve.mitre.org`'s keyword search for each vendor and kept the records whose description held the vendor's name as a word; that search was retired, every lookup came back empty, and the monthly run stayed green on a database of January 2026.

The database is rebuilt **monthly** by `.github/workflows/update_vulns_db.yml`. Tests: `python3 src/cve/test_build_vendor_vulns.py`.

### CVE data

`lanscan-vendor-vulns-db.json` and `lanscan-port-vulns-db.json` hold the names and descriptions of records of the CVE List, under its terms of use (https://www.cve.org/Legal/TermsOfUse), which both files carry under the key `notice`:

> Copyright © 1999-2026, The MITRE Corporation. CVE is a trademark and the CVE logo is a registered trademark of The MITRE Corporation.
>
> CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE™). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.

### Device Profile Database

The `lanscan-profiles-db.json` file contains rules for identifying device types based on their network characteristics. Unlike the vulnerability databases, this is primarily maintained manually to ensure accurate device type identification. The database:

1. Defines device types (printers, routers, IoT devices, etc.)
2. Contains logical rules for identifying each device type based on:
   - Open ports
   - mDNS service advertisements
   - Vendor information
   - Hostnames
   - Service banners
3. Implements complex condition trees using AND/OR logical operators
4. Supports negation of conditions for more precise matching

Evaluation semantics:

- Rules are evaluated strictly in the JSON order; the engine returns the first matching `device_type` (first-match-wins).
- A `device_type` may appear in several rules, so specific evidence (mDNS service types, distinctive ports) can be placed ahead of broad vendor guesses for the same or another type. The validation script (`src/profiles/validate.py`) reports overlapping matches as warnings.
- `mdns_services` entries match the service-type labels of an advertised instance (`Philippe's iPhone._companion-link._tcp.local` -> `companion-link`), exactly or as a prefix (`ipp` matches `ipps`); the free-text instance name is never matched.
- `vendors` match whole words of the OUI vendor name (`lg` matches `LG Electronics`, not `Belgacom`; a rule may be a phrase such as `sony interactive entertainment`). `hostnames` match the same way, except the rule's last word may prefix a hostname word (`xbox` matches `XboxOne-1234`). `banners` are substring matches.

The flodbadd corpus test (`tests/fixtures/device_type_corpus.json`, run by `cargo test --lib profiles` in flodbadd) classifies known devices against this file when it sits next to the flodbadd checkout.

This database powers EDAMAME Security's device identification capabilities, allowing it to recognize and categorize devices on local networks.

### Whitelist Database

The `whitelists-db.json` database defines allowable network connections for different environments and scenarios. It contains:

1. Base whitelists for essential EDAMAME functionality
2. Specialized whitelists for development and CI/CD environments
3. Platform-specific whitelists (macOS, Linux, Windows)
4. Hierarchical definitions with inheritance support

Currently, the database defines the following key whitelists:
- `edamame`: Base list for core application connections (backend APIs, analytics, IP services).
- `builder`: Extends `edamame` for development environments (package repositories, toolchain downloads, AWS services, NTP).
- `github`: Extends `builder` for GitHub-related connections (GitHub domains, the GitHub Actions runner service and its results storage).
- `github_macos`, `github_ubuntu`, `github_windows`: Extend `github` with platform-specific connections needed in CI/CD environments (e.g., Homebrew/Apple services for macOS, Ubuntu/Microsoft repositories for Linux, Windows Update and certificate checks for Windows).

Entries that name a network owner apply only to destinations without a name. A connection a pipeline needs that these lists do not cover goes in a custom whitelist.

The validator (`src/publish/validate-models.py`) refuses these entries:

- an entry that names no destination (no domain, address or network owner), except UDP on port 123 (NTP); an entry keyed on a country alone; AS number 0; an empty or blank `as_owner`;
- a network wider than an IPv4 /8 or an IPv6 /16. A /8 is still accepted, and it can hold the networks of more than one owner;
- an IPv6 network that overlaps a range whose addresses carry an IPv4 address, unless it fixes at least 8 bits of that address: the NAT64 prefixes `64:ff9b::/96` (a /104 or longer) and `64:ff9b:1::/48` (a /104 or longer: the operator's prefix length puts the address at bit 48, 56, 72 or 96, and a /104 fixes 8 bits of it in the last layout and all of it in the others), 6to4 `2002::/16` (a /24 or longer) and Teredo `2001::/32` (a /104 or longer: the destination is the Teredo client, whose address is in the last 32 bits);
- a domain pattern whose names can belong to more than one owner, as far as the suffixes below tell. Clients compare names in ASCII lower case. In a pattern that does not end in `.*` they read the first `*` as any non-empty text, dots included, so the owner of a name the pattern admits is fixed only by the labels right of every wildcard: the registrable label (the label left of the longest suffix the name ends with, or left of its top-level label) must be one of them. Refused: a wildcard over a single label (`*.com`), over a shared hosting suffix (`*.blob.core.windows.net`), over a public suffix (`*.co.uk`) or over a parent of one (`*.core.windows.net`); a wildcard or family span in the registrable label (`foo*.com`, `api.*example.com`, `x*.amazonaws.com`, `<chars>.com`); a wildcard that can complete a suffix (`x*.core.windows.net`), or a family span that can, with a fixed label left of it (`foo.<chars>.windows.net`); a wildcard or family span below a shared hosting suffix under which the provider puts its customers' names below its own service, region or zone labels (`*.westeurope.cloudapp.azure.com`); a wildcard in the last label (`example.*`, `foo*`), or a pattern of wildcards only. A wildcard left of one owner's registrable label is accepted (`*.example.com`, `*cdn.example.com`, `foo*.example.com`);
- a pattern that matches no host name: a trailing dot (clients compare the dot as written, and no name they compare ends in one), an empty label, `<` or `>` outside one family span, or a non-ASCII character (clients compare ASCII names: write an internationalised name in its `xn--` form);
- a second list with the name of an earlier one: clients keep only the last.

The suffixes are the rules of the Public Suffix List snapshot `src/publish/public_suffix_list.dat`, from both its ICANN section (public suffixes such as `co.uk`) and its private section (shared hosting suffixes such as `github.io`): a wildcard rule `*.x` makes `x` and every `label.x` a suffix, and an exception rule `!a.x` makes `a.x` a name. To them the validator adds `shared_hosting_public_suffixes` in `cve-detection-params-db.json`, read beside the whitelists, and a few it lists itself.

The snapshot is the list publicsuffix.org publishes (its version is in its header), kept whole with its Mozilla Public License 2.0 header. A maintainer refreshes it by hand: replace the file with the current https://publicsuffix.org/list/public_suffix_list.dat, put its sha256 in `SNAPSHOT_SHA256` in `src/publish/test_validate_value_shapes.py`, run the validator and its tests, and commit the two together for review. Nothing fetches it while the validator runs or in CI. A missing or unreadable snapshot, or one saved with a byte-order mark, fails the validation, and a snapshot that is not the pinned file fails the tests. A refresh can refuse an entry that passed before: the new list names a boundary between owners that the old one did not, and the entry admits names on both sides of it. That is intended; the entry is narrowed to one owner.

The suffixes are still not complete. The Public Suffix List does not name every label under which a provider puts its customers' names (a service, a region, a zone); the validator's own list of such providers covers some of them. The validator reads a suffix that none of these sources holds as the name of one owner.

The IPv4-carrying ranges are not complete either. Prefixes that each network's operator chooses cannot be listed: a NAT64 network-specific prefix (RFC 6052), including a 464XLAT translator's, 6rd (RFC 5969), and MAP-E and MAP-T (RFC 7597, RFC 7599). A network written over one of them is held to the IPv6 /16 floor only.

Two known wide entries are accepted, each in its own list only: `builder`'s `*.amazonaws.com` and `github_ubuntu`'s `umsa*.blob.core.windows.net`. A list that extends one of these lists, directly or through another, inherits the entry: `github` extends `builder`, and `github_macos`, `github_ubuntu` and `github_windows` extend `github`.

### Shared Infrastructure Owners

The `shared-infrastructure-db.json` database lists, in `shared_infrastructure_owners`, keywords of the network (AS) owners whose addresses are shared by many tenants: CDNs and the cloud front ends (object storage, load balancers, edge caches). An address there names the provider, not the destination. Every whitelist, a custom one included, reads it:

- an entry with addresses and no domain does not cover a destination that has a name when the destination's AS owner contains one of the keywords, ignoring case;
- the learner does not learn such an address for a named destination, and learns an unnamed destination there as its network, for destinations without a name only.

`shared_infrastructure_networks` lists, by AS number, the shared networks whose name holds none of the keywords (Amazon's government cloud is named `GOVCLOUD`). A network is shared when its number is listed or its name holds a keyword.

Clients read the list strictly: an empty list, or one entry that is not a keyword they read (printable ASCII, no uppercase letter, no space at either end), refuses the whole file, and the client keeps the list it holds. The validator also refuses a keyword shorter than three characters, a generic keyword (one whose words are all legal forms, domain suffixes or common company and network words such as `llc`, `net` or `group`, or are shorter than three characters, or that holds no letter or digit: clients match a keyword anywhere in the owner name, so it would mark networks of every kind as shared) and a duplicate. After editing, run `python3 src/publish/update-models.py shared-infrastructure-db.json` to refresh the date and signature.

### Sensitive Path Database

The `sensitive-paths-db.json` database defines file paths that indicate credential stores, secrets, and other high-value targets on a host. The EDAMAME attack pattern detector correlates these paths with network session data in three ways:

- **`token_exfiltration`**: Fires when an **anomalous** session (flagged by the iForest anomaly detector) has sensitive files open.
- **`skill_supply_chain`**: Fires when a **blacklisted** session (known-bad IP) has sensitive files open.
- **`credential_harvest`**: Fires when **any** session (regardless of anomaly score) has sensitive files spanning **>= N distinct label categories** (default N=3, configurable via `credential_harvest_min_labels` in `cve-detection-params-db.json`). This catch-all detects supply chain malware that uses normal-looking traffic patterns to exfiltrate harvested credentials.

The database contains three sections:

1. **`common_patterns`**: Cross-platform paths matched against L7 `open_files` in captured sessions. Covers SSH keys, cloud credentials (AWS, GCP, Azure), container configs (Docker, Kubernetes), package manager tokens (npm, PyPI), database credentials (PostgreSQL, MySQL), secret managers (Vault), git credentials, browser credential stores, cryptocurrency wallets, and environment files.
2. **`labels`**: Semantic groupings of paths (e.g. `ssh`, `aws`, `gcp`, `vault`, `crypto`) used by the attack pattern detector to classify which credential categories a process is accessing. The label count drives the `credential_harvest` check: multi-label findings (e.g. ssh + aws + kube simultaneously) indicate broad credential harvesting such as supply chain infostealers.
3. **`platform_patterns`**: OS-specific paths (e.g. `/etc/shadow` on Linux, Keychain on macOS, SAM/NTDS on Windows, crypto wallet Application Support / AppData paths).

The path list is informed by real-world supply chain attacks including the [litellm 1.82.8 PyPI compromise](https://github.com/BerriAI/litellm/issues/24512) (March 2026), AMOS infostealer campaigns, and MCPTox tool poisoning research.

This database is maintained manually. After editing, run `python3 src/publish/update-models.py sensitive-paths-db.json` to refresh the date and signature.

### CVE Detection Parameters

The `cve-detection-params-db.json` database stores check metadata and tuning parameters for the EDAMAME attack pattern detector. It is a cloud model updated via the same signature mechanism as other databases. Key contents:

- **`checks`**: Metadata (description template, severity, reference) for each vulnerability check: `token_exfiltration`, `skill_supply_chain`, `credential_harvest`, `sandbox_exploitation`, `file_system_tampering`, and `sensitive_material_egress`.
- **`credential_harvest_min_labels`**: Minimum number of distinct credential label categories a process must access to trigger the `credential_harvest` finding (default: 3). This threshold can be tuned without shipping a new binary.
- **`secret_content_scan_max_bytes`** / **`secret_content_min_hits`** / **`recent_sensitive_open_file_ttl_secs`**: Tunables for secret-like content scanning and how long recent sensitive open-file evidence remains eligible for correlation.
- **`ci_runner_process_name_prefixes`**: CI provisioning daemon name prefixes (for example `provjobd`) that the sandbox lineage detector may suppress when the matching process is also running from a suspicious temp lineage on ephemeral build hosts.
- **`suspicious_parent_path_patterns`**: Path prefixes that trigger `sandbox_exploitation` (for example `/tmp/`, `/var/tmp/`, `\Temp\`).
- **`generic_reuse_tokens`** / **`generic_application_tokens`**: Tokens filtered from process identity during finding deduplication and self-access suppression.
- **`init_process_names`**: Process names excluded from sandbox lineage checks (e.g. `launchd`, `systemd`).
- **`benign_temp_artifact_suffixes`**: File suffixes treated as routine FIM churn unless the writing process lineage is suspicious.
- **`application_storage_patterns`** / **`packaged_application_*_patterns`**: App-owned storage roots and install-layout heuristics used for self-access suppression.
- **`credential_store_patterns`**: Platform-specific credential-store path buckets for Keychain, keyring, KWallet, and Windows Vault detection.
- **`trusted_credential_helpers`**: Configurable allowlists for platform credential helpers and system daemons (for example `securityd`, `assistantd`, `CommCenter`, `networkserviceproxy`) so benign OS maintenance can be tuned from the model instead of hardcoded in Rust.

After editing, run `python3 src/publish/update-models.py cve-detection-params-db.json` to refresh the date and signature, then update the fallback embed in `edamame_foundation/src/cve_detection_params_db.rs`.

### Blacklist Database

The `blacklists-db.json` database lists IP address ranges that a machine has no good reason to talk to. EDAMAME Security flags a connection to one of them. `src/iplists/build-blacklists.py` builds it from two sources:

| Source | What it lists | Terms |
|---|---|---|
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | Networks hijacked or leased by spammers and cybercriminals | [Free of charge](https://www.spamhaus.org/drop/terms/), with credit to The Spamhaus Project; the list's date and copyright line stay with the data |
| `src/iplists/reserved-ranges.json` | Ranges [IANA reserves](https://www.iana.org/assignments/iana-ipv4-special-registry/) and no public host uses | [Public domain (CC0)](https://www.iana.org/help/licensing-terms) |

The builder:

1.  Downloads DROP from Spamhaus, at most once a day, as Spamhaus asks.
2.  Refuses a list that is cut short, too small, too wide, too old or without its copyright line. The build then fails and the published list stays as it was.
3.  Merges the two sources and removes the ranges of `src/iplists/blacklist-exclusions.json`, each listed there with its reason.
4.  Writes the credit, DROP's date and its copyright line in the list's `description`. They have no field of their own because clients refuse a field they do not know.
5.  Generates a cryptographic signature based on the blacklist content for integrity verification.

The list is named `firehol_level1` because it used to be FireHOL's level 1 list. Only the name is kept, so that a session flagged before and after the change reads the same.

The database is updated **daily** via a scheduled GitHub Actions workflow (`.github/workflows/update_blacklists_db.yml`). Tests: `python3 src/iplists/test_build_blacklists.py`.

**Credit.** This database contains data from the Spamhaus DROP list, (c) The Spamhaus Project SLU, <https://www.spamhaus.org/drop/>.

### Database Integrity and Updates

All EDAMAME databases include:
- A timestamp (`date`) indicating when they were last updated (format: `Month DDth YYYY`)
- A cryptographic signature (`signature`) for integrity verification, plus a `.sig` sidecar file containing the same value
- A structured format that supports easy parsing and validation

Validation and update rules:

- The validator recomputes the signature by hashing the JSON with the `signature` field blanked (sorted keys) and compares it to the stored value and `.sig` sidecar.

**Important – manual step required**: after *any* change to a database or threat-model JSON file, you **must** run the update script locally before committing:

```bash
python3 src/publish/update-models.py <file1.json> [file2.json ...]
```

This script refreshes the `date`, recomputes the cryptographic `signature`, and writes/updates the `.sig` side-car file. The CI validation workflow will fail if these values are stale or missing.

These databases are designed to be updated seamlessly from trusted sources while maintaining user privacy and security.

## Threat Dimensions

Security threats are categorized along 5 key dimensions:

| Dimension | Description |
|-----------|-------------|
| **Applications** | Application authorizations, EPP/antivirus, AI agent posture (`unsecured_<agent>` family), ... |
| **Network** | Network configuration, exposed services, ... |
| **Credentials** | Password policies, biometrics, 2FA, ... |
| **System Integrity** | MDM profiles, jailbreaking, 3rd party administrative access, ... |
| **System Services** | System configuration, service vulnerabilities, ... |

> The `unsecured_cursor`, `unsecured_claude_code`, `unsecured_claude_desktop`,
> `unsecured_openclaw`, `unsecured_codex`, `unsecured_hermes`,
> `unsecured_cline`, `unsecured_paseo` and `unsecured_pi` threats track
> AI agent posture (the last three on clients from 2.4.0; an earlier client
> does not look for these agents and reads their threats as inactive): each
> is active when the named agent is discovered on the
> host (its transcript root is on disk) AND EDAMAME does not fully protect it:
> attack-pattern detection or intent-divergence detection is off, no AI model
> adjudicates, or its EDAMAME-side transcript observer is paused (clients
> before 2.3.2 evaluate the paused observer alone). These threats are defined
> in macOS, Windows, and Linux threatmodels and tagged `AI Agent Posture`.

## Naming Conventions

Threat names follow these conventions:
- Describe the threat directly (not its remediation)
- No hyphens (`-`)
- Spaces are preferred over underscores (`_`)
- No special characters
- Lowercase except for acronyms and commercial names
- Example: `Chrome not uptodate`

## Model Structure

Each threat model is structured as a JSON file that defines:
1. **Threat metadata**: Information about the threat, including its name, description, severity, and impact
2. **Detection logic**: The checks and conditions used to detect the presence of the threat
3. **Remediation guidance**: Recommended actions to mitigate the threat
4. **References**: Links to standards, benchmarks, and other sources of information

### JSON Format

Each threat model file follows a standardized format:

```json
{
  "name": "threat model [Platform]",
  "extends": "none",
  "date": "Last update date",
  "signature": "Cryptographic signature of the model",
  "metrics": [
    {
      "name": "Threat name",
      "metrictype": "bool",
      "dimension": "One of the 5 dimensions",
      "severity": 1-5,
      "scope": "Platform-specific or generic",
      "tags": ["Compliance standards", "Benchmarks"],
      "description": [
        { "locale": "EN", "title": "Title", "summary": "Description" },
        { "locale": "FR", "title": "Titre", "summary": "Description" }
      ],
      "implementation": { ... },
      "remediation": { ... },
      "rollback": { ... }
    }
  ]
}
```

### Key Fields

**Top Level Properties:**
- **name**: The unique identifier of the threat model
- **extends**: Inheritance model, if applicable 
- **date**: Last update timestamp
- **signature**: Cryptographic signature for integrity verification
- **metrics**: Array of threat definitions

**Metric Properties:**
- **name**: The threat identifier
- **metrictype**: Type of measurement (typically boolean)
- **dimension**: The security dimension the threat belongs to
- **severity**: Impact rating from 1 (low) to 5 (critical)
- **scope**: Whether the threat is platform-specific or generic
- **tags**: Compliance references (e.g., CIS Benchmark, ISO 27001, SOC 2)
- **description**: Localized explanations of the threat
- **implementation**: Detection logic
- **remediation**: Steps to resolve the threat
- **rollback**: Steps to revert remediation if needed

## Implementation Types

Threat models employ different detection methods depending on the nature of the security check:

### System Checks
Direct checks of system configuration, file presence, or settings that can be evaluated through standard APIs.

### Command Line Checks
Safe, predefined commands that gather information about the system state. These commands are carefully vetted to ensure they cannot cause harm to the system.

### Business Rules
Specialized checks that execute local scripts in userspace, leveraging the `EDAMAME_BUSINESS_RULES_CMD`

## How to Develop and Test Threat Models

The CLI export/import utilities and the GitHub-based test workflow let you edit metrics with full fidelity while validating them on hosted runners.

1. **Edit the tracked scripts directly**
   The repository already contains every metric script under `threat model */<metric>/implementation.(sh|ps)` (and remediation/rollback counterparts). Treat these files as the source of truth—add comments, restructure logic, and test locally as needed. Only run `export.py` if you need to regenerate the folders from a pristine JSON (e.g., initial checkout) or to diff what changed; the normal workflow never requires exporting again.

2. **Re-import scripts into the JSON**
   ```bash
   python3 src/cli/import.py threatmodel-macOS.json
   python3 src/cli/import.py threatmodel-Windows.json
   ```
   The importer normalizes newlines, strips shell headers before embedding them back into JSON, and ensures multi-line commands are stored losslessly. Because legacy agents expect a single-line `target`, the importer wraps each script in a reversible launcher:
   - macOS/Linux: `printf '%s\n' … | /bin/bash` prints every original line verbatim and pipes it into `bash`, so heredocs, comments, and arrays survive the round trip intact.
   - Windows: a PowerShell array of quoted lines is joined with `` `n `` newlines and passed to `Invoke-Expression`, yielding the original script text before execution.
   The exporter detects these wrappers and recreates the readable `.sh`/`.ps` files automatically, so you never need to hand-edit JSON.

3. **Run the hosted test suite**
   ```bash
   ./tests/run-tests.sh
   ```
   This helper script checks for `git`/`gh`, snapshots your working tree (even with uncommitted changes), pushes a temporary branch, triggers `.github/workflows/test_models.yml`, streams the run, and prints any `[ERROR]`/`Error:` lines found in the CI logs before cleaning up.

4. **Refresh signatures before committing**
   ```bash
   python3 src/publish/update-models.py threatmodel-macOS.json threatmodel-Windows.json
   ```
   This updates the `date`, `signature`, and `.sig` sidecars required by CI.

5. **(Optional) Bake local models into `edamame_foundation` for development**
   If you want to test the new JSONs inside the Rust binaries before publishing them, run the embedding script from the `edamame_foundation` repo:
   ```bash
   cd ../edamame_foundation
   ./update-threats.sh --local macOS
   ./update-threats.sh --local Linux
   ./update-threats.sh --local Windows
   ```
   The `--local` flag tells the script to read the sibling `../threatmodels/threatmodel-*.json` files instead of fetching from GitHub, so you can immediately `cargo check`/`cargo test` against your edits. You can omit the OS argument to regenerate every platform in one go.

Following this loop keeps the JSON models, extracted scripts, and CI validation in sync.

## Score Calculator

The [score_calculator](https://github.com/edamametechnologies/score_calculator) repository provides a standalone Python utility that computes the EDAMAME Security Score from these threat models. It implements the same severity-weighted scoring algorithm as the production Rust code in `edamame_foundation`, producing identical results.

Given a platform and a set of check results (which threats are active vs. inactive), it computes:

- **Per-dimension scores** (0-100%) for each of the 5 security dimensions
- **Overall score** (0-100%) and **star rating** (0.0-5.0)
- **Compliance percentages** per tag prefix (CIS Benchmark, ISO 27001/2, SOC 2, etc.)

```bash
# Fetch the macOS threat model and compute the score with specific threats remediated
python score_calculator.py --platform macOS --inactive "local firewall disabled" "SIP disabled"

# Best case score
python score_calculator.py --platform macOS --all-inactive

# JSON output
python score_calculator.py --platform macOS --all-inactive --json
```

See the [score_calculator README](https://github.com/edamametechnologies/score_calculator#readme) for full usage documentation.