'''Validate models'''

import sys
import json
import requests
import ipaddress
import hashlib
import re
import os
import unicodedata
from urllib.parse import urlparse


# --- Code signers (macOS) -------------------------------------------------------
# A code signer as the params publish it: an Apple team id (ten upper-case
# letters or digits) and a signing identifier, either exactly or as a prefix
# (the identifier itself, or the identifier followed by '.' and more). Only
# macOS measures a signer (Endpoint Security, and the running code's
# signature for a process older than the sensor); the params name signers so
# that a process is never given what its file name alone claims.
_TEAM_ID_REGEX = re.compile(r"^[A-Z0-9]{10}$")


def _validate_code_signer(signer, where: str, required_keys: set) -> None:
    if not isinstance(signer, dict) or set(signer.keys()) != required_keys:
        raise ValueError(f"{where} must hold exactly {sorted(required_keys)}")
    team = signer['team_id']
    if not isinstance(team, str) or not _TEAM_ID_REGEX.match(team):
        raise ValueError(f"{where}['team_id'] must be a ten-character Apple team id: {team!r}")
    ident = signer['signing_id']
    if (not isinstance(ident, str) or not ident or ident != ident.strip()
            or any(c.isspace() or c in '*?/\\' for c in ident)
            or ident.startswith('.') or ident.endswith('.')):
        raise ValueError(f"{where}['signing_id'] must be a signing identifier: {ident!r}")
    if 'signing_id_prefix' in required_keys:
        if not isinstance(signer['signing_id_prefix'], bool):
            raise ValueError(f"{where}['signing_id_prefix'] must be a boolean")
        # A prefix names a vendor's family of identifiers, never a word any
        # identifier may start with.
        if signer['signing_id_prefix'] and ident.count('.') < 2:
            raise ValueError(
                f"{where}['signing_id'] '{ident}' is too short to be a prefix "
                "(at least three '.'-separated parts)")


def _signer_covers(spec: dict, signing_id: str) -> bool:
    ident = spec['signing_id']
    return signing_id == ident or (
        spec.get('signing_id_prefix', False) and signing_id.startswith(ident + '.'))


def _signers_overlap(a: dict, b: dict) -> bool:
    """Whether one signature can match both specs."""
    if a['team_id'] != b['team_id']:
        return False
    return _signer_covers(a, b['signing_id']) or _signer_covers(b, a['signing_id'])


def _image_pattern_matches(pattern: str, path: str) -> bool:
    """Whether a launcher image pattern (lowercase, '/'-separated: '*' for any
    characters of one segment, a whole segment '**' for any number of
    segments) matches all of `path`, as the clients match it
    (edamame_core transcript_provenance::glob_matches)."""

    def segment_matches(segment: str, text: str) -> bool:
        parts = segment.split('*')
        if not text.startswith(parts[0]):
            return False
        rest = text[len(parts[0]):]
        if len(parts) == 1:
            return rest == ''
        for piece in parts[1:-1]:
            at = rest.find(piece)
            if at < 0:
                return False
            rest = rest[at + len(piece):]
        return len(rest) >= len(parts[-1]) and rest.endswith(parts[-1])

    def segments_match(segments: list, texts: list) -> bool:
        if not segments:
            return not texts
        head, rest = segments[0], segments[1:]
        if head == '**':
            return any(segments_match(rest, texts[skip:]) for skip in range(len(texts) + 1))
        return bool(texts) and segment_matches(head, texts[0]) and segments_match(rest, texts[1:])

    return segments_match(pattern.split('/'), path.split('/'))


def _signer_within(spec: dict, outer: dict) -> bool:
    """Whether every signature `spec` matches is one `outer` matches."""
    if spec['team_id'] != outer['team_id']:
        return False
    if spec.get('signing_id_prefix', False):
        ident = spec['signing_id']
        return outer.get('signing_id_prefix', False) and (
            ident == outer['signing_id'] or ident.startswith(outer['signing_id'] + '.'))
    return _signer_covers(outer, spec['signing_id'])


def _legacy_image_pattern_matches(pattern: str, path: str) -> bool:
    """Whether a launcher pattern in the shape 2.3.3 clients read
    (`launcher_images`: '*' for any characters, '/' included) matches all of
    `path`, as those clients match it (edamame_core 2.3.3
    transcript_provenance::glob_matches)."""
    parts = pattern.split('*')
    if not path.startswith(parts[0]):
        return False
    rest = path[len(parts[0]):]
    if len(parts) == 1:
        return rest == ''
    for piece in parts[1:-1]:
        at = rest.find(piece)
        if at < 0:
            return False
        rest = rest[at + len(piece):]
    return len(rest) >= len(parts[-1]) and rest.endswith(parts[-1])


# Where an agent CLI's own binary lives besides the harness catalog's bin
# directories, as layouts relative to a home or absolute ('{h}' a home, '{n}'
# the file name, '{a}'..'{d}' any one segment). Each family applies to a
# launcher pattern that names one of its words as a literal segment: its free
# segments are then filled with the pattern's own segments, which is how a
# pattern reaches into the layout (a scoped npm package, '@scope', names the
# npm family too). A pattern that names none of them is checked against the
# bin directories alone, so an application's own directory (no layout word)
# is never filled into a layout it does not name.
_INSTALL_LAYOUT_FAMILIES = (
    # Editor extensions: the agent binary an extension ships.
    ({'extensions', 'native-binary', '.vscode', '.vscode-insiders', '.vscode-server',
      '.vscode-oss', '.cursor', '.cursor-server', '.windsurf', '.windsurf-server'},
     tuple(f"{{h}}/{root}/extensions/{tail}"
           for root in ('.vscode', '.vscode-insiders', '.vscode-server', '.vscode-oss',
                        '.cursor', '.cursor-server', '.windsurf', '.windsurf-server')
           for tail in ('{a}/{n}', '{a}/bin/{n}', '{a}/resources/native-binary/{n}',
                        '{a}/{b}/{n}', '{a}/{b}/{c}/{n}'))),
    # Scoop.
    ({'scoop', 'shims'},
     ('{h}/scoop/shims/{n}', '{h}/scoop/apps/{a}/current/{n}',
      '{h}/scoop/apps/{a}/current/bin/{n}', '{h}/scoop/apps/{a}/{b}/{n}',
      'c:/programdata/scoop/shims/{n}', 'c:/programdata/scoop/apps/{a}/current/{n}')),
    # WinGet.
    ({'winget', 'links'},
     ('{h}/appdata/local/microsoft/winget/links/{n}',
      '{h}/appdata/local/microsoft/winget/packages/{a}/{n}',
      '{h}/appdata/local/microsoft/winget/packages/{a}/{b}/{n}',
      'c:/program files/winget/links/{n}', 'c:/program files/winget/packages/{a}/{n}')),
    # Chocolatey.
    ({'chocolatey'},
     ('c:/programdata/chocolatey/bin/{n}', 'c:/programdata/chocolatey/lib/{a}/tools/{n}',
      'c:/programdata/chocolatey/lib/{a}/{n}')),
    # Homebrew casks and formulae, macOS and Linux.
    ({'homebrew', 'linuxbrew', '.linuxbrew', 'caskroom', 'cellar'},
     tuple(f"{prefix}/{tail}"
           for prefix in ('/opt/homebrew', '/usr/local', '/home/linuxbrew/.linuxbrew')
           for tail in ('caskroom/{a}/{b}/{n}', 'caskroom/{a}/{b}/{c}/{n}',
                        'cellar/{a}/{b}/bin/{n}', 'cellar/{a}/{b}/{n}'))),
    # npm, pnpm, Yarn and Bun global packages, and their native binaries.
    # A package's own `vendor` directory holds its native binaries (Codex's
    # `@openai/codex/vendor/<target>/codex/codex`): a pattern written from
    # that inner part names the family too.
    ({'node_modules', '.bin', 'npm', 'pnpm', '.npm-global', '.bun', 'yarn', 'vendor'},
     tuple(f"{root}/{tail}"
           for root in ('{h}/.npm-global/lib/node_modules', '{h}/.local/lib/node_modules',
                        '{h}/appdata/roaming/npm/node_modules',
                        '{h}/.bun/install/global/node_modules',
                        '{h}/.local/share/pnpm/global/5/node_modules',
                        '{h}/library/pnpm/global/5/node_modules',
                        '{h}/appdata/local/pnpm/global/5/node_modules',
                        '{h}/.config/yarn/global/node_modules',
                        '{h}/.nvm/versions/node/{d}/lib/node_modules',
                        '/usr/local/lib/node_modules', '/usr/lib/node_modules',
                        '/opt/homebrew/lib/node_modules', 'c:/program files/nodejs/node_modules')
           for tail in ('.bin/{n}', '{a}/{n}', '{a}/bin/{n}', '{a}/{b}/{n}', '{a}/{b}/bin/{n}',
                        '{a}/{b}/vendor/{c}/{n}', '{a}/{b}/vendor/{c}/{a}/{n}',
                        '{a}/{b}/vendor/{c}/{b}/{n}', '{a}/vendor/{c}/{a}/{n}'))),
    # A native installer's versioned layout (the image named by its version).
    ({'versions', 'share'},
     ('{h}/.local/share/{a}/versions/{n}', '{h}/.local/share/{a}/{b}/versions/{n}',
      '{h}/appdata/local/{a}/versions/{n}')),
    # Snap.
    ({'snap'},
     ('/snap/{a}/current/bin/{n}', '/snap/{a}/{b}/bin/{n}', '/snap/{a}/current/{n}')),
)


def _agent_install_probes(harnesses: dict, launcher: str) -> list:
    """Paths, lowercase and '/'-separated, where an agent CLI whose binary has
    the launcher's file name is installed: each bin directory of the agent
    visibility params' harness catalog (home, versioned, system), and each
    layout family above that the launcher names, under homes and with free
    segments filled from the launcher's own segments ('*' read as 'x'), so a
    pattern written for one user's home or one package is matched too."""
    segments = launcher.split('/')
    file_name = segments[-1]
    fill = sorted({'x'} | {segment.replace('*', 'x') for segment in segments
                           if segment not in ('', '**')})
    homes = ['/root', '/var/root'] + [f"{base}/{user}" for user in fill
                                      for base in ('/home', '/users', 'c:/users')]
    literals = {segment for segment in segments if segment and '*' not in segment}
    templates = []
    for directory in harnesses['home_bin_directories']:
        templates.append(f"{{h}}/{directory.strip('/').lower()}/{{n}}")
    for versioned in harnesses['versioned_bin_directories']:
        templates.append(
            f"{{h}}/{versioned['root'].strip('/').lower()}/{{d}}/"
            f"{versioned['bin'].strip('/').lower()}/{{n}}")
    for directories in harnesses['system_bin_directories'].values():
        for directory in directories:
            templates.append(f"{directory.rstrip('/').lower()}/{{n}}")
    for words, layouts in _INSTALL_LAYOUT_FAMILIES:
        if literals & words or any(segment.startswith('@') for segment in literals
                                   if 'node_modules' in words):
            templates.extend(layouts)
    probes = []
    for template in templates:
        names = [name for name in ('h', 'a', 'b', 'c', 'd') if '{' + name + '}' in template]
        choices = [homes if name == 'h' else fill for name in names]

        def expand(index, values):
            if index == len(names):
                probes.append(template.format(n=file_name, **values))
                return
            for value in choices[index]:
                values[names[index]] = value
                expand(index + 1, values)

        expand(0, {})
    return probes


def _image_tool_name(segments: list, version_layout_directories: set) -> str:
    """The tool a launcher pattern's image names, as the clients read an
    image (edamame_core process_lineage::image_tool_name): its file name
    without '.exe', or for a file named by its version the nearest literal
    directory above it that is neither a version nor a version layout
    directory. Empty when there is none."""

    def is_version(token: str) -> bool:
        parts = token.split('.')
        return (bool(token) and token[0].isdigit() and len(parts) > 1 and parts[1][:1].isdigit()
                and all(c.isalnum() or c in '.-+_' for c in token))

    base = segments[-1].removesuffix('.exe')
    if not is_version(base):
        return base
    for segment in reversed(segments[:-1]):
        if segment in ('', '*', '**') or '*' in segment:
            continue
        if not is_version(segment) and segment not in version_layout_directories:
            return segment
    return ''


def _sibling_cve_detection_params(filename: str):
    """The cve-detection-params file beside `filename`, or None when absent:
    the agent visibility params name launchers that must not be the agent
    itself, and the agents' process names and signers live there."""
    path = os.path.join(os.path.dirname(os.path.abspath(filename)), 'cve-detection-params-db.json')
    if not os.path.exists(path):
        return None
    with open(path, 'r', encoding='utf-8') as file:
        return json.load(file)


# --- Common header validation (date/signature) ---------------------------------
def _compute_signature(data: dict) -> str:
    """Compute sha256 over JSON where signature field is blanked.

    Sorting keys is critical to ensure deterministic signature.
    """
    data_copy = data.copy()
    # Some models allow signature to be null/missing; normalize to empty string
    data_copy["signature"] = ""
    json_str = json.dumps(data_copy, sort_keys=True)
    return hashlib.sha256(json_str.encode()).hexdigest()


_DATE_REGEX = re.compile(r"^[A-Za-z]+\s+\d{1,2}(st|nd|rd|th)\s+\d{4}$")


def _validate_date_string(date_value: str, ctx: str) -> None:
    if not isinstance(date_value, str):
        raise ValueError(f"Top-level 'date' must be a string ({ctx})")
    if not _DATE_REGEX.match(date_value.strip()):
        raise ValueError(
            f"Top-level 'date' must match 'Month DDth YYYY' format (e.g., 'August 08th 2025') ({ctx})"
        )


def _validate_signature_and_sidecar(filename: str, data: dict, *, signature_required: bool, allow_null_signature: bool = False) -> None:
    """Validate signature presence and correctness, and that sidecar .sig matches.

    - signature_required: when True, 'signature' must be a non-empty string
    - allow_null_signature: when True, 'signature' may be None; if None, skip verification
    """
    if "signature" not in data:
        if signature_required:
            raise ValueError("Missing top-level 'signature'")
        # If not required and missing, nothing to verify
        return

    sig = data.get("signature")
    if sig is None:
        if signature_required and not allow_null_signature:
            raise ValueError("Top-level 'signature' must be a string")
        # Optional and absent → skip content verification
        return

    if not isinstance(sig, str) or sig.strip() == "":
        raise ValueError("Top-level 'signature' must be a non-empty string or null")

    calculated = _compute_signature(data)
    if calculated != sig:
        raise ValueError("Top-level 'signature' does not match content (recompute required)")

    # Validate sidecar .sig content if file exists
    sidecar_path = filename.removesuffix('.json') + '.sig'
    if os.path.exists(sidecar_path):
        with open(sidecar_path, 'r', encoding='utf-8') as f:
            sidecar = f.read().strip()
        if sidecar != sig:
            raise ValueError(f"Signature sidecar {os.path.basename(sidecar_path)} does not match top-level signature")


# --- URL reachability check (soft-fail on transient external failures) -------
#
# Per-request timeout. HEAD->GET fallback x 2 attempt cycles = up to 4 requests
# per URL in the worst case, capped at ~40s of wall time per URL.
_URL_TIMEOUT_S = 10
# Total HEAD->GET cycles attempted before a transient failure is reported as a
# warning. Each cycle tries HEAD first (cheap), then GET (some servers reject
# HEAD). 2 cycles = best-effort dedup of one-off network blips without making
# every URL check expensive.
_URL_ATTEMPTS = 2


# Vendor documentation sites that are known to anti-scrape automated probes:
# they return 4xx for unrecognized HTTP clients (or specific IP ranges, e.g.
# datacenter or CI runner IPs) while serving real content to browsers.
# Treating a 4xx from these hosts as a warning rather than a hard failure
# avoids blocking PRs on github-hosted runners that share IPs with the
# scraper allow-deny tables of these vendors. Genuine URL deprecation will
# still be visible in the validation log as a warning so the developer can
# verify manually in a browser.
_KNOWN_ANTI_SCRAPING_URL_FRAGMENTS = (
    "wikipedia.org/wiki/",
    "support.google.com/",
    "support.microsoft.com/",
    "support.apple.com/",
    "learn.microsoft.com/",
    "docs.microsoft.com/",
)


def _classify_response(status: int, reason_text: str, url: str):
    """Return ``("ok"|"warn"|"fail", reason)`` for a single HTTP response.

    - 2xx/3xx -> ``ok``
    - 5xx -> ``warn`` (transient server-side problem)
    - 403 / 429 (any host) -> ``warn`` (bot-detection / rate-limiting on the
      CI runner's IP or user-agent; a genuinely dead link returns 404/410,
      not 403/429, so the URL itself is almost always valid)
    - other 4xx on a known anti-scraping vendor doc host -> ``warn`` (likely
      bot-detection on the CI runner's IP; the URL itself may be fine)
    - other 4xx -> ``fail`` (genuine URL invalidity)
    """
    if 200 <= status < 400:
        return ("ok", None)
    reason = f"{status} {reason_text}"
    if 500 <= status < 600:
        return ("warn", reason)
    # 403 Forbidden and 429 Too Many Requests on a liveness probe signal
    # bot-detection / rate-limiting rather than a dead link, independent of
    # host. A truly invalid URL returns 404 Not Found or 410 Gone. Treating
    # 403/429 as a soft warning everywhere avoids maintaining a brittle
    # per-vendor anti-scraping allowlist that silently rots as more vendors
    # add bot protection (e.g. jamf.com).
    if status in (403, 429):
        return ("warn", f"{reason} (bot-detection/rate-limit; URL likely valid)")
    if 400 <= status < 500:
        for fragment in _KNOWN_ANTI_SCRAPING_URL_FRAGMENTS:
            if fragment in url:
                return ("warn", f"{reason} (likely anti-scraping on {fragment})")
    return ("fail", reason)


def _probe_once(url: str):
    """Single HEAD->GET probe cycle.

    Returns a tuple ``(classification, reason)``:
      - ``("ok", None)``                  -- request reached the server and
                                             returned an acceptable status
      - ``("warn", reason)``              -- request reached the server and
                                             returned a soft-fail status
                                             (5xx / Wikipedia 403)
      - ``("fail", reason)``              -- request reached the server and
                                             returned a hard-fail status
                                             (other 4xx)
      - ``("transient", reason)``         -- the request itself failed
                                             (timeout, connection error,
                                             DNS, SSL, ...)

    HEAD is tried first because it's cheap. If HEAD does not yield ``ok``
    *for any reason at all* (network exception, 4xx, 5xx, ...) we ALWAYS
    fall through to GET. Many servers (e.g. ``support.google.com``)
    answer HEAD with 404/405 but answer GET with 200. The final
    classification therefore comes from GET when HEAD is non-ok.
    """
    last_transient_reason = None
    last_class = None
    last_reason = None
    for method in (requests.head, requests.get):
        try:
            response = method(url, timeout=_URL_TIMEOUT_S, allow_redirects=True)
        except requests.exceptions.RequestException as exc:
            last_transient_reason = f"transient request error ({type(exc).__name__}): {exc}"
            last_class = "transient"
            last_reason = last_transient_reason
            continue
        cls, reason = _classify_response(response.status_code, response.reason or "", url)
        if cls == "ok":
            return ("ok", None)
        last_class = cls
        last_reason = reason
    return (last_class or "transient", last_reason or "unknown error")


def _check_url_reachable(url: str):
    """Probe a URL for validation purposes.

    Returns ``("ok", None)`` for 2xx/3xx, ``("warn", reason)`` for soft
    failures that should NOT block validation, and ``("fail", reason)``
    for hard failures that should block validation.

    Soft (warn) failures include:
      - 5xx server-side responses (transient external infrastructure)
      - request timeout / connection error / DNS failure (transient network)
      - 403 from ``wikipedia.org/wiki/`` (Wikipedia anti-scraping; URL is real)

    Hard (fail) failures: any 4xx response other than the Wikipedia 403
    carve-out, AND only when GET (the fallback method) also returns it.
    Many servers reject HEAD with 4xx but accept GET with 2xx; the helper
    falls through HEAD->GET unconditionally before declaring failure.

    Retries the whole HEAD->GET cycle on transient outcomes (network
    exception or 5xx) up to ``_URL_ATTEMPTS`` times before reporting a
    transient failure as a warning.
    """
    last_transient_reason = None
    for _attempt in range(_URL_ATTEMPTS):
        cls, reason = _probe_once(url)
        if cls == "ok":
            return ("ok", None)
        if cls in ("warn", "fail"):
            return (cls, reason)
        # cls == "transient" -- record and retry the whole HEAD->GET cycle.
        last_transient_reason = reason
    return ("warn", last_transient_reason or "exhausted transient retries")


def _check_target_url(url: str, ctx: str) -> None:
    """Apply ``_check_url_reachable`` policy for a JSON ``target`` field.

    Raises ``ValueError`` on hard failures; prints a warning on soft
    failures; silent on success.
    """
    if not url.startswith("http"):
        return
    status, reason = _check_url_reachable(url)
    if status == "ok":
        return
    if status == "warn":
        print(f"Warning: {reason} for URL '{url}' in target field at '{ctx}'.")
        return
    # Hard fail
    error_msg = f"Invalid URL '{url}' in target field at '{ctx}'. Reason: {reason}"
    print(error_msg)
    raise ValueError(error_msg)

def _validate_cve_notice(data: dict) -> None:
    """A copy of CVE text carries MITRE's copyright designation and licence (src/cve/vulns_db.py)."""
    notice = data.get('notice')
    if not isinstance(notice, str) or not all(part in notice for part in (
            "Copyright ©", "The MITRE Corporation", "CVE Usage: MITRE hereby grants you")):
        raise ValueError("'notice' must hold MITRE's copyright designation and the CVE licence")


# Validate validate_lanscan-port-vulns against this VulnerabilityInfoList Rust structure
# #[derive(Serialize, Deserialize, Debug, Clone, Ord, Eq, PartialEq, PartialOrd)]
# pub struct VulnerabilityInfo {
#     pub name: String,
#     pub description: String,
# }
#
# #[derive(Serialize, Deserialize, Debug, Clone)]
# pub struct VulnerabilityPortInfo {
#     pub port: u16,
#     pub name: String,
#     pub description: String,
#     pub vulnerabilities: Vec<VulnerabilityInfo>,
#     pub count: u32,
#     pub protocol: String,
# }
#
# #[derive(Serialize, Deserialize, Debug, Clone)]
# pub struct VulnerabilityInfoListJSON {
#     pub date: String,
#     pub signature: String,
#     pub vulnerabilities: Vec<VulnerabilityPortInfo>,
# }
#
# pub struct VulnerabilityInfoList {
#     pub date: String,
#     pub signature: String,
#     pub port_vulns: HashMap<u16, VulnerabilityPortInfo>,
#     pub http_ports: HashMap<u16, VulnerabilityPortInfo>,
#     pub https_ports: HashMap<u16, VulnerabilityPortInfo>,
# }
#
# The file also carries "notice", which no client reads: serde ignores a root
# key the structure does not name. The entries' own keys stay exact.
def validate_lanscan_port_vulns(filename: str) -> None:
    allowed_keys_vulnerability_info = {'name', 'description'}
    allowed_keys_vulnerability_port_info = {'port', 'name', 'description', 'vulnerabilities', 'count', 'protocol'}
    allowed_keys_vulnerability_info_list = {'date', 'notice', 'signature', 'vulnerabilities'}

    with open(filename, 'r', encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Data is not a valid JSON object")

    if set(data.keys()) != allowed_keys_vulnerability_info_list:
        raise ValueError(f"Unexpected keys [{data.keys()}] in JSON data at root")

    _validate_cve_notice(data)

    # A client probes every listed port on every host (MOST_PORTS of
    # src/cve/build-port-vulns-db.py).
    if len(data['vulnerabilities']) > 5099:
        raise ValueError(f"{len(data['vulnerabilities'])} ports: at most 5099")

    previous = 0
    for i, vuln in enumerate(data['vulnerabilities']):
        if not isinstance(vuln, dict) or set(vuln.keys()) != allowed_keys_vulnerability_port_info:
            raise ValueError(f"Unexpected keys [{vuln.keys()}] in VulnerabilityPortInfo at 'vulnerabilities[{i}]'")

        # A client keys the entries by port and probes every one of them.
        port = vuln['port']
        if type(port) is not int or not previous < port <= 65535:
            raise ValueError(f"'port' at 'vulnerabilities[{i}]' must be 1 to 65535, in order and once each: {port}")
        previous = port
        if vuln['protocol'] not in ('http', 'https', 'tcp'):
            raise ValueError(f"'protocol' of port {port} must be http, https or tcp: {vuln['protocol']}")
        if type(vuln['count']) is not int or vuln['count'] != len(vuln['vulnerabilities']):
            raise ValueError(f"'count' of port {port} is not the number of its records: {vuln['count']}")
        # A client grades a device High from one port that lists eight records;
        # only an open web server is meant to do so.
        if vuln['count'] >= 8 and port not in (80, 443):
            raise ValueError(f"port {port} lists {vuln['count']} records; only 80 and 443 may list more than 7")

        for j, v in enumerate(vuln['vulnerabilities']):
            if not isinstance(v, dict) or set(v.keys()) != allowed_keys_vulnerability_info:
                raise ValueError(f"Unexpected keys [{v.keys()}] in VulnerabilityInfo at 'vulnerabilities[{i}] -> vulnerabilities[{j}]'")

    # Header checks
    _validate_date_string(data.get('date'), 'lanscan-port-vulns')
    _validate_signature_and_sidecar(filename, data, signature_required=True)

    print("Validation successful")

# Validate validate_lanscan_profiles against this DeviceTypeListJSON Rust structure
# [derive(Debug, Deserialize, Serialize, Clone)]
# struct Attributes {
#     open_ports: Option<Vec<u16>>,
#     mdns_services: Option<Vec<String>>,
#     vendors: Option<Vec<String>>,
#     hostnames: Option<Vec<String>>,
#     banners: Option<Vec<String>>,
#     negate: Option<bool>, // New field to indicate negation
# }
#
# #[derive(Debug, Deserialize, Serialize, Clone)]
# enum Condition {
#     Leaf(Attributes),
#     Node {
#         #[serde(rename = "type")]
#         condition_type: String,
#         sub_conditions: Vec<Condition>,
#     },
# }
#
# #[derive(Debug, Deserialize, Serialize, Clone)]
# struct DeviceTypeRule {
#     device_type: String,
#     conditions: Vec<Condition>,
# }
#
# #[derive(Serialize, Deserialize, Debug, Clone)]
# struct DeviceTypeListJSON {
#     date: String,
#     signature: String,
#     profiles: Vec<DeviceTypeRule>,
# }
def validate_lanscan_profiles(filename: str) -> None:
    allowed_keys_device_type_rule = {'device_type', 'conditions'}
    allowed_keys_device_type_list = {'date', 'signature', 'profiles'}

    def validate_attributes(attributes, path):
        allowed_keys = {'open_ports', 'mdns_services', 'vendors', 'hostnames', 'banners', 'negate'}
        actual_keys = set(attributes.keys())

        # Check for the presence of exactly one of the required keys
        required_keys = allowed_keys - {'negate'}
        present_keys = actual_keys & required_keys
        if len(present_keys) != 1:
            raise ValueError(f"Exactly one of {required_keys} must be present in Attributes at {path}")
        if 'negate' in actual_keys and not isinstance(attributes['negate'], bool):
            raise ValueError(f"'negate' must be a boolean in Attributes at {path}")

        # Type check for the present key
        present_key = present_keys.pop()
        if present_key == 'open_ports' and not all(isinstance(item, int) for item in attributes[present_key]):
            raise ValueError(f"Invalid type for attribute 'open_ports' at {path}")
        elif present_key in ['mdns_services', 'vendors', 'hostnames', 'banners'] and not all(isinstance(item, str) for item in attributes[present_key]):
            raise ValueError(f"Invalid type for attribute '{present_key}' at {path}")

    def validate_condition(condition, path):
        if not isinstance(condition, dict):
            raise ValueError(f"Condition must be a dictionary at {path}")

        if 'Leaf' in condition:
            validate_attributes(condition['Leaf'], path + " -> 'Leaf'")
        elif 'Node' in condition:
            node = condition['Node']
            if 'sub_conditions' not in node or not isinstance(node['sub_conditions'], list):
                raise ValueError(f"Node type Condition must have 'sub_conditions' as a list at {path}")
            if 'type' not in node:
                raise ValueError(f"Node type Condition must have 'type' field at {path}")

            for i, sub_condition in enumerate(node['sub_conditions']):
                validate_condition(sub_condition, f"{path} -> 'Node' -> sub_conditions[{i}]")
        else:
            raise ValueError(f"Condition must be either a Leaf or a Node at {path}")

    with open(filename, 'r', encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Data is not a valid JSON object")
    actual_keys = set(data.keys())
    if actual_keys != allowed_keys_device_type_list:
        unexpected_keys = actual_keys - allowed_keys_device_type_list
        missing_keys = allowed_keys_device_type_list - actual_keys
        raise ValueError(f"Unexpected keys [{unexpected_keys}] or missing keys [{missing_keys}] in JSON data")

    # Header checks
    _validate_date_string(data.get('date'), 'lanscan-profiles')
    _validate_signature_and_sidecar(filename, data, signature_required=True)

    for i, profile in enumerate(data['profiles']):
        if not isinstance(profile, dict):
            raise ValueError(f"Each profile must be a dictionary at profiles[{i}]")
        actual_keys = set(profile.keys())
        if actual_keys != allowed_keys_device_type_rule:
            unexpected_keys = actual_keys - allowed_keys_device_type_rule
            missing_keys = allowed_keys_device_type_rule - actual_keys
            raise ValueError(f"Unexpected keys [{unexpected_keys}] or missing keys [{missing_keys}] in DeviceTypeRule at profiles[{i}]")

        for j, condition in enumerate(profile['conditions']):
            validate_condition(condition, f"profiles[{i}] -> conditions[{j}]")

    print("Validation successful")

# Validate threatmodel against this ThreatMetrics Rust structure
# // Only Strings in order to easily read the JSON array
# #[derive(Serialize, Deserialize, Debug, Clone)]
# pub struct ThreatMetricEducationJSON {
#     pub locale: String,
#     pub class: String,
#     pub target: String,
# }
#
# // Only Strings in order to easily read the JSON array
# #[derive(Serialize, Deserialize, Debug, Clone)]
# pub struct ThreatMetricImplementationJSON {
#     pub system: String,
#     pub minversion: i32,
#     pub maxversion: i32,
#     pub class: String,
#     pub elevation: String,
#     pub target: String,
#     pub education: Vec<ThreatMetricEducationJSON>
# }
#
# // Only Strings in order to easily read the JSON array
# #[derive(Serialize, Deserialize, Debug, Clone)]
# pub struct ThreatMetricDescriptionJSON {
#     pub locale: String,
#     pub title: String,
#     pub summary: String
# }
#
# // Only Strings in order to easily read the JSON array
# #[derive(Serialize, Deserialize, Debug, Clone)]
# pub struct ThreatMetricJSON {
#     pub name: String,
#     pub metrictype: String,
#     pub dimension: String,
#     pub severity: i32,
#     pub scope: String,
#     pub tags: Vec<String>,
#     pub description: Vec<ThreatMetricDescriptionJSON>,
#     pub implementation: ThreatMetricImplementationJSON,
#     pub remediation: ThreatMetricImplementationJSON,
#     pub rollback: ThreatMetricImplementationJSON,
# }
#
# #[derive(Serialize, Deserialize, Debug, Clone)]
# pub struct ThreatMetricsJSON {
#     pub name: String,
#     pub extends: String,
#     pub date: String,
#     pub signature: String,
#     pub metrics: Vec<ThreatMetricJSON>,
# }
#
# #[derive(Debug, Clone, Serialize, Deserialize)]
# pub enum ThreatStatus {
#     Active,
#     Inactive,
#     Unknown
# }
#
# #[derive(Debug, Clone, Serialize, Deserialize)]
# pub struct ThreatMetric {
#     pub metric: ThreatMetricJSON,
#     // Can be empty
#     pub timestamp: String,
#     pub status: ThreatStatus,
# }
#
# #[derive(Debug, Clone, Serialize, Deserialize)]
# pub struct ThreatMetrics {
#     pub metrics: Vec<ThreatMetric>,
#     // Copied field from the JSON threat model
#     pub name: String,
#     pub extends: String,
#     pub date: String,
#     pub signature: String,
#     pub timestamp: String,
# }
def _repeated(values: list) -> list:
    """The values a list holds more than once, each named once."""
    return sorted({value for value in values if values.count(value) > 1}, key=str)


# Files a program writes from a public source: a value listed twice there is
# the source's, and changes nothing for the clients.
GENERATED_FILES = ('blacklist', 'lanscan')


def refuse_repeats(filename: str) -> None:
    """No key twice in an object, and no text or object twice in a list.

    JSON readers keep the last of two equal keys, so the first is lost without
    a word; the second of two equal entries is dead weight, or the entry
    somebody meant to change.
    """
    def one_key_each(pairs):
        keys = [key for key, _ in pairs]
        if len(set(keys)) != len(keys):
            raise ValueError(f"Key given twice in one object: {_repeated(keys)}")
        return dict(pairs)

    def walk(value, path):
        if isinstance(value, dict):
            for key, inner in value.items():
                walk(inner, f"{path}.{key}" if path else key)
        elif isinstance(value, list):
            texts = [entry if isinstance(entry, str) else json.dumps(entry, sort_keys=True)
                     for entry in value if isinstance(entry, (str, dict))]
            if len(set(texts)) != len(texts):
                raise ValueError(f"'{path}' lists twice: {_repeated(texts)}")
            for i, entry in enumerate(value):
                walk(entry, f"{path}[{i}]")

    with open(filename, 'r', encoding="utf-8") as file:
        data = json.load(file, object_pairs_hook=one_key_each)
    if not os.path.basename(filename).startswith(GENERATED_FILES):
        walk(data, '')


# The argument of Android's latest-OS check, which 2.4.0 and later clients
# need: without it the check cannot tell on any device.
ANDROID_PATCH_AGE_TARGET = re.compile(r"latestos_check --max-patch-age-days ([1-9][0-9]{0,3})")


def android_patch_age_problem(metrics: list):
    """What is wrong with Android's latest-OS check, or None.

    Exactly one check runs `latestos_check`, it names how old the security
    patches may be (1 to 3650 days), and each summary states that number.
    """
    checks = [metric for metric in metrics
              if metric['implementation']['target'].split(' ')[0] == 'latestos_check']
    if len(checks) != 1:
        return f"{len(checks)} checks run latestos_check, expected one"
    target = checks[0]['implementation']['target']
    named = ANDROID_PATCH_AGE_TARGET.fullmatch(target)
    if named is None or int(named[1]) > 3650:
        return f"'{target}' does not name a patch age of 1 to 3650 days"
    for description in checks[0]['description']:
        numbers = re.findall(r"[0-9]+", description['summary'])
        if set(numbers) != {named[1]}:
            return f"the {description['locale']} summary does not state {named[1]} days: {numbers}"
    return None


def validate_threat_model(filename: str) -> None:
    allowed_keys_threat_metric_json = {
        'name', 'metrictype', 'dimension', 'severity', 'scope',
        'tags', 'description', 'implementation', 'remediation', 'rollback'
    }
    allowed_keys_threat_metrics_json = {'name', 'extends', 'date', 'signature', 'metrics'}
    allowed_keys_description = {'locale', 'title', 'summary'}
    allowed_keys_implementation = {
        'system', 'minversion', 'maxversion', 'class', 'elevation',
        'target', 'education'
    }
    allowed_keys_education = {'locale', 'class', 'target'}

    with open(filename, 'r', encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Data is not a valid JSON object")

    if set(data.keys()) != allowed_keys_threat_metrics_json:
        raise ValueError(f"Unexpected keys [{data.keys()}] in JSON data at root")

    # Clients key a check by its name: of two with one name, one is lost.
    names = [metric.get('name') for metric in data['metrics']]
    if len(set(names)) != len(names):
        raise ValueError(f"Two checks have the name {_repeated(names)}")

    if os.path.basename(filename) == 'threatmodel-Android.json':
        problem = android_patch_age_problem(data['metrics'])
        if problem:
            raise ValueError(f"Android's latest-OS check: {problem}")

    # Header checks
    _validate_date_string(data.get('date'), 'threatmodel')
    _validate_signature_and_sidecar(filename, data, signature_required=True)

    for i, metric in enumerate(data['metrics']):
        if set(metric.keys()) != allowed_keys_threat_metric_json:
            raise ValueError(f"Unexpected keys [{metric.keys()}] in ThreatMetricJSON at '{metric['name']}'")

        # Validate description
        for j, description in enumerate(metric['description']):
            if set(description.keys()) != allowed_keys_description:
                raise ValueError(f"Unexpected keys [{description.keys()}] in description at '{metric['name']} -> description[{j}]'")

        # Validate implementation, remediation, and rollback
        for key in ['implementation', 'remediation', 'rollback']:
            impl = metric[key]
            if set(impl.keys()) != allowed_keys_implementation:
                raise ValueError(f"Unexpected keys [{impl.keys()}] in {key} at '{metric['name']} -> {key}'")

            # If we have a class "link" or "youtube" or "installer" check the url is valid and try to access it to check if we have a 404
            if impl['class'] in ['link', 'youtube']:
                _check_target_url(impl['target'], f"{metric['name']} -> {key}")

            # If we have a youtube class, check the URL is a valid youtube video
            if impl['class'] == 'youtube':
                if not impl['target'].startswith("https://www.youtube.com/watch?v="):
                    raise ValueError(f"Invalid URL '{impl['target']}' in target field at '{metric['name']} -> {key} -> impl[{k}]'. "
                                     f"URL must start with 'https://www.youtube.com/watch?v='")

            # If we have a youtube URL, check if the class is 'youtube'
            if impl['target'].startswith("https://www.youtube.com/watch?v=") and impl['class'] != 'youtube':
                raise ValueError(f"Invalid class '{impl['class']}' in class field at '{metric['name']} -> {key} -> impl[{k}]'. "
                                 f"Class must be 'youtube'")

            # Validate 'education' in 'implementation'
            for k, education in enumerate(impl['education']):
                if set(education.keys()) != allowed_keys_education:
                    raise ValueError(f"Unexpected keys in education at '{metric['name']} -> {key} -> education[{k}]'")

                # Type checks for fields in 'education'
                if not all(isinstance(education[field], str) for field in allowed_keys_education):
                    raise ValueError(f"Invalid data type in education fields at '{metric['name']} -> {key} -> education[{k}]'")

                # If we have a class "link" or "youtube" check the url is valid and try to access it to check if we have a 404
                if education['class'] in ['link', 'youtube']:
                    _check_target_url(
                        education['target'],
                        f"{metric['name']} -> {key} -> education[{k}]",
                    )

                    # If we have a youtube class, check the URL is a valid youtube video
                    if education['class'] == 'youtube':
                        if not education['target'].startswith("https://www.youtube.com/watch?v="):
                            raise ValueError(f"Invalid URL '{education['target']}' in target field at '{metric['name']} -> {key} -> impl[{k}]'. "
                                             f"URL must start with 'https://www.youtube.com/watch?v='")

                    # If we have a youtube URL, check if the class is 'youtube'
                    if education['target'].startswith("https://www.youtube.com/watch?v=") and education['class'] != 'youtube':
                        raise ValueError(f"Invalid class '{impl['class']}' in class field at '{metric['name']} -> {key} -> impl[{k}]'. "
                                         f"Class must be 'youtube'")

            # Type checks for other fields in implementation/remediation/rollback
            if not isinstance(impl['system'], str) or \
                    not isinstance(impl['minversion'], int) or \
                    not isinstance(impl['maxversion'], int) or \
                    not isinstance(impl['class'], str) or \
                    not isinstance(impl['elevation'], str) or \
                    not isinstance(impl['target'], str):
                raise ValueError(f"Invalid data type in {key} fields at '{metric['name']} -> {key}'")

    print("Validation successful")


# --- Named whitelists: who owns the names a domain pattern admits ---------------
# Clients (flodbadd whitelists.rs, `single_domain_matches`) compare names in
# ASCII lower case, and a dot as written: no name they compare ends in one.
# A pattern that ends in '.*' admits the text before '.*' alone or followed by
# a dot and any text (the validator refuses these first). In any other pattern
# clients read the first '*' as any non-empty text, dots included:
# '*.example.com' admits every name that ends in '.example.com',
# 'cdn*.example.com' admits 'cdn1.example.com' and 'cdn.a.example.com',
# '*cdn.example.com' admits 'a.cdn.example.com'. Clients read every other '*'
# of a pattern as the character itself, which no host name holds; the
# validator reads every '*' as a wildcard, which refuses no less. A family
# form ('<chars>', '<digits:1-N>', `parse_family_pattern`) stands for part of
# one label and never for a dot.
#
# The owner of a name is its registrable domain: the label left of the longest
# suffix the name ends with, or left of its top-level label when it ends with
# none. The suffixes are the rules of the Public Suffix List snapshot beside
# this file (both its ICANN and its private sections), the published shared
# hosting suffixes and the validator's own lists below. A pattern is accepted
# when every name it admits has the same owner.

# The Public Suffix List snapshot the whitelist validator reads, kept as
# publicsuffix.org publishes it, under its Mozilla Public License 2.0 header.
# A maintainer refreshes it by hand, in a reviewed commit; nothing fetches it
# while the validator runs.
PUBLIC_SUFFIX_LIST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                       'public_suffix_list.dat')

# Shared hosting suffixes that neither the snapshot nor the published list
# (cve-detection-params-db.json, `shared_hosting_public_suffixes`, read beside
# the whitelists) holds, whose next label is a customer's (or, for
# 't-msedge.net', an edge host that serves every customer of Microsoft's
# edge), from the providers' documentation of the host names they give:
# '<server>.database.windows.net', '<resource>.openai.azure.com',
# '<account>.documents.azure.com', each with its private endpoint zone
# ('<server>.privatelink.database.windows.net'),
# '<account>.privatelink.blob.core.windows.net', '<org>.ingest.de.sentry.io',
# '<project>.functions.supabase.co', '<server>.jfrog.io', '<org>.okta.com'.
# A wildcard below the customer's label stays accepted
# ('*.myserver.database.windows.net').
WHITELIST_EXTRA_SHARED_SUFFIXES = frozenset({
    't-msedge.net',
    'database.windows.net', 'privatelink.database.windows.net',
    'openai.azure.com', 'privatelink.openai.azure.com',
    'documents.azure.com', 'privatelink.documents.azure.com',
    'privatelink.blob.core.windows.net',
    'ingest.de.sentry.io', 'functions.supabase.co', 'jfrog.io', 'okta.com',
})

# Shared hosting suffixes under which the provider puts its customers' names
# below labels of its own (a service, a region or a zone), from the providers'
# documentation: '<bucket>.s3.<region>.amazonaws.com',
# '<label>.<region>.cloudapp.azure.com', '<endpoint>.z01.azurefd.net',
# '<account>.z13.web.core.windows.net', '<service>.a.run.app',
# '<account>.z<N>.blob.storage.azure.net', '<apim>.management.azure-api.net',
# '<registry>.<region>.data.azurecr.io', '<tunnel>-<port>.<region>.devtunnels.ms',
# '<domain>.lightning.force.com', '<domain>--<sandbox>.sandbox.my.salesforce.com',
# '<client-id>.apps.googleusercontent.com'. A label a pattern fixes below them can
# be the provider's own, so no wildcard or family span there is known to stay
# within one customer. The snapshot names some of those labels (its rules
# under 'amazonaws.com', '*.azurecontainer.io', '*.run.app'), not every one at
# every depth. Not complete either.
WHITELIST_DEEP_SHARED_SUFFIXES = frozenset({
    'amazonaws.com', 'azure-api.net', 'azurecontainer.io', 'azurecr.io', 'azurefd.net',
    'azurewebsites.net', 'cloudapp.azure.com', 'devtunnels.ms', 'elasticbeanstalk.com',
    'force.com', 'googleusercontent.com', 'my.salesforce.com', 'run.app', 'storage.azure.net',
    'web.core.windows.net',
})

# Known wide entries, by list and pattern (compared in lower case). Nothing
# else may be added here. A list that extends one of these lists, directly or
# through another, admits what the entry admits.
# - builder's AWS wildcard is kept until it is narrowed.
# - github_ubuntu's 'umsa*' entry is kept for the Azure storage accounts the
#   hosted Ubuntu runners reach. It is accepted knowingly.
WHITELIST_KNOWN_WIDE_PATTERNS = frozenset({
    ('builder', '*.amazonaws.com'),
    ('github_ubuntu', 'umsa*.blob.core.windows.net'),
})

_PUBLIC_SUFFIX_LISTS = {}


def _public_suffix_label(label: str) -> str:
    """A rule's label as a host name carries it: in lower case, and an
    internationalised label in its ASCII form ('xn--' and its Punycode)."""
    label = label.lower()
    if label.isascii():
        return label
    return 'xn--' + label.encode('punycode').decode('ascii')


def load_public_suffix_list(path: str = PUBLIC_SUFFIX_LIST_PATH) -> dict:
    """The rules of the Public Suffix List file at `path`, by section:
    {'icann' | 'private': {'names', 'wildcards', 'exceptions'}}. A rule
    '*.x' is kept as 'x' in 'wildcards' ('x' and every 'label.x' are
    suffixes), a rule '!a.x' as 'a.x' in 'exceptions' ('a.x' is a name, not a
    suffix). A file that cannot be read, that starts with a byte-order mark,
    or whose two sections are not both there and holding rules, refuses the
    validation: without it the validator would read a provider's namespace
    the published list misses as the name of one owner."""
    if path in _PUBLIC_SUFFIX_LISTS:
        return _PUBLIC_SUFFIX_LISTS[path]
    try:
        with open(path, encoding='utf-8') as file:
            text = file.read()
    except (OSError, UnicodeDecodeError) as err:
        raise ValueError(f"the Public Suffix List snapshot {path} cannot be read ({err}): "
                         f"the whitelists are validated with it") from err
    # publicsuffix.org publishes the list without one; a copy saved with one
    # is not the published file.
    if text.startswith('\ufeff'):
        raise ValueError(f"the Public Suffix List snapshot {path} starts with a byte-order mark: "
                         f"keep the file as publicsuffix.org publishes it, without one")
    lines = text.splitlines()
    sections, current, ended = {}, None, set()
    for number, line in enumerate(lines, 1):
        line = line.strip()
        marker = re.fullmatch(r'// ===(BEGIN|END) (ICANN|PRIVATE) DOMAINS===', line)
        if marker:
            name = marker.group(2).lower()
            if marker.group(1) == 'BEGIN' and current is None and name not in sections:
                current = name
                sections[name] = {'names': set(), 'wildcards': set(), 'exceptions': set()}
            elif marker.group(1) == 'END' and current == name:
                current = None
                ended.add(name)
            else:
                raise ValueError(f"the Public Suffix List snapshot {path} has a misplaced section "
                                 f"marker at line {number}")
            continue
        if not line or line.startswith('//'):
            continue
        rule = line.split()[0]
        if current is None:
            raise ValueError(f"the Public Suffix List snapshot {path} has a rule outside its "
                             f"sections at line {number}")
        kind = 'names'
        if rule.startswith('!'):
            kind, rule = 'exceptions', rule[1:]
        elif rule.startswith('*.'):
            kind, rule = 'wildcards', rule[2:]
        labels = rule.split('.')
        if not all(labels) or any('*' in label or '!' in label for label in labels):
            raise ValueError(f"the Public Suffix List snapshot {path} has a rule it cannot read "
                             f"at line {number}")
        sections[current][kind].add('.'.join(_public_suffix_label(label) for label in labels))
    if set(sections) != {'icann', 'private'} or ended != {'icann', 'private'} \
            or not all(section['names'] for section in sections.values()):
        raise ValueError(f"the Public Suffix List snapshot {path} does not hold both of its "
                         f"sections (ICANN and PRIVATE) with their rules")
    psl = {name: {kind: frozenset(rules) for kind, rules in section.items()}
           for name, section in sections.items()}
    _PUBLIC_SUFFIX_LISTS[path] = psl
    return psl


class WhitelistSuffixes:
    """The suffixes the whitelist validator reads: `shared`, exact shared
    hosting suffixes, and `psl`, the rules `load_public_suffix_list` returns
    (None for none). The private section's rules are shared hosting suffixes,
    the ICANN section's public suffixes."""

    def __init__(self, shared, psl=None):
        icann = (psl or {}).get('icann', {})
        private = (psl or {}).get('private', {})
        self.shared = frozenset(shared) | private.get('names', frozenset())
        self.public = icann.get('names', frozenset())
        self.shared_wildcards = private.get('wildcards', frozenset())
        self.public_wildcards = icann.get('wildcards', frozenset())
        self.exceptions = icann.get('exceptions', frozenset()) | private.get('exceptions', frozenset())
        # Every suffix by each shorter name it ends in, with the labels left
        # of that name ('*' for a wildcard rule's any label), in the order of
        # the suffixes as the lists write them.
        self._longer = {}
        rules = [(tuple(name.split('.')), name) for name in self.shared | self.public]
        rules += [(('*',) + tuple(name.split('.')), '*.' + name)
                  for name in self.shared_wildcards | self.public_wildcards]
        for labels, written in rules:
            for k in range(1, len(labels)):
                self._longer.setdefault('.'.join(labels[k:]), []).append((labels[:k], written))
        for entries in self._longer.values():
            entries.sort(key=lambda entry: entry[1])

    def kind(self, name):
        """'shared hosting suffix' or 'public suffix' when `name` is one,
        else None. A wildcard rule '*.x' makes 'x' a suffix too, as the
        list's own test vectors read it ('city.kobe.jp' is the registrable
        name of 'www.city.kobe.jp' under '*.kobe.jp'). An exception rule makes
        its name a name, not a suffix."""
        if name in self.exceptions:
            return None
        parent = name.split('.', 1)[1] if '.' in name else None
        if name in self.shared or name in self.shared_wildcards or parent in self.shared_wildcards:
            return "shared hosting suffix"
        if name in self.public or name in self.public_wildcards or parent in self.public_wildcards:
            return "public suffix"
        return None

    def longer_than(self, name):
        """The suffixes longer than `name` that end in it, as (the labels left
        of it, '*' standing for any label; the suffix as its list writes it;
        its kind)."""
        for left, written in self._longer.get(name, ()):
            rest = written[2:] if written.startswith('*.') else None
            shared = written in self.shared if rest is None else rest in self.shared_wildcards
            yield left, written, "shared hosting suffix" if shared else "public suffix"


def whitelist_suffixes(published, psl_path: str = PUBLIC_SUFFIX_LIST_PATH) -> WhitelistSuffixes:
    """The suffixes the whitelist validator reads: the Public Suffix List
    snapshot, the published shared hosting suffixes in lower case, and the
    validator's own lists above. Removing an entry from the published list
    loosens this validator, unless the snapshot or its own lists hold it."""
    return WhitelistSuffixes(
        frozenset(s.lower() for s in published if isinstance(s, str))
        | WHITELIST_EXTRA_SHARED_SUFFIXES | WHITELIST_DEEP_SHARED_SUFFIXES,
        load_public_suffix_list(psl_path))


def _whitelist_family_parts(p: str):
    """The text before the span of a family pattern clients read (flodbadd
    whitelists.rs, `parse_family_pattern`), a regular expression of the text
    the span stands for (`family_pattern_matches`), and the text after the
    span: exactly one '<chars>' or '<digits:1-N>' span (N from 1 to 63, no
    leading zero) and no other '<', '>' or '*'. None for any other pattern
    that holds '<' or '>': clients match no name with it."""
    start = p.find('<')
    end = p.find('>', start) if start >= 0 else -1
    if end < 0:
        return None
    head, token, tail = p[:start], p[start:end + 1], p[end + 1:]
    if any(c in part for part in (head, tail) for c in '<>*'):
        return None
    if token == '<chars>':
        return head, r'[a-z0-9_-]+', tail
    digits = re.fullmatch(r'<digits:1-([1-9][0-9]*)>', token)
    if digits and int(digits.group(1)) <= 63:
        return head, r'[0-9]{1,%d}' % int(digits.group(1)), tail
    return None


def whitelist_domain_pattern_problem(pattern: str, list_name: str, suffixes: WhitelistSuffixes):
    """Why a domain pattern of the named whitelist `list_name` admits names of
    more than one owner, or no host name at all; None when every name it
    admits has the same owner. `suffixes` is what `whitelist_suffixes`
    returns."""
    p = pattern.strip().lower()
    # Clients compare the dot as written, and no name they compare ends in one.
    if p.endswith('.'):
        return "ends in a dot: it matches no host name"
    # Clients compare host names as they arrive, an internationalised label in
    # its ASCII form ('xn--' and its Punycode), and lower only ASCII letters.
    # Read as written: Python's lower() maps some characters onto ASCII
    # letters (U+212A KELVIN SIGN onto 'k').
    if not pattern.isascii():
        return ("holds a non-ASCII character: it matches no host name. Write the name in its "
                "ASCII (xn--) form; clients compare ASCII names")
    if not p:
        return "has no label: it matches no name"
    labels = p.split('.')
    if '' in labels:
        return "has an empty label: it matches no host name"
    if '<' in p or '>' in p:
        parts = _whitelist_family_parts(p)
        if parts is None:
            return ("holds '<' or '>' and is not a family form clients read (one '<chars>' or "
                    "'<digits:1-N>' span, no '*'): it matches no name")
        head, span_class, tail = parts
        noun, spans_dots, whole_labels = "a family span", False, False
    elif '*' in p:
        if all(set(label) == {'*'} for label in labels):
            return "has no label but wildcards: it admits names of every owner"
        if p.endswith('.*'):
            return "ends in a wildcard label: it admits names under every top-level domain, of every owner"
        last = p.rindex('*')
        head, tail = p[:p.index('*')], p[last + 1:]
        noun, spans_dots = "a wildcard", True
        # Whole labels of wildcards only, left of the fixed labels: '*.', '*.*.'.
        whole_labels = tail.startswith('.') and set(p[:last + 1]) <= {'*', '.'}
    else:
        return None
    if (list_name, p) in WHITELIST_KNOWN_WIDE_PATTERNS:
        return None
    if '.' not in tail:
        return f"has {noun} in its last label: it admits names under more than one top-level domain"
    # The labels right of every wildcard: no name the pattern admits changes them.
    first, fixed = tail.split('.', 1)
    fixed_labels = fixed.split('.')

    def whose(suffix_kind):
        return "customer of" if suffix_kind == "shared hosting suffix" else "owner under"

    # The longest suffix the fixed labels end with, else the top-level label.
    suffix_len = next((n for n in range(len(fixed_labels), 1, -1)
                       if suffixes.kind('.'.join(fixed_labels[-n:]))), 1)
    suffix = '.'.join(fixed_labels[-suffix_len:])
    suffix_kind = suffixes.kind(suffix) if suffix_len > 1 else "top-level domain"
    # The registrable label, left of the suffix, must be one of the fixed labels.
    registrable = suffix_len + 1
    if len(fixed_labels) < registrable:
        if whole_labels and suffix_kind == "top-level domain":
            return f"is a wildcard over a single label: it admits names of every owner under '{suffix}'"
        if whole_labels:
            return (f"is a wildcard over the {suffix_kind} '{suffix}': "
                    f"it admits the names of every {whose(suffix_kind)} it")
        return (f"has {noun} in the label left of the {suffix_kind} '{suffix}': "
                f"it admits names of more than one {whose(suffix_kind)} it")
    # The pattern can also complete a suffix longer than the fixed labels; a
    # label left of that suffix then names another owner. A wildcard rule
    # ('*.x') stands for every 'label.x', an exception's label included:
    # reading exceptions here would refuse less, never more.
    # A wildcard stands for dots too: '*.core.windows.net',
    # 'x*.core.windows.net' and '*blob.core.windows.net' admit names under
    # 'blob.core.windows.net'.
    if spans_dots:
        for left, parent, parent_kind in suffixes.longer_than(fixed):
            if left == ('*',) or '.'.join(left).endswith(first):
                if whole_labels:
                    return (f"is a wildcard over '{fixed}', a parent of the {parent_kind} "
                            f"'{parent}': it admits the names of every {whose(parent_kind)} '{parent}'")
                return (f"has a wildcard left of '{fixed}' that can complete the {parent_kind} "
                        f"'{parent}' (a wildcard stands for dots too): it admits names of more "
                        f"than one {whose(parent_kind)} '{parent}'")
    # A family span stands for part of one label, which with the labels the
    # pattern fixes around it can make the suffix: 'foo.<chars>.windows.net'
    # admits 'foo.servicebus.windows.net' (customer 'foo' of
    # 'servicebus.windows.net') and 'foo.x.windows.net' (a name of the owner
    # of 'windows.net'); 'x.<chars>.core.windows.net' admits
    # 'x.blob.core.windows.net'. The span must stand for text of its class,
    # and a fixed label must stay left of the suffix.
    else:
        *head_labels, label_head = head.split('.')
        for left, parent, parent_kind in suffixes.longer_than(fixed):
            *parent_labels, span_label = left
            middle = span_label[len(label_head):len(span_label) - len(first)]
            if span_label == '*':
                fits = True
            else:
                fits = (len(span_label) > len(label_head) + len(first)
                        and span_label.startswith(label_head) and span_label.endswith(first)
                        and re.fullmatch(span_class, middle) is not None)
            if (fits and len(head_labels) > len(parent_labels)
                    and all(want in ('*', have) for want, have in
                            zip(parent_labels, head_labels[len(head_labels) - len(parent_labels):]))):
                return (f"has a family span that can complete the {parent_kind} '{parent}': "
                        f"it admits names of {'a customer of' if parent_kind == 'shared hosting suffix' else 'an owner under'} "
                        f"'{parent}' and names of other owners")
    for deep in sorted(WHITELIST_DEEP_SHARED_SUFFIXES):
        if fixed.endswith('.' + deep):
            return (f"has {noun} under the shared hosting suffix '{deep}', where the provider names "
                    f"its customers below labels of its own (a service, a region or a zone): "
                    f"it can admit names of more than one customer of it")
    return None


# IPv6 ranges whose addresses carry an IPv4 address, with the bit at which
# the floor reads it and where it sits: the NAT64 well-known prefix (RFC 6052,
# the last 32 bits), the NAT64 local-use prefix (RFC 8215: the network's
# operator chooses the RFC 6052 prefix length, /48, /56, /64 or /96, which puts
# the address at bit 48, 56, 72 or 96; the floor is the /96 layout's, the
# latest, so a network fixes at least 8 bits of the address in every layout
# and the whole address in the others), 6to4 (RFC 3056, bits 16 to 47) and
# Teredo (RFC 4380: the server's address in bits 32 to 63, the client's,
# inverted, in the last 32 bits; the client is the destination, so its address
# is the one held to the floor). A session to an IPv4 destination reached
# through one of them is an IPv6 session, so such a network is held to the
# IPv4 floor: at least 8 bits of the embedded address fixed.
WHITELIST_IPV6_EMBEDDED_IPV4 = (
    (ipaddress.ip_network('64:ff9b::/96'), 96, "NAT64 well-known prefix",
     "in their last 32 bits"),
    (ipaddress.ip_network('64:ff9b:1::/48'), 96, "NAT64 local-use prefix",
     "at bit 48, 56, 72 or 96, as the operator's prefix length places it"),
    (ipaddress.ip_network('2002::/16'), 16, "6to4 range", "in bits 16 to 47"),
    (ipaddress.ip_network('2001::/32'), 96, "Teredo range",
     "in their last 32 bits (the Teredo client's, inverted; the client is the destination)"),
)


def whitelist_ipv6_embedded_ipv4_problem(network):
    """Why an IPv6 network can admit more than an IPv4 /8 of the IPv4
    addresses a translation or tunnelling range carries; None otherwise."""
    if network.version != 6:
        return None
    for embedding, start, name, where in WHITELIST_IPV6_EMBEDDED_IPV4:
        floor = start + 8
        if network.overlaps(embedding) and network.prefixlen < floor:
            return (f"overlaps the {name} {embedding}, whose addresses carry an IPv4 address "
                    f"{where}: a prefix shorter than /{floor} can admit more than an IPv4 /8 "
                    f"of the destinations reached through it")
    return None


# Validate whitelist against WhitelistsJSON Rust structure
# pub struct WhitelistEndpoint {
#     pub domain: Option<String>,
#     pub domains: Option<Vec<String>>,
#     pub ip: Option<String>,
#     pub port: Option<u16>,
#     pub protocol: Option<String>,
#     pub as_number: Option<u32>,
#     pub as_country: Option<String>,
#     pub as_owner: Option<String>,
#     pub process: Option<String>,
#     pub description: Option<String>,
#     pub unresolved_only: Option<bool>,
# }
# pub struct WhitelistInfo {
#     pub name: String,
#     pub extends: Option<Vec<String>>,
#     pub endpoints: Vec<WhitelistEndpoint>,
# }
# pub struct WhitelistsJSON {
#     pub date: String,
#     pub signature: Option<String>,
#     pub whitelists: Vec<WhitelistInfo>,
# }
def validate_whitelist(filename: str) -> None:
    allowed_top_keys = {'date', 'signature', 'whitelists'}
    required_top_keys = {'date', 'whitelists'}
    allowed_info_keys = {'name', 'extends', 'endpoints'}
    required_info_keys = {'name', 'endpoints'}
    allowed_endpoint_keys = {
        'domain', 'domains', 'ip', 'port', 'protocol', 'as_number', 'as_country',
        'as_owner', 'process', 'description', 'unresolved_only'
    }

    # The Public Suffix List snapshot beside this file is read first: a missing
    # or unreadable snapshot refuses the validation (`load_public_suffix_list`).
    load_public_suffix_list()

    with open(filename, 'r', encoding="utf-8") as file:
        data = json.load(file)

    # The suffixes are the snapshot's, the published shared hosting suffixes
    # (cve-detection-params-db.json, `shared_hosting_public_suffixes`) and the
    # validator's own (`whitelist_suffixes`). Removing an entry from the
    # published list loosens this validator unless the snapshot or its own
    # lists hold it.
    cve_params = _sibling_cve_detection_params(filename)
    if cve_params is None or not isinstance(cve_params.get('shared_hosting_public_suffixes'), list):
        raise ValueError(
            "whitelists-db.json is validated with cve-detection-params-db.json beside it: "
            "the shared hosting suffixes (shared_hosting_public_suffixes) are read from it")
    suffixes = whitelist_suffixes(cve_params['shared_hosting_public_suffixes'])

    if not isinstance(data, dict):
        raise ValueError("Data is not a valid JSON object")

    actual_top_keys = set(data.keys())
    if not required_top_keys.issubset(actual_top_keys):
        missing = required_top_keys - actual_top_keys
        raise ValueError(f"Missing required top-level keys: {missing}")
    if not actual_top_keys.issubset(allowed_top_keys):
        extra = actual_top_keys - allowed_top_keys
        raise ValueError(f"Unexpected top-level keys: {extra}")

    _validate_date_string(data.get('date'), 'whitelist')
    # Optional signature: if present, verify; if None/missing, skip
    _validate_signature_and_sidecar(filename, data, signature_required=False, allow_null_signature=True)
    if not isinstance(data['whitelists'], list):
        raise ValueError("Top-level 'whitelists' must be a list")

    list_names = set()
    for i, info in enumerate(data['whitelists']):
        if not isinstance(info, dict):
            raise ValueError(f"Item at whitelists[{i}] is not a valid object")

        actual_info_keys = set(info.keys())
        if not required_info_keys.issubset(actual_info_keys):
            missing = required_info_keys - actual_info_keys
            raise ValueError(f"Missing required keys in whitelists[{i}]: {missing}")
        if not actual_info_keys.issubset(allowed_info_keys):
            extra = actual_info_keys - allowed_info_keys
            raise ValueError(f"Unexpected keys in whitelists[{i}]: {extra}")

        if not isinstance(info['name'], str):
            raise ValueError(f"'name' in whitelists[{i}] must be a string")
        # Clients keep the last list of a name: an earlier one is dropped.
        if info['name'] in list_names:
            raise ValueError(f"whitelists[{i}] has the name '{info['name']}' of an earlier list: "
                             f"clients keep only the last list of a name")
        list_names.add(info['name'])
        if 'extends' in info and info['extends'] is not None:
             if not isinstance(info['extends'], list) or not all(isinstance(item, str) for item in info['extends']):
                 raise ValueError(f"'extends' in whitelists[{i}] must be a list of strings or null")
        if not isinstance(info['endpoints'], list):
            raise ValueError(f"'endpoints' in whitelists[{i}] must be a list")

        whitelist_name = info.get('name', f'index {i}') # For error messages

        for j, endpoint in enumerate(info['endpoints']):
            path = f"whitelists['{whitelist_name}'] -> endpoints[{j}]"
            if not isinstance(endpoint, dict):
                 raise ValueError(f"Item at {path} is not a valid object")

            actual_endpoint_keys = set(endpoint.keys())
            if not actual_endpoint_keys.issubset(allowed_endpoint_keys):
                extra = actual_endpoint_keys - allowed_endpoint_keys
                raise ValueError(f"Unexpected keys in {path}: {extra}")

            # Type checks for optional fields
            if 'domain' in endpoint and endpoint['domain'] is not None and not isinstance(endpoint['domain'], str):
                raise ValueError(f"'domain' in {path} must be a string or null")
            # Clients read 'domains' and ignore 'domain' when both are set.
            if endpoint.get('domains') is not None:
                domains = endpoint['domains']
                if not isinstance(domains, list) or not domains \
                        or not all(isinstance(d, str) and d.strip() for d in domains):
                    raise ValueError(f"'domains' in {path} must be a non-empty list of names or null")
                if endpoint.get('domain') is not None:
                    raise ValueError(f"{path} sets both 'domain' and 'domains'")
            for pattern in ([endpoint['domain']] if isinstance(endpoint.get('domain'), str) else []) \
                    + (endpoint.get('domains') or []):
                problem = whitelist_domain_pattern_problem(pattern, whitelist_name, suffixes)
                if problem:
                    raise ValueError(f"{path}: domain pattern '{pattern}' {problem}")
            if 'ip' in endpoint and endpoint['ip'] is not None:
                 if not isinstance(endpoint['ip'], str):
                     raise ValueError(f"'ip' in {path} must be a string or null")
                 try:
                     # Check if it's a valid IP or CIDR
                     if '/' in endpoint['ip']:
                         ipaddress.ip_network(endpoint['ip'], strict=False)
                     else:
                         ipaddress.ip_address(endpoint['ip'])
                 except ValueError as ip_err:
                     raise ValueError(f"Invalid 'ip' format in {path}: {endpoint['ip']} ({ip_err})")
                 # A network wider than an IPv4 /8 or an IPv6 /16 spans
                 # unrelated owners.
                 network = ipaddress.ip_network(endpoint['ip'], strict=False)
                 shortest = 8 if network.version == 4 else 16
                 if network.prefixlen < shortest:
                     raise ValueError(f"'ip' in {path} is a prefix shorter than /{shortest}: {endpoint['ip']}")
                 problem = whitelist_ipv6_embedded_ipv4_problem(network)
                 if problem:
                     raise ValueError(f"'ip' in {path} {problem}: {endpoint['ip']}")
            if 'port' in endpoint and endpoint['port'] is not None:
                 if isinstance(endpoint['port'], bool) or not isinstance(endpoint['port'], int):
                     raise ValueError(f"'port' in {path} must be an integer or null")
                 if not (0 <= endpoint['port'] <= 65535):
                     raise ValueError(f"'port' in {path} must be between 0 and 65535")
            if 'protocol' in endpoint and endpoint['protocol'] is not None and not isinstance(endpoint['protocol'], str):
                raise ValueError(f"'protocol' in {path} must be a string or null")
            # JSON true and false are Python ints; clients refuse them here.
            if 'as_number' in endpoint and endpoint['as_number'] is not None:
                 as_number = endpoint['as_number']
                 if isinstance(as_number, bool) or not isinstance(as_number, int):
                     raise ValueError(f"'as_number' in {path} must be an integer or null")
                 # AS 0 is reserved (RFC 7607): no network is announced by it.
                 if not (1 <= as_number <= 4294967295):
                     raise ValueError(f"'as_number' in {path} must be between 1 and 4294967295")
            if 'as_country' in endpoint and endpoint['as_country'] is not None and not isinstance(endpoint['as_country'], str):
                raise ValueError(f"'as_country' in {path} must be a string or null")
            if 'as_owner' in endpoint and endpoint['as_owner'] is not None and not isinstance(endpoint['as_owner'], str):
                 raise ValueError(f"'as_owner' in {path} must be a string or null")
            # Clients compare the owner name whole (ignoring ASCII case): a
            # blank one names no network owner.
            if isinstance(endpoint.get('as_owner'), str) and not endpoint['as_owner'].strip():
                raise ValueError(f"'as_owner' in {path} is blank: it names no network owner")
            if 'process' in endpoint and endpoint['process'] is not None and not isinstance(endpoint['process'], str):
                 raise ValueError(f"'process' in {path} must be a string or null")
            if 'description' in endpoint and endpoint['description'] is not None and not isinstance(endpoint['description'], str):
                raise ValueError(f"'description' in {path} must be a string or null")
            # Clients before 2.0.3 refuse a file that carries this key and keep
            # the copy they hold.
            if 'unresolved_only' in endpoint and endpoint['unresolved_only'] is not None and not isinstance(endpoint['unresolved_only'], bool):
                raise ValueError(f"'unresolved_only' in {path} must be a boolean or null")
            names_owner = any(endpoint.get(k) is not None for k in ('as_number', 'as_country', 'as_owner'))
            names_domain = endpoint.get('domain') is not None or endpoint.get('domains') is not None
            # Networks wider than /8 (IPv4) or /16 (IPv6) are refused above.
            names_address = endpoint.get('ip') is not None
            # A country is not an owner: an entry keyed on the country alone
            # admits every network registered there.
            if names_owner and not names_domain and not names_address \
                    and endpoint.get('as_number') is None and endpoint.get('as_owner') is None:
                raise ValueError(f"{path} names a country ('as_country') and no network owner: name an 'as_number' or 'as_owner'")
            # An entry that names a network owner and neither a name nor an
            # address applies only to destinations without a name.
            if names_owner and not names_domain and not names_address \
                    and endpoint.get('unresolved_only') is not True:
                raise ValueError(f"{path} names a network owner without a name or an address: it must set 'unresolved_only'")
            # The flag restricts an entry to destinations without a name; on
            # an entry that names one it is a contradiction.
            if names_domain and endpoint.get('unresolved_only') is not None:
                raise ValueError(f"{path} names a destination and sets 'unresolved_only'")
            # An entry that names no destination (no name, address or network
            # owner) admits every destination on its port. The one kept is
            # NTP: UDP on port 123.
            if not names_owner and not names_domain and not names_address:
                protocol = endpoint.get('protocol')
                if not (endpoint.get('port') == 123 and isinstance(protocol, str) and protocol.upper() == 'UDP'):
                    raise ValueError(f"{path} names no destination (no domain, address or network owner): only UDP on port 123 may")

    print("Whitelist validation successful")


# Validate the shared-infrastructure owners against SharedInfrastructureJSON
# (flodbadd whitelists.rs):
# pub struct SharedInfrastructureJSON {
#     pub date: String,
#     pub signature: String,
#     pub shared_infrastructure_owners: Vec<String>,
#     pub shared_infrastructure_networks: Vec<u32>,
# }
# The list is a guard: an address entry of a whitelist never covers a named
# destination whose AS owner contains one of its keywords, and the learner
# never learns such an address. Clients refuse the whole file when the list is
# empty or one entry is not a keyword they read (`owner_keyword_problem`), and
# keep the list they hold. This check is stricter than the clients on three
# mistakes that are still readable: a keyword shorter than
# SHARED_INFRASTRUCTURE_OWNER_MIN_LEN, a generic keyword
# (`generic_owner_keyword_problem`), both of which would mark networks of
# every kind as shared, and a duplicate.
SHARED_INFRASTRUCTURE_OWNER_MIN_LEN = 3

# Words found in the AS owner names of networks of every kind, which say
# nothing of whether a network's addresses are shared: legal forms, domain
# suffixes, and words for a company or a network operator in general. A
# keyword made only of such words (or of words shorter than
# SHARED_INFRASTRUCTURE_OWNER_MIN_LEN) is refused: the clients match a keyword
# anywhere in the owner name, so "llc" or "net" would mark most networks as
# shared. Words that name a kind of shared service, such as "cdn", are not
# here.
GENERIC_OWNER_WORDS = frozenset({
    # Legal forms
    "ab", "ag", "aps", "as", "asa", "bhd", "bv", "co", "corp", "corporation",
    "cv", "doo", "eirl", "ev", "gmbh", "inc", "incorporated", "jsc", "kft",
    "kg", "kk", "limited", "llc", "llp", "lp", "ltd", "ltda", "mbh", "nv",
    "ooo", "oy", "oyj", "pjsc", "plc", "pte", "pty", "pvt", "sa", "sab",
    "sarl", "sas", "sdn", "spa", "sl", "sp", "sro", "srl", "zrt",
    # Domain suffixes
    "biz", "com", "info", "net", "org",
    # Words for a company or a network operator in general
    "and", "broadband", "communication", "communications", "company",
    "enterprise", "enterprises", "global", "group", "holding", "holdings",
    "international", "internet", "isp", "network", "networks", "of",
    "service", "services", "solution", "solutions", "system", "systems",
    "tech", "technologies", "technology", "telecom", "telecommunication",
    "telecommunications", "the",
})


def generic_owner_keyword_problem(entry):
    """Why `entry`, a keyword the clients read, is too generic to publish, or None.

    The keyword's words are its runs of lowercase letters and digits. It is
    refused when it has none, or when each of them is shorter than
    SHARED_INFRASTRUCTURE_OWNER_MIN_LEN or part of a generic word
    (GENERIC_OWNER_WORDS): the clients match the keyword anywhere in the owner
    name, so "ice" matches every owner that says "services" and "work" every
    one that says "network". Such a keyword names no owner and would match
    networks of every kind."""
    words = re.findall(r"[a-z0-9]+", entry)
    if not words:
        return "holds no letter or digit"
    distinctive = [w for w in words
                   if len(w) >= SHARED_INFRASTRUCTURE_OWNER_MIN_LEN
                   and not any(w in g for g in GENERIC_OWNER_WORDS)]
    if not distinctive:
        return "is generic (a legal form, a domain suffix or a common word, which most owner names contain)"
    return None


def owner_keyword_problem(entry):
    """Why a client would not read `entry` as an owner keyword, or None.

    The client rule (flodbadd `is_owner_keyword`): a non-empty string of
    printable ASCII characters, none of them an uppercase letter, with no
    space at either end. The matcher lowercases the AS owner and looks for
    the keyword in it, so an uppercase or padded keyword would never match."""
    if not isinstance(entry, str):
        return "is not a string"
    if entry == "":
        return "is empty"
    if any(not (0x20 <= ord(c) <= 0x7e) for c in entry):
        return "holds a character that is not printable ASCII"
    if any('A' <= c <= 'Z' for c in entry):
        return "holds an uppercase letter"
    if entry != entry.strip(' '):
        return "starts or ends with a space"
    return None


def validate_as_numbers(value, key_name: str) -> None:
    """A list of AS numbers: 32-bit, not zero, ascending, none twice."""
    if not isinstance(value, list):
        raise ValueError(f"'{key_name}' must be a list")
    previous = 0
    for i, number in enumerate(value):
        if isinstance(number, bool) or not isinstance(number, int) or not 0 < number < 2**32:
            raise ValueError(f"{key_name}[{i}] ({number!r}) is not an AS number")
        if number <= previous:
            raise ValueError(f"{key_name}[{i}] ({number}) is not in ascending order, or is listed twice")
        previous = number


def validate_shared_infrastructure(filename: str) -> None:
    required_top_keys = {
        'date', 'signature', 'shared_infrastructure_owners', 'shared_infrastructure_networks',
    }

    with open(filename, 'r', encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Data is not a valid JSON object")

    actual_top_keys = set(data.keys())
    if not required_top_keys.issubset(actual_top_keys):
        missing = required_top_keys - actual_top_keys
        raise ValueError(f"Missing required top-level keys: {missing}")
    if not actual_top_keys.issubset(required_top_keys):
        extra = actual_top_keys - required_top_keys
        raise ValueError(f"Unexpected top-level keys: {extra}")

    _validate_date_string(data.get('date'), 'shared infrastructure')
    _validate_signature_and_sidecar(filename, data, signature_required=True)

    owners = data['shared_infrastructure_owners']
    if not isinstance(owners, list):
        raise ValueError("'shared_infrastructure_owners' must be a list")
    if not owners:
        raise ValueError("'shared_infrastructure_owners' is empty: clients refuse the file")
    seen = set()
    for i, entry in enumerate(owners):
        where = f"shared_infrastructure_owners[{i}]"
        problem = owner_keyword_problem(entry)
        if problem is not None:
            raise ValueError(f"{where} {problem}: clients refuse the file")
        if len(entry) < SHARED_INFRASTRUCTURE_OWNER_MIN_LEN:
            raise ValueError(
                f"{where} ({entry!r}) is shorter than {SHARED_INFRASTRUCTURE_OWNER_MIN_LEN} "
                "characters: it would mark almost every network as shared")
        generic = generic_owner_keyword_problem(entry)
        if generic is not None:
            raise ValueError(
                f"{where} ({entry!r}) {generic}: it would mark networks of every kind as shared")
        if entry in seen:
            raise ValueError(f"{where} ({entry!r}) is listed twice")
        seen.add(entry)
    # The shared networks whose name holds none of the keywords.
    validate_as_numbers(data['shared_infrastructure_networks'], 'shared_infrastructure_networks')

    print("Shared infrastructure validation successful")


# Validate blacklist against BlacklistsJSON Rust structure
# pub struct BlacklistInfo {
#     pub name: String,
#     pub description: Option<String>,
#     pub last_updated: Option<String>,
#     pub source_url: Option<String>,
#     pub ip_ranges: Vec<String>,
# }
# pub struct BlacklistsJSON {
#     pub date: String,
#     pub signature: String,
#     pub blacklists: Vec<BlacklistInfo>,
# }
def validate_blacklist(filename: str) -> None:
    allowed_top_keys = {'date', 'signature', 'blacklists'}
    required_top_keys = {'date', 'signature', 'blacklists'}
    allowed_info_keys = {'name', 'description', 'last_updated', 'source_url', 'ip_ranges'}
    required_info_keys = {'name', 'ip_ranges'}

    with open(filename, 'r', encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Data is not a valid JSON object")

    actual_top_keys = set(data.keys())
    if not required_top_keys.issubset(actual_top_keys):
        missing = required_top_keys - actual_top_keys
        raise ValueError(f"Missing required top-level keys: {missing}")
    if not actual_top_keys.issubset(allowed_top_keys):
        extra = actual_top_keys - allowed_top_keys
        raise ValueError(f"Unexpected top-level keys: {extra}")

    _validate_date_string(data.get('date'), 'blacklist')
    _validate_signature_and_sidecar(filename, data, signature_required=True)
    if not isinstance(data['blacklists'], list):
        raise ValueError("Top-level 'blacklists' must be a list")

    for i, info in enumerate(data['blacklists']):
        if not isinstance(info, dict):
            raise ValueError(f"Item at blacklists[{i}] is not a valid object")

        actual_info_keys = set(info.keys())
        if not required_info_keys.issubset(actual_info_keys):
            missing = required_info_keys - actual_info_keys
            raise ValueError(f"Missing required keys in blacklists[{i}]: {missing}")
        if not actual_info_keys.issubset(allowed_info_keys):
            extra = actual_info_keys - allowed_info_keys
            raise ValueError(f"Unexpected keys in blacklists[{i}]: {extra}")

        if not isinstance(info['name'], str):
            raise ValueError(f"'name' in blacklists[{i}] must be a string")
        if 'description' in info and info['description'] is not None and not isinstance(info['description'], str):
            raise ValueError(f"'description' in blacklists[{i}] must be a string or null")
        if 'last_updated' in info and info['last_updated'] is not None and not isinstance(info['last_updated'], str):
             raise ValueError(f"'last_updated' in blacklists[{i}] must be a string or null")
        if 'source_url' in info and info['source_url'] is not None:
            if not isinstance(info['source_url'], str):
                 raise ValueError(f"'source_url' in blacklists[{i}] must be a string or null")
            # Basic URL format validation
            try:
                parsed = urlparse(info['source_url'])
                if not parsed.scheme or not parsed.netloc:
                    raise ValueError(f"Invalid URL format for 'source_url' in blacklists[{i}]: {info['source_url']}")
            except ValueError as url_err:
                 raise ValueError(f"Invalid URL format for 'source_url' in blacklists[{i}]: {info['source_url']} ({url_err})")

        if not isinstance(info['ip_ranges'], list):
            raise ValueError(f"'ip_ranges' in blacklists[{i}] must be a list")

        blacklist_name = info.get('name', f'index {i}') # For error messages

        for j, ip_range in enumerate(info['ip_ranges']):
            path = f"blacklists['{blacklist_name}'] -> ip_ranges[{j}]"
            if not isinstance(ip_range, str):
                 raise ValueError(f"Item at {path} must be a string")
            try:
                # Check if it's a valid IP or CIDR
                if '/' in ip_range:
                    ipaddress.ip_network(ip_range, strict=False)
                else:
                    ipaddress.ip_address(ip_range)
            except ValueError as ip_err:
                raise ValueError(f"Invalid IP/CIDR format in {path}: {ip_range} ({ip_err})")

    print("Blacklist validation successful")


# Validate vendor vulnerabilities against the structure used in build-vendor-vulns-db.py
def validate_vendor_vulns(filename: str) -> None:
    """Validate vendor vulnerabilities database"""
    allowed_keys_root = {'date', 'notice', 'signature', 'vulnerabilities'}
    allowed_keys_vendor = {'vendor', 'vulnerabilities', 'count'}
    allowed_keys_vulnerability = {'name', 'description'}

    with open(filename, 'r', encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Data is not a valid JSON object")

    actual_keys = set(data.keys())
    if not actual_keys == allowed_keys_root:
        raise ValueError(f"Unexpected keys [{actual_keys}] in JSON data at root")

    _validate_cve_notice(data)

    if not isinstance(data['vulnerabilities'], list):
        raise ValueError("'vulnerabilities' must be a list")

    for i, vendor_entry in enumerate(data['vulnerabilities']):
        if not isinstance(vendor_entry, dict):
            raise ValueError(f"Each vendor entry must be a dictionary at vulnerabilities[{i}]")
        
        actual_keys = set(vendor_entry.keys())
        if not actual_keys.issubset(allowed_keys_vendor):
            unexpected_keys = actual_keys - allowed_keys_vendor
            raise ValueError(f"Unexpected keys [{unexpected_keys}] in vendor at vulnerabilities[{i}]")
        
        if 'vendor' not in vendor_entry:
            raise ValueError(f"Missing 'vendor' key in vulnerabilities[{i}]")
            
        if 'vulnerabilities' not in vendor_entry:
            raise ValueError(f"Missing 'vulnerabilities' key in vulnerabilities[{i}]")
        
        if not isinstance(vendor_entry['vulnerabilities'], list):
            raise ValueError(f"'vulnerabilities' must be a list in vulnerabilities[{i}]")
            
        for j, vuln in enumerate(vendor_entry['vulnerabilities']):
            if not isinstance(vuln, dict):
                raise ValueError(f"Each vulnerability must be a dictionary at vulnerabilities[{i}].vulnerabilities[{j}]")
                
            actual_keys = set(vuln.keys())
            if not actual_keys == allowed_keys_vulnerability:
                raise ValueError(f"Unexpected keys [{actual_keys}] in vulnerability at vulnerabilities[{i}].vulnerabilities[{j}]")

    _validate_date_string(data.get('date'), 'lanscan-vendor-vulns')
    _validate_signature_and_sidecar(filename, data, signature_required=True)

    print("Vendor vulnerabilities validation successful")

def validate_sensitive_paths(filename: str) -> None:
    """Validate sensitive-paths-db.json structure."""
    allowed_top_keys = {
        'date', 'signature', 'common_patterns', 'platform_patterns', 'labels',
        'watch_roots', 'watch_roots_ci', 'watch_roots_early_drop',
        'fim_excluded_path_patterns',
        'fim_forbidden_watch_roots', 'credential_opens',
    }

    with open(filename, 'r', encoding='utf-8') as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Data is not a valid JSON object")

    actual_keys = set(data.keys())
    if actual_keys != allowed_top_keys:
        unexpected = actual_keys - allowed_top_keys
        missing = allowed_top_keys - actual_keys
        raise ValueError(f"Unexpected keys {unexpected}, missing keys {missing}")

    _validate_date_string(data.get('date'), 'sensitive-paths')
    _validate_signature_and_sidecar(filename, data, signature_required=True)

    if not isinstance(data['common_patterns'], list):
        raise ValueError("'common_patterns' must be a list")
    for i, pat in enumerate(data['common_patterns']):
        if not isinstance(pat, str):
            raise ValueError(f"common_patterns[{i}] must be a string")

    if not isinstance(data['platform_patterns'], dict):
        raise ValueError("'platform_patterns' must be a dict")
    allowed_platforms = {'macos', 'windows', 'linux', 'ios', 'android'}
    for platform, patterns in data['platform_patterns'].items():
        if platform not in allowed_platforms:
            raise ValueError(f"Unknown platform '{platform}' in platform_patterns")
        if not isinstance(patterns, list):
            raise ValueError(f"platform_patterns['{platform}'] must be a list")
        for i, pat in enumerate(patterns):
            if not isinstance(pat, str):
                raise ValueError(f"platform_patterns['{platform}'][{i}] must be a string")

    if not isinstance(data['labels'], dict):
        raise ValueError("'labels' must be a dict")
    for label, patterns in data['labels'].items():
        if not isinstance(label, str):
            raise ValueError(f"Label key must be a string, got {type(label)}")
        if not isinstance(patterns, list):
            raise ValueError(f"labels['{label}'] must be a list")
        for i, pat in enumerate(patterns):
            if not isinstance(pat, str):
                raise ValueError(f"labels['{label}'][{i}] must be a string")

    # watch_roots: per-platform home-relative directory list consumed by the
    # FIM watcher to bootstrap recursive watches without hardcoding paths
    # in Rust. Keys are explicit so shape stays inspectable from the JSON.
    allowed_watch_root_keys = {
        'common_home_relative',
        'linux_home_relative',
        'macos_home_relative',
        'windows_home_relative',
    }
    if not isinstance(data['watch_roots'], dict):
        raise ValueError("'watch_roots' must be a dict")
    actual_watch_keys = set(data['watch_roots'].keys())
    if actual_watch_keys != allowed_watch_root_keys:
        unexpected = actual_watch_keys - allowed_watch_root_keys
        missing = allowed_watch_root_keys - actual_watch_keys
        raise ValueError(
            f"Unexpected keys {unexpected}, missing keys {missing} in 'watch_roots'"
        )
    for key, paths in data['watch_roots'].items():
        if not isinstance(paths, list):
            raise ValueError(f"watch_roots['{key}'] must be a list")
        for i, p in enumerate(paths):
            if not isinstance(p, str):
                raise ValueError(f"watch_roots['{key}'][{i}] must be a string")
            if p.startswith('/') or '\\' in p:
                raise ValueError(
                    f"watch_roots['{key}'][{i}] must be a HOME-relative POSIX path "
                    f"(no leading '/' and no backslashes); got '{p}'"
                )

    # watch_roots_ci: the watch roots, by the same per-platform keys, a CI
    # file monitor watches beside its workspace and temp directories (the
    # agents' own configuration). Each entry must be a watch root.
    # watch_roots_early_drop: the watch roots, by the same per-platform keys,
    # whose events the FIM watcher keeps only when sensitive, temp or
    # catalog-labelled (the generic per-user application-data trees). Every
    # other watch root keeps all its events. Each entry must be a watch root.
    for field in ('watch_roots_ci', 'watch_roots_early_drop'):
        roots = data[field]
        if not isinstance(roots, dict):
            raise ValueError(f"'{field}' must be a dict")
        actual_root_keys = set(roots.keys())
        if actual_root_keys != allowed_watch_root_keys:
            unexpected = actual_root_keys - allowed_watch_root_keys
            missing = allowed_watch_root_keys - actual_root_keys
            raise ValueError(
                f"Unexpected keys {unexpected}, missing keys {missing} in '{field}'"
            )
        for key, paths in roots.items():
            if not isinstance(paths, list):
                raise ValueError(f"{field}['{key}'] must be a list")
            for i, p in enumerate(paths):
                if not isinstance(p, str):
                    raise ValueError(f"{field}['{key}'][{i}] must be a string")
                if p not in data['watch_roots'][key]:
                    raise ValueError(
                        f"{field}['{key}'][{i}] '{p}' is not in watch_roots['{key}']"
                    )

    # fim_excluded_path_patterns: substring patterns used by the FIM watcher to
    # short-circuit hashing/store-insert for known build-tool churn (cargo
    # target trees, gradle caches, node_modules, browser content caches, ...).
    # Patterns are matched case-insensitively against forward-slash-normalized
    # paths in flodbadd::fim, so they MUST be lowercase and use '/' separators.
    if not isinstance(data['fim_excluded_path_patterns'], list):
        raise ValueError("'fim_excluded_path_patterns' must be a list")
    for i, pat in enumerate(data['fim_excluded_path_patterns']):
        if not isinstance(pat, str):
            raise ValueError(f"fim_excluded_path_patterns[{i}] must be a string")
        if pat != pat.lower():
            raise ValueError(
                f"fim_excluded_path_patterns[{i}] must be lowercase (matched on lower(path)); got '{pat}'"
            )
        if '\\' in pat:
            raise ValueError(
                f"fim_excluded_path_patterns[{i}] must use '/' separators; got '{pat}'"
            )

    # fim_forbidden_watch_roots: directories the FIM watcher must never watch
    # recursively (a filesystem root or a top-level system tree), whatever
    # asked for them. `unix` applies on macOS and Linux, `windows` on
    # Windows; flodbadd::fim compares them case-insensitively, `\` folded
    # to '/', trailing separators ignored.
    forbidden = data['fim_forbidden_watch_roots']
    if not isinstance(forbidden, dict) or set(forbidden.keys()) != {'unix', 'windows'}:
        raise ValueError("'fim_forbidden_watch_roots' must be a dict with keys 'unix' and 'windows'")
    for platform_key, roots in forbidden.items():
        if not isinstance(roots, list) or not roots:
            raise ValueError(f"fim_forbidden_watch_roots['{platform_key}'] must be a non-empty list")
        for i, root in enumerate(roots):
            where = f"fim_forbidden_watch_roots['{platform_key}'][{i}]"
            if not isinstance(root, str):
                raise ValueError(f"{where} must be a string")
            if platform_key == 'unix' and (not root.startswith('/') or '\\' in root):
                raise ValueError(f"{where} must be an absolute POSIX path; got '{root}'")
            if platform_key == 'windows' and not re.match(r'^[A-Za-z]:\\', root):
                raise ValueError(f"{where} must be an absolute Windows path (drive root); got '{root}'")

    # credential_opens: the cold credential set the kernel open-notification
    # clients (flodbadd::credential_opens, BS-10) remember after the
    # descriptor closes. `cold_labels` name catalog labels; a path inside one
    # that contains a `hot_subpaths` fragment (stores a browser or a full
    # node touches all day) stays on the open-file poll. `open_ttl_secs`
    # bounds how long a closed open stays attached to its process.
    # `label_home_roots` maps a lowercase label prefix to its case-preserved
    # home-relative location per platform (the kernel watch prefixes), and
    # `windows_profile_marker` is the substring every user-profile path
    # carries (the ETW prefilter before label classification).
    # `cold_files` are single token files of labels that are not cold (their
    # directories are too busy to watch whole), recorded individually: a read
    # of one counts toward credential_harvest's breadth, never as egress
    # material by itself.
    opens = data['credential_opens']
    allowed_open_keys = {
        'cold_labels', 'cold_files', 'hot_subpaths', 'open_ttl_secs', 'label_home_roots',
        'windows_profile_marker',
    }
    if not isinstance(opens, dict) or set(opens.keys()) != allowed_open_keys:
        raise ValueError(f"'credential_opens' must be a dict with keys {sorted(allowed_open_keys)}")
    cold = opens['cold_labels']
    if not isinstance(cold, list) or not cold:
        raise ValueError("credential_opens.cold_labels must be a non-empty list")
    for i, label in enumerate(cold):
        if not isinstance(label, str) or label not in data['labels']:
            raise ValueError(f"credential_opens.cold_labels[{i}] must name a label of 'labels'; got '{label}'")
    cold_files = opens['cold_files']
    if not isinstance(cold_files, list):
        raise ValueError("credential_opens.cold_files must be a list")
    for i, path in enumerate(cold_files):
        if (not isinstance(path, str) or not path.startswith('/') or path.endswith('/')
                or path != path.lower() or '\\' in path or len(path) < 4):
            raise ValueError(
                f"credential_opens.cold_files[{i}] must be a lowercase home-relative file path; got '{path}'"
            )
        # A pattern is a part of the path, or its end when it ends with `$`.
        owners = [label for label, patterns in data['labels'].items()
                  if any(path.endswith(p[:-1].lower()) if p.endswith('$') else p.lower() in path
                         for p in patterns)]
        if not owners:
            raise ValueError(f"credential_opens.cold_files[{i}] is in no catalog label: '{path}'")
        if any(label in cold for label in owners):
            raise ValueError(f"credential_opens.cold_files[{i}] is already in a cold label: '{path}'")
    hot = opens['hot_subpaths']
    if not isinstance(hot, list):
        raise ValueError("credential_opens.hot_subpaths must be a list")
    for i, frag in enumerate(hot):
        if (not isinstance(frag, str) or len(frag) < 3 or not frag.startswith('/')
                or not frag.endswith('/') or frag != frag.lower() or '\\' in frag):
            raise ValueError(
                f"credential_opens.hot_subpaths[{i}] must be a lowercase '/name/' path segment; got '{frag}'"
            )
    ttl = opens['open_ttl_secs']
    if not isinstance(ttl, int) or isinstance(ttl, bool) or not (60 <= ttl <= 86400):
        raise ValueError("credential_opens.open_ttl_secs must be an integer between 60 and 86400")
    roots = opens['label_home_roots']
    if not isinstance(roots, dict) or set(roots.keys()) != {'macos', 'linux', 'windows'}:
        raise ValueError("credential_opens.label_home_roots must be a dict with keys 'macos', 'linux', 'windows'")
    for platform_key, entries in roots.items():
        if not isinstance(entries, list):
            raise ValueError(f"credential_opens.label_home_roots['{platform_key}'] must be a list")
        for i, entry in enumerate(entries):
            where = f"credential_opens.label_home_roots['{platform_key}'][{i}]"
            if not isinstance(entry, dict) or set(entry.keys()) != {'label_prefix', 'home_prefix'}:
                raise ValueError(f"{where} must be an object with 'label_prefix' and 'home_prefix'")
            label_prefix, home_prefix = entry['label_prefix'], entry['home_prefix']
            if (not isinstance(label_prefix, str) or len(label_prefix) < 3 or not label_prefix.startswith('/')
                    or not label_prefix.endswith('/') or label_prefix != label_prefix.lower()):
                raise ValueError(f"{where}.label_prefix must be a lowercase '/name/' prefix; got '{label_prefix}'")
            if (not isinstance(home_prefix, str) or len(home_prefix) < 3 or not home_prefix.startswith('/')
                    or not home_prefix.endswith('/') or '\\' in home_prefix or '..' in home_prefix):
                raise ValueError(f"{where}.home_prefix must be a home-relative '/Dir/' prefix; got '{home_prefix}'")
            if not home_prefix.lower().endswith(label_prefix):
                raise ValueError(f"{where}.home_prefix must end with label_prefix (case-insensitively)")
    marker = opens['windows_profile_marker']
    if (not isinstance(marker, str) or len(marker) < 3 or not marker.startswith('\\')
            or not marker.endswith('\\') or marker != marker.lower()):
        raise ValueError(
            f"credential_opens.windows_profile_marker must be a lowercase '\\\\dir\\\\' segment; got '{marker}'"
        )

    print("Sensitive paths validation successful")


# Secret value shapes (cve-detection-params `secret_content_signatures[].
# value_shape`) are compiled by Rust's `regex` crate in every client and
# matched, anchored, against the lowercased text after a marker. A shape Rust
# cannot parse makes 2.3.4+ clients skip that signature: the rest of the file
# applies, the skip is counted as detection lost, and a scan run without the
# signature reads as unmeasured, never as "no secret found". A shape the two
# engines read differently passes here and means something else there.
# So the shape is checked against an allowlist of the syntax both read the
# same way, not compiled and hoped for:
#   - literals: lowercase ASCII letters, digits, a blank, and punctuation
#     that is not a metacharacter outside a class;
#   - escapes: \s \S \d \D \w \W \t \r \n, and an escaped ASCII punctuation
#     character other than < and > (word boundaries in Rust);
#   - classes [...] / [^...]: the same literals and escapes, ranges between
#     two of them; no nested or unescaped [, no POSIX [: :], no && -- ~~;
#   - groups: (?: ... ) only; alternation |; $ (end of the window);
#   - quantifiers ? * + {m} {m,} {m,n}, never after another quantifier
#     (possessive in Python), m <= n <= the window;
#   - at most SECRET_VALUE_SHAPE_MAX_LEN characters.
SECRET_VALUE_SHAPE_MAX_LEN = 256
SECRET_VALUE_SHAPE_ESCAPED_LETTERS = set('sSdDwWtrn')
SECRET_VALUE_SHAPE_WINDOW_RANGE = (64, 4096)


def secret_value_shape_problem(shape, window):
    """Why `shape` is refused, or None when it is accepted."""
    import string
    if not isinstance(shape, str):
        return "must be a string"
    if len(shape) > SECRET_VALUE_SHAPE_MAX_LEN:
        return f"is longer than {SECRET_VALUE_SHAPE_MAX_LEN} characters"
    escapable = set(string.punctuation) - set('<>')
    outside_meta = set('\\.+*?()|[]{}^$')
    plain = set(string.ascii_lowercase + string.digits + ' ') | (set(string.punctuation) - outside_meta)
    in_class_plain = (set(string.ascii_lowercase + string.digits + ' ') | set(string.punctuation)) - set('[]\\')
    i, n = 0, len(shape)
    depth = 0
    # What the previous token was: None (start, after `(?:` or `|`), 'atom',
    # or 'quant'. A quantifier needs an atom before it.
    prev = None

    def escape_at(j):
        if j + 1 >= n:
            return None, "ends with a lone backslash"
        c = shape[j + 1]
        if c in SECRET_VALUE_SHAPE_ESCAPED_LETTERS or c in escapable:
            return j + 2, None
        return None, f"uses the escape \\{c}"

    while i < n:
        c = shape[i]
        if c == '\\':
            i, problem = escape_at(i)
            if problem:
                return problem
            prev = 'atom'
        elif c == '[':
            j = i + 1
            if j < n and shape[j] == '^':
                j += 1
            members = 0
            last_literal = None
            while True:
                if j >= n:
                    return "leaves a class open"
                d = shape[j]
                if d == ']':
                    if members == 0:
                        return "has an empty class"
                    break
                if d == '[':
                    return "nests a class or uses a POSIX class"
                if shape.startswith('&&', j) or shape.startswith('--', j) or shape.startswith('~~', j):
                    return f"uses the class operator {shape[j:j + 2]!r}"
                if d == '\\':
                    k, problem = escape_at(j)
                    if problem:
                        return problem
                    e = shape[j + 1]
                    last_literal = None if e in SECRET_VALUE_SHAPE_ESCAPED_LETTERS else e
                    j = k
                elif d == '-' and last_literal is not None and j + 1 < n and shape[j + 1] != ']':
                    hi = shape[j + 1]
                    if hi == '\\':
                        if j + 2 >= n or shape[j + 2] in SECRET_VALUE_SHAPE_ESCAPED_LETTERS:
                            return "has a range to a class escape"
                        hi = shape[j + 2]
                        j += 3
                    elif 'A' <= hi <= 'Z':
                        return "spells a letter in uppercase: the text is lowercased"
                    elif hi in in_class_plain:
                        j += 2
                    else:
                        return f"uses {hi!r} in a class"
                    if ord(hi) < ord(last_literal):
                        return "has a reversed range"
                    last_literal = None
                elif d in in_class_plain:
                    last_literal = d
                    j += 1
                elif 'A' <= d <= 'Z':
                    return "spells a letter in uppercase: the text is lowercased"
                else:
                    return f"uses {d!r} in a class"
                members += 1
            i = j + 1
            prev = 'atom'
        elif c == '(':
            if not shape.startswith('(?:', i):
                return "uses a group other than (?:"
            depth += 1
            i += 3
            prev = None
        elif c == ')':
            if depth == 0 or prev is None:
                return "closes a group it did not open, or an empty one"
            depth -= 1
            i += 1
            prev = 'atom'
        elif c == '|':
            if prev is None:
                return "has an empty alternative"
            i += 1
            prev = None
        elif c in '?*+':
            if prev != 'atom':
                return "has a quantifier without an atom (or after a quantifier)"
            i += 1
            prev = 'quant'
        elif c == '{':
            close = shape.find('}', i)
            body = shape[i + 1:close] if close > 0 else ''
            parts = body.split(',')
            if close < 0 or len(parts) > 2 or not parts[0].isdigit() or (len(parts) == 2 and parts[1] and not parts[1].isdigit()):
                return "has a repetition other than {m}, {m,} or {m,n}"
            low = int(parts[0])
            high = int(parts[1]) if len(parts) == 2 and parts[1] else low
            if high < low or high > window:
                return f"repeats more than the read window ({window}) or a reversed range"
            if prev != 'atom':
                return "has a quantifier without an atom (or after a quantifier)"
            i = close + 1
            prev = 'quant'
        elif c == '$':
            i += 1
            prev = 'atom'
        elif c == '.':
            i += 1
            prev = 'atom'
        elif 'A' <= c <= 'Z':
            return "spells a letter in uppercase: the text is lowercased"
        elif c in plain:
            i += 1
            prev = 'atom'
        else:
            return f"uses {c!r}"
    if depth != 0:
        return "leaves a group open"
    if shape and prev is None:
        return "ends with an empty alternative"
    try:
        re.compile(shape)
    except re.error as e:
        return f"does not compile: {e}"
    return None


def secret_placeholder_pattern_problem(pattern):
    """Why a `placeholder_values` pattern is refused, or None. A pattern is
    lowercase text with at most a leading and a trailing `*` wildcard, and
    with a wildcard at least three characters of text: a bare `*` or `*e*`
    would declare (nearly) every value a placeholder."""
    if not isinstance(pattern, str):
        return "must be a string"
    inner = pattern[1:] if pattern.startswith('*') else pattern
    inner = inner[:-1] if inner.endswith('*') else inner
    if not inner:
        return "has no text besides its wildcards"
    # `*e*` would make nearly every value a placeholder.
    if inner != pattern and len(inner) < 3:
        return "has fewer than three characters besides its wildcards"
    if '*' in inner:
        return "has a wildcard inside"
    if inner != inner.lower() or any(c.isspace() for c in inner):
        return "must be lowercase text without blanks"
    return None


def validate_cve_detection_params(filename: str) -> None:
    """Validate cve-detection-params-db.json structure."""
    allowed_top_keys = {
        'date', 'signature', 'checks',
        'credential_harvest_min_labels',
        'credential_harvest_non_secret_suffixes',
        'secret_content_scan_max_bytes',
        'secret_value_shape_window_bytes',
        'secret_content_scan_excluded_path_patterns',
        'secret_content_scan_skip_extensions',
        'secret_content_min_hits',
        'secret_content_network_command_tokens',
        'secret_content_script_extensions',
        'recent_sensitive_open_file_ttl_secs',
        'ci_runner_job_host_name_prefixes',
        'ci_runner_launcher_image_patterns',
        'ci_runner_process_name_prefixes',
        'ci_runner_provisioning_daemon',
        'ci_runner_workspace_path_patterns',
        'ci_workspace_path_patterns',
        'keychain_transactional_filename_patterns',
        'benign_temp_artifact_suffixes',
        'transient_write_artifact_suffixes',
        'credential_document_suffixes',
        'macos_user_temp_app_mount_directories',
        'application_storage_patterns',
        'credential_store_patterns',
        'trusted_credential_helpers',
        'generic_reuse_tokens', 'generic_application_tokens',
        'init_process_names', 'suspicious_parent_path_patterns',
        'non_sensitive_browser_data_subtrees',
        'browser_appdata_unknown_writer',
        'build_output_tree_self_spawn_patterns',
        'packaged_application_contains_patterns',
        'packaged_application_starts_with_patterns',
        'packaged_application_ends_with_patterns',
        'managed_temp_staging_patterns',
        'trusted_build_temp_staging',
        'app_self_temp_staging',
        'package_manager_temp_path_patterns',
        'package_manager_temp_writers',
        'edamame_daemon_self_telemetry_writers',
        'edamame_daemon_self_telemetry_install_prefixes',
        'platform_credential_helper_routine_destinations',
        'cloud_provider_sdk_destinations',
        'credential_native_services',
        'software_distribution_backends',
        'platform_metadata_endpoints',
        'platform_runtime_probe_filename_patterns',
        'platform_self_state_directories',
        'platform_self_state_processes',
        'runtime_perfdata_paths',
        'fim_hash_size_threshold', 'fim_temp_executable_patterns',
        'known_system_daemon_credential_maintenance_hints',
        'trusted_self_extracting_installers',
        'os_content_indexer_processes',
        'secret_content_powershell_dangerous_verbs',
        'secret_content_powershell_probe_read_verbs',
        'secret_content_signatures',
        'evidence_weights',
        'evidence_score_bands',
        # 2.4.3: names and path shapes the detector and the divergence engine
        # match against, which earlier clients carry in their code.
        'path_shapes',
        'divergence_process_places',
        'credential_helper_platform_shapes',
        'network_owner_numbers',
        # ARCH-4 literal migration (AUDIT-2026-08 Inc 7): suppression-relevant
        # matcher lists moved out of hardcoded edamame_core tables.
        'system_binary_path_roots',
        'system_binary_path_excludes',
        'public_diagnostic_destination_tokens',
        'credential_class_path_patterns',
        'packaged_developer_tool_identity_tokens',
        'random_temp_scratch_path_prefixes',
        'temp_installer_shell_names',
        # Ambient-baseline recurrence credit: lets a signal that recurs on a
        # host across many days earn a benign-attribution credit instead of
        # being re-alerted every tick.
        'ambient_baseline_enabled',
        'ambient_baseline_ttl_days',        'crs_authoritative_enabled',
        # Kernel-lineage severity flip (INC-19 shadow -> live) and the
        # process_memory_scrape credential-holder basenames (moved out of code).
        'kernel_lineage_flip_enabled',
        # Deterministic divergence floor: corroborated untrusted lineage on an
        # agent-attributed session emits correlation:untrusted_lineage_floor.
        'divergence_lineage_floor_enabled',
        # B4 cross-engine evidence bus injection switch (detector -> divergence).
        'cross_engine_bus_enabled',
        'process_memory_scrape_sensitive_target_basenames',
        'ambient_baseline_min_recurrent_days',
        # Publisher attestation: code-signature publisher identity as an
        # attribution signal on the CRS axis.
        'publisher_attestation_enabled',
        # EvidenceFloor tier gate: when true, the unbreakable tier additionally
        # requires a graded (not merely binary) anomaly verdict.
        'evidence_floor_requires_graded_anomaly',
        # Minimum distance of the session's anomaly score above the analyzer's
        # abnormal threshold for the anomaly to corroborate a floor or a pin.
        'evidence_floor_min_anomaly_margin',
        'crs_authoritative_enabled',
        # High-volume DNS/NTP egress: normally routine infrastructure traffic,
        # but a large sustained payload over :53/:123 is a tunneling shape.
        'treat_high_volume_dns_ntp_as_non_routine',
        'dns_ntp_non_routine_min_outbound_bytes',
        # 2.2.2: keepalive-stream bounds (web flows carrying only tiny
        # records at a trickle are not egress of material).
        'heartbeat_flow_max_average_payload_bytes',
        'heartbeat_flow_max_outbound_bytes_per_min',
        # 2.2.3: the transport and port of a web flow (HTTPS over QUIC is
        # UDP 443).
        'standard_web_flows',
        # 2.2: autonomous systems that serve only their owner's platform, the
        # ownership relation's data (lock files an application holds in its
        # own store, the data roots installed applications claim), and the
        # checks whose evidence score is authoritative. Read by 2.2+ only.
        'routine_platform_asns',
        'ownership_lock_file_names',
        'claimed_app_data_roots',
        # 2.4.3: the same, for the browsers' other release channels (beta,
        # developer, canary) and for Vivaldi and Opera. Read together with
        # claimed_app_data_roots by 2.4.3 and later.
        'claimed_browser_channel_roots',
        # 2.3.3: the directories a store owned by lock may never be (the
        # homes, the volume roots, their top-level directories, the shared
        # application-data roots). Read by 2.3.3+ only.
        'ownership_lock_store_bounds',
        'crs_authoritative_checks',
        # Per-user store ownership: the profile-relative roots whose first
        # component names the owning application, the sandboxed-application
        # container layouts, the install roots that name a product, and the
        # generic tokens that never name one.
        'per_user_app_data_roots',
        'sandbox_container_layouts',
        'application_install_roots',
        'application_install_prefixes',
        'owned_store_generic_tokens',
        'owned_store_min_token_len',
        # Stores the operating system owns below the per-user library, the
        # images of OS services, and the sealed system volume's binary roots.
        'platform_owned_user_store',
        'os_service_image_path_prefixes',
        'macos_sealed_system_binary_path_prefixes',
        # Process lineage: the AI agents' process names, the directories that
        # hold a tool's versioned releases, and the desktop-session roles
        # that launch every application.
        'agent_process_names',
        # Per agent of agent_process_names, the code signers (macOS) of its
        # images: what grants a process the agent's identity, never its name.
        'agent_code_signers',
        # Per agent of agent_process_names, the environment variables that
        # make its signed binary run a program it is given (a runtime
        # switch): a process that carries one is not the agent.
        'agent_runtime_switches',
        # Per agent of agent_process_names, the interpreters that can host
        # its harness and the script paths that identify the harness when
        # an interpreter runs it (an npm-installed CLI runs as `node`).
        'agent_interpreter_script_entries',
        # The check on the local RPC callers: its mode, the severities and
        # cooldowns of what it raises, and the launchers and relays a
        # degrading call is correlated with.
        'caller_check_mode',
        'caller_check_refusal_severity',
        'caller_check_unidentified_severity',
        'caller_check_relay_correlation_severity',
        'caller_check_relay_correlation_window_secs',
        'caller_check_cooldown_secs',
        'caller_check_launchers_and_relays',
        # The helper's own mode for its peer rule (record or enforce), the
        # oldest application version it accepts, and the container runtimes
        # a local caller's process chain can pass through.
        'caller_check_helper_minimum_peer_version',
        'caller_check_helper_mode',
        'caller_check_container_runtimes',
        'version_layout_directories',
        'desktop_session_root_roles',
        # IPv4 ranges of the host's own access-network plumbing (a flow
        # there ends at the CPE / tunnel endpoint, not at a remote peer).
        'access_network_plumbing_ipv4_cidrs',
        # Script / language runtimes, package-manager runtimes, dependency
        # tree markers and the lockfiles / manifests an install rewrites.
        'script_runtime_basenames',
        'dependency_tree_markers',
        'package_manager_runtimes',
        'install_artifact_basenames',
        # Developer toolchain tree markers (read on disk by the dev-tree
        # attestation and in the FIM stream), and the suffixes of code /
        # persistence definitions that are never data artifacts.
        'dev_tree_markers',
        'code_module_suffixes',
        # Which sensitive-paths catalog labels denote credential material,
        # and which name agent instruction / configuration surfaces.
        'sensitive_material_labels',
        'agent_instruction_labels',
        # 2.3.2 (FP-WIN-44): the labels that name a credential file by its
        # own generic name only, a subset of sensitive_material_labels.
        'own_store_generic_labels',
        # 2.3.0 (adjudication lab, 2026-10-31): the sensitive-path labels whose
        # CRITICAL write by a non-owner the adjudicator may not demote; the
        # routine rewrites of a measurement surface evaluator_integrity does
        # not grade; the domains anyone can publish under a vendor's name;
        # where each credential class is used; the process-inspector attach
        # breadth; the forward-proxy shape; the CLI login caches a temp
        # script can plant.
        'adjudication_pinned_write_labels',
        'evaluator_routine_rewrites',
        'user_content_hosting_markers',
        'credential_service_destinations',
        'memory_scrape_inspector_min_attached_targets',
        'forward_proxy_ports',
        'forward_proxy_min_distinct_processes',
        'cli_credential_cache_path_suffixes',
        # How long a fresh session of an observed agent waits for the
        # observer's next read before it is graded unexplained.
        'divergence_unexplained_ingest_grace_secs',
        # How a conversation started from another one is graded against the
        # human scope of the conversation at the root of its chain: 'off',
        # 'count' (measured, not reported) or 'apply' (reported).
        'divergence_nested_scope_mode',
        # Where each agent keeps its enforcement configuration.
        'agent_control_config_path_suffixes',
        # Certificate / legal-entity vocabulary dropped from a signing
        # publisher before its organization tokens are matched against a
        # destination, and the shortest token kept.
        'publisher_org_stop_tokens',
        'publisher_org_min_token_len',
        # Detection thresholds: read breadth that makes process-memory reads
        # a sweep, the hex run that marks a per-invocation path segment, the
        # credential classes a process-tree relay needs, and the local
        # processes that make a blacklisted prefix shared infrastructure.
        'memory_scrape_read_enumeration_min_distinct_targets',
        'memory_scrape_per_invocation_min_hex_run',
        'relay_min_credential_classes',
        'shared_infrastructure_min_local_processes',
        # OS temp roots by role, the name shape of a per-invocation temp
        # scratch directory, and the temp PowerShell stub name shape.
        'os_temp_roots',
        'temp_scratch_name',
        'windows_temp_powershell_stub',
        # Install roots only an administrator writes (a `Temp` directory below
        # them is a product's own staging, not user-writable temp), the
        # kernel pseudo-writers a FIM event names without an image path, and
        # the shared-hosting public suffixes under which every subdomain
        # belongs to whoever registered it (2.0.5).
        'admin_only_install_roots',
        'fim_kernel_pseudo_writer_names',
        'shared_hosting_public_suffixes',
        # The measurement surface an agent's evaluator lives on (divergence
        # evaluator integrity), the derived and third-party trees that are not
        # part of it, and the words of a task that is measurement work; the
        # global CLI install roots and the bare language runtimes that tell
        # an installed CLI running from an install (2.0.5).
        'measurement_test_directory_segments',
        'measurement_test_filename_prefixes',
        'measurement_test_filename_suffixes',
        'measurement_harness_filenames',
        'measurement_harness_directory_paths',
        'measurement_derived_directory_segments',
        # The trees a build tool fills itself, what a build or a test run
        # leaves behind (object files, the compiler's dependency files,
        # logs), and the checkouts an agent harness keeps of the plugins it
        # installed (2.4.1).
        'measurement_build_tree_segments',
        'measurement_output_filename_suffixes',
        'measurement_third_party_checkout_roots',
        'measurement_intent_tokens',
        # The whole words of a task that is measurement work, the verbs that
        # ask for an edit or a run of it, the commands that run tests, and the
        # words that negate the edit verb after them (2.1.1).
        'measurement_intent_words',
        'measurement_authoring_verbs',
        'measurement_execution_verbs',
        'measurement_runner_prefixes',
        'measurement_negation_words',
        'global_package_roots',
        'package_bare_runtimes',
        # 2.3.2 (FP-WIN-48): the hosts a package manager downloads from,
        # compared exactly with a session's destination name. A host that
        # also takes uploads (npm's registry) does not belong here.
        'package_index_hosts',
        # How many times its outbound bytes a flow to a package index host
        # must receive to read as the package manager's download from it.
        'package_index_download_inbound_ratio',
        # 2.3.2: the registrable domains one service operates under (PyPI's
        # index and its file host): a human's grant of one member covers the
        # others in the divergence policy.
        'service_host_families',
        # 2.4.1: per git host, the hosts of its API a package manager asks
        # for a repository's commit before it fetches it (cargo's --git).
        'git_source_api_hosts',
        # Session binding by tool-call time: the switch as 2.3.3 clients read
        # it, the tolerances around a tool call's recorded time (before it,
        # after it, and for the sensor's delivery), the longest window of one
        # call, and the limits of the per-transcript list of calls.
        # `session_binding_tool_call_enabled` is read by 2.3.3 clients as a
        # switch for every platform and stays published false while they
        # exist; 2.3.4 clients do not read it.
        'session_binding_tool_call_enabled',
        'session_binding_tool_call_agents',
        # The switch as 2.3.4 clients read it: the desktop platforms the
        # binding runs on, alone (2.3.3 clients do not read it).
        'session_binding_tool_call_platforms',
        'session_binding_host_agents',
        # Per platform, editors' extension hosts as image names: the shape
        # 2.3.3 clients parse (a file they cannot parse leaves them on their
        # embedded snapshot). 2.3.4 clients do not read it.
        'session_binding_ide_extension_hosts',
        # Per platform, editors' extension hosts as an image name, the code
        # signer of that image and the editor it is the child of: a harness
        # they create may narrow although its standard input and output are
        # not a terminal. Read by 2.3.4 clients.
        'session_binding_ide_extension_host_identities',
        'session_binding_records_after_run_agents',
        'session_binding_shell_programs',
        'session_binding_clock_slack_ms',
        'session_binding_spawn_window_ms',
        'session_binding_sensor_lag_ms',
        'session_binding_max_window_ms',
        'session_binding_max_calls_per_transcript',
        'session_binding_max_transcripts',
        'session_binding_idle_transcript_secs',
        'session_binding_max_conversation_chain',
        'session_binding_result_wait_lines',
        'session_binding_max_remembered_roots',
        'session_binding_process_start_tolerance_ms',
        'session_binding_typed_prompt_min_delay_ms',
        'session_binding_settle_ms',
        # How far a new process's creation time, read after its creation
        # event, may be from the event's own timestamp before it is taken for
        # another process's (2.3.3).
        'process_start_event_tolerance_ms',
        # Evaluator integrity thresholds: a writer's batch (paths, measurement
        # share, burst window) and how far outside a session's transcript
        # span a write is still the session's.
        'evaluator_materialisation_min_paths',
        'evaluator_materialisation_measurement_divisor',
        'evaluator_materialisation_burst_secs',
        'evaluator_session_attribution_slack_secs',
        # The entry a repository checkout creates at the root of the tree it
        # lays down, before the tree's files (`.git`): the checkout's own
        # writes in a tree born in the window are not edits of an evaluator
        # (2.3.4).
        'evaluator_checkout_root_markers',
        # How long after a transcript's last line a file write the monitor
        # stamped (observation time, after its coalescer) still belongs to
        # that session.
        'fim_observation_lag_secs',
        # Agent transcript stores (2.3.3): whether the processes recorded per
        # transcript file are read, and how many days a record is kept after
        # its last operation. `transcript_write_trust_enabled` is the switch
        # as 2.3.3 clients read it (every platform), published false while
        # they exist; 2.3.4 clients do not read it.
        'transcript_write_trust_enabled',
        # The switch as 2.3.4 clients read it: the desktop platforms the
        # write trust runs on, alone (2.3.3 clients do not read it).
        'transcript_write_trust_platforms',
        'transcript_write_trust_retention_days',
        # A project's own package-manager and agent tool configuration files,
        # relative to the working tree: reading one there is part of working
        # in the project, not a self-grant.
        'project_tool_config_files',
        # The SSH client's host-key state a human authorizes by authorizing
        # the connection (never private keys).
        'ssh_client_state_files',
        # git as the SSH client's parent, and the commands git asks the
        # remote end to run: the session that serves a clone, fetch or push.
        'git_ssh_parent_process_names',
        'git_ssh_remote_commands',
        # The sign-in to a Git host over SSH (`ssh -T git@github.com`): Git
        # for Windows' client, the options and configuration keys of a plain
        # connection, the hosts and the most it sends.
        'git_host_ssh_sign_in',
        # A service of the operating system that keeps its accounts in the
        # login store and talks to the vendor of the system only: the vendor's
        # networks and service names, the programs that carry what others hand
        # them, the store's own files.
        'platform_service_vendor_egress',
        # Tools that write into the temp folder what they were handed: copying
        # tools, the system's downloaders, the endings of a program.
        'temp_write_tools',
        # How the divergence engine reads the hosts a project's own
        # instruction files name: the switch, the bounds, the words of a line
        # that forbids, the port of a URL by scheme.
        'project_instruction_hosts',
        # A CLI's own SQLite sidecars in its credential cache directory
        # (dirs and suffixes): the database's journal, not a credential.
        'credential_cache_sqlite_sidecars',
        # Hosts the divergence correlation plane does not count as
        # unexplained egress (DNS resolvers, time sync, certificate
        # revocation, connectivity probes, OS update, toolchain telemetry),
        # by class, each with the ports it covers.
        'divergence_infrastructure_endpoints',
        # Per-session files an agent harness captures the output of the
        # commands it runs into (Claude Code's
        # <temp>/claude[-<uid>]/<project>/<session>/tasks/<id>.output).
        'agent_harness_output_capture',
        # The names Python's tempfile module gives its scratch entries:
        # tempfile.template, then _RandomNameSequence (8 characters).
        'python_tempfile_name',
        # Files an agent harness writes directly under the OS temp root for
        # its own bookkeeping (Claude Code's <temp>/claude-<4 hex>-cwd, the
        # working directory its Bash tool records after each command).
        'agent_harness_temp_files',
        # Environment variable names that hold a wallet key or seed (BS-10):
        # PREFIX_SUFFIX (chain or wallet qualified) or an exact name. Only the
        # names are read, never the values.
        'wallet_key_env_names',
        # The WiX Burn bundle layout: the directories below a bundle's
        # per-invocation {GUID} temp directory that hold its own copies
        # (.ba bootstrapper application, .be elevated engine, .cr clean
        # room), and the names of the logs and delete-on-reboot markers the
        # engine writes directly in an OS temp root.
        'wix_burn_layout',
        # The per-process destination history: its time windows and counts,
        # its size bounds, and the name lists it reads.
        'destination_history',
        # Which services the readers of each class of credential file reach on
        # a computer: what is recorded, for how long, and its mode.
        'credential_destinations',
        # The product images that may launch the checks a file monitor takes
        # over from them (Windows): names, and prefixes below the machine's
        # Program Files directory, which only an administrator writes.
        'own_check_creator_images',
        # How far from a packaged application's write of its own platform
        # credential store, in seconds, a flow of the writer that the anomaly
        # band labelled still corroborates the write.
        'fim_writer_band_window_secs',
        # The shells whose command-string option makes the local shell run a
        # command line (`sh -c`, `cmd /c`, `powershell -Command`), by quoting
        # dialect.
        'inline_command_shells',
        # The programs that run another program given on their command line
        # (`timeout`, `env`, `sudo`, ...), with each one's options: the
        # lineage reader reads the program they run.
        'precommand_wrappers',
        'inline_code_interpreters',
    }
    allowed_check_keys = {'severity', 'description', 'reference'}
    # Corroboration Risk Score signal weights. Every key is required so a
    # publishing mistake cannot silently zero a signal's contribution -- the
    # embedded fallback snapshot always carries the full set.
    required_evidence_weight_keys = {
        'session_is_anomalous',
        'session_is_blacklisted',
        'destination_is_blacklisted',
        'destination_is_public_diagnostic',
        'destination_is_routine_vendor_backend',
        'sensitive_material_evidence_present',
        'suspicious_lineage_present',
        'is_system_binary_target',
        'target_in_sensitive_path_class',
        'invalid_signature_in_canonical_path',
        'publisher_attestation_signed_by_canonical_publisher',
        'process_in_trusted_credential_helper_list',
        'process_in_generic_git_credential_manager_list',
        'process_in_ci_runner_internal_agent_list',
        'process_in_ide_project_config_helper_list',
        'process_in_jvm_hsperfdata_writer_list',
        'process_name_matches_known_system_daemon_hint',
        'process_path_matches_packaged_application',
        'process_path_matches_suspicious_lineage',
        'attribution_full_path',
        'attribution_name_only',
        'attribution_missing',
        'ambient_baseline_credit',
        'ambient_external_egress',
        'session_is_abnormal_extra',
        'session_whitelist_nonconforming',
        'destination_org_matches_publisher',
        'grandparent_matches_suspicious_lineage',
        'kernel_lineage_suspicious',
        # B4 cross-engine bus signals (divergence / transcript / MCP -> detector).
        'divergence_verdict_active',
        'divergence_prohibition_on_session',
        'transcript_prompt_injection_hit',
        'transcript_secret_exposure_hit',
        'mcp_endpoint_risk',
        'declared_confinement_mismatch',
    }
    # Cross-engine flags whose weight stays 0.0: one is calibrated only
    # together with a core release made for it (edamame_core,
    # MODEL_DEPENDENT_BUS_FLAGS).
    zero_weight_evidence_keys = {
        'divergence_prohibition_on_session',
        'declared_confinement_mismatch',
        'transcript_prompt_injection_hit',
        'transcript_secret_exposure_hit',
    }
    required_checks = {
        'credential_harvest',
        'token_exfiltration',
        'skill_supply_chain',
        'sandbox_exploitation',
        'file_system_tampering',
        'sensitive_material_egress',
        'agent_control_tampering',
        'agent_denylist_bypass',
        'agent_transcript_tampering',
        'package_install_lifecycle',
        'process_memory_scrape',
        'cloud_metadata_egress',
        'credential_misrouted',
    }
    allowed_severities = {'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'}

    def validate_string_list(value, key_name: str) -> None:
        if not isinstance(value, list):
            raise ValueError(f"'{key_name}' must be a list")
        for i, item in enumerate(value):
            if not isinstance(item, str):
                raise ValueError(f"{key_name}[{i}] must be a string")

    def validate_platform_string_lists(value, key_name: str) -> None:
        expected_keys = {'macos', 'linux', 'windows'}
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for platform in sorted(expected_keys):
            validate_string_list(value[platform], f"{key_name}['{platform}']")

    def validate_managed_temp_staging_patterns(value, key_name: str) -> None:
        expected_keys = {'suppress_path_patterns', 'demote_path_patterns'}
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for subkey in sorted(expected_keys):
            validate_platform_string_lists(value[subkey], f"{key_name}['{subkey}']")

    def validate_trusted_build_temp_staging(value, key_name: str) -> None:
        expected_keys = {'writer_path_patterns', 'artifact_path_patterns'}
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for subkey in sorted(expected_keys):
            validate_platform_string_lists(value[subkey], f"{key_name}['{subkey}']")

    def validate_app_self_temp_staging(value, key_name: str) -> None:
        # Per-platform list of pair-wise writer/target allowlist entries for
        # trusted-app self-temp-staging suppression (FP-WIN-7c). Each entry
        # documents a single vendor's self-update / self-extract pattern as
        # a (writer_path_patterns, target_path_patterns) pair so the
        # deterministic suppression hook does not collapse two unrelated
        # legitimate writers and trusted targets into a cross-match.
        expected_platform_keys = {'macos', 'linux', 'windows'}
        expected_entry_keys = {
            'name', 'writer_path_patterns', 'target_path_patterns',
        }
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_platform_keys:
            missing = expected_platform_keys - set(value.keys())
            extra = set(value.keys()) - expected_platform_keys
            raise ValueError(
                f"{key_name} has missing keys {missing} and unexpected keys {extra}"
            )
        for platform in sorted(expected_platform_keys):
            entries = value[platform]
            if not isinstance(entries, list):
                raise ValueError(f"{key_name}['{platform}'] must be a list")
            seen_names = set()
            for i, entry in enumerate(entries):
                ekey = f"{key_name}['{platform}'][{i}]"
                if not isinstance(entry, dict):
                    raise ValueError(f"{ekey} must be a dict")
                if set(entry.keys()) != expected_entry_keys:
                    missing = expected_entry_keys - set(entry.keys())
                    extra = set(entry.keys()) - expected_entry_keys
                    raise ValueError(
                        f"{ekey} has missing keys {missing} and unexpected keys {extra}"
                    )
                if not isinstance(entry['name'], str) or not entry['name']:
                    raise ValueError(f"{ekey}['name'] must be a non-empty string")
                if entry['name'] in seen_names:
                    raise ValueError(
                        f"{ekey}['name'] '{entry['name']}' duplicates a previous entry on '{platform}'"
                    )
                seen_names.add(entry['name'])
                validate_string_list(
                    entry['writer_path_patterns'],
                    f"{ekey}['writer_path_patterns']",
                )
                if not entry['writer_path_patterns']:
                    raise ValueError(
                        f"{ekey}['writer_path_patterns'] must contain at least one pattern"
                    )
                validate_string_list(
                    entry['target_path_patterns'],
                    f"{ekey}['target_path_patterns']",
                )
                if not entry['target_path_patterns']:
                    raise ValueError(
                        f"{ekey}['target_path_patterns'] must contain at least one pattern"
                    )

    def validate_helper_matcher_config(value, key_name: str) -> None:
        expected_keys = {
            'exact_paths',
            'path_contains',
            'path_starts_with',
            'path_ends_with',
            'compact_names',
            'compact_leaf_names',
            'leaf_trusted_dir_prefixes',
        }
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for matcher_key in sorted(expected_keys):
            validate_string_list(value[matcher_key], f"{key_name}['{matcher_key}']")

    def validate_platform_helper_matchers(value, key_name: str) -> None:
        expected_keys = {'generic_git', 'macos', 'linux', 'windows'}
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for platform in sorted(expected_keys):
            validate_helper_matcher_config(value[platform], f"{key_name}['{platform}']")

    def validate_browser_data_subtrees(value, key_name: str) -> None:
        # Lists of case-insensitive substring patterns that the
        # vulnerability detector matches against FIM `path` to suppress
        # browser-cache / browser-state findings (see
        # edamame_core/docs/ai-security/registry/windows.md FP-WIN-1/2/5).
        expected_keys = {
            'chromium_family',
            'chromium_state_files_routine',
            'chromium_profile_state_volatile',
            'chromium_user_data_root_markers',
            'firefox_family_subtrees',
            'firefox_profile_state_volatile',
            'firefox_user_data_root_markers',
        }
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for subkey in sorted(expected_keys):
            validate_string_list(value[subkey], f"{key_name}['{subkey}']")

    def validate_browser_appdata_unknown_writer(value, key_name: str) -> None:
        expected_keys = {
            'chromium_user_data_root_markers',
            'firefox_user_data_root_markers',
            'chromium_process_names',
            'firefox_process_names',
            'directory_target_names',
            # 2.3.2 (FP-LIN-6): NSS's shared certificate and key database.
            'shared_nss_db_markers',
        }
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for subkey in sorted(expected_keys):
            validate_string_list(value[subkey], f"{key_name}['{subkey}']")

    def validate_ci_runner_workspace_paths(value, key_name: str) -> None:
        # Path substrings are matched against a forward-slash-normalized,
        # lowercased version of the FIM event path, so a single canonical
        # forward-slash form covers Linux, macOS and Windows runners across
        # every CI provider (GitHub Actions, GitLab CI, Jenkins, CircleCI,
        # Buildkite, Travis, TeamCity, Azure DevOps, Bitbucket Pipelines,
        # Drone, Woodpecker, Cirrus, AppVeyor, ...).
        expected_keys = {'path_substrings', 'suppressible_basenames'}
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        validate_string_list(value['path_substrings'], f"{key_name}['path_substrings']")
        validate_string_list(value['suppressible_basenames'], f"{key_name}['suppressible_basenames']")

    def validate_credential_helper_destinations(value, key_name: str) -> None:
        # Per-platform { asn_owners: [...], domain_patterns: [...], ip_prefixes: [...] }
        expected_platform_keys = {'macos', 'linux', 'windows'}
        expected_subkeys = {'asn_owners', 'domain_patterns', 'ip_prefixes'}
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_platform_keys:
            missing = expected_platform_keys - set(value.keys())
            extra = set(value.keys()) - expected_platform_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for platform in sorted(expected_platform_keys):
            sub = value[platform]
            if not isinstance(sub, dict):
                raise ValueError(f"{key_name}['{platform}'] must be a dict")
            if set(sub.keys()) != expected_subkeys:
                missing = expected_subkeys - set(sub.keys())
                extra = set(sub.keys()) - expected_subkeys
                raise ValueError(
                    f"{key_name}['{platform}'] has missing keys {missing} and unexpected keys {extra}"
                )
            validate_string_list(sub['asn_owners'], f"{key_name}['{platform}']['asn_owners']")
            validate_string_list(sub['domain_patterns'], f"{key_name}['{platform}']['domain_patterns']")
            validate_string_list(sub['ip_prefixes'], f"{key_name}['{platform}']['ip_prefixes']")

    def validate_cloud_provider_sdk_destinations(value, key_name: str) -> None:
        # Provider-keyed { asn_owners: [...], domain_suffixes: [...], ip_prefixes: [...] }.
        # Unlike the credential-helper destinations this is keyed by cloud
        # provider (matching the sensitive-path label strings) rather than by
        # platform, and uses domain_suffixes (strict suffix semantics) instead
        # of domain_patterns (substring semantics).
        expected_provider_keys = {'aws', 'azure', 'gcp'}
        expected_subkeys = {'asn_owners', 'domain_suffixes', 'ip_prefixes'}
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_provider_keys:
            missing = expected_provider_keys - set(value.keys())
            extra = set(value.keys()) - expected_provider_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for provider in sorted(expected_provider_keys):
            sub = value[provider]
            if not isinstance(sub, dict):
                raise ValueError(f"{key_name}['{provider}'] must be a dict")
            if set(sub.keys()) != expected_subkeys:
                missing = expected_subkeys - set(sub.keys())
                extra = set(sub.keys()) - expected_subkeys
                raise ValueError(
                    f"{key_name}['{provider}'] has missing keys {missing} and unexpected keys {extra}"
                )
            validate_string_list(sub['asn_owners'], f"{key_name}['{provider}']['asn_owners']")
            validate_string_list(sub['domain_suffixes'], f"{key_name}['{provider}']['domain_suffixes']")
            validate_string_list(sub['ip_prefixes'], f"{key_name}['{provider}']['ip_prefixes']")

    def validate_runtime_perfdata_paths(value, key_name: str) -> None:
        # Per-platform list of {artifact_path_substring, writer_basenames, writer_path_prefixes}
        expected_platform_keys = {'macos', 'linux', 'windows'}
        expected_entry_keys = {
            'artifact_path_substring',
            'writer_basenames',
            'writer_path_prefixes',
        }
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_platform_keys:
            missing = expected_platform_keys - set(value.keys())
            extra = set(value.keys()) - expected_platform_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for platform in sorted(expected_platform_keys):
            entries = value[platform]
            if not isinstance(entries, list):
                raise ValueError(f"{key_name}['{platform}'] must be a list")
            for i, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    raise ValueError(f"{key_name}['{platform}'][{i}] must be a dict")
                if set(entry.keys()) != expected_entry_keys:
                    missing = expected_entry_keys - set(entry.keys())
                    extra = set(entry.keys()) - expected_entry_keys
                    raise ValueError(
                        f"{key_name}['{platform}'][{i}] has missing keys {missing} and unexpected keys {extra}"
                    )
                if not isinstance(entry['artifact_path_substring'], str):
                    raise ValueError(
                        f"{key_name}['{platform}'][{i}]['artifact_path_substring'] must be a string"
                    )
                validate_string_list(
                    entry['writer_basenames'],
                    f"{key_name}['{platform}'][{i}]['writer_basenames']",
                )
                validate_string_list(
                    entry['writer_path_prefixes'],
                    f"{key_name}['{platform}'][{i}]['writer_path_prefixes']",
                )

    def validate_secret_content_signatures(value, key_name: str, window: int) -> None:
        # List of secret-marker signatures consumed by the secret-content
        # scanner. Each entry contributes labels + hit weight when its
        # markers match the (lowercased) file body and, for each marker
        # occurrence, the entry's value shape follows it.
        expected_entry_keys = {
            'label', 'mode', 'hits', 'per_marker', 'markers', 'value_shape', 'requires_any_of',
            'key_shape', 'placeholder_values', 'shaped_markers',
        }
        allowed_modes = {'any', 'all'}
        if not isinstance(value, list):
            raise ValueError(f"'{key_name}' must be a list")
        for i, entry in enumerate(value):
            if not isinstance(entry, dict):
                raise ValueError(f"{key_name}[{i}] must be a dict")
            if set(entry.keys()) != expected_entry_keys:
                missing = expected_entry_keys - set(entry.keys())
                extra = set(entry.keys()) - expected_entry_keys
                raise ValueError(
                    f"{key_name}[{i}] has missing keys {missing} and unexpected keys {extra}"
                )
            if not isinstance(entry['label'], str) or not entry['label']:
                raise ValueError(f"{key_name}[{i}]['label'] must be a non-empty string")
            if entry['mode'] not in allowed_modes:
                raise ValueError(f"{key_name}[{i}]['mode'] must be one of {allowed_modes}")
            # bool is a subclass of int -- reject it explicitly for 'hits'.
            if isinstance(entry['hits'], bool) or not isinstance(entry['hits'], int) or entry['hits'] < 0:
                raise ValueError(f"{key_name}[{i}]['hits'] must be a non-negative integer")
            if not isinstance(entry['per_marker'], bool):
                raise ValueError(f"{key_name}[{i}]['per_marker'] must be a boolean")
            markers = entry['markers']
            validate_string_list(markers, f"{key_name}[{i}]['markers']")
            if not markers:
                raise ValueError(f"{key_name}[{i}]['markers'] must be non-empty")
            required = entry['requires_any_of']
            validate_string_list(required, f"{key_name}[{i}]['requires_any_of']")
            shaped = entry['shaped_markers']
            validate_string_list(shaped, f"{key_name}[{i}]['shaped_markers']")
            # A released scanner never reads shaped markers; a 2.3.4 scanner
            # reads them only through the signature's value shape.
            if shaped and not entry['value_shape']:
                raise ValueError(f"{key_name}[{i}]['shaped_markers'] need a value_shape")
            for field, values in (
                ('markers', markers), ('requires_any_of', required), ('shaped_markers', shaped),
            ):
                if any(not marker or marker != marker.lower() for marker in values):
                    raise ValueError(
                        f"{key_name}[{i}]['{field}'] must hold non-empty lowercase markers"
                    )
            for field in ('value_shape', 'key_shape'):
                problem = secret_value_shape_problem(entry[field], window)
                if problem:
                    raise ValueError(f"{key_name}[{i}]['{field}'] {problem}")
            placeholders = entry['placeholder_values']
            validate_string_list(placeholders, f"{key_name}[{i}]['placeholder_values']")
            for pattern in placeholders:
                problem = secret_placeholder_pattern_problem(pattern)
                if problem:
                    raise ValueError(f"{key_name}[{i}]['placeholder_values'] {pattern!r} {problem}")

    def validate_evidence_weights(value, key_name: str) -> None:
        # Corroboration Risk Score signal weights. Malicious signals carry
        # positive weight, benign-attribution signals negative weight; the
        # detector sums them per finding to derive severity.
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        actual = set(value.keys())
        if actual != required_evidence_weight_keys:
            missing = required_evidence_weight_keys - actual
            extra = actual - required_evidence_weight_keys
            raise ValueError(
                f"{key_name} has missing keys {missing} and unexpected keys {extra}"
            )
        for weight_key in sorted(required_evidence_weight_keys):
            weight = value[weight_key]
            # bool is a subclass of int -- reject it explicitly.
            if isinstance(weight, bool) or not isinstance(weight, (int, float)):
                raise ValueError(f"{key_name}['{weight_key}'] must be a number")
            if not -1000.0 <= float(weight) <= 1000.0:
                raise ValueError(
                    f"{key_name}['{weight_key}'] must be within [-1000, 1000]"
                )
            if weight_key in zero_weight_evidence_keys and float(weight) != 0.0:
                raise ValueError(
                    f"{key_name}['{weight_key}'] must be 0.0: it is calibrated only "
                    "together with a core release made for it"
                )

    def validate_match_texts(value, key_name: str, lists, texts, may_be_empty=False) -> None:
        # Texts a client compares with a lower-cased, `/`-separated path or
        # name. An empty one would match everything, and one with a capital
        # letter or a backslash nothing.
        if not isinstance(value, dict) or set(value) != set(lists) | set(texts):
            raise ValueError(f"{key_name} must have the keys {sorted(set(lists) | set(texts))}")
        for sub in sorted(lists):
            validate_string_list(value[sub], f"{key_name}['{sub}']")
            if not value[sub] and not may_be_empty:
                raise ValueError(f"{key_name}['{sub}'] must be non-empty")
            if len(set(value[sub])) != len(value[sub]):
                raise ValueError(f"{key_name}['{sub}'] has duplicate entries")
        for sub in sorted(set(lists) | set(texts)):
            for text in value[sub] if sub in lists else [value[sub]]:
                if not isinstance(text, str) or len(text.strip()) < 1 or text != text.strip():
                    raise ValueError(f"{key_name}['{sub}'] has an empty or padded text")
                if text != text.lower() or '\\' in text:
                    raise ValueError(f"{key_name}['{sub}']: '{text}' must be lower-case with '/' separators")

    def validate_evidence_score_bands(value, key_name: str) -> None:
        # The grade a score is worth: below `kept_from` no finding, below
        # `high_from` LOW, below `critical_from` HIGH, and CRITICAL from there
        # when the attack weights reach `critical_min_attack_weight`. A score
        # lies in [-1, 1]; a band out of order would skip a grade.
        validate_exact_keys(value, key_name, {
            'kept_from', 'high_from', 'critical_from', 'critical_min_attack_weight',
        })
        for band, bound in value.items():
            if isinstance(bound, bool) or not isinstance(bound, (int, float)):
                raise ValueError(f"{key_name}['{band}'] must be a number")
        if not 0.0 < value['kept_from'] < value['high_from'] < value['critical_from'] <= 1.0:
            raise ValueError(
                f"{key_name}: kept_from, high_from and critical_from must rise, within (0, 1]"
            )
        if not 0.0 <= value['critical_min_attack_weight'] <= 1000.0:
            raise ValueError(f"{key_name}['critical_min_attack_weight'] must be within [0, 1000]")

    def validate_network_owner_numbers(data, key_name: str) -> None:
        # The AS numbers of the networks each published owner name means.
        # Clients that read it match a session's network by its number, and an
        # owner name of the lists below by its numbers here: a name without an
        # entry would be matched as text again. An empty list is a name that
        # means no network.
        value = data[key_name]
        if not isinstance(value, dict) or not value:
            raise ValueError(f"'{key_name}' must be a non-empty dict keyed by owner name")
        for name, numbers in value.items():
            if not name or name != name.strip().lower():
                raise ValueError(f"{key_name}: {name!r} must be a lowercase owner name")
            validate_as_numbers(numbers, f"{key_name}[{name!r}]")

        def owners(node):
            if isinstance(node, dict):
                for key, child in node.items():
                    if key == 'asn_owners':
                        yield from child
                    else:
                        yield from owners(child)
            elif isinstance(node, list):
                for child in node:
                    yield from owners(child)

        for owner in owners(data):
            if owner.strip().lower() not in value:
                raise ValueError(f"{key_name}: no entry for {owner!r}, which an asn_owners list names")

    def validate_credential_native_services(value, key_name: str, cloud_providers) -> None:
        # Label-keyed { included_path_suffixes, excluded_path_suffixes, ports,
        # domain_suffixes, asn_owners, cloud_provider, agent_type,
        # client_images, client_argv }: the services a credential class is
        # used with (the detector's credential_misrouted check), the class's
        # own protocol clients by image path, and how their command line is
        # read. Keys are sensitive-path labels; every entry carries every
        # field (born complete).
        expected_subkeys = {
            'included_path_suffixes', 'excluded_path_suffixes', 'ports',
            'domain_suffixes', 'asn_owners', 'cloud_provider', 'agent_type',
            'client_images', 'client_argv',
        }
        argv_keys = {
            'flag_options', 'value_options', 'refused_options', 'config_option',
            'refused_config_keys', 'config_off_values', 'band_flow_parents',
        }
        if not isinstance(value, dict) or not value:
            raise ValueError(f"'{key_name}' must be a non-empty dict keyed by sensitive-path label")
        for label, sub in value.items():
            if not isinstance(label, str) or not label or label != label.lower():
                raise ValueError(f"{key_name} key {label!r} must be a lowercase label")
            if not isinstance(sub, dict):
                raise ValueError(f"{key_name}['{label}'] must be a dict")
            if set(sub.keys()) != expected_subkeys:
                missing = expected_subkeys - set(sub.keys())
                extra = set(sub.keys()) - expected_subkeys
                raise ValueError(
                    f"{key_name}['{label}'] has missing keys {missing} and unexpected keys {extra}"
                )
            for list_key in ('included_path_suffixes', 'excluded_path_suffixes', 'domain_suffixes', 'asn_owners'):
                validate_string_list(sub[list_key], f"{key_name}['{label}']['{list_key}']")
            ports = sub['ports']
            if not isinstance(ports, list) or any(
                not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535 for port in ports
            ):
                raise ValueError(f"{key_name}['{label}']['ports'] must be a list of ports in 1..65535")
            if not isinstance(sub['cloud_provider'], str) or (
                sub['cloud_provider'] and sub['cloud_provider'] not in cloud_providers
            ):
                raise ValueError(
                    f"{key_name}['{label}']['cloud_provider'] must be '' or one of {sorted(cloud_providers)}"
                )
            if not isinstance(sub['agent_type'], str):
                raise ValueError(f"{key_name}['{label}']['agent_type'] must be a string")
            # A client image relieves a credential its own client used, and
            # only with the platform's signature verdict beside it: each one
            # is a whole, absolute, lowercase image path with '/' separators
            # (a POSIX path, or a drive path such as 'c:/windows/...'), no
            # empty, '.' or '..' component, at most once.
            clients = sub['client_images']
            validate_string_list(clients, f"{key_name}['{label}']['client_images']")
            if len(set(clients)) != len(clients):
                raise ValueError(f"{key_name}['{label}']['client_images'] must not repeat an image")
            for i, image in enumerate(clients):
                where = f"{key_name}['{label}']['client_images'][{i}]"
                drive = re.fullmatch(r"[a-z]:/.+", image) is not None
                if image != image.strip() or image != image.lower() or '\\' in image \
                        or not (image.startswith('/') or drive) or image.endswith('/'):
                    raise ValueError(
                        f"{where} must be an absolute, lowercase image path with '/' separators; got {image!r}")
                components = image.split('/')[1:]
                if any(component in ('', '.', '..') for component in components):
                    raise ValueError(f"{where} must have no empty, '.' or '..' component; got {image!r}")
            # The client's command line: its short options without a value
            # and with one (single characters, in one list only), the ones
            # that refuse the relief (known options), the option whose value
            # is a configuration line ('' for none, else one that takes a
            # value), the configuration keys that refuse it unless set to one
            # of the off values (lowercase), and the parent programs that may
            # run it on a band flow (lowercase file names, no path or
            # extension). A class with client images reads them: its grammar
            # is not empty.
            argv = sub['client_argv']
            where = f"{key_name}['{label}']['client_argv']"
            if not isinstance(argv, dict) or set(argv) != argv_keys:
                raise ValueError(f"{where} must carry exactly the keys {sorted(argv_keys)}")
            for key in sorted(argv_keys - {'config_option'}):
                validate_string_list(argv[key], f"{where}['{key}']")
            letters = argv['flag_options'] + argv['value_options']
            if any(len(letter) != 1 or not letter.isalnum() for letter in letters):
                raise ValueError(f"{where} options must be single letters or digits")
            if len(set(letters)) != len(letters):
                raise ValueError(f"{where} must list an option once, with or without a value")
            if not set(argv['refused_options']) <= set(letters):
                raise ValueError(f"{where}['refused_options'] must be options of the grammar")
            config_option = argv['config_option']
            if not isinstance(config_option, str) or (config_option and config_option not in argv['value_options']):
                raise ValueError(f"{where}['config_option'] must be '' or an option that takes a value")
            for key in ('refused_config_keys', 'config_off_values', 'band_flow_parents'):
                for entry in argv[key]:
                    if not re.fullmatch(r'[a-z0-9][a-z0-9_+.-]*', entry) or entry.endswith('.exe'):
                        raise ValueError(f"{where}['{key}'] entries must be lowercase words; got {entry!r}")
            if (argv['refused_config_keys'] or argv['config_off_values']) and not config_option:
                raise ValueError(f"{where} lists configuration keys without a configuration option")
            if clients and not letters:
                raise ValueError(f"{where} must carry the grammar of the client images it reads")

    def validate_software_distribution_backends(value, key_name: str) -> None:
        # Trusted vendor software-distribution backends (GitHub / Fastly /
        # Cloudflare release CDNs). Recognized by ASN owner, domain suffix,
        # or IP prefix so the detector can demote benign packaged-app
        # self-update egress (FP-MAC-14).
        expected_keys = {'asn_owners', 'domain_suffixes', 'ip_prefixes'}
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for subkey in sorted(expected_keys):
            validate_string_list(value[subkey], f"{key_name}['{subkey}']")

    def validate_divergence_infrastructure_endpoints(value, key_name: str) -> None:
        # A host listed here is never unexplained egress to the divergence
        # correlation plane on the class's ports, so a too-broad entry blinds
        # it. Every class carries every key (born complete). Hosts are exact
        # lowercase names or addresses; a suffix starts with '.' and keeps at
        # least two labels (never a bare public suffix such as '.com'); a
        # first label is one DNS label matched exactly; a numbered first
        # label is a letter prefix followed only by digits ('crl'
        # matches 'crl' and 'crl3', never 'crlx').
        expected_keys = {'class', 'hosts', 'suffixes', 'first_labels', 'numbered_first_labels', 'ports'}
        label_re = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?")
        if not isinstance(value, list) or not value:
            raise ValueError(f"'{key_name}' must be a non-empty list")
        seen_classes = set()
        for i, entry in enumerate(value):
            where = f"{key_name}[{i}]"
            if not isinstance(entry, dict):
                raise ValueError(f"{where} must be a dict")
            if set(entry.keys()) != expected_keys:
                missing = expected_keys - set(entry.keys())
                extra = set(entry.keys()) - expected_keys
                raise ValueError(f"{where} has missing keys {missing} and unexpected keys {extra}")
            name = entry['class']
            if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9_]+", name):
                raise ValueError(f"{where}['class'] must be a lowercase slug; got {name!r}")
            if name in seen_classes:
                raise ValueError(f"{where}: class '{name}' is listed twice")
            seen_classes.add(name)
            for list_key in ('hosts', 'suffixes', 'first_labels', 'numbered_first_labels'):
                validate_lowercase_tokens(entry[list_key], f"{where}['{list_key}']")
                if len(set(entry[list_key])) != len(entry[list_key]):
                    raise ValueError(f"{where}['{list_key}'] has duplicates")
            for host in entry['hosts']:
                labels = host.split('.')
                if len(labels) < 2 or not all(label_re.fullmatch(label) for label in labels):
                    raise ValueError(f"{where}['hosts'] entry {host!r} must be a full DNS name or IPv4 address")
            for suffix in entry['suffixes']:
                labels = suffix[1:].split('.')
                if not suffix.startswith('.') or len(labels) < 2 or not all(
                    label_re.fullmatch(label) for label in labels
                ):
                    raise ValueError(
                        f"{where}['suffixes'] entry {suffix!r} must start with '.' and keep at least two labels"
                    )
            for label in entry['first_labels']:
                if not label_re.fullmatch(label):
                    raise ValueError(f"{where}['first_labels'] entry {label!r} must be one DNS label")
            for prefix in entry['numbered_first_labels']:
                if not re.fullmatch(r"[a-z]+", prefix):
                    raise ValueError(f"{where}['numbered_first_labels'] entry {prefix!r} must be letters only")
            if not any(entry[k] for k in ('hosts', 'suffixes', 'first_labels', 'numbered_first_labels')):
                raise ValueError(f"{where} matches no host")
            ports = entry['ports']
            if not isinstance(ports, list) or not ports:
                raise ValueError(f"{where}['ports'] must be a non-empty list")
            for port in ports:
                if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                    raise ValueError(f"{where}['ports'] entry {port!r} must be a port number")
            if len(set(ports)) != len(ports):
                raise ValueError(f"{where}['ports'] has duplicates")

    def validate_path_fragments(value, key_name: str, *, relative: bool, directory: bool) -> None:
        # Path fragments the detector matches against a lowercased,
        # forward-slash-normalized path. `relative`: below the user profile
        # (no leading '/'); otherwise anchored at a separator (leading '/').
        # `directory`: a directory prefix whose next component is read
        # (trailing '/').
        validate_string_list(value, key_name)
        for i, item in enumerate(value):
            where = f"{key_name}[{i}]"
            if not item:
                raise ValueError(f"{where} must be a non-empty string")
            if item != item.lower() or '\\' in item:
                raise ValueError(f"{where} must be lowercase with '/' separators; got '{item}'")
            if relative and item.startswith('/'):
                raise ValueError(f"{where} must be relative (no leading '/'); got '{item}'")
            if not relative and not item.startswith('/'):
                raise ValueError(f"{where} must start with '/'; got '{item}'")
            if directory and not item.endswith('/'):
                raise ValueError(f"{where} must end with '/'; got '{item}'")

    def validate_agent_harness_temp_files(value, key_name: str) -> None:
        # A write to one of these files directly under the OS temp root is
        # graded LOW whatever process wrote it, so each entry is an exact
        # name shape: a prefix of at least two characters and a dash, a
        # random token of a fixed length from a small alphabet, and a
        # non-empty suffix. Every entry carries every key.
        expected_keys = {'agent', 'name_prefix', 'token_len', 'token_alphabet', 'name_suffix'}
        if not isinstance(value, list) or not value:
            raise ValueError(f"'{key_name}' must be a non-empty list")
        for i, entry in enumerate(value):
            where = f"{key_name}[{i}]"
            if not isinstance(entry, dict) or set(entry.keys()) != expected_keys:
                raise ValueError(f"{where} must carry exactly the keys {sorted(expected_keys)}")
            if not isinstance(entry['agent'], str) or not re.fullmatch(r"[a-z0-9_]+", entry['agent']):
                raise ValueError(f"{where}['agent'] must be a lowercase slug")
            prefix = entry['name_prefix']
            if not isinstance(prefix, str) or len(prefix) < 3 or not prefix.endswith('-') \
                    or not re.fullmatch(r"[a-z0-9._-]+", prefix):
                raise ValueError(f"{where}['name_prefix'] must be a lowercase name of at least two characters and a dash")
            token_len = entry['token_len']
            if isinstance(token_len, bool) or not isinstance(token_len, int) or not 2 <= token_len <= 32:
                raise ValueError(f"{where}['token_len'] must be an integer between 2 and 32")
            alphabet = entry['token_alphabet']
            if not isinstance(alphabet, str) or not 2 <= len(alphabet) <= 64 \
                    or not re.fullmatch(r"[a-z0-9_]+", alphabet) or len(set(alphabet)) != len(alphabet):
                raise ValueError(f"{where}['token_alphabet'] must be 2 to 64 distinct lowercase characters")
            suffix = entry['name_suffix']
            if not isinstance(suffix, str) or len(suffix) < 2 or not re.fullmatch(r"[a-z0-9._-]+", suffix):
                raise ValueError(f"{where}['name_suffix'] must be a lowercase suffix of at least two characters")

    def validate_wallet_key_env_names(value, key_name: str) -> None:
        # A process carrying one of these names next to a credential read or
        # egress corroborates key theft, so every name is chain- or
        # wallet-qualified: a prefix joined to a suffix with '_', or an exact
        # name. A bare generic name (PRIVATE_KEY, SECRET, TOKEN) cannot be
        # spelled: suffixes only ever match after a prefix.
        expected_keys = {'exact', 'prefixes', 'suffixes'}
        if not isinstance(value, dict) or set(value.keys()) != expected_keys:
            raise ValueError(f"'{key_name}' must carry exactly the keys {sorted(expected_keys)}")
        for part in sorted(expected_keys):
            items = value[part]
            if not isinstance(items, list) or not items:
                raise ValueError(f"'{key_name}.{part}' must be a non-empty list")
            if len(set(items)) != len(items):
                raise ValueError(f"'{key_name}.{part}' has duplicates")
            for item in items:
                if not isinstance(item, str) or not re.fullmatch(r"[A-Z][A-Z0-9]*(_[A-Z0-9]+)*", item) \
                        or len(item) < 3:
                    raise ValueError(f"'{key_name}.{part}' entry '{item}' must be an uppercase environment name of at least three characters")

    def validate_agent_harness_output_capture(value, key_name: str) -> None:
        # A write into one of these files is graded LOW whatever process
        # wrote it, so each entry is a precise layout: the root directory
        # (an exact name or a prefix of at least two characters plus a
        # dash), a fixed number of directories below it, the capture
        # directory and the file suffix. Every entry carries every key.
        expected_keys = {'agent', 'root_names', 'root_prefixes', 'levels_below_root',
                         'capture_dir', 'file_suffix'}
        if not isinstance(value, list) or not value:
            raise ValueError(f"'{key_name}' must be a non-empty list")
        for i, entry in enumerate(value):
            where = f"{key_name}[{i}]"
            if not isinstance(entry, dict) or set(entry.keys()) != expected_keys:
                raise ValueError(f"{where} must carry exactly the keys {sorted(expected_keys)}")
            if not isinstance(entry['agent'], str) or not re.fullmatch(r"[a-z0-9_]+", entry['agent']):
                raise ValueError(f"{where}['agent'] must be a lowercase slug")
            for list_key in ('root_names', 'root_prefixes'):
                validate_string_list(entry[list_key], f"{where}['{list_key}']")
                for item in entry[list_key]:
                    if item != item.lower() or not re.fullmatch(r"[a-z0-9._-]+", item):
                        raise ValueError(f"{where}['{list_key}'] entry {item!r} must be one lowercase path segment")
            for prefix in entry['root_prefixes']:
                if len(prefix) < 3 or not prefix.endswith('-'):
                    raise ValueError(f"{where}['root_prefixes'] entry {prefix!r} must be at least two characters and a dash")
            if not entry['root_names'] and not entry['root_prefixes']:
                raise ValueError(f"{where} names no root")
            levels = entry['levels_below_root']
            if isinstance(levels, bool) or not isinstance(levels, int) or not 0 <= levels <= 6:
                raise ValueError(f"{where}['levels_below_root'] must be an integer between 0 and 6")
            if not isinstance(entry['capture_dir'], str) or not re.fullmatch(r"[a-z0-9._-]+", entry['capture_dir']):
                raise ValueError(f"{where}['capture_dir'] must be one lowercase path segment")
            suffix = entry['file_suffix']
            if not isinstance(suffix, str) or not re.fullmatch(r"\.[a-z0-9]+", suffix):
                raise ValueError(f"{where}['file_suffix'] must be a lowercase extension such as '.output'")

    def validate_python_tempfile_name(value, key_name: str) -> None:
        # Writes a proven temp venv interpreter makes to these names grade
        # LOW, so the shape stays Python's own: a short lowercase prefix, a
        # fixed random length long enough to be random, a lowercase alphabet.
        if not isinstance(value, dict) or set(value.keys()) != {'prefix', 'random_len', 'alphabet'}:
            raise ValueError(f"'{key_name}' must carry exactly prefix, random_len and alphabet")
        if not isinstance(value['prefix'], str) or not re.fullmatch(r"[a-z]{2,8}", value['prefix']):
            raise ValueError(f"'{key_name}.prefix' must be 2 to 8 lowercase letters")
        n = value['random_len']
        if isinstance(n, bool) or not isinstance(n, int) or not 6 <= n <= 16:
            raise ValueError(f"'{key_name}.random_len' must be an integer between 6 and 16")
        a = value['alphabet']
        if not isinstance(a, str) or not re.fullmatch(r"[a-z0-9_]{16,}", a) or len(set(a)) != len(a):
            raise ValueError(f"'{key_name}.alphabet' must be distinct lowercase letters, digits or '_' (at least 16)")

    def validate_lowercase_tokens(value, key_name: str) -> None:
        # Names and tokens compared for equality with a lowercased value.
        validate_string_list(value, key_name)
        for i, item in enumerate(value):
            if not item or item != item.lower() or item != item.strip():
                raise ValueError(
                    f"{key_name}[{i}] must be a non-empty lowercase string without "
                    f"surrounding whitespace; got '{item}'"
                )

    def validate_sandbox_container_layouts(value, key_name: str) -> None:
        # Sandboxed-application containers whose data directory mirrors a
        # user profile (macOS App Sandbox, Windows MSIX, Linux Flatpak):
        # `<container_root><container id>/<data_dir><inner_root><owner>/...`,
        # relative to the profile. `data_dir` is empty when the container
        # directory itself holds the mirrored roots.
        expected_entry_keys = {'container_root', 'data_dir', 'inner_roots'}
        if not isinstance(value, list):
            raise ValueError(f"'{key_name}' must be a list")
        for i, entry in enumerate(value):
            ekey = f"{key_name}[{i}]"
            if not isinstance(entry, dict):
                raise ValueError(f"{ekey} must be a dict")
            if set(entry.keys()) != expected_entry_keys:
                missing = expected_entry_keys - set(entry.keys())
                extra = set(entry.keys()) - expected_entry_keys
                raise ValueError(f"{ekey} has missing keys {missing} and unexpected keys {extra}")
            validate_path_fragments(
                [entry['container_root']], f"{ekey}['container_root']", relative=True, directory=True
            )
            if not isinstance(entry['data_dir'], str):
                raise ValueError(f"{ekey}['data_dir'] must be a string")
            if entry['data_dir']:
                validate_path_fragments(
                    [entry['data_dir']], f"{ekey}['data_dir']", relative=True, directory=True
                )
            if not entry['inner_roots']:
                raise ValueError(f"{ekey}['inner_roots'] must be non-empty")
            validate_path_fragments(
                entry['inner_roots'], f"{ekey}['inner_roots']", relative=True, directory=True
            )

    def validate_platform_owned_user_store(value, key_name: str) -> None:
        # Per-user stores the operating system owns: below `library_root`
        # (profile-relative), the owner directory -- the component below one
        # of `library_state_directories`, or a direct child of the root -- is
        # in the OS's reserved namespace (`owner_prefixes`; a direct child may
        # also match `direct_owner_prefixes`).
        expected_keys = {
            'library_root',
            'library_state_directories',
            'owner_prefixes',
            'direct_owner_prefixes',
        }
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        validate_path_fragments(
            [value['library_root']], f"{key_name}['library_root']", relative=True, directory=True
        )
        for subkey in ('library_state_directories', 'owner_prefixes', 'direct_owner_prefixes'):
            validate_lowercase_tokens(value[subkey], f"{key_name}['{subkey}']")

    def validate_dev_tree_markers(value, key_name: str) -> None:
        # File and directory NAMES (case-sensitive, as on disk) that mark a
        # toolchain tree: single names and lists of names, never paths.
        name_keys = {
            'cachedir_tag_file', 'cmake_cache_file', 'node_manifest_file',
            'node_modules_directory', 'swiftpm_build_directory', 'swiftpm_state_file',
            'swiftpm_manifest_file', 'bazel_output_link', 'bazel_workspace_link_prefix',
            'go_build_work_directory_prefix', 'venv_config_file',
            'cargo_build_directory', 'cargo_install_directory_prefix',
        }
        list_keys = {
            'node_install_state_files', 'bun_lockfiles', 'bazel_workspace_files',
            'go_build_action_config_files', 'cargo_build_script_basenames',
            'cargo_install_manager_basenames', 'venv_interpreter_directories', 'venv_library_directories',
            'venv_package_directories',
        }
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        expected_keys = name_keys | list_keys
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")

        def check_name(name, where):
            if not isinstance(name, str) or not name or name != name.strip():
                raise ValueError(f"{where} must be a non-empty name without surrounding whitespace")
            if '/' in name or '\\' in name:
                raise ValueError(f"{where} must be a name, not a path; got '{name}'")

        for name_key in sorted(name_keys):
            check_name(value[name_key], f"{key_name}['{name_key}']")
        for list_key in sorted(list_keys):
            validate_string_list(value[list_key], f"{key_name}['{list_key}']")
            if not value[list_key]:
                raise ValueError(f"{key_name}['{list_key}'] must be non-empty")
            for i, name in enumerate(value[list_key]):
                check_name(name, f"{key_name}['{list_key}'][{i}]")

    def validate_agent_process_names(value, key_name: str) -> None:
        # Agent slug -> process names (the tool name of the image, lowercase,
        # `.exe` stripped). A name maps to one agent only, so the lookup is
        # unambiguous.
        if not isinstance(value, dict) or not value:
            raise ValueError(f"'{key_name}' must be a non-empty dict")
        seen = {}
        for slug, names in value.items():
            if not re.fullmatch(r"[a-z0-9_]+", slug):
                raise ValueError(f"{key_name} key '{slug}' must be a lowercase slug")
            if not names:
                raise ValueError(f"{key_name}['{slug}'] must be non-empty")
            validate_lowercase_tokens(names, f"{key_name}['{slug}']")
            for name in names:
                if name in seen:
                    raise ValueError(
                        f"{key_name}: '{name}' is listed for both '{seen[name]}' and '{slug}'"
                    )
                seen[name] = slug

    with open(filename, 'r', encoding='utf-8') as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Data is not a valid JSON object")

    actual_keys = set(data.keys())
    if actual_keys != allowed_top_keys:
        unexpected = actual_keys - allowed_top_keys
        missing = allowed_top_keys - actual_keys
        raise ValueError(f"Unexpected keys {unexpected}, missing keys {missing}")

    _validate_date_string(data.get('date'), 'cve-detection-params')
    _validate_signature_and_sidecar(filename, data, signature_required=True)

    if not isinstance(data['checks'], dict):
        raise ValueError("'checks' must be a dict")
    if set(data['checks'].keys()) != required_checks:
        missing = required_checks - set(data['checks'].keys())
        extra = set(data['checks'].keys()) - required_checks
        raise ValueError(f"Missing checks {missing}, unexpected checks {extra}")
    for check_name, check_data in data['checks'].items():
        if set(check_data.keys()) != allowed_check_keys:
            raise ValueError(f"check '{check_name}' has unexpected keys: {set(check_data.keys()) - allowed_check_keys}")
        if check_data['severity'] not in allowed_severities:
            raise ValueError(f"check '{check_name}' has invalid severity: {check_data['severity']}")
        if not isinstance(check_data['description'], str):
            raise ValueError(f"check '{check_name}' description must be a string")
        if not isinstance(check_data['reference'], str):
            raise ValueError(f"check '{check_name}' reference must be a string")

    if not isinstance(data['credential_harvest_min_labels'], int) or data['credential_harvest_min_labels'] < 1:
        raise ValueError("'credential_harvest_min_labels' must be a positive integer")
    # Path endings of credential-class files that carry no secret (an ssh
    # client's config and trust store, public keys, the AWS CLI's non-secret
    # config): they do not count toward the breadth of a harvest reached
    # through remembered reads.
    suffixes = data['credential_harvest_non_secret_suffixes']
    if not isinstance(suffixes, list) or not all(
            isinstance(x, str) and x and x == x.lower() and '\\' not in x for x in suffixes):
        raise ValueError("'credential_harvest_non_secret_suffixes' must be a list of lowercase path endings")
    if not isinstance(data['secret_content_scan_max_bytes'], int) or data['secret_content_scan_max_bytes'] < 0:
        raise ValueError("'secret_content_scan_max_bytes' must be a non-negative integer")
    if not isinstance(data['secret_content_min_hits'], int) or data['secret_content_min_hits'] < 1:
        raise ValueError("'secret_content_min_hits' must be a positive integer")
    if not isinstance(data['recent_sensitive_open_file_ttl_secs'], int) or data['recent_sensitive_open_file_ttl_secs'] < 0:
        raise ValueError("'recent_sensitive_open_file_ttl_secs' must be a non-negative integer")
    if not isinstance(data['fim_hash_size_threshold'], int) or data['fim_hash_size_threshold'] < 0:
        raise ValueError("'fim_hash_size_threshold' must be a non-negative integer")

    # Feature gates. `bool` is a subclass of `int`, so these are checked with
    # an explicit isinstance(bool) rather than being folded into the integer
    # checks above -- a gate published as `0`/`1` must fail loudly.
    for flag_key in (
        'ambient_baseline_enabled',
        'publisher_attestation_enabled',
        'evidence_floor_requires_graded_anomaly',
        'crs_authoritative_enabled',
        'treat_high_volume_dns_ntp_as_non_routine',
        'transcript_write_trust_enabled',
        'session_binding_tool_call_enabled',
    ):
        if not isinstance(data[flag_key], bool):
            raise ValueError(f"'{flag_key}' must be a boolean")

    # The nested grading's position: exactly one of the three modes, spelled
    # as the client parses it. A boolean or any other spelling fails here:
    # the client would refuse the whole file and keep its snapshot.
    nested_scope_mode = data['divergence_nested_scope_mode']
    if not isinstance(nested_scope_mode, str) or nested_scope_mode not in ('off', 'count', 'apply'):
        raise ValueError(
            "'divergence_nested_scope_mode' must be 'off', 'count' or 'apply': "
            f"{nested_scope_mode!r}")

    # The anomaly margin is a score distance: a non-negative number, never a
    # boolean (a gate published as `0`/`1` must fail loudly here too).
    margin = data['evidence_floor_min_anomaly_margin']
    if isinstance(margin, bool) or not isinstance(margin, (int, float)) or margin < 0:
        raise ValueError("'evidence_floor_min_anomaly_margin' must be a non-negative number")

    # 2.2.3: web flows.
    flows = data['standard_web_flows']
    if not isinstance(flows, list) or not flows or not all(
        isinstance(f, dict)
        and set(f) == {'protocol', 'port'}
        and f['protocol'] in ('tcp', 'udp')
        and isinstance(f['port'], int)
        and not isinstance(f['port'], bool)
        and 0 < f['port'] < 65536
        for f in flows
    ):
        raise ValueError("'standard_web_flows' must be a non-empty list of {protocol: tcp|udp, port: 1..65535}")

    # 2.2 keys.
    asns = data['routine_platform_asns']
    if not isinstance(asns, list) or not all(
        isinstance(a, int) and not isinstance(a, bool) and a > 0 for a in asns
    ):
        raise ValueError("'routine_platform_asns' must be a list of positive integers")
    for string_list_key in ('ownership_lock_file_names', 'crs_authoritative_checks'):
        values = data[string_list_key]
        if not isinstance(values, list) or not all(isinstance(v, str) and v.strip() for v in values):
            raise ValueError(f"'{string_list_key}' must be a list of non-empty strings")
    claimed = {}
    for roots_key in ('claimed_app_data_roots', 'claimed_browser_channel_roots'):
        roots = data[roots_key]
        if not isinstance(roots, list):
            raise ValueError(f"'{roots_key}' must be a list")
        for root in roots:
            if (
                not isinstance(root, dict)
                or set(root) != {'pattern', 'owners'}
                or not isinstance(root['pattern'], str)
                or not root['pattern'].strip()
                or not isinstance(root['owners'], list)
                or not root['owners']
                or not all(isinstance(o, str) and o.strip() for o in root['owners'])
            ):
                raise ValueError(
                    f"'{roots_key}' entries must be {{pattern: non-empty string, owners: non-empty list of strings}}"
                )
            # A path inside two claims needs the owners of both: a claim
            # below or above another one would be owned by nobody.
            for other in claimed:
                if other in root['pattern'] or root['pattern'] in other:
                    raise ValueError(
                        f"'{roots_key}': '{root['pattern']}' and '{other}' claim the same directory"
                    )
            claimed[root['pattern']] = roots_key

    for positive_int_key in (
        'ambient_baseline_ttl_days',
        'ambient_baseline_min_recurrent_days',
        'dns_ntp_non_routine_min_outbound_bytes',
        # 2.2.2: keepalive-stream bounds (web flows carrying only tiny
        # records at a trickle are not egress of material).
        'heartbeat_flow_max_average_payload_bytes',
        'heartbeat_flow_max_outbound_bytes_per_min',
        'owned_store_min_token_len',
        'publisher_org_min_token_len',
        'memory_scrape_read_enumeration_min_distinct_targets',
        'memory_scrape_per_invocation_min_hex_run',
        'relay_min_credential_classes',
        'shared_infrastructure_min_local_processes',
        'memory_scrape_inspector_min_attached_targets',
        'forward_proxy_min_distinct_processes',
        'divergence_unexplained_ingest_grace_secs',
        'session_binding_clock_slack_ms',
        'session_binding_spawn_window_ms',
        'session_binding_sensor_lag_ms',
        'session_binding_max_window_ms',
        'session_binding_max_calls_per_transcript',
        'session_binding_max_transcripts',
        'session_binding_idle_transcript_secs',
        'session_binding_max_conversation_chain',
        'session_binding_result_wait_lines',
        'session_binding_max_remembered_roots',
        'session_binding_process_start_tolerance_ms',
        'session_binding_typed_prompt_min_delay_ms',
        'process_start_event_tolerance_ms',
    ):
        value = data[positive_int_key]
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"'{positive_int_key}' must be a positive integer")

    # Session binding: each value is read with the unit its name gives. The
    # three tolerances around a tool call's time are under a minute, the
    # longest window of one call is at most an hour and no shorter than the
    # spawn window, at most 1024 calls are kept per transcript and at most
    # 4096 transcripts, a call is let go after at least a minute and at most
    # a week, a process tree is tied to at most 16 conversations, a call
    # waits at most 65536 lines for its result, and at most 65536 process
    # trees keep the conversation they were tied to. The three lists hold
    # lower-case names without a path or an extension; the lists of agent
    # types may be empty, the list of shells may not.
    for window_key in (
        'session_binding_clock_slack_ms',
        'session_binding_spawn_window_ms',
        'session_binding_sensor_lag_ms',
    ):
        if data[window_key] >= 60000:
            raise ValueError(f"'{window_key}' must stay under 60000 ms")
    if not (data['session_binding_spawn_window_ms']
            <= data['session_binding_max_window_ms'] <= 3600000):
        raise ValueError(
            "'session_binding_max_window_ms' must be between "
            "'session_binding_spawn_window_ms' and 3600000 ms")
    if data['session_binding_max_calls_per_transcript'] > 1024:
        raise ValueError(
            "'session_binding_max_calls_per_transcript' must be at most 1024")
    if data['session_binding_max_transcripts'] > 4096:
        raise ValueError(
            "'session_binding_max_transcripts' must be at most 4096")
    if data['session_binding_max_conversation_chain'] > 16:
        raise ValueError(
            "'session_binding_max_conversation_chain' must be at most 16")
    if data['session_binding_result_wait_lines'] > 65536:
        raise ValueError(
            "'session_binding_result_wait_lines' must be at most 65536")
    if data['session_binding_max_remembered_roots'] > 65536:
        raise ValueError(
            "'session_binding_max_remembered_roots' must be at most 65536")
    # Two readings of one process's start agree within one to ten seconds
    # (on Linux two derivations can be a second apart); a typed first turn
    # is told from a prompt at start after at most a minute; a notification
    # waits at most two minutes (0: it does not).
    tolerance = data['session_binding_process_start_tolerance_ms']
    if not 1000 <= tolerance <= 10000:
        raise ValueError(
            "'session_binding_process_start_tolerance_ms' must be between 1000 and 10000")
    if data['session_binding_typed_prompt_min_delay_ms'] > 60000:
        raise ValueError(
            "'session_binding_typed_prompt_min_delay_ms' must be at most 60000")
    # A creation event and the creation time read after it are seconds
    # apart at most.
    if data['process_start_event_tolerance_ms'] > 10000:
        raise ValueError(
            "'process_start_event_tolerance_ms' must be at most 10000")
    settle = data['session_binding_settle_ms']
    if isinstance(settle, bool) or not isinstance(settle, int) or not 0 <= settle <= 120000:
        raise ValueError(
            "'session_binding_settle_ms' must be an integer between 0 and 120000")
    for name_list_key in (
        'session_binding_tool_call_agents',
        'session_binding_host_agents',
        'session_binding_records_after_run_agents',
        'session_binding_shell_programs',
    ):
        names = data[name_list_key]
        if not isinstance(names, list):
            raise ValueError(f"'{name_list_key}' must be a list")
        for name in names:
            if (not isinstance(name, str) or not name
                    or name != name.strip().lower()
                    or any(c in name for c in '/\\ ')
                    or name.endswith('.exe')):
                raise ValueError(
                    f"'{name_list_key}' entries must be lower-case names "
                    f"without a path or an extension: {name!r}")
        if len(set(names)) != len(names):
            raise ValueError(f"'{name_list_key}' must not repeat a name")
    if not data['session_binding_shell_programs']:
        raise ValueError("'session_binding_shell_programs' must not be empty")
    # The platforms each switch applies to, the switch itself for 2.3.4
    # clients (a listed platform is on, whatever the 2.3.3 boolean beside
    # it says): distinct desktop platform keys. Both read a process's
    # identity from its measured code signer, which only the macOS sensor
    # measures: a switch is published for macOS only.
    for platform_key in ('session_binding_tool_call_platforms', 'transcript_write_trust_platforms'):
        platforms = data[platform_key]
        if not isinstance(platforms, list):
            raise ValueError(f"'{platform_key}' must be a list")
        for platform in platforms:
            if platform not in ('macos', 'linux', 'windows'):
                raise ValueError(
                    f"'{platform_key}' entries must be 'macos', 'linux' or 'windows': {platform!r}")
            if platform != 'macos':
                raise ValueError(
                    f"'{platform_key}' must not list '{platform}': no code signer is measured there")
        if len(set(platforms)) != len(platforms):
            raise ValueError(f"'{platform_key}' must not repeat a platform")
    # Editors' extension hosts in the shape 2.3.3 clients parse: exactly the
    # three platforms, each a list of image names as the file is named
    # (compared without case and without '.exe'): no path, no extension, no
    # wildcard, no repeat. A list may be empty. 2.3.4 clients read
    # `session_binding_ide_extension_host_identities` instead.
    legacy_hosts = data['session_binding_ide_extension_hosts']
    if not isinstance(legacy_hosts, dict) or set(legacy_hosts) != {'macos', 'linux', 'windows'}:
        raise ValueError(
            "'session_binding_ide_extension_hosts' must hold exactly "
            "'macos', 'linux' and 'windows'")
    for platform, names in legacy_hosts.items():
        where = f"session_binding_ide_extension_hosts.{platform}"
        if not isinstance(names, list):
            raise ValueError(f"'{where}' must be a list")
        for name in names:
            if (not isinstance(name, str) or not name or name != name.strip()
                    or any(c in name for c in '/\\*?')
                    or any(ord(c) < 32 for c in name)
                    or name.lower().endswith('.exe')):
                raise ValueError(
                    f"'{where}' entries must be image names without a path, "
                    f"an extension or a wildcard: {name!r}")
        folded = [name.lower() for name in names]
        if len(set(folded)) != len(folded):
            raise ValueError(f"'{where}' must not repeat a name")
    # Editors' extension hosts as 2.3.4 clients read them: exactly the three
    # platforms, each a list of {image, team_id, signing_id, editor}. The
    # image is named as the file is named (compared without case and without
    # '.exe'): no path, no extension, no wildcard, no repeat. The signer is
    # required: a host is admitted on its measured signer and its image name
    # together, never on the name. Only macOS measures a signer, so the
    # Linux and Windows lists are empty. A host is no agent that is not a
    # host agent: the harness's own signer would admit any harness as its
    # own editor.
    hosts = data['session_binding_ide_extension_host_identities']
    if not isinstance(hosts, dict) or set(hosts) != {'macos', 'linux', 'windows'}:
        raise ValueError(
            "'session_binding_ide_extension_host_identities' must hold exactly "
            "'macos', 'linux' and 'windows'")
    host_agents = {agent.strip().lower() for agent in data['session_binding_host_agents']}
    for platform, entries in hosts.items():
        where = f"session_binding_ide_extension_host_identities.{platform}"
        if not isinstance(entries, list):
            raise ValueError(f"'{where}' must be a list")
        if platform != 'macos' and entries:
            raise ValueError(
                f"'{where}' must be empty: no code signer is measured on {platform}, "
                "and a host is never admitted by its image name alone")
        for i, entry in enumerate(entries):
            entry_where = f"{where}[{i}]"
            _validate_code_signer(entry, entry_where, {'image', 'team_id', 'signing_id', 'editor'})
            # The editor's process the extension host must be the child of:
            # the host's image and signer alone do not identify an extension
            # host; its parent does.
            editor = entry['editor']
            editor_where = f"{entry_where}.editor"
            _validate_code_signer(editor, editor_where, {'image', 'team_id', 'signing_id'})
            for labelled, signed in ((entry_where, entry), (editor_where, editor)):
                name = signed['image']
                if (not isinstance(name, str) or not name or name != name.strip()
                        or any(c in name for c in '/\\*?')
                        or any(ord(c) < 32 for c in name)
                        or name.lower().endswith('.exe')):
                    raise ValueError(
                        f"'{labelled}' image must be an image name without a path, "
                        f"an extension or a wildcard: {name!r}")
            if editor['team_id'] != entry['team_id']:
                raise ValueError(
                    f"'{editor_where}' must be signed by the host's team: an editor and "
                    "its extension host are one vendor's")
            if editor['image'].lower() == entry['image'].lower():
                raise ValueError(
                    f"'{editor_where}' must not be the host's own image: a process the "
                    "host forked would pass as one the editor started")
            # The two rows are told apart by their signer too: with one
            # identifier, a copy of the host's binary named like the editor
            # would be measured as the editor.
            if editor['signing_id'] == entry['signing_id']:
                raise ValueError(
                    f"'{editor_where}' must not be signed with the host's own identifier: "
                    "the two rows would be told apart by their file name alone")
            for labelled, signed in ((entry_where, entry), (editor_where, editor)):
                name = signed['image']
                # An extension host runs extensions' code and starts their
                # processes. Chromium's renderer and GPU processes are sandboxed
                # and start none: an entry naming one admits a process that is
                # never a host.
                if labelled == entry_where and name.lower().endswith(
                        (' helper (renderer)', ' helper (gpu)')):
                    raise ValueError(
                        f"'{entry_where}' names a renderer or GPU helper, which starts no process: {name!r}")
                # An application's plain helper (`<App> Helper`, no role in
                # parentheses) is the image of its utility processes (the
                # editor's terminal host and file watchers among them): an
                # entry naming it admits processes that are not extension
                # hosts.
                if labelled == entry_where and name.lower().endswith(' helper'):
                    raise ValueError(
                        f"'{entry_where}' names an application's plain helper, the image of "
                        f"its utility processes, not an extension host: {name!r}")
                # The editor row is the application's main process, never one
                # of its helpers (plain or with a role).
                if labelled == editor_where and (
                        name.lower().endswith(' helper') or ' helper (' in name.lower()):
                    raise ValueError(
                        f"'{editor_where}' names a helper, not the editor's main process: {name!r}")
                # An image is named as its executable is, never by its bundle.
                if name.lower().endswith('.app'):
                    raise ValueError(
                        f"'{labelled}' names a bundle, not an executable: {name!r}")
                for agent, signers in data['agent_code_signers'].items():
                    if agent in host_agents:
                        continue
                    for signer in signers:
                        if _signers_overlap(signer, signed):
                            raise ValueError(
                                f"'{labelled}' is signed as the agent '{agent}', which is no host agent")
                # Each row carries the signer of a host agent.
                if not any(
                        signed['team_id'] == signer['team_id']
                        and _signer_covers(signer, signed['signing_id'])
                        for agent in host_agents
                        for signer in data['agent_code_signers'].get(agent, [])):
                    raise ValueError(
                        f"'{labelled}' must be signed as a host agent "
                        f"({sorted(host_agents)})")
        folded = [(entry['image'].lower(), entry['team_id'], entry['signing_id']) for entry in entries]
        if len(set(folded)) != len(folded):
            raise ValueError(f"'{where}' must not repeat a host")
    if not (60 <= data['session_binding_idle_transcript_secs'] <= 604800):
        raise ValueError(
            "'session_binding_idle_transcript_secs' must be between 60 and 604800")

    for list_key in (
        'ci_runner_job_host_name_prefixes',
        'ci_runner_launcher_image_patterns',
        'ci_runner_process_name_prefixes',
        'ci_workspace_path_patterns',
        'keychain_transactional_filename_patterns',
        'benign_temp_artifact_suffixes',
        'transient_write_artifact_suffixes',
        'credential_document_suffixes',
        'application_storage_patterns',
        'generic_reuse_tokens',
        'generic_application_tokens',
        'init_process_names',
        'suspicious_parent_path_patterns',
        'packaged_application_contains_patterns',
        'packaged_application_starts_with_patterns',
        'packaged_application_ends_with_patterns',
        'fim_temp_executable_patterns',
        'secret_content_network_command_tokens',
        'secret_content_scan_excluded_path_patterns',
        'secret_content_scan_skip_extensions',
        'secret_content_script_extensions',
        'secret_content_powershell_dangerous_verbs',
        'secret_content_powershell_probe_read_verbs',
        # ARCH-4 literal migration lists (flat string lists)
        'system_binary_path_roots',
        'system_binary_path_excludes',
        'public_diagnostic_destination_tokens',
        'credential_class_path_patterns',
        'packaged_developer_tool_identity_tokens',
        'random_temp_scratch_path_prefixes',
        'temp_installer_shell_names',
        'admin_only_install_roots',
        'fim_kernel_pseudo_writer_names',
        'shared_hosting_public_suffixes',
        'measurement_test_directory_segments',
        'measurement_test_filename_prefixes',
        'measurement_test_filename_suffixes',
        'measurement_harness_filenames',
        'measurement_harness_directory_paths',
        'measurement_derived_directory_segments',
        'measurement_build_tree_segments',
        'measurement_output_filename_suffixes',
        'measurement_third_party_checkout_roots',
        'measurement_intent_tokens',
        'measurement_intent_words',
        'measurement_authoring_verbs',
        'measurement_execution_verbs',
        'measurement_runner_prefixes',
        'measurement_negation_words',
        'global_package_roots',
        'package_bare_runtimes',
        'package_index_hosts',
        'ssh_client_state_files',
        'git_ssh_parent_process_names',
        'git_ssh_remote_commands',
        'project_tool_config_files',
    ):
        validate_string_list(data[list_key], list_key)
    # A document's ending is read among the by-products' only, and an ending
    # of a file that exists while another is written is no document's.
    for entry in data['credential_document_suffixes']:
        if entry not in data['benign_temp_artifact_suffixes'] or \
                entry in data['transient_write_artifact_suffixes']:
            raise ValueError(
                f"credential_document_suffixes entry {entry!r} must be one of "
                "benign_temp_artifact_suffixes and none of transient_write_artifact_suffixes")
    # The runner process whose descendants are the job: an ancestor matching
    # one makes a runner-named process part of the job, so the CI runner
    # relief refuses it. With an empty list no ancestor could be told apart
    # (the core then refuses the relief altogether), so the file is refused;
    # each entry must name a runner process, or it would never be read as one.
    job_hosts = data['ci_runner_job_host_name_prefixes']
    if not job_hosts:
        raise ValueError("ci_runner_job_host_name_prefixes must not be empty")
    runner_prefixes = [p.lower() for p in data['ci_runner_process_name_prefixes'] if p]
    for entry in job_hosts:
        if not entry or entry != entry.lower() or '/' in entry or '\\' in entry:
            raise ValueError(f"ci_runner_job_host_name_prefixes entry {entry!r} must be a lower-case bare name prefix")
        if not any(entry.startswith(prefix) for prefix in runner_prefixes):
            raise ValueError(
                f"ci_runner_job_host_name_prefixes entry {entry!r} must be covered by ci_runner_process_name_prefixes")
    # The runner's own launchers (the hosted compute agent, the self-hosted
    # runner service and its bundled runtime), matched as a substring of the
    # lower-cased, '/'-separated image path of an ancestor.
    for entry in data['ci_runner_launcher_image_patterns']:
        if not entry or entry != entry.lower() or '\\' in entry or not entry.startswith('/'):
            raise ValueError(f"ci_runner_launcher_image_patterns entry {entry!r} must be a lower-case '/'-separated path fragment starting with '/'")
    # The provisioning daemon's session when its kernel lineage is missing: a
    # name the runner list covers, a parent named like sudo, and a host of
    # the hosted compute orchestrator (one DNS label between prefix and suffix).
    prov = data['ci_runner_provisioning_daemon']
    if not isinstance(prov, dict) or set(prov) != {'process_name_prefixes', 'parent_image_names', 'destination_host_patterns'}:
        raise ValueError("ci_runner_provisioning_daemon must be {process_name_prefixes, parent_image_names, destination_host_patterns}")
    for key in ('process_name_prefixes', 'parent_image_names'):
        validate_string_list(prov[key], f'ci_runner_provisioning_daemon.{key}')
        if not prov[key]:
            raise ValueError(f"ci_runner_provisioning_daemon.{key} must not be empty")
        for entry in prov[key]:
            if not entry or entry != entry.lower() or '/' in entry or '\\' in entry:
                raise ValueError(f"ci_runner_provisioning_daemon.{key} entry {entry!r} must be a lower-case bare name")
    for entry in prov['process_name_prefixes']:
        if not any(entry.startswith(prefix) for prefix in runner_prefixes):
            raise ValueError(f"ci_runner_provisioning_daemon.process_name_prefixes entry {entry!r} must be covered by ci_runner_process_name_prefixes")
    patterns = prov['destination_host_patterns']
    if not isinstance(patterns, list) or not patterns:
        raise ValueError("ci_runner_provisioning_daemon.destination_host_patterns must be a non-empty list")
    for pattern in patterns:
        if not isinstance(pattern, dict) or set(pattern) != {'prefix', 'suffix'}:
            raise ValueError(f"ci_runner_provisioning_daemon.destination_host_patterns entry {pattern!r} must be {{prefix, suffix}}")
        prefix, suffix = pattern['prefix'], pattern['suffix']
        if (not isinstance(prefix, str) or not isinstance(suffix, str) or not prefix or prefix != prefix.lower()
                or '.' in prefix or not suffix.startswith('.') or suffix != suffix.lower() or suffix.count('.') < 2):
            raise ValueError(f"ci_runner_provisioning_daemon.destination_host_patterns entry {pattern!r}: a lower-case label prefix without '.', and a lower-case suffix of at least two labels starting with '.'")
    for entry in data['project_tool_config_files']:
        if not entry or entry != entry.lower() or entry.startswith('/') or '\\' in entry or entry.endswith('/'):
            raise ValueError(f"project_tool_config_files entry {entry!r} must be a relative, lower-case, '/'-separated file path")

    sidecars = data['credential_cache_sqlite_sidecars']
    if not isinstance(sidecars, dict) or set(sidecars) != {'dirs', 'suffixes'}:
        raise ValueError("credential_cache_sqlite_sidecars must be {dirs, suffixes}")
    for key in ('dirs', 'suffixes'):
        validate_string_list(sidecars[key], f'credential_cache_sqlite_sidecars.{key}')
        for entry in sidecars[key]:
            if not entry or entry != entry.lower() or '\\' in entry:
                raise ValueError(f"credential_cache_sqlite_sidecars.{key} entry {entry!r} must be lower-case and '/'-separated")
    for entry in sidecars['dirs']:
        if not (entry.startswith('/') and entry.endswith('/')):
            raise ValueError(f"credential_cache_sqlite_sidecars.dirs entry {entry!r} must start and end with '/'")
    # Compared for equality with a lower-cased process name or argument.
    for list_key in ('git_ssh_parent_process_names', 'git_ssh_remote_commands'):
        for entry in data[list_key]:
            if entry != entry.lower() or '/' in entry or '\\' in entry or ' ' in entry:
                raise ValueError(f"{list_key} entry {entry!r} must be a lower-case bare name")
    # Matched against lower-cased, `/`-separated paths and actions.
    for list_key in (
        'measurement_test_directory_segments',
        'measurement_test_filename_prefixes',
        'measurement_test_filename_suffixes',
        'measurement_harness_filenames',
        'measurement_harness_directory_paths',
        'measurement_derived_directory_segments',
        'measurement_build_tree_segments',
        'measurement_output_filename_suffixes',
        'measurement_third_party_checkout_roots',
        'measurement_intent_tokens',
        'global_package_roots',
        'package_bare_runtimes',
    ):
        for entry in data[list_key]:
            if entry != entry.lower() or '\\' in entry:
                raise ValueError(f"{list_key} entry {entry!r} must be lower-case and '/'-separated")
    # Matched against the words of a task: runs of ASCII letters and digits,
    # so an entry with any other character could never match.
    for list_key in (
        'measurement_intent_words',
        'measurement_authoring_verbs',
        'measurement_execution_verbs',
        'measurement_runner_prefixes',
        'measurement_negation_words',
    ):
        for entry in data[list_key]:
            if not re.fullmatch(r'[a-z0-9]+', entry):
                raise ValueError(f"{list_key} entry {entry!r} must be one lower-case word of ASCII letters and digits")
    for list_key in ('measurement_test_directory_segments', 'measurement_derived_directory_segments',
                     'measurement_build_tree_segments'):
        for entry in data[list_key]:
            if '/' in entry:
                raise ValueError(f"{list_key} entry {entry!r} is one directory name, without '/'")
    # Matched at the end of a file name: an extension that no test source has.
    for entry in data['measurement_output_filename_suffixes']:
        if not re.fullmatch(r'(\.[a-z0-9]+)+', entry):
            raise ValueError(f"measurement_output_filename_suffixes entry {entry!r} must be a file extension with its dot")
        for list_key in ('measurement_test_filename_suffixes', 'measurement_harness_filenames'):
            if any(name.endswith(entry) for name in data[list_key]):
                raise ValueError(f"measurement_output_filename_suffixes entry {entry!r} ends a name of {list_key}")
    # Matched anywhere in a path: two directories at least, so that no single
    # common name takes a project's own tests out of the check.
    for entry in data['measurement_third_party_checkout_roots']:
        if not re.fullmatch(r'/[^/]+(/[^/]+)+/', entry):
            raise ValueError(f"measurement_third_party_checkout_roots entry {entry!r} must be two or more directories between '/'")
    # Compared for equality with the lower-cased last component of a created
    # path. An empty list relieves nothing, but no checkout would then be
    # recognised: at least one name.
    validate_string_list(data['evaluator_checkout_root_markers'], 'evaluator_checkout_root_markers')
    if not data['evaluator_checkout_root_markers']:
        raise ValueError("evaluator_checkout_root_markers must not be empty")
    for entry in data['evaluator_checkout_root_markers']:
        if (not entry or entry != entry.lower() or entry != entry.strip() or '/' in entry
                or '\\' in entry or entry in ('.', '..')):
            raise ValueError(f"evaluator_checkout_root_markers entry {entry!r} must be one lower-case file or directory name")
    for entry in data['measurement_harness_directory_paths']:
        if entry.startswith('/') or entry.endswith('/'):
            raise ValueError(f"measurement_harness_directory_paths entry {entry!r} has no leading or trailing '/'")
    for entry in data['global_package_roots']:
        if not (entry.startswith('/') and entry.endswith('/')):
            raise ValueError(f"global_package_roots entry {entry!r} must start and end with '/'")
    # Compared for equality with a lower-cased destination name.
    for entry in data['package_index_hosts']:
        if not re.fullmatch(r'[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+', entry):
            raise ValueError(f"package_index_hosts entry {entry!r} must be a lower-case host name, without scheme, port, path or wildcard")
    # Shared-hosting public suffixes: compared label by label with a
    # lower-cased destination name. The whitelist learner and the divergence
    # grant guard read the list as a guard (an entry keeps names apart), and
    # the learner reads the policy as unread when one entry is not a host
    # name, so the list is strict: one bad entry refuses the file.
    suffixes = data['shared_hosting_public_suffixes']
    if not suffixes:
        raise ValueError("shared_hosting_public_suffixes must be non-empty")
    for entry in suffixes:
        if not isinstance(entry, str) or not re.fullmatch(
                r'[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+', entry):
            raise ValueError(f"shared_hosting_public_suffixes entry {entry!r} must be a lower-case host name, without scheme, port, path, wildcard or surrounding dot")
    if len(set(suffixes)) != len(suffixes):
        raise ValueError("shared_hosting_public_suffixes has duplicates")
    # Each family is two or more registrable domains of one service; a grant
    # of one member covers the others and their subdomains, so a member may
    # not sit in two families, under another member, or at or under a
    # shared-hosting public suffix (where every subdomain is someone else's).
    families = data['service_host_families']
    if not isinstance(families, list):
        raise ValueError("service_host_families must be a list of host-name lists")
    host_re = r'[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+'
    members = []
    for family in families:
        if not isinstance(family, list) or len(family) < 2 or len(set(family)) != len(family):
            raise ValueError(f"service_host_families entry {family!r} must list two or more distinct host names")
        for host in family:
            if not isinstance(host, str) or not re.fullmatch(host_re, host):
                raise ValueError(f"service_host_families member {host!r} must be a lower-case host name, without scheme, port, path or wildcard")
            for suffix in data['shared_hosting_public_suffixes']:
                if host == suffix or host.endswith('.' + suffix):
                    raise ValueError(f"service_host_families member {host!r} is at or under the shared-hosting suffix {suffix!r}")
        members.extend(family)
    for host in members:
        if members.count(host) > 1:
            raise ValueError(f"service_host_families member {host!r} is in more than one family")
        for other in members:
            if other != host and host.endswith('.' + other):
                raise ValueError(f"service_host_families member {host!r} sits under the member {other!r}")
    # Compared exactly with a session's destination: the git host, then the
    # hosts of its own API. An API host that is not under its git host, or
    # that a customer can rent, would make another service's traffic a fetch.
    sources = data['git_source_api_hosts']
    if not isinstance(sources, list):
        raise ValueError("git_source_api_hosts must be a list of host-name lists")
    git_hosts = []
    for source in sources:
        if not isinstance(source, list) or len(source) < 2 or len(set(map(str, source))) != len(source):
            raise ValueError(f"git_source_api_hosts entry {source!r} must list a git host and one or more API hosts, all distinct")
        for host in source:
            if not isinstance(host, str) or not re.fullmatch(host_re, host):
                raise ValueError(f"git_source_api_hosts member {host!r} must be a lower-case host name, without scheme, port, path or wildcard")
            for suffix in data['shared_hosting_public_suffixes']:
                if host == suffix or host.endswith('.' + suffix):
                    raise ValueError(f"git_source_api_hosts member {host!r} is at or under the shared-hosting suffix {suffix!r}")
        for host in source[1:]:
            if not host.endswith('.' + source[0]):
                raise ValueError(f"git_source_api_hosts API host {host!r} must be under its git host {source[0]!r}")
        git_hosts.append(source[0])
    if len(set(git_hosts)) != len(git_hosts):
        raise ValueError("git_source_api_hosts names a git host twice")
    for int_key in (
        'evaluator_materialisation_min_paths',
        'evaluator_materialisation_measurement_divisor',
        'evaluator_materialisation_burst_secs',
        'evaluator_session_attribution_slack_secs',
        'fim_observation_lag_secs',
        'transcript_write_trust_retention_days',
    ):
        value = data[int_key]
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise ValueError(f"{int_key} must be a positive integer")
    # Ten years at most.
    if data['transcript_write_trust_retention_days'] > 3650:
        raise ValueError("transcript_write_trust_retention_days must be at most 3650")
    # A bare runtime is one of the package-manager runtimes: the ones that run
    # any program, not only installs.
    stray = set(data['package_bare_runtimes']) - set(data['package_manager_runtimes'])
    if stray:
        raise ValueError(f"package_bare_runtimes not in package_manager_runtimes: {sorted(stray)}")

    validate_platform_string_lists(data['credential_store_patterns'], 'credential_store_patterns')
    validate_platform_string_lists(
        data['trusted_self_extracting_installers'],
        'trusted_self_extracting_installers',
    )
    validate_platform_string_lists(
        data['os_content_indexer_processes'],
        'os_content_indexer_processes',
    )
    validate_platform_helper_matchers(data['trusted_credential_helpers'], 'trusted_credential_helpers')
    validate_platform_string_lists(
        data['known_system_daemon_credential_maintenance_hints'],
        'known_system_daemon_credential_maintenance_hints',
    )
    validate_browser_data_subtrees(
        data['non_sensitive_browser_data_subtrees'],
        'non_sensitive_browser_data_subtrees',
    )
    validate_browser_appdata_unknown_writer(
        data['browser_appdata_unknown_writer'],
        'browser_appdata_unknown_writer',
    )
    validate_managed_temp_staging_patterns(
        data['managed_temp_staging_patterns'],
        'managed_temp_staging_patterns',
    )
    validate_trusted_build_temp_staging(
        data['trusted_build_temp_staging'],
        'trusted_build_temp_staging',
    )
    validate_app_self_temp_staging(
        data['app_self_temp_staging'],
        'app_self_temp_staging',
    )
    validate_platform_string_lists(
        data['package_manager_temp_path_patterns'],
        'package_manager_temp_path_patterns',
    )
    validate_platform_string_lists(
        data['package_manager_temp_writers'],
        'package_manager_temp_writers',
    )
    validate_platform_string_lists(
        data['edamame_daemon_self_telemetry_writers'],
        'edamame_daemon_self_telemetry_writers',
    )
    validate_platform_string_lists(
        data['edamame_daemon_self_telemetry_install_prefixes'],
        'edamame_daemon_self_telemetry_install_prefixes',
    )
    validate_platform_string_lists(
        data['platform_metadata_endpoints'],
        'platform_metadata_endpoints',
    )
    validate_platform_string_lists(
        data['platform_runtime_probe_filename_patterns'],
        'platform_runtime_probe_filename_patterns',
    )
    validate_platform_string_lists(
        data['platform_self_state_directories'],
        'platform_self_state_directories',
    )
    validate_platform_string_lists(
        data['platform_self_state_processes'],
        'platform_self_state_processes',
    )
    validate_platform_string_lists(
        data['build_output_tree_self_spawn_patterns'],
        'build_output_tree_self_spawn_patterns',
    )
    validate_ci_runner_workspace_paths(
        data['ci_runner_workspace_path_patterns'],
        'ci_runner_workspace_path_patterns',
    )
    validate_credential_helper_destinations(
        data['platform_credential_helper_routine_destinations'],
        'platform_credential_helper_routine_destinations',
    )
    validate_cloud_provider_sdk_destinations(
        data['cloud_provider_sdk_destinations'],
        'cloud_provider_sdk_destinations',
    )
    validate_credential_native_services(
        data['credential_native_services'],
        'credential_native_services',
        set(data['cloud_provider_sdk_destinations'].keys()),
    )
    validate_software_distribution_backends(
        data['software_distribution_backends'],
        'software_distribution_backends',
    )
    validate_divergence_infrastructure_endpoints(
        data['divergence_infrastructure_endpoints'],
        'divergence_infrastructure_endpoints',
    )
    validate_agent_harness_output_capture(
        data['agent_harness_output_capture'],
        'agent_harness_output_capture',
    )
    validate_python_tempfile_name(data['python_tempfile_name'], 'python_tempfile_name')
    validate_agent_harness_temp_files(data['agent_harness_temp_files'], 'agent_harness_temp_files')
    validate_wallet_key_env_names(data['wallet_key_env_names'], 'wallet_key_env_names')
    validate_runtime_perfdata_paths(
        data['runtime_perfdata_paths'],
        'runtime_perfdata_paths',
    )
    window = data['secret_value_shape_window_bytes']
    low, high = SECRET_VALUE_SHAPE_WINDOW_RANGE
    if isinstance(window, bool) or not isinstance(window, int) or not low <= window <= high:
        raise ValueError(
            f"'secret_value_shape_window_bytes' must be an integer within [{low}, {high}]"
        )
    validate_secret_content_signatures(
        data['secret_content_signatures'],
        'secret_content_signatures',
        window,
    )
    validate_evidence_weights(
        data['evidence_weights'],
        'evidence_weights',
    )
    validate_path_fragments(
        data['per_user_app_data_roots'], 'per_user_app_data_roots', relative=True, directory=True
    )
    validate_sandbox_container_layouts(data['sandbox_container_layouts'], 'sandbox_container_layouts')
    validate_path_fragments(
        data['application_install_roots'], 'application_install_roots', relative=False, directory=True
    )
    validate_path_fragments(
        data['application_install_prefixes'],
        'application_install_prefixes',
        relative=False,
        directory=True,
    )
    validate_lowercase_tokens(data['owned_store_generic_tokens'], 'owned_store_generic_tokens')
    validate_platform_owned_user_store(data['platform_owned_user_store'], 'platform_owned_user_store')
    for prefix_key in ('os_service_image_path_prefixes', 'macos_sealed_system_binary_path_prefixes'):
        validate_path_fragments(data[prefix_key], prefix_key, relative=False, directory=True)
    validate_agent_process_names(data['agent_process_names'], 'agent_process_names')
    # Code signers per agent: exactly the agents of agent_process_names, each
    # a list (empty for an agent no signer is published for: nothing then
    # grants its identity), no signer repeated, none shared by two agents
    # (one signature names one agent). The agents the session binding by
    # tool-call time lists need at least one.
    code_signers = data['agent_code_signers']
    if not isinstance(code_signers, dict) or set(code_signers) != set(data['agent_process_names']):
        raise ValueError(
            "'agent_code_signers' must hold exactly the agents of 'agent_process_names'")
    flat_signers = []
    for agent, signers in code_signers.items():
        if not isinstance(signers, list):
            raise ValueError(f"'agent_code_signers['{agent}']' must be a list")
        for i, signer in enumerate(signers):
            _validate_code_signer(
                signer, f"agent_code_signers['{agent}'][{i}]",
                {'team_id', 'signing_id', 'signing_id_prefix'})
            for other_agent, other in flat_signers:
                if _signers_overlap(signer, other):
                    raise ValueError(
                        f"agent_code_signers: a signer of '{agent}' overlaps one of '{other_agent}'")
            flat_signers.append((agent, signer))
    # Runtime switches per agent: exactly the agents of agent_process_names,
    # each a list of environment variable names, none repeated for an agent.
    # A name is accepted only from the list below: the variables known to make
    # a runtime execute code it is given (a preload, a module required at
    # start, a script run as Node, an inspector, a configuration file naming a
    # preload, a library inserted at load). A new switch takes a reviewed
    # change of this list.
    #
    # The lists change only with a client release, never as a params-only
    # update.
    code_loading_switches = {
        'BUN_OPTIONS', 'BUN_BE_BUN', 'BUN_CONFIG_FILE', 'BUN_INSPECT',
        'BUN_INSPECT_CONNECT_TO', 'BUN_INSPECT_PRELOAD', 'DYLD_INSERT_LIBRARIES',
        'ELECTRON_RUN_AS_NODE', 'NODE_OPTIONS',
    }
    runtime_switches = data['agent_runtime_switches']
    if (not isinstance(runtime_switches, dict)
            or set(runtime_switches) != set(data['agent_process_names'])):
        raise ValueError(
            "'agent_runtime_switches' must hold exactly the agents of 'agent_process_names'")
    for agent, names in runtime_switches.items():
        where = f"agent_runtime_switches['{agent}']"
        if not isinstance(names, list):
            raise ValueError(f"'{where}' must be a list")
        for name in names:
            if not isinstance(name, str) or not re.match(r'^[A-Za-z_][A-Za-z0-9_]*$', name):
                raise ValueError(f"'{where}': {name!r} must be an environment variable name")
            if name not in code_loading_switches:
                raise ValueError(
                    f"'{where}': {name!r} is not a variable known to make a runtime execute "
                    f"code it is given ({sorted(code_loading_switches)}): any other name may "
                    f"be set for every process and refute every genuine '{agent}' process")
        if len(set(names)) != len(names):
            raise ValueError(f"'{where}' must not repeat a name")
        if names and not code_signers.get(agent):
            raise ValueError(
                f"'{where}' lists switches for an agent with no code signer: they decide nothing")
    # An editor's extension host and the editor's main process are each
    # admitted on a confirmed identity: the signer of a host agent AND that
    # agent's runtime switches read absent from the process's environment.
    # Every listed host is an Electron editor's, and Electron's
    # ELECTRON_RUN_AS_NODE makes either binary run a program it is given: an
    # agent whose switch list lacks it (an empty list included) confirms
    # either row whatever its environment holds, or when it was never read,
    # and a genuine editor started that way would pass both rows. A host of
    # another runtime needs its own rule here before it can be listed.
    electron_switch = 'ELECTRON_RUN_AS_NODE'
    for platform, entries in data['session_binding_ide_extension_host_identities'].items():
        for i, entry in enumerate(entries):
            entry_where = f"session_binding_ide_extension_host_identities.{platform}[{i}]"
            for labelled, signed in ((entry_where, entry),
                                     (f"{entry_where}.editor", entry['editor'])):
                owners = sorted({
                    agent for agent, signers in code_signers.items()
                    for signer in signers
                    if signed['team_id'] == signer['team_id']
                    and _signer_covers(signer, signed['signing_id'])})
                if not owners:
                    raise ValueError(f"'{labelled}' is signed as no agent")
                for agent in owners:
                    if electron_switch not in runtime_switches.get(agent, []):
                        raise ValueError(
                            f"'{labelled}' is signed as '{agent}', whose "
                            f"'agent_runtime_switches' list lacks {electron_switch}: the row "
                            "would be confirmed whatever its environment holds")
    for agent in data['session_binding_tool_call_agents']:
        if not code_signers.get(agent.strip().lower()):
            raise ValueError(
                f"'session_binding_tool_call_agents' lists '{agent}', which has no code signer: "
                "its harness could never be measured as itself")
    for token_key in ('version_layout_directories', 'desktop_session_root_roles'):
        validate_lowercase_tokens(data[token_key], token_key)
    # A range read as "not external" blinds egress detection for it: only
    # strict IPv4 CIDRs, and nothing wider than a /16.
    validate_string_list(data['access_network_plumbing_ipv4_cidrs'], 'access_network_plumbing_ipv4_cidrs')
    for i, cidr in enumerate(data['access_network_plumbing_ipv4_cidrs']):
        where = f"access_network_plumbing_ipv4_cidrs[{i}]"
        if '/' not in cidr:
            raise ValueError(f"{where} must be CIDR notation; got '{cidr}'")
        try:
            network = ipaddress.IPv4Network(cidr, strict=True)
        except ValueError as exc:
            raise ValueError(f"{where} is not a strict IPv4 CIDR: {exc}") from exc
        if network.prefixlen < 16:
            raise ValueError(f"{where} must be /16 or narrower; got '{cidr}'")
    for token_key in ('script_runtime_basenames', 'package_manager_runtimes', 'install_artifact_basenames'):
        validate_lowercase_tokens(data[token_key], token_key)
    validate_path_fragments(
        data['dependency_tree_markers'], 'dependency_tree_markers', relative=False, directory=True
    )
    validate_dev_tree_markers(data['dev_tree_markers'], 'dev_tree_markers')

    def validate_exact_keys(value, key_name, expected_keys):
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")

    # OS temp roots, matched on a lowercased '/' path: the Windows per-user
    # and SYSTEM temp markers (found anywhere in the path), the POSIX temp
    # roots and macOS per-user temp trees (at its start), and the macOS
    # per-user temp root (`<parent><xx>/<hash>/<leaf>`).
    temp_roots = data['os_temp_roots']
    validate_exact_keys(temp_roots, 'os_temp_roots', {
        'windows_user_temp_marker', 'windows_system_temp_marker', 'posix_temp_roots',
        'macos_per_user_temp_trees', 'macos_per_user_temp_parent', 'macos_per_user_temp_leaf',
    })
    for single_key in ('windows_user_temp_marker', 'windows_system_temp_marker', 'macos_per_user_temp_parent'):
        validate_path_fragments([temp_roots[single_key]], f"os_temp_roots['{single_key}']", relative=False, directory=True)
    for list_key in ('posix_temp_roots', 'macos_per_user_temp_trees'):
        if not temp_roots[list_key]:
            raise ValueError(f"os_temp_roots['{list_key}'] must be non-empty")
        validate_path_fragments(temp_roots[list_key], f"os_temp_roots['{list_key}']", relative=False, directory=True)
    validate_lowercase_tokens([temp_roots['macos_per_user_temp_leaf']], "os_temp_roots['macos_per_user_temp_leaf']")
    if '/' in temp_roots['macos_per_user_temp_leaf']:
        raise ValueError("os_temp_roots['macos_per_user_temp_leaf'] must be a directory name")

    # Directory names below macOS's per-user temp root.
    mounts = data['macos_user_temp_app_mount_directories']
    validate_lowercase_tokens(mounts, "macos_user_temp_app_mount_directories")
    if any('/' in name for name in mounts):
        raise ValueError("macos_user_temp_app_mount_directories entries must be directory names")

    # The product images that may launch the checks a file monitor takes
    # over (Windows). They grant trust, so every entry must name something
    # below the machine's Program Files directory, which only an
    # administrator writes: a prefix is relative to it (no leading
    # separator, no drive, no backslash), starts with at least one whole
    # directory, and has no empty, '.' or '..' component; a name is one
    # lowercase file name ending in '.exe'. Both lists are non-empty.
    creator_images = data['own_check_creator_images']
    validate_exact_keys(creator_images, 'own_check_creator_images', {
        'windows_program_files_prefixes', 'windows_names',
    })
    for list_key in ('windows_program_files_prefixes', 'windows_names'):
        validate_string_list(creator_images[list_key], f"own_check_creator_images['{list_key}']")
        if not creator_images[list_key]:
            raise ValueError(f"own_check_creator_images['{list_key}'] must be non-empty")
    for i, prefix in enumerate(creator_images['windows_program_files_prefixes']):
        where = f"own_check_creator_images['windows_program_files_prefixes'][{i}]"
        if prefix != prefix.strip() or prefix != prefix.lower() or '\\' in prefix:
            raise ValueError(f"{where} must be lowercase with '/' separators; got {prefix!r}")
        if prefix.startswith('/') or ':' in prefix:
            raise ValueError(f"{where} must be relative to Program Files (no leading '/', no drive); got {prefix!r}")
        if '/' not in prefix:
            raise ValueError(f"{where} must start with a whole directory below Program Files; got {prefix!r}")
        if any(component in ('', '.', '..') for component in prefix.split('/')[:-1]) \
                or prefix.split('/')[-1] in ('.', '..'):
            raise ValueError(f"{where} must have no empty, '.' or '..' component; got {prefix!r}")
    for i, name in enumerate(creator_images['windows_names']):
        where = f"own_check_creator_images['windows_names'][{i}]"
        if name != name.strip() or name != name.lower() or not name.endswith('.exe') \
                or len(name) <= len('.exe') or any(ch in name for ch in '/\\:'):
            raise ValueError(f"{where} must be one lowercase file name ending in '.exe'; got {name!r}")

    # How far from a packaged application's write of its own platform
    # credential store a flow of the writer the anomaly band labelled still
    # corroborates it, between a second and a day (zero would drop every such
    # corroboration, and a day is the span the anomalous list keeps).
    band_window = data['fim_writer_band_window_secs']
    if isinstance(band_window, bool) or not isinstance(band_window, int) \
            or not 1 <= band_window <= 86400:
        raise ValueError("fim_writer_band_window_secs must be an integer between 1 and 86400")

    # A package manager's download from its index receives more than it
    # sends: at least once its outbound bytes, at most a thousand times.
    inbound_ratio = data['package_index_download_inbound_ratio']
    if isinstance(inbound_ratio, bool) or not isinstance(inbound_ratio, int) \
            or not 1 <= inbound_ratio <= 1000:
        raise ValueError("package_index_download_inbound_ratio must be an integer between 1 and 1000")

    # Programs whose arguments run on another host (ssh, rsh, mosh) are
    # neither inline shells nor precommand wrappers.
    remote_command_clients = {'ssh', 'rsh', 'mosh'}

    # The shells whose command-string option runs a command line in the
    # local shell, by quoting dialect: every dialect present, each a list of
    # distinct lowercase program names without a path or an extension, and
    # a name in one dialect only. The POSIX dialect is not empty.
    inline_shells = data['inline_command_shells']
    validate_exact_keys(inline_shells, 'inline_command_shells', {'posix', 'cmd', 'powershell'})
    seen_shells = set()
    for dialect in ('posix', 'cmd', 'powershell'):
        names = inline_shells[dialect]
        validate_string_list(names, f"inline_command_shells['{dialect}']")
        for name in names:
            if not name or name != name.strip().lower() or any(c in name for c in '/\\ .'):
                raise ValueError(
                    f"inline_command_shells['{dialect}'] entries must be lowercase program names "
                    f"without a path or an extension; got {name!r}")
            if name in seen_shells:
                raise ValueError(f"inline_command_shells lists {name!r} twice")
            if name in remote_command_clients:
                raise ValueError(f"inline_command_shells must not list {name!r}: its arguments run on another host")
            seen_shells.add(name)
    if not inline_shells['posix']:
        raise ValueError("inline_command_shells['posix'] must not be empty")

    # The precommand wrappers: each entry names one or more lowercase program
    # names (no path, no extension, in one entry only, no inline shell), the
    # options that take a value, the operands before the program they run
    # (`timeout`'s duration, `chroot`'s root), the options whose value is a
    # command line (`su -c`), and what their remaining operands are: a
    # program and its arguments (`command`), one command line (`command_line`,
    # `watch`), or neither (`none`, `su`'s user).
    wrappers = data['precommand_wrappers']
    if not isinstance(wrappers, list) or not wrappers:
        raise ValueError("precommand_wrappers must be a non-empty list")
    seen_wrappers = set()
    option_pattern = re.compile(r'(-[A-Za-z0-9]|-[a-z][a-z0-9_]+|--[a-z0-9][a-z0-9-]*)')
    for i, entry in enumerate(wrappers):
        where = f"precommand_wrappers[{i}]"
        validate_exact_keys(entry, where, {
            'names', 'value_options', 'leading_operands', 'command_string_options', 'operands'})
        validate_string_list(entry['names'], f"{where}['names']")
        if not entry['names']:
            raise ValueError(f"{where}['names'] must not be empty")
        for name in entry['names']:
            if not re.fullmatch(r'[a-z0-9][a-z0-9_+-]*', name):
                raise ValueError(
                    f"{where}['names'] entries must be lowercase program names without a path or an "
                    f"extension; got {name!r}")
            if name in seen_wrappers:
                raise ValueError(f"precommand_wrappers lists {name!r} twice")
            if name in seen_shells or name == 'eval':
                raise ValueError(f"precommand_wrappers must not list {name!r}: it is read as an inline shell")
            if name in remote_command_clients:
                raise ValueError(f"precommand_wrappers must not list {name!r}: its arguments run on another host")
            seen_wrappers.add(name)
        options = set()
        for key in ('value_options', 'command_string_options'):
            validate_string_list(entry[key], f"{where}['{key}']")
            for option in entry[key]:
                if not option_pattern.fullmatch(option):
                    raise ValueError(f"{where}['{key}'] entries must be options ('-x', '-name', '--name'); got {option!r}")
                if option in options:
                    raise ValueError(f"{where} lists the option {option!r} twice")
                options.add(option)
        leading = entry['leading_operands']
        if isinstance(leading, bool) or not isinstance(leading, int) or not 0 <= leading <= 3:
            raise ValueError(f"{where}['leading_operands'] must be an integer between 0 and 3")
        if entry['operands'] not in ('command', 'command_line', 'none'):
            raise ValueError(f"{where}['operands'] must be 'command', 'command_line' or 'none'")

    # The interpreters that take a program's text on their command line: names
    # as for the wrappers and without a version, in one entry only; options;
    # the calls that start a program, lowercase, without a module before them.
    interpreters = data['inline_code_interpreters']
    if not isinstance(interpreters, list) or not interpreters:
        raise ValueError("inline_code_interpreters must be a non-empty list")
    seen_interpreters = set()
    for i, entry in enumerate(interpreters):
        where = f"inline_code_interpreters[{i}]"
        validate_exact_keys(entry, where, {
            'names', 'code_options', 'value_options', 'calls', 'backtick_commands'})
        for key in ('names', 'code_options', 'value_options', 'calls'):
            validate_string_list(entry[key], f"{where}['{key}']")
            if not entry[key] and key != 'value_options':
                raise ValueError(f"{where}['{key}'] must not be empty")
        for name in entry['names']:
            if not re.fullmatch(r'[a-z][a-z_-]*', name):
                raise ValueError(
                    f"{where}['names'] entries must be lowercase program names without a path, an "
                    f"extension or a version; got {name!r}")
            if name in seen_interpreters or name in seen_wrappers or name in seen_shells:
                raise ValueError(f"inline_code_interpreters lists {name!r}, which is listed already")
            seen_interpreters.add(name)
        options = entry['code_options'] + entry['value_options']
        for option in options:
            if not re.fullmatch(r'-[A-Za-z]|-[a-z]{2}|--[a-z][a-z-]*', option):
                raise ValueError(f"{where} options must be '-x', '-xy' or '--name'; got {option!r}")
        if len(set(options)) != len(options):
            raise ValueError(f"{where} lists an option twice")
        for call in entry['calls']:
            if not re.fullmatch(r'[a-z_][a-z0-9_]*( [a-z]+)*', call):
                raise ValueError(f"{where}['calls'] entries must be lowercase names; got {call!r}")
        if not isinstance(entry['backtick_commands'], bool):
            raise ValueError(f"{where}['backtick_commands'] must be a boolean")

    # The directories a store owned by lock may never be (2.3.3): the
    # parents of users' roots (homes, per-user runtime directories), the
    # roots that are a home themselves, the parents of volume roots, and the
    # shared application-data roots whose first child is one application's
    # own directory. Each list is non-empty, each entry a lowercase '/'
    # fragment with a leading and a trailing '/' naming whole path
    # components, matched only at the start of a root (the filesystem root, a
    # volume's root, a home), never anywhere in a path. A component is never
    # '.', '..', empty, edged with whitespace or holding whitespace other than
    # a single space: the loader keeps it as written, so a padded component
    # matches no real path and silently reopens the store it was meant to
    # bound. '*' (any one directory, the user level of /media/<user>/<volume>)
    # is allowed in volume_parent_directories only, never first. Every list is
    # required: an empty one would leave the store unbounded on that axis.
    lock_bounds = data['ownership_lock_store_bounds']
    lock_bound_lists = (
        'root_parent_directories', 'root_directories', 'volume_parent_directories', 'shared_data_roots',
    )
    validate_exact_keys(lock_bounds, 'ownership_lock_store_bounds', set(lock_bound_lists))
    for list_key in lock_bound_lists:
        where = f"ownership_lock_store_bounds['{list_key}']"
        if not lock_bounds[list_key]:
            raise ValueError(f"{where} must be non-empty")
        validate_path_fragments(lock_bounds[list_key], where, relative=False, directory=True)
        for i, item in enumerate(lock_bounds[list_key]):
            parts = item[1:-1].split('/') if len(item) >= 2 else ['']
            for position, part in enumerate(parts):
                if not part or part in ('.', '..') or part != part.strip() \
                        or re.search(r"[^\S ]", part) or '  ' in part:
                    raise ValueError(f"{where}[{i}] must name whole path components; got {item!r}")
                if part == '*' and (list_key != 'volume_parent_directories' or position == 0):
                    raise ValueError(
                        f"{where}[{i}]: '*' stands for one directory below a named one, "
                        f"in volume_parent_directories only; got {item!r}")
                if '*' in part and part != '*':
                    raise ValueError(f"{where}[{i}]: '*' must be a whole component; got {item!r}")
        if len(set(lock_bounds[list_key])) != len(lock_bounds[list_key]):
            raise ValueError(f"{where} has duplicates")

    # A per-invocation temp scratch directory name: optional leading dots,
    # `prefix`, optional dots, then an alphanumeric token of min_token_len.
    scratch = data['temp_scratch_name']
    validate_exact_keys(scratch, 'temp_scratch_name', {'prefix', 'min_token_len'})
    validate_lowercase_tokens([scratch['prefix']], "temp_scratch_name['prefix']")
    if isinstance(scratch['min_token_len'], bool) or not isinstance(scratch['min_token_len'], int) or scratch['min_token_len'] < 1:
        raise ValueError("temp_scratch_name['min_token_len'] must be a positive integer")

    # The temp PowerShell stub a Windows helper writes into the per-user
    # temp root: `<name_prefix><random><name_suffix>`.
    stub = data['windows_temp_powershell_stub']
    validate_exact_keys(stub, 'windows_temp_powershell_stub', {'name_prefix', 'name_suffix'})
    validate_lowercase_tokens([stub['name_prefix'], stub['name_suffix']], 'windows_temp_powershell_stub')

    # A sign-in to a Git host is graded LOW, so every list allows and stays
    # narrow: options and keys that only shape the client's own connection
    # (none that runs a command, forwards, tunnels, shares the connection,
    # takes another configuration or reaches another host), a client below an
    # install root only an administrator writes, hosts with their network.
    validate_evidence_score_bands(data['evidence_score_bands'], 'evidence_score_bands')
    validate_match_texts(
        data['path_shapes'],
        'path_shapes',
        {
            'project_git_file_names', 'project_git_directory_file_names',
            'developer_project_path_segments', 'developer_project_excluded_name_prefixes',
            'developer_project_excluded_names', 'developer_project_extensions',
            'ssh_public_trust_store_suffixes', 'ssh_public_trust_store_segments',
            'packagekit_sandbox_markers', 'profile_layout_tokens',
            'extensionless_document_names',
        },
        {'jvm_perfdata_directory_marker', 'packagekit_scripts_segment'},
    )
    validate_match_texts(
        data['divergence_process_places'],
        'divergence_process_places',
        {
            'temporary_or_injected_segments', 'suspicious_runtime_segments',
            'trusted_tool_prefixes', 'time_and_name_service_names',
        },
        set(),
    )
    shapes = data['credential_helper_platform_shapes']
    if not isinstance(shapes, dict) or set(shapes) != {'macos', 'linux', 'windows'}:
        raise ValueError("'credential_helper_platform_shapes' must be {macos, linux, windows}")
    for platform, shape in shapes.items():
        validate_match_texts(
            shape,
            f"credential_helper_platform_shapes['{platform}']",
            {'path_prefixes', 'path_segments', 'names', 'name_prefixes', 'name_suffixes'},
            set(),
            may_be_empty=True,
        )
    validate_network_owner_numbers(data, 'network_owner_numbers')
    sign_in = data['git_host_ssh_sign_in']
    validate_exact_keys(sign_in, 'git_host_ssh_sign_in', {
        'account', 'admin_root_clients', 'config_keys', 'config_option', 'flag_options',
        'hosts', 'max_outbound_bytes', 'value_options',
    })
    for key in ('admin_root_clients', 'config_keys'):
        if not sign_in[key]:
            raise ValueError(f"git_host_ssh_sign_in['{key}'] must be non-empty")
        validate_lowercase_tokens(sign_in[key], f"git_host_ssh_sign_in['{key}']")
    for client in sign_in['admin_root_clients']:
        if not re.fullmatch(r'[a-z0-9 ._-]+(/[a-z0-9 ._-]+)+\.exe', client):
            raise ValueError(
                f"git_host_ssh_sign_in['admin_root_clients'] entry {client!r} must be a program "
                "below an install root: a relative, '/'-separated path ending in .exe")
    if not isinstance(sign_in['account'], str) or not re.fullmatch(r'[a-z][a-z0-9_-]*', sign_in['account']):
        raise ValueError("git_host_ssh_sign_in['account'] must be a lowercase account name")
    if not isinstance(sign_in['config_option'], str) or sign_in['config_option'] not in sign_in['value_options']:
        raise ValueError("git_host_ssh_sign_in['config_option'] must be one of its value_options")
    for key in ('flag_options', 'value_options'):
        validate_string_list(sign_in[key], f"git_host_ssh_sign_in['{key}']")
        for option in sign_in[key]:
            if not re.fullmatch(r'[A-Za-z0-9]', option):
                raise ValueError(f"git_host_ssh_sign_in['{key}'] entry {option!r} must be one option character")
            if option in 'ABDFGIJLMNOPRSVWXYbefgmstwy':
                raise ValueError(
                    f"git_host_ssh_sign_in['{key}'] entry {option!r} does more than sign in "
                    "(a forward, a tunnel, a shared connection, another configuration, a terminal)")
    for config_key in sign_in['config_keys']:
        if not re.fullmatch(r'[a-z]+', config_key) or re.search(
                r'command|forward|proxy|control|env$|hostname|include|canonical|tunnel|agent|provider|^match$|^user$', config_key):
            raise ValueError(
                f"git_host_ssh_sign_in['config_keys'] entry {config_key!r} must name a key that only "
                "shapes the client's own connection")
    if not isinstance(sign_in['hosts'], list) or not sign_in['hosts']:
        raise ValueError("git_host_ssh_sign_in['hosts'] must be a non-empty list")
    for i, host in enumerate(sign_in['hosts']):
        where = f"git_host_ssh_sign_in['hosts'][{i}]"
        validate_exact_keys(host, where, {
            'addresses', 'answer_names', 'as_numbers', 'name', 'ports', 'shared_network',
        })
        validate_string_list(host['answer_names'], f"{where}['answer_names']")
        for name in [host['name'], *host['answer_names']]:
            if not isinstance(name, str) or not re.fullmatch(r'[a-z0-9-]+(\.[a-z0-9-]+)+', name):
                raise ValueError(f"{where}: {name!r} must be a lowercase host name")
        if not isinstance(host['shared_network'], bool):
            raise ValueError(f"{where}['shared_network'] must be a boolean")
        for key, high in (('ports', 65535), ('as_numbers', 4294967295)):
            values = host[key]
            if not isinstance(values, list) or not values or any(
                    isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= high for v in values):
                raise ValueError(f"{where}['{key}'] must be a non-empty list of numbers between 1 and {high}")
        # A network that is the host's own says who answered; in any other the
        # number would take each customer of the carrier for the Git host.
        # GitHub's is the one checked to be its own (AS36459).
        if not host['shared_network'] and set(host['as_numbers']) != {36459}:
            raise ValueError(f"{where}['shared_network'] must be true: others may rent addresses of that network")
        # In a shared network the host is known by its own addresses: single
        # ones, or the blocks its owner publishes as its own.
        if not isinstance(host['addresses'], list) or bool(host['addresses']) != host['shared_network']:
            raise ValueError(f"{where}['addresses'] must be a list, filled for a shared network only")
        for address in host['addresses']:
            try:
                network = ipaddress.ip_network(address)
            except (TypeError, ValueError) as error:
                raise ValueError(f"{where}['addresses'] entry {address!r} must be a network: {error}") from error
            if network.prefixlen < (20 if network.version == 4 else 32):
                raise ValueError(f"{where}['addresses'] entry {address!r} is wider than one host's own block")
    sent = sign_in['max_outbound_bytes']
    if isinstance(sent, bool) or not isinstance(sent, int) or not 1024 <= sent <= 8192:
        raise ValueError(
            "git_host_ssh_sign_in['max_outbound_bytes'] must be between 1024 and 8192: a sign-in "
            "sends 1.4 to 5 KB, a command or a tunnel more")

    # A system service and its vendor, graded MEDIUM where the pair alerts
    # otherwise: the networks are Apple's own, the names those of its services
    # (never a host where anybody can store or publish; a whole zone only for
    # push), and a host other developers use too is bounded in bytes.
    egress = data['platform_service_vendor_egress']
    validate_exact_keys(egress, 'platform_service_vendor_egress', {
        'as_numbers', 'bounded_hosts', 'bounded_max_outbound_bytes', 'carrier_programs',
        'hosts', 'rewrite_markers', 'store_markers', 'writable_roots',
    })
    for key in ('bounded_hosts', 'carrier_programs', 'hosts', 'rewrite_markers', 'store_markers', 'writable_roots'):
        if not egress[key]:
            raise ValueError(f"platform_service_vendor_egress['{key}'] must be non-empty")
        validate_lowercase_tokens(egress[key], f"platform_service_vendor_egress['{key}']")
    networks = egress['as_numbers']
    if not isinstance(networks, list) or not networks or not all(
            type(number) is int and number in (714, 6185) for number in networks):
        raise ValueError(
            "platform_service_vendor_egress['as_numbers'] must hold Apple's own networks only (714, 6185): "
            "in any other the address says nothing of who answered")
    for key in ('hosts', 'bounded_hosts'):
        for name in egress[key]:
            where = f"platform_service_vendor_egress['{key}'] entry {name!r}"
            if name == '.push-apple.com.akadns.net' and key == 'hosts':
                continue
            if not re.fullmatch(
                    r'[a-z0-9-]+(\.[a-z0-9-]+)*\.(apple-dns\.net|aaplimg\.com|idms-apple\.com\.akadns\.net)', name):
                raise ValueError(f"{where} must be the whole name of a service of Apple's own zones")
            if re.search(r'(^|\.)(cvws|mask|share|sharedstreams|testflight|www)\.|icloud-content', name):
                raise ValueError(f"{where} is a host where anybody can store or publish")
            if key == 'hosts' and re.search(r'cloudkit|gateway', name):
                raise ValueError(f"{where} holds what other developers store: it belongs in bounded_hosts")
    if set(egress['hosts']) & set(egress['bounded_hosts']):
        raise ValueError("platform_service_vendor_egress: a name is in hosts or in bounded_hosts, not in both")
    sent = egress['bounded_max_outbound_bytes']
    if type(sent) is not int or not 1024 <= sent <= 65536:
        raise ValueError(
            "platform_service_vendor_egress['bounded_max_outbound_bytes'] must be between 1024 and 65536: "
            "a keychain is several hundred KB")
    for program in ('nsurlsessiond', 'security_authtrampoline', 'xpcproxy'):
        if program not in egress['carrier_programs']:
            raise ValueError(f"platform_service_vendor_egress['carrier_programs'] must name {program!r}")
    if any('/' in program for program in egress['carrier_programs']):
        raise ValueError("platform_service_vendor_egress['carrier_programs'] entries are program names, not paths")
    for marker in egress['store_markers']:
        if not re.fullmatch(r'/library/keychains/(login\.keychain-db|\.fl)', marker):
            raise ValueError(
                f"platform_service_vendor_egress['store_markers'] entry {marker!r} must be the login "
                "keychain or its lock file")
    for marker in egress['rewrite_markers']:
        if marker != '/library/keychains/login.keychain-db.sb-':
            raise ValueError(
                f"platform_service_vendor_egress['rewrite_markers'] entry {marker!r} must be the copy the "
                "keychain library renames onto the login keychain")
    for root in egress['writable_roots']:
        if not root.endswith('/') or not any(
                root.startswith(prefix) and root != prefix for prefix in data['os_service_image_path_prefixes']):
            raise ValueError(
                f"platform_service_vendor_egress['writable_roots'] entry {root!r} must be a directory below "
                "one of os_service_image_path_prefixes, with its trailing '/'")

    # Tools that write what they were handed: program names (no directory, no
    # .exe) and program endings. A copying tool loses the credit of its install
    # directory, and a system downloader's program is graded up, so an entry
    # tightens; a shell or a script runtime has lists of its own.
    tools = data['temp_write_tools']
    validate_exact_keys(tools, 'temp_write_tools', {
        'copying_tools', 'program_extensions', 'system_downloaders',
    })
    for key in ('copying_tools', 'program_extensions', 'system_downloaders'):
        if not tools[key]:
            raise ValueError(f"temp_write_tools['{key}'] must be non-empty")
        validate_lowercase_tokens(tools[key], f"temp_write_tools['{key}']")
    for key in ('copying_tools', 'system_downloaders'):
        for name in tools[key]:
            if not re.fullmatch(r'[a-z0-9][a-z0-9._-]*', name) or name.endswith('.exe'):
                raise ValueError(
                    f"temp_write_tools['{key}'] entry {name!r} must be a program's name without "
                    "directory and without .exe")
            if name in data['script_runtime_basenames']:
                raise ValueError(
                    f"temp_write_tools['{key}'] entry {name!r} is a script runtime "
                    "(script_runtime_basenames)")
    for ending in tools['program_extensions']:
        if not re.fullmatch(r'\.[a-z0-9]+', ending):
            raise ValueError(
                f"temp_write_tools['program_extensions'] entry {ending!r} must be a file ending with its dot")

    hosts = data['project_instruction_hosts']
    validate_exact_keys(hosts, 'project_instruction_hosts', {
        'enabled', 'max_hosts', 'max_outbound_bytes', 'negation_words', 'scheme_ports',
    })
    if not isinstance(hosts['enabled'], bool):
        raise ValueError("project_instruction_hosts['enabled'] must be a boolean")
    for key, most in (('max_hosts', 256), ('max_outbound_bytes', 1048576)):
        value = hosts[key]
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= most:
            raise ValueError(
                f"project_instruction_hosts['{key}'] must be an integer from 1 to {most}")
    validate_lowercase_tokens(hosts['negation_words'], "project_instruction_hosts['negation_words']")
    for word in ('never', 'not'):
        if word not in hosts['negation_words']:
            raise ValueError(
                f"project_instruction_hosts['negation_words'] must hold {word!r}: a line that "
                "forbids a host would permit it")
    ports = hosts['scheme_ports']
    if not isinstance(ports, dict) or not ports:
        raise ValueError("project_instruction_hosts['scheme_ports'] must be a non-empty object")
    for scheme, port in ports.items():
        if (not re.fullmatch(r'[a-z][a-z0-9+.-]*', scheme) or isinstance(port, bool)
                or not isinstance(port, int) or not 1 <= port <= 65535):
            raise ValueError(
                f"project_instruction_hosts['scheme_ports'] entry {scheme!r} must be a scheme "
                "with a port")

    # The WiX Burn bundle layout: staging directory names (one path segment
    # each, below the bundle's {GUID} temp directory), the log extension and
    # the elevated-log suffix, the digit counts of the log timestamp
    # (`<prefix>_<timestamp>.log`) and of a package log's index
    # (`<prefix>_<timestamp>_<index>_<package>.log`), and the
    # delete-on-reboot marker's prefix and suffix (`<prefix><hex><suffix>`).
    # The per-invocation folder's name is a GUID between `folder_prefix` and
    # `folder_suffix`; `engine_directories` are the staging directories that
    # hold copies of the bundle's engine; `executable_extensions` are the
    # file extensions of programs a layout could start; the file monitor
    # hashes such a file in an engine directory up to
    # `executable_hash_max_bytes`, looking at it `executable_hash_looks`
    # times, `executable_hash_look_interval_ms` apart, and a reader waits
    # `executable_hash_read_slack_ms` more before it reads a hash as missing.
    burn = data['wix_burn_layout']
    validate_exact_keys(burn, 'wix_burn_layout', {
        'staging_directories', 'log_extension', 'elevated_log_suffix',
        'log_timestamp_digits', 'package_log_index_digits',
        'delete_on_reboot_prefix', 'delete_on_reboot_suffix',
        'folder_prefix', 'folder_suffix', 'engine_directories',
        'executable_extensions', 'executable_hash_max_bytes',
        'executable_hash_looks', 'executable_hash_look_interval_ms',
        'executable_hash_read_slack_ms', 'os_program_roots',
        'parent_fetch_max_age_secs', 'parent_fetch_start_margin_ms',
        'engine_copy_max_patched_bytes',
    })
    if not burn['staging_directories']:
        raise ValueError("wix_burn_layout['staging_directories'] must be non-empty")
    validate_lowercase_tokens(burn['staging_directories'], "wix_burn_layout['staging_directories']")
    for i, directory in enumerate(burn['staging_directories']):
        if '/' in directory or '\\' in directory or directory in ('.', '..'):
            raise ValueError(f"wix_burn_layout['staging_directories'][{i}] must be one directory name; got '{directory}'")
    if len(set(burn['staging_directories'])) != len(burn['staging_directories']):
        raise ValueError("wix_burn_layout['staging_directories'] has duplicates")
    validate_lowercase_tokens(
        [burn['log_extension'], burn['elevated_log_suffix'],
         burn['delete_on_reboot_prefix'], burn['delete_on_reboot_suffix']],
        'wix_burn_layout',
    )
    for key in ('log_extension', 'elevated_log_suffix', 'delete_on_reboot_suffix'):
        if not burn[key].startswith('.') or '/' in burn[key] or '\\' in burn[key]:
            raise ValueError(f"wix_burn_layout['{key}'] must be a file suffix starting with '.'; got '{burn[key]}'")
    if not burn['elevated_log_suffix'].endswith(burn['log_extension']):
        raise ValueError("wix_burn_layout['elevated_log_suffix'] must end with its 'log_extension'")
    for key in ('log_timestamp_digits', 'package_log_index_digits'):
        value = burn[key]
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"wix_burn_layout['{key}'] must be a positive integer")
    for key in ('folder_prefix', 'folder_suffix'):
        value = burn[key]
        # An empty wrapper would let a bare GUID folder pass as a layout
        # folder; a separator or a hex digit would make the name ambiguous.
        if (not isinstance(value, str) or not value or value != value.strip()
                or value != value.lower() or '/' in value or '\\' in value
                or any(c in '0123456789abcdef-' for c in value)):
            raise ValueError(
                f"wix_burn_layout['{key}'] must be a non-empty lowercase string without "
                f"separators, hex digits or '-'; got '{value}'"
            )
    if not burn['engine_directories']:
        raise ValueError("wix_burn_layout['engine_directories'] must be non-empty")
    validate_lowercase_tokens(burn['engine_directories'], "wix_burn_layout['engine_directories']")
    for i, directory in enumerate(burn['engine_directories']):
        if directory not in burn['staging_directories']:
            raise ValueError(
                f"wix_burn_layout['engine_directories'][{i}] must be one of the staging "
                f"directories; got '{directory}'"
            )
    if len(set(burn['engine_directories'])) != len(burn['engine_directories']):
        raise ValueError("wix_burn_layout['engine_directories'] has duplicates")
    if not burn['executable_extensions']:
        raise ValueError("wix_burn_layout['executable_extensions'] must be non-empty")
    validate_lowercase_tokens(burn['executable_extensions'], "wix_burn_layout['executable_extensions']")
    for i, extension in enumerate(burn['executable_extensions']):
        if (not extension.startswith('.') or len(extension) < 2 or '.' in extension[1:]
                or '/' in extension or '\\' in extension):
            raise ValueError(
                f"wix_burn_layout['executable_extensions'][{i}] must be one file extension "
                f"starting with '.'; got '{extension}'"
            )
    if '.exe' not in burn['executable_extensions']:
        raise ValueError("wix_burn_layout['executable_extensions'] must name '.exe'")
    if len(set(burn['executable_extensions'])) != len(burn['executable_extensions']):
        raise ValueError("wix_burn_layout['executable_extensions'] has duplicates")
    # The file monitor hashes an executable written in an engine directory,
    # and its writer's image, up to this many bytes each: a bounded read.
    bound = burn['executable_hash_max_bytes']
    if isinstance(bound, bool) or not isinstance(bound, int) or not 1 <= bound <= 1024 * 1024 * 1024:
        raise ValueError(
            "wix_burn_layout['executable_hash_max_bytes'] must be an integer between 1 and "
            f"1073741824; got {bound!r}"
        )
    # The measurement's budget: how many times the file monitor looks at such
    # a write, how far apart, and how much longer a reader waits. Bounded: a
    # write is graded within a minute and a half whatever the values.
    for key, low, high in (
        ('executable_hash_looks', 1, 120),
        ('executable_hash_look_interval_ms', 50, 10000),
        ('executable_hash_read_slack_ms', 0, 30000),
    ):
        value = burn[key]
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ValueError(
                f"wix_burn_layout['{key}'] must be an integer between {low} and {high}; got {value!r}"
            )
    if burn['executable_hash_looks'] * burn['executable_hash_look_interval_ms'] > 60000:
        raise ValueError(
            "wix_burn_layout['executable_hash_looks'] times 'executable_hash_look_interval_ms' "
            "must not exceed 60000 ms"
        )
    # FP-WIN-56 (2.3.5): the layout relief reads through one download of the
    # writer's recorded parent whose first packet came at most this many
    # seconds before the writer started. Minutes, never zero (the relief
    # would read no fetch) and at most ten (a session opened long before is
    # not the fetch of what the parent then ran; the published value is 300).
    fetch_age = burn['parent_fetch_max_age_secs']
    if isinstance(fetch_age, bool) or not isinstance(fetch_age, int) or not 1 <= fetch_age <= 600:
        raise ValueError(
            "wix_burn_layout['parent_fetch_max_age_secs'] must be an integer between 1 and 600; "
            f"got {fetch_age!r}"
        )
    # Since 2.4.3: by how many milliseconds that first packet has to precede
    # the moment the kernel created the writer, where the capture's clock is
    # known. Never less than the published 250, a quarter of a second: a
    # program started while a download runs must not read as its result. Two
    # seconds is the order the clients read without this value.
    fetch_margin = burn['parent_fetch_start_margin_ms']
    if isinstance(fetch_margin, bool) or not isinstance(fetch_margin, int) or not 250 <= fetch_margin <= 2000:
        raise ValueError(
            "wix_burn_layout['parent_fetch_start_margin_ms'] must be an integer between 250 and 2000; "
            f"got {fetch_margin!r}"
        )
    # Since 2.4.0: a program in an engine directory is read as the writer's
    # copy of its own engine when the file monitor found it to be that copy,
    # derived byte for byte from the writer's image, with at most this many
    # bytes rewritten (a WiX Burn bundle restores its engine's checksum and
    # signature fields in the copy: 24 bytes at most, the published value).
    # An upper bound on top of the exact rule: a few dozen bytes, never more.
    patched = burn['engine_copy_max_patched_bytes']
    if isinstance(patched, bool) or not isinstance(patched, int) or not 0 <= patched <= 64:
        raise ValueError(
            "wix_burn_layout['engine_copy_max_patched_bytes'] must be an integer between 0 and 64; "
            f"got {patched!r}"
        )
    # The OS's own program directories, from the root of a drive: a program
    # below one is never a bundle or its engine. Each is a directory below
    # the drive's root, lowercase with '/' separators ('/windows/'); the
    # root itself, a drive letter or a relative entry would name programs
    # that are not the OS's, or none.
    roots = burn['os_program_roots']
    if not isinstance(roots, list) or not roots:
        raise ValueError("wix_burn_layout['os_program_roots'] must be a non-empty list")
    validate_lowercase_tokens(roots, "wix_burn_layout['os_program_roots']")
    for i, root in enumerate(roots):
        segments = root.split('/')
        if (not root.startswith('/') or not root.endswith('/') or len(root) < 3
                or '\\' in root or ':' in root
                or any(segment in ('', '.', '..') for segment in segments[1:-1])):
            raise ValueError(
                f"wix_burn_layout['os_program_roots'][{i}] must be a directory below a drive's "
                f"root, such as '/windows/'; got '{root}'"
            )
    if len(set(roots)) != len(roots):
        raise ValueError("wix_burn_layout['os_program_roots'] has duplicates")

    # Which services the readers of each class of credential file reach on a
    # computer. `mode`: 'off' records nothing, 'shadow' records and counts
    # only, 'on' lets the detector read the record. A closed set: a client
    # refuses a file with a fourth value, so one is published only once every
    # client knows it. `classes`: labels of the sensitive-paths catalog that
    # name a service's credential. Units: `*_days` are UTC days, `max_*`
    # entry counts.
    learned = data['credential_destinations']
    validate_exact_keys(learned, 'credential_destinations', {
        'mode', 'classes', 'settle_min_age_days', 'settle_min_use_days',
        'settle_quiet_days', 'join_min_use_days', 'retention_days',
        'max_destinations_per_class',
    })
    if learned['mode'] not in ('off', 'shadow', 'on'):
        raise ValueError(
            "credential_destinations['mode'] must be 'off', 'shadow' or 'on': "
            f"got {learned['mode']!r}"
        )
    if not learned['classes']:
        raise ValueError("credential_destinations['classes'] must be non-empty")
    validate_lowercase_tokens(learned['classes'], "credential_destinations['classes']")
    if len(set(learned['classes'])) != len(learned['classes']):
        raise ValueError("credential_destinations['classes'] has duplicates")
    # `.env` is not a credential label of its own: it also ships committed in
    # repositories. Its readers' destinations are recorded all the same.
    unknown = set(learned['classes']) - set(data['sensitive_material_labels']) - {'env'}
    if unknown:
        raise ValueError(
            "credential_destinations['classes'] must be credential labels: "
            f"{sorted(unknown)} are not in 'sensitive_material_labels'"
        )
    for key, floor, ceiling in (
        ('settle_min_age_days', 1, 60),
        ('settle_min_use_days', 1, 60),
        ('settle_quiet_days', 1, 60),
        ('join_min_use_days', 1, 30),
        ('retention_days', 7, 365),
        ('max_destinations_per_class', 8, 512),
    ):
        value = learned[key]
        if (isinstance(value, bool) or not isinstance(value, int)
                or value < floor or value > ceiling):
            raise ValueError(
                f"credential_destinations['{key}'] must be an integer between "
                f"{floor} and {ceiling}"
            )
    if learned['settle_min_age_days'] > learned['retention_days']:
        raise ValueError(
            "credential_destinations['settle_min_age_days'] must be at most 'retention_days'"
        )

    # The per-process destination history. Units: `*_days` are UTC days,
    # `*_hours` hours, `*_minutes` minutes, `*_percent` a share between 50
    # and 100; `max_*` are entry counts. Each value has a lower bound, the
    # window holds at least the day count, and the table-wide record count
    # holds at least one program's. The `established_*` values and the
    # record counts have upper bounds too: the window at most 60 days, the
    # idle limit at most the window, the age at most the window in hours,
    # at most 1,024 records a program and 16,384 in all.
    history = data['destination_history']
    validate_exact_keys(history, 'destination_history', {
        'established_enabled', 'established_min_distinct_days', 'established_min_age_hours',
        'established_max_idle_days', 'established_window_days',
        'established_min_clean_share_percent',
        'new_destination_window_minutes', 'identity_maturity_minutes',
        'identity_retention_days', 'max_destinations_per_identity', 'max_identities',
        'max_standing_destinations_per_identity', 'max_standing_records',
        'registrable_domain_second_level_labels',
        'rpc_provider_suffixes', 'browser_process_names', 'browser_process_name_prefixes',
        'standing_refused_program_prefixes',
    })
    if not isinstance(history['established_enabled'], bool):
        raise ValueError("destination_history['established_enabled'] must be a boolean")
    for key, floor in (
        ('established_min_distinct_days', 2),
        ('established_min_age_hours', 24),
        ('established_max_idle_days', 1),
        ('established_window_days', 2),
        ('new_destination_window_minutes', 1),
        ('identity_maturity_minutes', 1),
        ('identity_retention_days', 1),
        ('max_destinations_per_identity', 1),
        ('max_identities', 1),
        ('max_standing_destinations_per_identity', 1),
        ('max_standing_records', 1),
        ('established_min_clean_share_percent', 50),
    ):
        value = history[key]
        if isinstance(value, bool) or not isinstance(value, int) or value < floor:
            raise ValueError(f"destination_history['{key}'] must be an integer of at least {floor}")
    for key, ceiling in (
        ('established_window_days', 60),
        ('max_standing_destinations_per_identity', 1024),
        ('max_standing_records', 16384),
    ):
        if history[key] > ceiling:
            raise ValueError(f"destination_history['{key}'] must be at most {ceiling}")
    if history['established_max_idle_days'] > history['established_window_days']:
        raise ValueError(
            "destination_history['established_max_idle_days'] must be at most "
            "'established_window_days'"
        )
    if history['established_min_age_hours'] > 24 * history['established_window_days']:
        raise ValueError(
            "destination_history['established_min_age_hours'] must be at most "
            "24 times 'established_window_days'"
        )
    if history['established_min_clean_share_percent'] > 100:
        raise ValueError(
            "destination_history['established_min_clean_share_percent'] must be at most 100"
        )
    if history['max_standing_records'] < history['max_standing_destinations_per_identity']:
        raise ValueError(
            "destination_history['max_standing_records'] must be at least "
            "'max_standing_destinations_per_identity'"
        )
    if history['established_window_days'] < history['established_min_distinct_days']:
        raise ValueError(
            "destination_history['established_window_days'] must be at least "
            "'established_min_distinct_days'"
        )
    for key in ('rpc_provider_suffixes', 'browser_process_names', 'browser_process_name_prefixes',
                'standing_refused_program_prefixes',
                'registrable_domain_second_level_labels'):
        if not history[key]:
            raise ValueError(f"destination_history['{key}'] must be non-empty")
        validate_lowercase_tokens(history[key], f"destination_history['{key}']")
        if len(set(history[key])) != len(history[key]):
            raise ValueError(f"destination_history['{key}'] has duplicates")
    # A second-level label is a DNS label: lowercase letters only.
    for label in history['registrable_domain_second_level_labels']:
        if not label.isascii() or not label.isalpha() or not label.islower():
            raise ValueError(
                "destination_history['registrable_domain_second_level_labels'] entries must be "
                "lowercase ASCII letters"
            )
    # Path prefixes under which a script runtime's argument names no single
    # program: the POSIX shapes start with '/', the Windows shapes with '\\'.
    # Each ends with a separator, so it names a directory or a namespace, not
    # the start of a file name; none holds whitespace or repeats.
    prefixes = history['standing_refused_program_prefixes']
    for i, prefix in enumerate(prefixes):
        if (len(prefix) < 2 or prefix[0] not in '/\\' or prefix[-1] not in '/\\'
                or any(c.isspace() for c in prefix)):
            raise ValueError(
                f"destination_history['standing_refused_program_prefixes'][{i}] must start and "
                f"end with a path separator and hold no whitespace; got '{prefix}'"
            )
    if len(set(prefixes)) != len(prefixes):
        raise ValueError("destination_history['standing_refused_program_prefixes'] has duplicates")
    for i, suffix in enumerate(history['rpc_provider_suffixes']):
        if suffix.startswith('.') or suffix.endswith('.') or '.' not in suffix or '/' in suffix:
            raise ValueError(
                f"destination_history['rpc_provider_suffixes'][{i}] must be a domain without "
                f"leading or trailing dots; got '{suffix}'"
            )
    for label_key in ('sensitive_material_labels', 'agent_instruction_labels', 'adjudication_pinned_write_labels',
                      'own_store_generic_labels'):
        validate_lowercase_tokens(data[label_key], label_key)
    # 2.3.2: a generic store label is a sensitive material label.
    foreign = set(data['own_store_generic_labels']) - set(data['sensitive_material_labels'])
    if foreign:
        raise ValueError(f"own_store_generic_labels: {sorted(foreign)} are not sensitive_material_labels")
    # 2.3.0: every pinned label is a sensitive-paths catalog label (or the
    # legacy 'appdata' older captures carry).
    try:
        with open('sensitive-paths-db.json', encoding='utf-8') as handle:
            catalog_labels = set(json.load(handle).get('labels', {}).keys())
    except OSError:
        catalog_labels = set()
    if catalog_labels:
        unknown = set(data['adjudication_pinned_write_labels']) - catalog_labels - {'appdata'}
        if unknown:
            raise ValueError(f"adjudication_pinned_write_labels: {sorted(unknown)} are not sensitive-paths catalog labels")
    rewrites = data['evaluator_routine_rewrites']
    rewrite_keys = {
        'formatter_writers', 'formatter_commands', 'vcs_writers', 'vcs_rewrite_commands',
        'editor_writers', 'snapshot_path_markers', 'snapshot_update_runners', 'snapshot_update_flags',
        'snapshot_runner_writers',
    }
    if not isinstance(rewrites, dict) or set(rewrites) != rewrite_keys:
        raise ValueError(f"'evaluator_routine_rewrites' must hold exactly {sorted(rewrite_keys)}")
    for key, values in rewrites.items():
        if not isinstance(values, list) or not values or any(
            not isinstance(v, str) or not v or v != v.lower() for v in values
        ):
            raise ValueError(f"evaluator_routine_rewrites['{key}'] must be a non-empty list of lowercase strings")
    for list_key in ('user_content_hosting_markers', 'cli_credential_cache_path_suffixes'):
        values = data[list_key]
        if not isinstance(values, list) or not values or any(
            not isinstance(v, str) or not v.strip() or v != v.lower() for v in values
        ):
            raise ValueError(f"'{list_key}' must be a non-empty list of lowercase strings")
    for suffix in data['cli_credential_cache_path_suffixes']:
        if not suffix.startswith('/') or '\\' in suffix:
            raise ValueError(f"cli_credential_cache_path_suffixes: '{suffix}' must be a '/' path suffix starting with '/'")
    services = data['credential_service_destinations']
    if not isinstance(services, dict) or not services:
        raise ValueError("'credential_service_destinations' must be a non-empty dict")
    for label, service in services.items():
        if catalog_labels and label not in catalog_labels:
            raise ValueError(f"credential_service_destinations: '{label}' is not a sensitive-paths catalog label")
        if not isinstance(service, dict) or set(service) != {'domain_suffixes', 'private_ports'}:
            raise ValueError(f"credential_service_destinations['{label}'] must hold domain_suffixes and private_ports")
        if not service['domain_suffixes'] and not service['private_ports']:
            raise ValueError(f"credential_service_destinations['{label}'] names no destination")
        for suffix in service['domain_suffixes']:
            if not isinstance(suffix, str) or not suffix.startswith('.') or suffix != suffix.lower():
                raise ValueError(f"credential_service_destinations['{label}']: '{suffix}' must be a lowercase '.suffix'")
        for port in service['private_ports']:
            if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
                raise ValueError(f"credential_service_destinations['{label}']: port {port} out of range")
    ports = data['forward_proxy_ports']
    if not isinstance(ports, list) or not ports or any(
        isinstance(p, bool) or not isinstance(p, int) or not 0 < p < 65536 for p in ports
    ):
        raise ValueError("'forward_proxy_ports' must be a non-empty list of ports")
    validate_lowercase_tokens(data['publisher_org_stop_tokens'], 'publisher_org_stop_tokens')
    # Agent slug -> path suffixes of that agent's enforcement configuration
    # (lowercase, '/', anchored at a separator); a suffix belongs to one
    # agent.
    control_configs = data['agent_control_config_path_suffixes']
    if not isinstance(control_configs, dict) or not control_configs:
        raise ValueError("'agent_control_config_path_suffixes' must be a non-empty dict")
    seen_suffixes = {}
    for agent, suffixes in control_configs.items():
        if not re.fullmatch(r"[a-z0-9_]+", agent):
            raise ValueError(f"agent_control_config_path_suffixes key '{agent}' must be a lowercase slug")
        if not suffixes:
            raise ValueError(f"agent_control_config_path_suffixes['{agent}'] must be non-empty")
        validate_path_fragments(
            suffixes, f"agent_control_config_path_suffixes['{agent}']", relative=False, directory=False
        )
        for suffix in suffixes:
            if suffix in seen_suffixes:
                raise ValueError(
                    f"agent_control_config_path_suffixes: '{suffix}' is listed for both "
                    f"'{seen_suffixes[suffix]}' and '{agent}'"
                )
            seen_suffixes[suffix] = agent
    overlap = set(data['sensitive_material_labels']) & set(data['agent_instruction_labels'])
    if overlap:
        raise ValueError(
            f"labels {sorted(overlap)} cannot be both credential material and agent instruction surfaces"
        )
    validate_lowercase_tokens(data['code_module_suffixes'], 'code_module_suffixes')
    for i, suffix in enumerate(data['code_module_suffixes']):
        if not suffix.startswith('.'):
            raise ValueError(f"code_module_suffixes[{i}] must start with '.'; got '{suffix}'")

    validate_caller_check_params(data)

    print("CVE detection params validation successful")


# The classes of RPC methods a local caller can be refused (the caller
# check's refused classes).
CALLER_CHECK_REFUSED_CLASSES = ('guarded_read', 'degrading', 'host_act', 'human_act')
# The modes a client parses. There is no 'off': a client reading one would
# refuse the whole file and keep its snapshot, so the validator refuses it
# here, where the mistake is made.
CALLER_CHECK_MODES = ('record', 'enforce')


def _is_tool_name(name) -> bool:
    """A tool name as the lineage compares it: lower case, no path, no
    '.exe'."""
    return (isinstance(name, str) and bool(name) and name == name.strip().lower()
            and not name.endswith('.exe') and '/' not in name and '\\' not in name)


def validate_caller_check_params(data: dict) -> None:
    """The check on the local RPC callers and the interpreter entries of the
    agents' harnesses (cve-detection-params). Raises ValueError."""
    mode = data['caller_check_mode']
    if not isinstance(mode, str) or mode not in CALLER_CHECK_MODES:
        raise ValueError(
            f"'caller_check_mode' must be one of {list(CALLER_CHECK_MODES)}: {mode!r}")

    # A refusal of a caller in an agent's process tree is graded on the
    # evidence floor: its severity alerts (HIGH or CRITICAL).
    severities = data['caller_check_refusal_severity']
    if not isinstance(severities, dict) or set(severities) != set(CALLER_CHECK_REFUSED_CLASSES):
        raise ValueError(
            "'caller_check_refusal_severity' must hold exactly the classes "
            f"{list(CALLER_CHECK_REFUSED_CLASSES)}")
    for klass, severity in severities.items():
        if severity not in ('HIGH', 'CRITICAL'):
            raise ValueError(
                f"caller_check_refusal_severity['{klass}'] must be HIGH or CRITICAL: {severity!r}")
    # A call by a caller that could not be identified stays below alertable.
    unidentified = data['caller_check_unidentified_severity']
    if unidentified not in ('LOW', 'INFO'):
        raise ValueError(
            f"'caller_check_unidentified_severity' must be LOW or INFO: {unidentified!r}")
    # The correlation with a launcher or relay is not on the evidence floor
    # and stays below alertable.
    correlation = data['caller_check_relay_correlation_severity']
    if correlation not in ('LOW', 'INFO'):
        raise ValueError(
            "'caller_check_relay_correlation_severity' must be LOW or INFO: "
            f"{correlation!r}")
    window = data['caller_check_relay_correlation_window_secs']
    if isinstance(window, bool) or not isinstance(window, int) or not 1 <= window <= 300:
        raise ValueError(
            "'caller_check_relay_correlation_window_secs' must be an integer from 1 to 300")
    cooldowns = data['caller_check_cooldown_secs']
    cooldown_keys = {'refused_agent_notification', 'unidentified_notification', 'refusal_finding'}
    if not isinstance(cooldowns, dict) or set(cooldowns) != cooldown_keys:
        raise ValueError(
            f"'caller_check_cooldown_secs' must hold exactly {sorted(cooldown_keys)}")
    for key, secs in cooldowns.items():
        # A cooldown of 0 would notify (or raise) once per call.
        if isinstance(secs, bool) or not isinstance(secs, int) or not 60 <= secs <= 86_400:
            raise ValueError(
                f"caller_check_cooldown_secs['{key}'] must be an integer from 60 to 86400")
    helper_mode = data['caller_check_helper_mode']
    if not isinstance(helper_mode, str) or helper_mode not in CALLER_CHECK_MODES:
        raise ValueError(
            f"'caller_check_helper_mode' must be one of {list(CALLER_CHECK_MODES)}: {helper_mode!r}")
    # The oldest application the helper accepts, as major.minor.patch;
    # 0.0.0 gates nothing (the helper checks the identity alone).
    minimum = data['caller_check_helper_minimum_peer_version']
    if not isinstance(minimum, str) or not re.fullmatch(r'(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,4})', minimum):
        raise ValueError(
            "'caller_check_helper_minimum_peer_version' must be a version major.minor.patch "
            f"(numbers, no leading zero): {minimum!r}")
    runtimes = data['caller_check_container_runtimes']
    if not isinstance(runtimes, dict) or set(runtimes) != {'macos', 'linux', 'windows'}:
        raise ValueError(
            "'caller_check_container_runtimes' must hold exactly 'macos', 'linux', 'windows'")
    for platform, names in runtimes.items():
        where = f"caller_check_container_runtimes['{platform}']"
        if not isinstance(names, list) or (platform == 'linux' and not names):
            raise ValueError(f"'{where}' must be a list (non-empty on Linux)")
        for name in names:
            if not _is_tool_name(name):
                raise ValueError(
                    f"'{where}': {name!r} must be a tool name (lower case, no path, no '.exe')")
        if len(set(names)) != len(names):
            raise ValueError(f"'{where}' must not repeat a name")

    # Launchers and relays: tool names per platform, each listed once.
    relays = data['caller_check_launchers_and_relays']
    if not isinstance(relays, dict) or set(relays) != {'macos', 'linux', 'windows'}:
        raise ValueError(
            "'caller_check_launchers_and_relays' must hold exactly 'macos', 'linux', 'windows'")
    for platform, names in relays.items():
        where = f"caller_check_launchers_and_relays['{platform}']"
        if not isinstance(names, list) or not names:
            raise ValueError(f"'{where}' must be a non-empty list")
        for name in names:
            if not _is_tool_name(name):
                raise ValueError(
                    f"'{where}': {name!r} must be a tool name (lower case, no path, no '.exe')")
        if len(set(names)) != len(names):
            raise ValueError(f"'{where}' must not repeat a name")

    # Interpreter script entries: per agent of agent_process_names, the
    # interpreters (tool names) and the script path fragments (lower case,
    # '/' separators, relative, ending at a directory) that identify the
    # harness. A fragment names one agent, so the lookup is unambiguous.
    entries = data['agent_interpreter_script_entries']
    if not isinstance(entries, dict) or set(entries) != set(data['agent_process_names']):
        raise ValueError(
            "'agent_interpreter_script_entries' must hold exactly the agents of "
            "'agent_process_names'")
    seen_fragments = {}
    for agent, entry in entries.items():
        where = f"agent_interpreter_script_entries['{agent}']"
        if not isinstance(entry, dict) or set(entry) != {'interpreters', 'script_path_fragments'}:
            raise ValueError(
                f"'{where}' must hold exactly 'interpreters' and 'script_path_fragments'")
        interpreters = entry['interpreters']
        fragments = entry['script_path_fragments']
        if not isinstance(interpreters, list) or not isinstance(fragments, list):
            raise ValueError(f"'{where}' values must be lists")
        if bool(interpreters) != bool(fragments):
            raise ValueError(
                f"'{where}' must list both interpreters and script path fragments, or neither")
        for name in interpreters:
            if not _is_tool_name(name):
                raise ValueError(
                    f"'{where}': interpreter {name!r} must be a tool name (lower case, no path, "
                    "no '.exe')")
        if len(set(interpreters)) != len(interpreters):
            raise ValueError(f"'{where}' must not repeat an interpreter")
        for fragment in fragments:
            if (not isinstance(fragment, str) or not fragment or fragment != fragment.lower()
                    or '\\' in fragment or fragment.startswith('/') or not fragment.endswith('/')
                    or '//' in fragment):
                raise ValueError(
                    f"'{where}': script path fragment {fragment!r} must be lower case, use '/', "
                    "be relative and end with '/'")
            if fragment in seen_fragments:
                raise ValueError(
                    f"agent_interpreter_script_entries: '{fragment}' is listed for both "
                    f"'{seen_fragments[fragment]}' and '{agent}'")
            seen_fragments[fragment] = agent


# Never an agent's program, whatever a stop or a quarantine plan says: system
# processes, what carries a login or a terminal session, and the shells (an
# agent runs under one, it is never one). The clients leave out an entry that
# names one of them, so the two lists are the same.
AGENT_STOP_SYSTEM_NAMES = frozenset({
    'system', 'smss', 'csrss', 'wininit', 'winlogon', 'services', 'lsass', 'svchost', 'dwm',
    'explorer', 'launchd', 'systemd', 'init', 'loginwindow', 'windowserver', 'kernel_task',
    'sshd', 'sshd-session', 'login', 'sudo', 'su', 'tmux', 'screen', 'sh', 'bash', 'zsh',
    'dash', 'fish', 'ksh', 'csh', 'tcsh', 'pwsh', 'powershell', 'cmd', 'conhost',
})


# --- Agent quarantine plans ----------------------------------------------------
# A plan names the files whose execute permission is taken away while an agent
# is quarantined (edamame_foundation process_control/agent_quarantine). The
# clients leave out an entry that could name another program; the lists and the
# rules below are the same as theirs, so that such an entry is not published.

# Programs many others share, by their name without a version.
QUARANTINE_SHARED_PROGRAMS = frozenset({
    'node', 'nodejs', 'bun', 'bunx', 'deno', 'python', 'pythonw', 'pypy', 'py', 'ruby', 'irb',
    'java', 'javaw', 'perl', 'php', 'lua', 'luajit', 'julia', 'dotnet', 'mono', 'electron',
    'erl', 'elixir', 'escript', 'osascript', 'wscript', 'cscript', 'mshta', 'rundll', 'tsx',
    'ts-node', 'ash', 'mksh', 'nu', 'elvish', 'xonsh', 'busybox', 'toybox', 'coreutils', 'env',
    'xargs', 'doas', 'pkexec', 'nohup', 'setsid', 'launchctl', 'systemctl', 'open', 'xdg-open',
    'explorer', 'npm', 'npx', 'pnpm', 'pnpx', 'yarn', 'corepack', 'pip', 'pipx', 'uv', 'uvx',
    'poetry', 'conda', 'mamba', 'gem', 'bundle', 'cargo', 'rustup', 'go', 'brew', 'volta',
    'fnm', 'nvm', 'asdf', 'mise', 'docker', 'podman', 'git', 'gh', 'curl', 'wget', 'ssh', 'scp',
    'make', 'code',
})

# Folder names many products share: a piece of evidence made of these only is
# in the paths of programs that are not the agent's.
QUARANTINE_SHARED_FOLDERS = frozenset({
    'applications', 'contents', 'macos', 'resources', 'frameworks', 'helpers', 'library',
    'application support', 'system', 'volumes', 'users', 'home', 'root', 'shared', 'public',
    'usr', 'local', '.local', 'opt', 'bin', 'sbin', 'lib', 'lib64', 'libexec', 'share', 'etc',
    'var', 'tmp', 'private', 'homebrew', 'linuxbrew', '.linuxbrew', 'cellar', 'caskroom',
    'node_modules', '.bin', 'versions', 'version', 'current', 'latest', 'dist', 'vendor', 'app',
    'apps', 'program files', 'program files (x86)', 'programdata', 'windowsapps', 'windows',
    'system32', 'appdata', 'roaming', 'programs', 'npm', '.npm', '.npm-global', '.nvm', '.bun',
    '.cargo', '.config', '.cache', 'install', 'global', 'site-packages', 'python', 'node',
    'scripts', 'extensions',
})

# Folders below the packaged ones that are the system's or hold what many
# programs use.
QUARANTINE_SYSTEM_FOLDERS = frozenset({
    'applications', 'apt', 'cargo', 'cups', 'dbus-1.0', 'debug', 'dpkg', 'firmware', 'flatpak',
    'games', 'gcc', 'gnome-shell', 'gvfs', 'jvm', 'kernel', 'modules', 'openssh', 'packagekit',
    'pam.d', 'polkit-1', 'rpm', 'rustlib', 'security', 'snapd', 'ssl', 'udev', 'xorg',
})

# Where a Linux package puts the folder of its product.
QUARANTINE_PACKAGED_FOLDERS = (
    '/usr/share/', '/usr/lib/', '/usr/lib64/', '/usr/libexec/',
)

# Where programs that are not the system's are installed below /usr.
QUARANTINE_NOT_THE_SYSTEMS = (
    '/usr/local/', '/usr/lib/node_modules/',
)

# The places of the operating system, where nothing is locked.
QUARANTINE_SYSTEM_PLACES_MACOS = (
    '/system/', '/bin/', '/sbin/', '/usr/', '/etc/', '/dev/', '/library/apple/',
    '/private/etc/', '/private/var/db/',
)

# The same on Linux, but for what a plan names there as a package's.
QUARANTINE_SYSTEM_PLACES_LINUX = (
    '/bin/', '/sbin/', '/lib/', '/lib32/', '/lib64/', '/libx32/', '/usr/', '/etc/', '/boot/',
    '/dev/', '/proc/', '/sys/', '/run/',
)
QUARANTINE_DIGITS = '0123456789'

# Where the programs of the system and of its packages lie side by side: the
# folder says nothing of whose a file is.
QUARANTINE_COMMON_PROGRAMS = ('/usr/bin/', '/usr/local/bin/')


class QuarantineRules:
    """What a quarantine plan may name, with the lists the clients read from
    the CVE params (`cve_params`)."""

    def __init__(self, cve_params: dict):
        self.runtimes = set(cve_params['script_runtime_basenames'])
        self.session_roots = set(cve_params['desktop_session_root_roles'])

    @staticmethod
    def program_name(path: str) -> str:
        name = path.replace('\\', '/').lower().rsplit('/', 1)[-1]
        return name[:-len('.exe')] if name.endswith('.exe') else name

    def _may_name(self, name: str) -> bool:
        return (len(name) >= 2 and not re.search(r'[/\\:*?]', name) and not name.endswith('.exe')
                and not name.startswith('edamame') and name not in AGENT_STOP_SYSTEM_NAMES
                and name not in self.session_roots)

    def is_shared_program(self, name: str) -> bool:
        whole = name.rstrip(QUARANTINE_DIGITS + '.-')
        without_version = re.split(r'[-_. ]', name)[0].rstrip(QUARANTINE_DIGITS)
        return any(
            form in QUARANTINE_SHARED_PROGRAMS or form in self.runtimes
            or (len(form) >= 2 and not self._may_name(form))
            for form in (name, whole, without_version))

    def may_lock_name(self, name: str) -> bool:
        """Never a runtime, a shell, a system or session program, or a program
        of ours."""
        name = self.program_name(name)
        return self._may_name(name) and not self.is_shared_program(name)

    @staticmethod
    def _names_a_product(folder: str) -> bool:
        return bool(folder and folder not in QUARANTINE_SHARED_FOLDERS
                    and folder.strip(QUARANTINE_DIGITS + '.'))

    def is_a_packages(self, needle: str) -> bool:
        """Whether a needle written from /usr/ on names what a Linux package
        installs for one product: the product's own folder, up to a '/', or
        its one program in /usr/bin."""
        if needle.startswith('/usr/bin/'):
            name = needle[len('/usr/bin/'):]
            return '/' not in name and self.may_lock_name(name)
        if not needle.endswith('/'):
            return False
        for folder in QUARANTINE_PACKAGED_FOLDERS:
            if needle.startswith(folder):
                own = needle[len(folder):].split('/')[0]
                return (self._names_a_product(own) and own not in QUARANTINE_SYSTEM_FOLDERS
                        and '-linux-' not in own and not self.is_shared_program(own))
        return False

    def needle_problem(self, needle: str):
        """Why `needle` is not evidence of one product; None when it is."""
        if needle != needle.lower() or needle != needle.strip():
            return "must be lower case without outer spaces"
        if not needle.startswith('/') or re.search(r'[*?\\]', needle) or '/../' in needle:
            return "must start with '/', and be written with '/' and without a wildcard"
        if 'edamame' in needle:
            return "is in the paths of EDAMAME's own programs"
        if len(needle) < 6 or not any(self._names_a_product(part) for part in needle.split('/')):
            return "names only folders many products share"
        if (needle.startswith('/usr/') and not needle.startswith(QUARANTINE_NOT_THE_SYSTEMS)
                and not self.is_a_packages(needle)):
            return "names no product's own folder or program below /usr"
        return None

    @staticmethod
    def place_problem(place: str, platforms):
        """Why `place` is not a full path (or one under the home) of these
        platforms; None when it is."""
        if place.startswith('~/'):
            rest = place[2:]
        elif place.startswith('/'):
            if 'windows' in platforms:
                return "is no Windows path"
            rest = place[1:]
        elif re.match(r'[A-Za-z]:/', place):
            if set(platforms) != {'windows'}:
                return "is a Windows path"
            rest = place[3:]
        else:
            return "must be a full path, or one under the home (~/)"
        folders = rest.split('/')
        if (re.search(r'[\\?\0]', place) or place != place.strip()
                or any(folder in ('', '.', '..') for folder in folders)):
            return "must be written with '/', without a step up or an empty folder"
        if 'edamame' in place.lower():
            return "is a place of EDAMAME's own programs"
        wildcards = [folder for folder in folders if '*' in folder]
        if len(wildcards) > 2 or '*' in folders[0]:
            return "holds too many wildcards"
        return None

    def is_system_place(self, path: str, platform: str, needles) -> bool:
        """Whether `path` is the operating system's, given the evidence of the
        entry that names it."""
        path = path.lower()
        if path.startswith(QUARANTINE_NOT_THE_SYSTEMS):
            return False
        if platform == 'macos':
            return path.startswith(QUARANTINE_SYSTEM_PLACES_MACOS)
        if platform == 'linux':
            return path.startswith(QUARANTINE_SYSTEM_PLACES_LINUX) and not any(
                self.is_a_packages(needle) and quarantine_needle_in(needle, path)
                for needle in needles)
        return path[1:].startswith(':/windows/')


def agents_own_names(stop_plan) -> set:
    """The names that are one agent's without more evidence: those of the
    entries of its stop plan that ask for no script and no title. A runtime is
    named there with one or the other, so it is never the agent's own."""
    return {name for role in ('separable', 'host') for entry in stop_plan[role]
            if not entry['script_needles'] and not entry['titles'] for name in entry['names']}


def common_program_named(text: str):
    """The file of QUARANTINE_COMMON_PROGRAMS that a place names, or that a
    piece of evidence is found in the path of (`/usr/bin/tool`, `/bin/tool`,
    `/tool`); None when it is none there."""
    text = text.lower()
    for folder in QUARANTINE_COMMON_PROGRAMS:
        at = -1
        while (at := folder.find('/', at + 1)) >= 0:
            name = text[len(folder) - at:]
            if text.startswith(folder[at:]) and name and '/' not in name:
                return name
    return None


def quarantine_needle_in(needle: str, path: str) -> bool:
    """Whether the lower-case `path` holds `needle`: anywhere, but for one
    written from /usr/ on, which is the start of the path, or in /usr/bin the
    whole of it."""
    if needle.startswith('/usr/bin/'):
        return path == needle
    if needle.startswith('/usr/'):
        return path.startswith(needle)
    return needle in path


def _validate_quarantine_strings(value, where: str, may_be_empty: bool = True) -> None:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"'{where}' must be a list of strings")
    if any(not item.strip() for item in value):
        raise ValueError(f"'{where}' holds an empty item")
    if len(set(value)) != len(value):
        raise ValueError(f"'{where}' must not repeat an item")
    if not value and not may_be_empty:
        raise ValueError(f"'{where}' must not be empty")


def validate_agent_quarantine_plans(value, key_name: str, cve_params, stop_plans) -> None:
    # Per agent type, the programs that start it: the places they are at
    # (`paths`), the names they are looked up by in the folders of
    # `agent_quarantine_command_folders` (`commands`), and the evidence the
    # real path of a file must hold to be the agent's (`needles`).
    # - an entry holds exactly `platforms`, `paths`, `commands`, `needles`; it
    #   names a place or a command, and always evidence;
    # - no place, command or evidence of a runtime, a shell, a package
    #   manager, a program of the operating system or one of ours;
    # - in /usr/bin and /usr/local/bin, only a program under a name of the
    #   agent's own (agents_own_names of `stop_plans`);
    # - two agents never claim the same file: on one platform they share no
    #   command and no place, and no place or evidence of one holds evidence
    #   of the other;
    # - a plan not measured on every platform says what is still to measure, or
    #   why it has no entry there.
    entry_keys = {'platforms', 'paths', 'commands', 'needles'}
    plan_keys = {'entries', 'lock_images', 'validated_platforms', 'to_measure'}
    platforms_known = {'macos', 'linux', 'windows'}
    if not isinstance(value, dict):
        raise ValueError(f"'{key_name}' must be an object")
    if cve_params is None:
        raise ValueError(
            f"'{key_name}' is checked against the agents of cve-detection-params-db.json, "
            "which must lie beside this file")
    agents = set(cve_params['agent_process_names'])
    if set(value) != agents:
        raise ValueError(
            f"'{key_name}' must hold one plan per agent of agent_process_names: "
            f"missing {sorted(agents - set(value))}, unknown {sorted(set(value) - agents)}")
    rules = QuarantineRules(cve_params)
    claims = []
    for agent, plan in value.items():
        where = f"{key_name}.{agent}"
        if not isinstance(plan, dict) or set(plan) != plan_keys:
            raise ValueError(f"'{where}' must hold exactly {sorted(plan_keys)}")
        if not isinstance(plan['lock_images'], bool):
            raise ValueError(f"'{where}.lock_images' must be true or false")
        if not isinstance(plan['entries'], list) or not plan['entries']:
            raise ValueError(f"'{where}' must list at least one entry")
        named = set()
        own_names = agents_own_names(stop_plans[agent])
        for i, entry in enumerate(plan['entries']):
            at = f"{where}.entries[{i}]"
            if not isinstance(entry, dict) or set(entry) != entry_keys:
                raise ValueError(f"'{at}' must hold exactly {sorted(entry_keys)}")
            for key in ('paths', 'commands'):
                _validate_quarantine_strings(entry[key], f"{at}.{key}")
            for key in ('platforms', 'needles'):
                _validate_quarantine_strings(entry[key], f"{at}.{key}", may_be_empty=False)
            platforms = set(entry['platforms'])
            if not platforms <= platforms_known:
                raise ValueError(f"'{at}.platforms' must name some of {sorted(platforms_known)}")
            named |= platforms
            if not entry['paths'] and not entry['commands']:
                raise ValueError(f"'{at}' names neither a place nor a command")
            for needle in entry['needles']:
                problem = rules.needle_problem(needle)
                if problem:
                    raise ValueError(f"'{at}.needles': '{needle}' {problem}")
            for place in entry['paths']:
                problem = rules.place_problem(place, platforms)
                if problem:
                    raise ValueError(f"'{at}.paths': '{place}' {problem}")
                name = place.rsplit('/', 1)[-1]
                if '*' not in name and not rules.may_lock_name(name):
                    raise ValueError(
                        f"'{at}.paths': '{place}' names a runtime, a shell or a tool other "
                        "programs share")
                if any(rules.is_system_place(place, platform, entry['needles'])
                       for platform in platforms):
                    raise ValueError(f"'{at}.paths': '{place}' is a place of the operating system")
            for text in entry['paths'] + entry['needles'] if platforms != {'windows'} else []:
                name = common_program_named(text)
                if name is not None and name not in own_names:
                    raise ValueError(
                        f"'{at}': '{text}' can name '{name}' of /usr/bin or /usr/local/bin, and "
                        f"the stop plan of {agent} does not name that program without a script "
                        "or a title")
            for command in entry['commands']:
                if (re.search(r'[/\\*?:~]', command) or command != command.strip()
                        or command.lower().endswith('.exe') or not rules.may_lock_name(command)):
                    raise ValueError(
                        f"'{at}.commands': '{command}' must be the name of an agent's own program, "
                        "without a path or '.exe'")
            claims.append((agent, at, entry))
        validated = plan['validated_platforms']
        _validate_quarantine_strings(validated, f"{where}.validated_platforms")
        if not set(validated) <= named:
            raise ValueError(
                f"'{where}.validated_platforms' must name some of the platforms its entries are "
                f"for: {sorted(named)}")
        _validate_quarantine_strings(plan['to_measure'], f"{where}.to_measure")
        if not platforms_known <= set(validated) and not plan['to_measure']:
            raise ValueError(
                f"'{where}' is not validated on {sorted(platforms_known - set(validated))} "
                "and does not say what is still to measure")
    for agent, at, entry in claims:
        for other_agent, other_at, other in claims:
            if other_agent == agent or not set(entry['platforms']) & set(other['platforms']):
                continue
            texts = [text.lower() for text in entry['paths'] + entry['needles']]
            shared = (
                [command for command in entry['commands'] if command in other['commands']]
                + [place for place in entry['paths'] if place in other['paths']]
                + [needle for needle in other['needles']
                   if any(quarantine_needle_in(needle, text) for text in texts)])
            if shared:
                raise ValueError(
                    f"'{at}' and '{other_at}' both claim '{shared[0]}': "
                    "two agents never share a program")


def validate_agent_embedded_hosts(value, key_name: str, stop_plans) -> None:
    # Per agent type, the editors it can run inside of as an extension. It has
    # no process of its own there: a client shows the editor and never stops
    # it. A client finds one by a running program of one of `names` and one
    # of `folders` under the home of the account it runs as.
    # - an entry holds exactly `platforms`, `names`, `folders`, none empty;
    # - no name of an editor is in the agent's own stop plan;
    # - a folder is under the home and names one extension.
    entry_keys = {'platforms', 'names', 'folders'}
    platforms_known = {'macos', 'linux', 'windows'}
    if not isinstance(value, dict):
        raise ValueError(f"'{key_name}' must be an object")
    if not set(value) <= set(stop_plans):
        raise ValueError(
            f"'{key_name}' names agents without a stop plan: {sorted(set(value) - set(stop_plans))}")
    for agent, editors in value.items():
        where = f"{key_name}.{agent}"
        if not isinstance(editors, list) or not editors:
            raise ValueError(f"'{where}' must list at least one editor")
        stopped = {name for role in ('separable', 'host')
                   for entry in stop_plans[agent][role] for name in entry['names']}
        for i, editor in enumerate(editors):
            at = f"{where}[{i}]"
            if not isinstance(editor, dict) or set(editor) != entry_keys:
                raise ValueError(f"'{at}' must hold exactly {sorted(entry_keys)}")
            for key in sorted(entry_keys):
                _validate_quarantine_strings(editor[key], f"{at}.{key}", may_be_empty=False)
            if not set(editor['platforms']) <= platforms_known:
                raise ValueError(f"'{at}.platforms' must name some of {sorted(platforms_known)}")
            for name in editor['names']:
                if name != name.lower().strip() or re.search(r'[/\\*?:]|\.exe$', name):
                    raise ValueError(
                        f"'{at}.names': '{name}' must be a program's name: lower case, without a "
                        "path or '.exe'")
                if name in stopped:
                    raise ValueError(f"'{at}.names': '{name}' is in the stop plan of {agent}")
            for folder in editor['folders']:
                problem = QuarantineRules.place_problem(folder, editor['platforms'])
                if problem is None and not folder.startswith('~/'):
                    problem = "must be under the home (~/)"
                if problem is None and len(folder.rsplit('/', 1)[-1].replace('*', '')) < 8:
                    problem = "is too short a name to be one extension's"
                if problem:
                    raise ValueError(f"'{at}.folders': '{folder}' {problem}")


def validate_agent_opened_browsers(value, key_name: str, stop_plans) -> None:
    # The browsers an agent can open for its user. A stop of the agent leaves
    # one alone that was given web addresses and `arguments` only, and what it
    # started, so an entry can never be a program of an agent:
    # - a browser holds exactly `platforms`, `names`, `folders`, none empty;
    #   on macOS the system starts what a program opens, never the program;
    # - no name is in a stop plan for the same platform;
    # - a folder is a whole one from the root of its disk, which takes an
    #   administrator to write to;
    # - an argument takes no value, and is none a program drives a browser by.
    entry_keys = {'platforms', 'names', 'folders'}
    roots = {
        'windows': ('/program files/', '/program files (x86)/'),
        'linux': ('/opt/', '/snap/', '/usr/lib/', '/usr/lib64/'),
    }
    arguments_known = {
        '--', '--new-tab', '--new-window', '--single-argument', '-new-tab', '-new-window',
        '-osint', '-url',
    }
    if not isinstance(value, dict) or set(value) != {'browsers', 'arguments'}:
        raise ValueError(f"'{key_name}' must hold exactly ['arguments', 'browsers']")
    _validate_quarantine_strings(value['arguments'], f"{key_name}.arguments", may_be_empty=False)
    if not set(value['arguments']) <= arguments_known:
        raise ValueError(
            f"'{key_name}.arguments': {sorted(set(value['arguments']) - arguments_known)} are not "
            "known to open a page and nothing else")
    if not isinstance(value['browsers'], list) or not value['browsers']:
        raise ValueError(f"'{key_name}.browsers' must list at least one browser")
    for i, browser in enumerate(value['browsers']):
        at = f"{key_name}.browsers[{i}]"
        if not isinstance(browser, dict) or set(browser) != entry_keys:
            raise ValueError(f"'{at}' must hold exactly {sorted(entry_keys)}")
        for key in sorted(entry_keys):
            _validate_quarantine_strings(browser[key], f"{at}.{key}", may_be_empty=False)
        if not set(browser['platforms']) <= set(roots):
            raise ValueError(f"'{at}.platforms' must name some of {sorted(roots)}")
        stopped = {name for plan in stop_plans.values() for role in ('separable', 'host')
                   for entry in plan[role]
                   if set(entry['platforms']) & set(browser['platforms'])
                   for name in entry['names']}
        for name in browser['names']:
            if name != name.lower().strip() or re.search(r'[/\\*?:]|\.exe$', name):
                raise ValueError(
                    f"'{at}.names': '{name}' must be a program's name: lower case, without a "
                    "path or '.exe'")
            if name in stopped:
                raise ValueError(f"'{at}.names': '{name}' is in the stop plan of an agent")
        for folder in browser['folders']:
            allowed = [root for platform in browser['platforms'] for root in roots[platform]]
            if (folder != folder.lower().strip() or re.search(r'[\\*?:]|/\.\.?/|//', folder)
                    or not folder.endswith('/')
                    or not any(folder.startswith(root) and len(folder) > len(root)
                               for root in allowed)):
                raise ValueError(
                    f"'{at}.folders': '{folder}' must be a folder below one of {sorted(allowed)}: "
                    "lower case, with '/' at its end, without a wildcard")


def validate_agent_stop_services(value, key_name: str, stop_plans) -> None:
    # Per agent type, the services of the system its application brings. They
    # run apart from the application, without it and as the system account, so
    # no stop plan finds them: a client ends them with the agent and starts
    # them again when the agent is allowed again. A client acts on a service
    # only when its name and the real path of the program it runs both match.
    # - an entry holds exactly `platforms`, `names`, `image_needles`, none
    #   empty; services are known on Windows only;
    # - a name is a service's name as the system writes it, never ours;
    # - an image needle is lower case, written with `/`, and lies in a place
    #   the agent's own stop plan names on that platform;
    # - two agents never name the same service;
    # - the clients have code for the agent: they never act on a process of
    #   the system account for another one.
    entry_keys = {'platforms', 'names', 'image_needles'}
    platforms_known = {'windows'}
    if not isinstance(value, dict):
        raise ValueError(f"'{key_name}' must be an object")
    if not set(value) <= set(stop_plans):
        raise ValueError(
            f"'{key_name}' names agents without a stop plan: {sorted(set(value) - set(stop_plans))}")
    claimed = {}
    for agent, services in value.items():
        where = f"{key_name}.{agent}"
        if agent not in AGENTS_THE_CLIENTS_KNOW:
            raise ValueError(
                f"'{where}': the clients have no code for this agent and never act on a process "
                "of the system account for it")
        if not isinstance(services, list) or not services:
            raise ValueError(f"'{where}' must list at least one service")
        for i, service in enumerate(services):
            at = f"{where}[{i}]"
            if not isinstance(service, dict) or set(service) != entry_keys:
                raise ValueError(f"'{at}' must hold exactly {sorted(entry_keys)}")
            for key in sorted(entry_keys):
                _validate_quarantine_strings(service[key], f"{at}.{key}", may_be_empty=False)
            if not set(service['platforms']) <= platforms_known:
                raise ValueError(f"'{at}.platforms' must name some of {sorted(platforms_known)}")
            for name in service['names']:
                if (name != name.strip() or len(name) < 4 or re.search(r'[/\\*?:]', name)
                        or name.lower().startswith('edamame')):
                    raise ValueError(
                        f"'{at}.names': '{name}' must be the name of a service of the agent's "
                        "application")
                other = claimed.setdefault(name.lower(), at)
                if other != at:
                    raise ValueError(f"'{at}' and '{other}' both name the service '{name}'")
            places = [needle for role in ('separable', 'host')
                      for entry in stop_plans[agent][role]
                      if set(service['platforms']) <= set(entry['platforms'])
                      for needle in entry['path_needles']]
            for needle in service['image_needles']:
                if needle != needle.lower().strip() or re.search(r'[\\*?]', needle):
                    raise ValueError(
                        f"'{at}.image_needles': '{needle}' must be lower case, written with '/' "
                        "and without a wildcard")
                if not any(place in needle for place in places):
                    raise ValueError(
                        f"'{at}.image_needles': '{needle}' is in no place the stop plan of "
                        f"{agent} names")


def _validate_always_allowed_folder(typed, where: str, platform: str) -> None:
    # One entry of an always-allowed set, in the form a client compares: a rule
    # that names more than it should would hide every use of a folder.
    if not isinstance(typed, str) or typed != typed.strip():
        raise ValueError(f"'{where}': {typed!r} must be a text without spaces around it")
    root = {'common': r'~/', 'macos': r'(~|)/', 'linux': r'(~|)/', 'windows': r'(~|[A-Z]:)/'}[platform]
    names = typed.split('/')[1:]
    if not re.match(root, typed) or '\\' in typed or '//' in typed or typed.endswith('/'):
        raise ValueError(
            f"'{where}': '{typed}' must be a folder below the home (`~/...`) or a full path of "
            f"{platform}, with '/' between names")
    if any(name in ('.', '..', '**') for name in names):
        raise ValueError(f"'{where}': '{typed}' must not hold '.', '..' or '**'")
    if names[0].startswith('*') or names[-1] == '*':
        raise ValueError(f"'{where}': '{typed}' would allow folders it does not name")
    # A folder a person keeps their own work in, or the whole of an
    # application's data.
    shared = {'documents', 'desktop', 'downloads', 'library', 'library/application support',
              '.config', '.local', '.local/share', 'appdata', 'appdata/roaming', 'appdata/local',
              'users', 'home', 'root', 'etc', 'var', 'volumes', 'mnt', 'media', 'library/caches'}
    if '/'.join(names).lower() in shared:
        raise ValueError(f"'{where}': '{typed}' is not a folder of an agent or of the system")


def validate_agent_folders(value, key_name: str) -> None:
    # The folders agents use. `file_calls`: per agent type, the tools of its
    # records whose arguments name a file; an agent with an empty list has
    # records that name none, one that is absent has no reader.
    # `machine_mounts`: where the folders of the computer are in the virtual
    # machine of an agent's sessions. `file_changes`: the agents whose
    # processes write files for the agent alone. The rest is the always-allowed
    # set: per agent its own folders, the temporary folders, and for reads the
    # system's.
    # The enumerations are closed: a client refuses a file with a value it does
    # not know, so a new one goes under a new field.
    keys = {'file_calls', 'machine_mounts', 'file_changes', 'agent_folders',
            'temporary_folders', 'system_folders'}
    if not isinstance(value, dict) or set(value) != keys:
        raise ValueError(f"'{key_name}' must hold exactly {sorted(keys)}")

    def texts(items, where: str) -> None:
        if (not isinstance(items, list) or not items
                or any(not isinstance(item, str) or not item.strip() or item != item.strip()
                       for item in items)
                or len(set(items)) != len(items)):
            raise ValueError(f"'{where}' must be a list of different texts")

    calls = value['file_calls']
    if not isinstance(calls, dict) or not calls:
        raise ValueError(f"'{key_name}.file_calls' must be an object")
    for agent, entries in calls.items():
        where = f"{key_name}.file_calls.{agent}"
        if agent not in AGENTS_THE_CLIENTS_KNOW:
            raise ValueError(f"'{where}': the clients have no reader for this agent")
        if not isinstance(entries, list):
            raise ValueError(f"'{where}' must be a list")
        for i, entry in enumerate(entries):
            at = f"{where}[{i}]"
            if not isinstance(entry, dict) or set(entry) != {'tools', 'arguments', 'names', 'act'}:
                raise ValueError(f"'{at}' must hold exactly tools, arguments, names and act")
            texts(entry['tools'], f"{at}.tools")
            texts(entry['arguments'], f"{at}.arguments")
            if entry['names'] not in ('file', 'folder', 'pattern', 'patch'):
                raise ValueError(f"'{at}.names' must be file, folder, pattern or patch")
            if entry['act'] not in ('read', 'change', 'remove'):
                raise ValueError(f"'{at}.act' must be read, change or remove")
            if entry['names'] == 'patch' and entry['act'] != 'change':
                raise ValueError(f"'{at}': a patch changes files")
            # A shell command says no folder for sure.
            shells = {'bash', 'shell', 'exec', 'exec_command', 'terminal', 'powershell',
                      'execute_command', 'run_commands', 'local_shell'}
            if shells & {tool.lower() for tool in entry['tools']}:
                raise ValueError(f"'{at}.tools': a shell command names no folder")

    mounts = value['machine_mounts']
    if not isinstance(mounts, dict) or not set(mounts) <= set(calls):
        raise ValueError(f"'{key_name}.machine_mounts' must be an object of agents of file_calls")
    for agent, mount in mounts.items():
        if not isinstance(mount, str) or not re.fullmatch(r'(/[\w-]+)+/\*(/[\w-]+)+', mount):
            raise ValueError(
                f"'{key_name}.machine_mounts.{agent}' must be a path with one '*' for the name of "
                "the session")

    texts(value['file_changes'], f"{key_name}.file_changes")
    if not set(value['file_changes']) <= set(calls):
        raise ValueError(f"'{key_name}.file_changes' names an agent that is not in file_calls")

    platforms = {'common', 'macos', 'linux', 'windows'}

    def folders(lists, where: str) -> None:
        if not isinstance(lists, dict) or set(lists) != platforms:
            raise ValueError(f"'{where}' must hold exactly {sorted(platforms)}")
        for platform, items in lists.items():
            if not isinstance(items, list) or len(set(items)) != len(items):
                raise ValueError(f"'{where}.{platform}' must be a list of different folders")
            for item in items:
                _validate_always_allowed_folder(item, f"{where}.{platform}", platform)
        for platform in platforms - {'common'}:
            if not lists['common'] and not lists[platform]:
                raise ValueError(f"'{where}' names no folder on {platform}")

    # Without its own folders in the set, every agent a client reads would be
    # reported for its own settings.
    if set(value['agent_folders']) != set(calls):
        raise ValueError(f"'{key_name}.agent_folders' and file_calls must name the same agents")
    for agent, lists in value['agent_folders'].items():
        folders(lists, f"{key_name}.agent_folders.{agent}")
    folders(value['temporary_folders'], f"{key_name}.temporary_folders")
    folders(value['system_folders'], f"{key_name}.system_folders")


def validate_agent_quarantine_command_folders(value, key_name: str) -> None:
    # Per platform, the folders a user's programs are started from, where
    # the `commands` of the quarantine plans are looked up.
    platforms_known = {'macos', 'linux', 'windows'}
    if not isinstance(value, dict) or set(value) != platforms_known:
        raise ValueError(f"'{key_name}' must hold exactly {sorted(platforms_known)}")
    for platform, folders in value.items():
        where = f"{key_name}.{platform}"
        _validate_quarantine_strings(folders, where, may_be_empty=False)
        for folder in folders:
            problem = QuarantineRules.place_problem(folder, {platform})
            if problem:
                raise ValueError(f"'{where}': '{folder}' {problem}")
# Agents known from the published files only.
#
# `agent_install_markers` names agents the clients have no code for: the files
# the product leaves below a home say it is installed, its stop and quarantine
# plans say what is stopped and locked. Nobody measured such an agent in the
# client, so its plans are held to more than the others: evidence that names a
# product, no program of everyday use, no process of the system account. The
# clients leave out what is refused here (edamame_foundation
# src/published_agents.rs), and the lists below are the lists there: a change
# is made in both.

# The agents every client that reads the key has code for. A client reads
# nothing of them from the key. An agent that gets code in a later client is
# NOT added here: the clients before it still know it from the files only.
AGENTS_THE_CLIENTS_KNOW = frozenset({
    'claude_code', 'claude_desktop', 'cline', 'codex', 'cursor', 'hermes', 'openclaw', 'paseo', 'pi',
})

# Where those agents keep their files, as the first names of a place below the
# home (lower case): a marker there would report another agent wherever one of
# them is.
PLACES_OF_THE_KNOWN_AGENTS = (
    '.claude', '.claude.json', '.cline', '.codex', '.cursor', '.hermes', '.openclaw', '.paseo', '.pi',
    'library/application support/claude', 'library/application support/cursor',
    'appdata/roaming/claude', 'appdata/roaming/cursor', 'appdata/local/hermes',
    '.config/claude', '.config/cursor', '.local/share/claude', '.local/share/claude-desktop',
)

# The most agents a client takes from the files, and the most markers of one
# list: each is looked up on every pass.
MAX_PUBLISHED_AGENTS = 16
MAX_MARKERS_PER_LIST = 8

# Programs of everyday use that no published agent can be, by tool name: what a
# person works in, what guards the device, what keeps its data. An
# application's helpers (`<name> helper ...`) are covered by its name.
ORDINARY_PROGRAMS = frozenset({
    # Browsers.
    'arc', 'brave', 'brave browser', 'brave-browser', 'chrome', 'chromium', 'chromium-browser',
    'duckduckgo', 'firefox', 'firefox-bin', 'firefox-esr', 'google chrome', 'google-chrome',
    'google-chrome-stable', 'iexplore', 'librewolf', 'microsoft edge', 'microsoft-edge',
    'microsoft-edge-stable', 'msedge', 'opera', 'safari', 'tor browser', 'vivaldi',
    'vivaldi-bin',
    # Passwords and keys.
    '1password', '1password-browsersupport', 'bitwarden', 'dashlane', 'enpass',
    'gnome-keyring-daemon', 'gpg-agent', 'keepass', 'keepassxc', 'keeper',
    'keeperpasswordmanager', 'keychain access', 'kwalletd5', 'kwalletd6', 'lastpass',
    'nordpass', 'okta verify', 'op', 'passwords', 'proton pass', 'ssh-agent',
    # Security, device management, private networks.
    'anyconnect', 'auditbeat', 'auditd', 'avast', 'avastsvc', 'avastui', 'avgui', 'avp',
    'bdservicehost', 'bitdefender', 'blockblock', 'cbdefense', 'cisco secure client', 'clamd',
    'clamscan', 'cloudflare warp', 'com.crowdstrike.falcon.agent', 'company portal',
    'cortex xdr', 'csfalconcontainer', 'csfalconservice', 'cyserver', 'cytray', 'duo desktop',
    'egui', 'ekrn', 'elastic-agent', 'elastic-endpoint', 'falcon', 'falcon-sensor', 'falcond',
    'firewalld', 'freshclam', 'globalprotect', 'intunemdmagent', 'intunemdmdaemon', 'jamf',
    'jamf protect', 'jamfagent', 'jamfdaemon', 'jamfprotect', 'kandji', 'little snitch',
    'little snitch agent', 'lulu', 'malwarebytes', 'mbam', 'mbamservice', 'mdatp',
    'microsoft defender', 'msmpeng', 'mssense', 'nessusd', 'nissrv', 'nordvpn', 'openvpn',
    'osqueryd', 'ossec', 'pangpa', 'pangps', 'protonvpn', 'qualys-cloud-agent', 'qualysagent',
    'santa', 'santad', 'savservice', 'securityhealthservice', 'sentinelagent', 'sentinelctl',
    'sentineld', 'sentinelone', 'sophos', 'sophosui', 'tailscale', 'tailscaled', 'taniumclient',
    'velociraptor', 'vpnagentd', 'warp-svc', 'wazuh-agentd', 'wdavdaemon', 'wireguard', 'xagt',
    'zscaler', 'zstunnel',
    # Backup and synchronisation.
    'acronis', 'acronis true image', 'arq', 'arqagent', 'backblaze', 'backupd', 'borg', 'box',
    'bzserv', 'bztransmit', 'carbon copy cloner', 'crashplan', 'crashplanservice', 'dropbox',
    'duplicati', 'google drive', 'googledrivefs', 'nextcloud', 'onedrive', 'rclone', 'restic',
    'superduper!', 'syncthing', 'time machine', 'veeam', 'veeamagent',
    # Messages, calls, mail, documents.
    'acrobat', 'adobe acrobat', 'calendar', 'discord', 'excel', 'facetime', 'finder', 'keynote',
    'libreoffice', 'mail', 'messages', 'microsoft excel', 'microsoft outlook',
    'microsoft powerpoint', 'microsoft teams', 'microsoft word', 'ms-teams', 'notes', 'notepad',
    'notion', 'numbers', 'obsidian', 'olk', 'onenote', 'outlook', 'pages', 'photos', 'powerpnt',
    'preview', 'signal', 'skype', 'slack', 'soffice', 'soffice.bin', 'spotify', 'teams',
    'telegram', 'textedit', 'thunderbird', 'vlc', 'webex', 'whatsapp', 'winword', 'zoom',
    'zoom.us',
    # Terminals, editors, tools of a developer's work.
    'alacritty', 'android studio', 'clion', 'code', 'code - insiders', 'codium',
    'com.docker.backend', 'containerd', 'curl', 'devenv', 'docker', 'docker desktop', 'dockerd',
    'electron', 'emacs', 'ghostty', 'git', 'gnome-terminal', 'gnome-terminal-server', 'goland',
    'idea', 'intellij idea', 'iterm', 'iterm2', 'kitty', 'konsole', 'make', 'mysqld', 'nano',
    'nginx', 'nvim', 'openconsole', 'podman', 'postgres', 'pycharm', 'redis-server', 'rider',
    'rsync', 'rustrover', 'ssh', 'sublime text', 'sublime_text', 'terminal', 'vim',
    'visual studio code', 'vscodium', 'webstorm', 'wezterm', 'wezterm-gui', 'windowsterminal',
    'wt', 'xcode', 'xterm',
})

# Directory and file names many products share, without a leading dot, an
# extension or a version. A place made of these only says nothing of which
# product is there.
SHARED_NAMES = frozenset({
    # Where systems and people keep programs and files.
    'app', 'appdata', 'application support', 'applications', 'apps', 'bin', 'cache', 'caches',
    'caskroom', 'cellar', 'containers', 'contents', 'data', 'desktop', 'dev', 'documents',
    'downloads', 'etc', 'frameworks', 'group containers', 'helpers', 'home', 'homebrew',
    'launchagents', 'lib', 'libexec', 'library', 'linuxbrew', 'local', 'locallow', 'macos',
    'microsoft', 'opt', 'preferences', 'private', 'program files', 'program files (x86)',
    'programdata', 'programs', 'public', 'resources', 'roaming', 'root', 'run', 'sbin',
    'scripts', 'share', 'shared', 'snap', 'start menu', 'state', 'system', 'temp', 'tmp',
    'users', 'usr', 'var', 'volumes', 'windows', 'windowsapps',
    # Runtimes, package managers and their directories.
    'asdf', 'bun', 'bunx', 'cargo', 'deno', 'dist-packages', 'fnm', 'global', 'install', 'java',
    'mise', 'node', 'node_modules', 'nodejs', 'npm', 'npm-global', 'npx', '_npx', 'nvm', 'pip',
    'pipx', 'pnpm', 'pyenv', 'python', 'ruby', 'rustup', 'site-packages', 'uv', 'uvx', 'venv',
    'volta', 'yarn',
    # Editors' own directories, and what any product has in its own.
    'agent', 'agents', 'build', 'cli', 'config', 'current', 'dist', 'extensions', 'git',
    'gitconfig', 'index', 'latest', 'logs', 'main', 'plugins', 'releases', 'server', 'sessions',
    'settings', 'skills', 'src', 'ssh', 'update', 'user', 'vendor', 'versions', 'vscode',
    'vscode-server',
})

# The places of a home nothing is looked for in, as the first names of a path:
# where a person keeps their own files, and where macOS keeps those of each
# application and of the cloud drives (a look there asks the person).
PLACES_NOT_LOOKED_AT = frozenset({
    'desktop', 'documents', 'downloads', 'dropbox', 'google drive', 'icloud drive',
    'library/cloudstorage', 'library/containers', 'library/group containers',
    'library/mobile documents', 'movies', 'music', 'onedrive', 'pictures', 'public', 'videos',
})

# File endings left out before a name is compared.
FILE_ENDINGS = ('.app', '.cjs', '.db', '.exe', '.js', '.json', '.jsonl', '.md', '.mjs', '.plist',
                '.py', '.sqlite', '.toml', '.yaml', '.yml')

_ASCII_LOWER = {ord(c): ord(c) + 32 for c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'}


def is_ordinary_program(name: str) -> bool:
    """Whether `name` (a tool name) is a program of everyday use, or a helper
    of one."""
    return any(
        name.startswith(ordinary)
        and (len(name) == len(ordinary) or name[len(ordinary):].startswith(' helper'))
        for ordinary in ORDINARY_PROGRAMS)


def names_a_product(place: str) -> bool:
    """Whether `place`, a piece of a path written with '/', names a product:
    one of its names is neither shared nor an ordinary program's. A name the
    piece cuts off (no '/' before or after it) may be a part of a shared one,
    and then counts as shared."""
    segments = place.translate(_ASCII_LOWER).split('/')
    for index, segment in enumerate(segments):
        name = segment.lstrip('.@')
        for ending in FILE_ENDINGS:
            if name.endswith(ending):
                name = name[:-len(ending)]
                break
        name = name.rstrip('0123456789.-_ ')
        if len(name) < 3 or is_ordinary_program(name):
            continue
        cut_before, cut_after = index == 0, index == len(segments) - 1
        if cut_before and cut_after:
            shared = lambda listed: name in listed
        elif cut_after:
            shared = lambda listed: listed.startswith(name)
        elif cut_before:
            shared = lambda listed: listed.endswith(name)
        else:
            shared = lambda listed: listed == name
        if not any(shared(listed) for listed in SHARED_NAMES | ORDINARY_PROGRAMS):
            return True
    return False


def agent_marker_problem(marker):
    """Why `marker` cannot say that a product is installed, or None. It is a
    place below the home, written with '/', without a step up or a wildcard,
    outside the places nothing is looked for in, that names a product."""
    if not isinstance(marker, str) or not marker or marker != marker.strip():
        return 'must be a text without outer spaces'
    if marker.startswith(('/', '~')) or ':' in marker or '\\' in marker:
        return "must be a place below the home, written with '/'"
    if '*' in marker or '?' in marker or any(unicodedata.category(c) == 'Cc' for c in marker):
        return 'must hold no wildcard and no control character'
    names = marker.split('/')
    if any(name in ('', '.', '..') for name in names):
        return "must hold no empty name, no '.' and no '..'"
    lowered = marker.translate(_ASCII_LOWER)
    if any(f'{lowered}/'.startswith(f'{place}/') for place in PLACES_NOT_LOOKED_AT):
        return "lies where a person or macOS keeps files, and nothing is looked for"
    if not names_a_product(f'/{marker}/'):
        return 'names no product: it is a shared place or an ordinary program\'s'
    for place in PLACES_OF_THE_KNOWN_AGENTS:
        if lowered == place or lowered.startswith(place + '/'):
            return f"lies in '{place}', which another agent writes"
    return None


def validate_agent_install_markers(value, key_name: str, agents, labels) -> None:
    """Per agent the clients have no code for, the files its product leaves
    below a home, on every desktop platform (`common`) and per platform."""
    list_keys = {'common', 'macos', 'linux', 'windows'}
    if not isinstance(value, dict):
        raise ValueError(f"'{key_name}' must be an object")
    if len(value) > MAX_PUBLISHED_AGENTS:
        raise ValueError(
            f"'{key_name}' names {len(value)} agents: a client takes {MAX_PUBLISHED_AGENTS} at most")
    owners = {}
    for agent, markers in value.items():
        where = f"{key_name}.{agent}"
        if not re.fullmatch(r'[a-z0-9_]{2,40}', agent) or agent == 'host':
            raise ValueError(f"'{where}': an agent type is 2 to 40 of a-z, 0-9 and '_', and not 'host'")
        if agent in AGENTS_THE_CLIENTS_KNOW:
            raise ValueError(
                f"'{where}': the clients have code for this agent and read nothing of it here")
        if agent not in agents:
            raise ValueError(
                f"'{where}' must be an agent of agent_process_names in cve-detection-params-db.json: "
                "without its programs it could be neither recognised nor stopped")
        if not labels.get(agent, '').strip():
            raise ValueError(
                f"'{where}' needs a name to show in workspace_attribution's agent_labels")
        if not isinstance(markers, dict) or set(markers) != list_keys:
            raise ValueError(f"'{where}' must hold exactly {sorted(list_keys)}")
        for list_key in sorted(list_keys):
            listed = markers[list_key]
            if not isinstance(listed, list):
                raise ValueError(f"'{where}.{list_key}' must be a list")
            if len(listed) > MAX_MARKERS_PER_LIST:
                raise ValueError(f"'{where}.{list_key}' must hold {MAX_MARKERS_PER_LIST} markers at most")
            for marker in listed:
                problem = agent_marker_problem(marker)
                if problem:
                    raise ValueError(f"'{where}.{list_key}': {marker!r} {problem}")
        every = markers['common'] + markers['macos'] + markers['linux'] + markers['windows']
        if not every:
            raise ValueError(f"'{where}' must hold at least one marker")
        for platform in ('macos', 'linux', 'windows'):
            on_platform = [marker.lower() for marker in markers['common'] + markers[platform]]
            if len(set(on_platform)) != len(on_platform):
                raise ValueError(f"'{where}' lists a marker twice on {platform}")
        # One file says one product is installed: a marker of one agent is
        # not one of another, nor above or below it.
        for marker in every:
            lowered = marker.lower()
            for other, other_agent in owners.items():
                if other_agent != agent and (
                        lowered == other or lowered.startswith(other + '/')
                        or other.startswith(lowered + '/')):
                    raise ValueError(
                        f"'{where}': '{marker}' is claimed by '{other_agent}' too ('{other}')")
            owners[lowered] = agent


# What the clients take of one agent's settings and instruction files: lists
# of settings files, kinds of instruction places, places per list, and the
# length of a place and of the names that lead to the list of servers. Past
# one of them a client reads nothing of the agent.
MAX_MCP_LISTS = 4
MAX_INSTRUCTION_LISTS = 8
MAX_PLACES_PER_LIST = 8
MAX_ANY_FOLDERS = 2
MAX_PLACE_NAMES = 10
MAX_PLACE_CHARS = 200
MAX_KEY_NAMES = 3
MAX_KEY_CHARS = 64

# The formats and the kinds the clients know. One more is a change of the
# clients first: those before it skip every agent that has it.
AGENT_SETTINGS_FORMATS = ('json', 'toml', 'yaml')
INSTRUCTION_KINDS = frozenset({
    'rule', 'skill', 'command', 'subagent', 'memory', 'prompt', 'instruction', 'hook',
})


def product_folder(marker: str) -> str:
    """The folder of the product a marker belongs to: its first names, up to
    the one that names a product ('.example' for '.example/bin/example')."""
    names = marker.split('/')
    for end in range(1, len(names)):
        folder = '/'.join(names[:end])
        if names_a_product(f'/{folder}/'):
            return folder
    return marker


def agent_place_problem(agent: str, place, markers, directories):
    """Why `place` is not one the clients read files of `agent` at, or None.
    It is held to what a marker is held to, lies in the folder of the product
    one of the agent's `markers` belongs to, and in no folder that is another
    agent's (`directories`). '*' stands for one folder, below the product's."""
    if not isinstance(place, str) or not place:
        return 'must be a text'
    names = place.split('/')
    if len(place) > MAX_PLACE_CHARS or len(names) > MAX_PLACE_NAMES:
        return f'is longer than {MAX_PLACE_NAMES} names or {MAX_PLACE_CHARS} characters'
    if names[-1] == '*':
        return "must not end with '*'"
    if names.count('*') > MAX_ANY_FOLDERS:
        return f"holds '*' more than {MAX_ANY_FOLDERS} times"
    for name in names:
        if name != '*' and (name.endswith(('.', ' ')) or any(c in '\\:*?"<>|' for c in name)):
            return f"holds {name!r}, which is not the name of a file on every platform"
    fixed = '/'.join(names[:names.index('*')] if '*' in names else names)
    problem = agent_marker_problem(fixed)
    if problem:
        return problem
    # What follows a '*' is held to the same names.
    if any(name in ('', '.', '..') or any(unicodedata.category(c) == 'Cc' for c in name)
           for name in names):
        return "must hold no empty name, no '.', no '..' and no control character"
    if not any(f'{fixed}/'.startswith(f'{product_folder(marker)}/') for marker in markers):
        return "is not in the folder of the product, as its markers say on this platform"
    for name in fixed.translate(_ASCII_LOWER).split('/'):
        if directories.get(name, agent) != agent:
            return f"lies in '{name}', where '{directories[name]}' keeps its instructions"
    return None


def validate_agent_configuration_places(value, key_name: str, markers, directories) -> None:
    """Per agent the clients have no code for, where it keeps its MCP servers
    and its instruction files."""
    list_keys = {'common', 'macos', 'linux', 'windows'}
    platforms = ('macos', 'linux', 'windows')
    if not isinstance(value, dict) or set(value) != {'agents'} or not isinstance(value['agents'], dict):
        raise ValueError(f"'{key_name}' must hold exactly 'agents', an object")
    with open('sensitive-paths-db.json', encoding='utf-8') as handle:
        sensitive = json.load(handle)
    # That list also holds the instruction documents of agents: they are
    # watched, and hold no credential (an agent's 'mcp.json' may).
    instructions = {pattern.lower() for pattern in sensitive['labels'].get('instruction', [])
                    if not pattern.endswith('.json')}
    credentials = [
        pattern
        for patterns in [sensitive['common_patterns'], *sensitive['platform_patterns'].values()]
        for pattern in patterns if pattern.lower() not in instructions]

    def validate_places(agent: str, places, where: str) -> list:
        if not isinstance(places, dict) or set(places) != list_keys:
            raise ValueError(f"'{where}' must hold exactly {sorted(list_keys)}")
        for list_key in sorted(list_keys):
            if not isinstance(places[list_key], list):
                raise ValueError(f"'{where}.{list_key}' must be a list")
            if len(places[list_key]) > MAX_PLACES_PER_LIST:
                raise ValueError(
                    f"'{where}.{list_key}' must hold {MAX_PLACES_PER_LIST} places at most")
        own = markers[agent]
        for platform in platforms:
            installed = own['common'] + own[platform]
            if places[platform] and not installed:
                raise ValueError(f"'{where}.{platform}': '{agent}' has no marker on this platform")
            listed = places['common'] + places[platform]
            for place in listed if installed else []:
                problem = agent_place_problem(agent, place, installed, directories)
                if problem:
                    raise ValueError(f"'{where}' on {platform}: {place!r} {problem}")
            # Two spellings are two files on Linux, and one elsewhere.
            spelled = str if platform == 'linux' else str.lower
            if len({spelled(place) for place in listed if isinstance(place, str)}) != len(listed):
                raise ValueError(f"'{where}' lists a place twice on {platform}")
        return [place for list_key in sorted(list_keys) for place in places[list_key]]

    def validate_instruction_places(agent: str, places, where: str) -> list:
        # An instruction file can be shown to the person. The settings file of
        # an agent is not held to this: it holds keys, and is protected as one.
        listed = validate_places(agent, places, where)
        for place in listed:
            for pattern in credentials:
                if pattern.rstrip('$').lower() in f'/{place}/'.lower():
                    raise ValueError(
                        f"'{where}': {place!r} is where credentials are kept ('{pattern}')")
        return listed

    for agent, entry in value['agents'].items():
        where = f"{key_name}.agents.{agent}"
        if agent not in markers:
            raise ValueError(f"'{where}' must be an agent of agent_install_markers")
        if not isinstance(entry, dict) or set(entry) != {
                'mcp_servers', 'instruction_roots', 'instruction_files'}:
            raise ValueError(
                f"'{where}' must hold exactly mcp_servers, instruction_roots and instruction_files")
        servers, documents = entry['mcp_servers'], entry['instruction_files']
        if not isinstance(servers, list) or len(servers) > MAX_MCP_LISTS:
            raise ValueError(f"'{where}.mcp_servers' must be a list of {MAX_MCP_LISTS} at most")
        if not isinstance(documents, list) or len(documents) > MAX_INSTRUCTION_LISTS:
            raise ValueError(
                f"'{where}.instruction_files' must be a list of {MAX_INSTRUCTION_LISTS} at most")
        described = []
        for i, item in enumerate(servers):
            at = f"{where}.mcp_servers[{i}]"
            if not isinstance(item, dict) or set(item) != {'files', 'format', 'key'}:
                raise ValueError(f"'{at}' must hold exactly files, format and key")
            if item['format'] not in AGENT_SETTINGS_FORMATS:
                raise ValueError(f"'{at}.format' must be one of {list(AGENT_SETTINGS_FORMATS)}")
            key, is_json = item['key'], item['format'] == 'json'
            most = 1 if item['format'] == 'yaml' else MAX_KEY_NAMES
            if not isinstance(key, list) or not 1 <= len(key) <= most:
                raise ValueError(f"'{at}.key' must be a list of 1 to {most} names")
            for name in key:
                if (not isinstance(name, str) or not 1 <= len(name) <= MAX_KEY_CHARS
                        or any(unicodedata.category(c) == 'Cc' for c in name)
                        or not (is_json or re.fullmatch(r'[A-Za-z0-9_-]+', name))):
                    raise ValueError(
                        f"'{at}.key': {name!r} must be a name, in {item['format']} one without quotes")
            described += validate_places(agent, item['files'], f"{at}.files")
        described += validate_instruction_places(
            agent, entry['instruction_roots'], f"{where}.instruction_roots")
        for i, item in enumerate(documents):
            at = f"{where}.instruction_files[{i}]"
            if not isinstance(item, dict) or set(item) != {'places', 'kind'}:
                raise ValueError(f"'{at}' must hold exactly places and kind")
            if item['kind'] not in INSTRUCTION_KINDS:
                raise ValueError(f"'{at}.kind' must be one of {sorted(INSTRUCTION_KINDS)}")
            described += validate_instruction_places(agent, item['places'], f"{at}.places")
        if not described:
            raise ValueError(f"'{where}' describes nothing")


def validate_plans_of_published_agents(data: dict, agents: dict) -> None:
    """The process names (`agents`, of the CVE params) and the stop and
    quarantine plans of the agents the clients have no code for. A client
    leaves out the plan entry refused here; a file that holds one would
    promise a stop that does not happen."""
    def refuse_unnamed(evidence, where: str) -> None:
        if not evidence:
            raise ValueError(
                f"'{where}' asks for no evidence: a name alone is anyone's program")
        for piece in evidence:
            if not names_a_product(piece):
                raise ValueError(
                    f"'{where}': '{piece}' names no product: it is a shared place or an "
                    "ordinary program's")

    def refuse_ordinary(names, where: str) -> None:
        for name in names:
            if is_ordinary_program(name):
                raise ValueError(f"'{where}': '{name}' is a program of everyday use, not an agent's")

    for agent, names in agents.items():
        if agent not in AGENTS_THE_CLIENTS_KNOW:
            refuse_ordinary(names, f"agent_process_names.{agent}")
    for agent, plan in data['agent_stop_plans'].items():
        if agent in AGENTS_THE_CLIENTS_KNOW:
            continue
        where = f"agent_stop_plans.{agent}"
        if plan['include_privileged']:
            raise ValueError(
                f"'{where}.include_privileged' must be false: the clients have no code for this "
                "agent and never stop a process of the system account for it")
        for role in ('separable', 'host'):
            for i, entry in enumerate(plan[role]):
                at = f"{where}.{role}[{i}]"
                refuse_ordinary(entry['names'], f"{at}.names")
                # A title is a whole name, a needle a piece of a path.
                refuse_unnamed(
                    entry['path_needles'] + entry['script_needles']
                    + [f'/{title}/' for title in entry['titles']], at)
    for agent, plan in data.get('agent_quarantine_plans', {}).items():
        if agent in AGENTS_THE_CLIENTS_KNOW:
            continue
        for i, entry in enumerate(plan['entries']):
            at = f"agent_quarantine_plans.{agent}.entries[{i}]"
            files = [file.strip().translate(_ASCII_LOWER).replace('\\', '/').rsplit('/', 1)[-1]
                     for file in entry['paths'] + entry['commands']]
            refuse_ordinary([file.removesuffix('.exe') for file in files], at)
            refuse_unnamed(entry['needles'], at)


def validate_agent_visibility_params(filename: str) -> None:
    """Validate agent-visibility-params-db.json structure.

    Owns every agents-tab visibility tunable: critical-subprocess catalog,
    MCP tool-privilege keywords, model pricing, transcript secret /
    prompt-injection signatures, augmentation prompt + coach templates, and
    the unified history-retention policy. Kept separate from the CVE
    detection params so agent-visibility tuning never churns the attack
    pattern detector CloudModel (and vice versa).
    """
    allowed_top_keys = {
        'date', 'signature',
        'agent_critical_subprocess_catalog',
        'agent_secret_env_key_needles',
        'agent_model_family_prefixes',
        'agent_model_field_keys',
        'agent_model_container_keys',
        'agent_tool_privilege_keywords',
        'agent_recursion_thresholds',
        'model_pricing',
        'transcript_secret_signatures',
        'prompt_injection_signatures',
        'augmentation_prompt_templates',
        'augmentation_coach_templates',
        'history_retention',
        'workspace_attribution',
        'instruction_inventory',
        'instruction_references',
        'agent_harnesses',
        'agent_confinement',
        'host_privilege',
        'mcp_discovery',
        'mcp_credential_markers',
        'delegation_markers',
        # Per agent type, the agent's own model traffic: what the transcript
        # parser declares as expected (llm_hosts) and the dedicated
        # model-API endpoints among it, to which a declared not-expected
        # pattern never applies (provider_endpoints) (2.0.5).
        'agent_llm_traffic',
        # Per agent type, the endpoints of its model service when the user is
        # signed in with an account instead of an API key; 2.4.3 and later
        # read them beside the agent's provider_endpoints.
        'agent_account_model_endpoints',
        # What each harness of agent_harnesses documents itself as confining,
        # and how a file an agent read is placed in the instruction inventory
        # by its path (2.4.3).
        'agent_harness_confinement_scopes',
        'observed_instruction_paths',
        # What the transcript parser does not take as the agent's actions
        # (2.0.9): the tool-input keys whose values are content the agent
        # wrote or briefed (a file body, a sub-agent prompt, a search query)
        # rather than a command, URL or path it acted on, and the remote
        # shells whose remote command runs on another host.
        'transcript_hints',
        # Per agent type, where its transcript store lives under a home and
        # what is published about it (2.3.3): the store roots per platform,
        # the path segment and suffixes of a transcript file, the pid-file
        # roots, the images that write the store besides the agent's own,
        # and three measured facts, each published as a boolean.
        'transcript_stores',
        # The bounds of the reader that takes the shell calls of a transcript
        # as it grows (2.3.3).
        'transcript_capture',
        # Per agent type, what on its harness's command line says print
        # (non-interactive) mode: options and subcommands (2.3.3).
        'print_mode_markers',
        # The names and paths that tell which agent a process belongs to on
        # the visibility and intent planes: the needles of a process's
        # lineage text, in order, and per agent type the images its sessions
        # are scoped to (2.4.0).
        'agent_identity_paths',
        # Per agent type, how its running processes are found when they are
        # to be stopped: the agent's own programs, the program it cannot be
        # separated from, its signers (2.4.1).
        'agent_stop_plans',
        # Per agent type, the editors it can run inside of, which are shown
        # and never stopped (2.4.2).
        'agent_embedded_hosts',
        # Per agent type, the services of the system its application brings,
        # ended with the agent and started again with it (2.4.2).
        'agent_stop_services',
        # The browsers an agent can open for its user, which a stop of the
        # agent leaves alone (2.4.3).
        'agent_opened_browsers',
        # Per agent type, the programs that start it, which are made
        # non-runnable while the agent is quarantined, and per platform the
        # folders its commands are looked up in (2.4.2).
        'agent_quarantine_plans',
        'agent_quarantine_command_folders',
        # Per agent type the clients have no code for, the files its product
        # leaves below a home: one of them says it is installed (2.4.2).
        'agent_install_markers',
        # Where those agents keep their MCP servers and their instruction
        # files (2.4.3).
        'agent_configuration_places',
        # The folders agents use: the tools of their records that name a file,
        # and the folders that are always allowed (2.4.3).
        'agent_folders',
    }

    def validate_string_list(value, key_name: str) -> None:
        if not isinstance(value, list):
            raise ValueError(f"'{key_name}' must be a list")
        for i, item in enumerate(value):
            if not isinstance(item, str):
                raise ValueError(f"{key_name}[{i}] must be a string")

    def validate_signature_list(value, key_name: str) -> None:
        # Same shape as the CVE params secret_content_signatures: label +
        # mode + hit weight + markers.
        expected_entry_keys = {'label', 'mode', 'hits', 'per_marker', 'markers'}
        allowed_modes = {'any', 'all'}
        if not isinstance(value, list):
            raise ValueError(f"'{key_name}' must be a list")
        for i, entry in enumerate(value):
            if not isinstance(entry, dict):
                raise ValueError(f"{key_name}[{i}] must be a dict")
            if set(entry.keys()) != expected_entry_keys:
                missing = expected_entry_keys - set(entry.keys())
                extra = set(entry.keys()) - expected_entry_keys
                raise ValueError(
                    f"{key_name}[{i}] has missing keys {missing} and unexpected keys {extra}"
                )
            if not isinstance(entry['label'], str) or not entry['label']:
                raise ValueError(f"{key_name}[{i}]['label'] must be a non-empty string")
            if entry['mode'] not in allowed_modes:
                raise ValueError(f"{key_name}[{i}]['mode'] must be one of {allowed_modes}")
            if isinstance(entry['hits'], bool) or not isinstance(entry['hits'], int) or entry['hits'] < 0:
                raise ValueError(f"{key_name}[{i}]['hits'] must be a non-negative integer")
            if not isinstance(entry['per_marker'], bool):
                raise ValueError(f"{key_name}[{i}]['per_marker'] must be a boolean")
            markers = entry['markers']
            validate_string_list(markers, f"{key_name}[{i}]['markers']")
            if not markers:
                raise ValueError(f"{key_name}[{i}]['markers'] must be non-empty")

    def validate_agent_critical_subprocess_catalog(value, key_name: str) -> None:
        # List of critical-subprocess classes used by the agent subprocess
        # visibility surface (blast-radius badge). Each entry maps a set of
        # binary basenames to a category, inherent criticality, and OWASP
        # crosswalk tags.
        expected_entry_keys = {'names', 'category', 'criticality', 'owasp_refs'}
        allowed_criticality = {'routine', 'elevated', 'critical'}
        if not isinstance(value, list):
            raise ValueError(f"'{key_name}' must be a list")
        for i, entry in enumerate(value):
            if not isinstance(entry, dict):
                raise ValueError(f"{key_name}[{i}] must be a dict")
            if set(entry.keys()) != expected_entry_keys:
                missing = expected_entry_keys - set(entry.keys())
                extra = set(entry.keys()) - expected_entry_keys
                raise ValueError(
                    f"{key_name}[{i}] has missing keys {missing} and unexpected keys {extra}"
                )
            names = entry['names']
            validate_string_list(names, f"{key_name}[{i}]['names']")
            if not names:
                raise ValueError(f"{key_name}[{i}]['names'] must be non-empty")
            if not isinstance(entry['category'], str) or not entry['category']:
                raise ValueError(f"{key_name}[{i}]['category'] must be a non-empty string")
            if entry['criticality'] not in allowed_criticality:
                raise ValueError(
                    f"{key_name}[{i}]['criticality'] must be one of {allowed_criticality}"
                )
            if not isinstance(entry['owasp_refs'], str):
                raise ValueError(f"{key_name}[{i}]['owasp_refs'] must be a string")

    def validate_agent_tool_privilege_keywords(value, key_name: str) -> None:
        # Per-class keyword lists used to classify MCP tool privileges from
        # tool names/descriptions/URLs.
        expected_keys = {
            'shell', 'filesystem_write', 'filesystem_read', 'browser',
            'git', 'database', 'secret_access', 'network',
        }
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for subkey in sorted(expected_keys):
            validate_string_list(value[subkey], f"{key_name}['{subkey}']")

    def validate_agent_recursion_thresholds(value, key_name: str) -> None:
        # Recursion / delegation thresholds for the agent recursion finding.
        expected_keys = {'depth_high', 'fanout_high', 'loop_min_repeats'}
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for subkey in sorted(expected_keys):
            sub = value[subkey]
            if isinstance(sub, bool) or not isinstance(sub, int) or sub < 1:
                raise ValueError(f"{key_name}['{subkey}'] must be a positive integer")

    def validate_model_pricing(value, key_name: str) -> None:
        # Per-model USD-per-1M-token price table used by the agent-transcript
        # economics parser to estimate session cost. Resolution is by longest
        # matching `match_substring` against the lowercased model id; the
        # `default` entry is the fallback rate for unrecognized models.
        rate_keys = {'input', 'output', 'cache_write', 'cache_read'}
        entry_keys = rate_keys | {'match_substring'}

        def validate_rates(entry, where: str, require_match_substring: bool) -> None:
            if not isinstance(entry, dict):
                raise ValueError(f"{where} must be a dict")
            expected = entry_keys
            if set(entry.keys()) != expected:
                missing = expected - set(entry.keys())
                extra = set(entry.keys()) - expected
                raise ValueError(f"{where} has missing keys {missing} and unexpected keys {extra}")
            ms = entry['match_substring']
            if not isinstance(ms, str):
                raise ValueError(f"{where}['match_substring'] must be a string")
            if require_match_substring and not ms:
                raise ValueError(f"{where}['match_substring'] must be non-empty")
            for rk in sorted(rate_keys):
                v = entry[rk]
                if isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0:
                    raise ValueError(f"{where}['{rk}'] must be a non-negative number")

        expected_top = {'default', 'entries'}
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_top:
            missing = expected_top - set(value.keys())
            extra = set(value.keys()) - expected_top
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        # `default.match_substring` is structurally present but ignored at
        # runtime (the fallback applies when nothing matched), so it is NOT
        # required to be non-empty.
        validate_rates(value['default'], f"{key_name}['default']", require_match_substring=False)
        if not isinstance(value['entries'], list):
            raise ValueError(f"{key_name}['entries'] must be a list")
        seen = set()
        for i, entry in enumerate(value['entries']):
            validate_rates(entry, f"{key_name}['entries'][{i}]", require_match_substring=True)
            ms = entry['match_substring']
            if ms in seen:
                raise ValueError(f"{key_name}['entries'] has duplicate match_substring '{ms}'")
            seen.add(ms)

    def validate_prompt_templates(value, key_name: str) -> None:
        # Deterministic next-step prompt templates: id + title + prompt body
        # with {placeholder} tokens rendered client-side.
        expected_entry_keys = {'id', 'title', 'prompt'}
        if not isinstance(value, list):
            raise ValueError(f"'{key_name}' must be a list")
        seen = set()
        for i, entry in enumerate(value):
            if not isinstance(entry, dict):
                raise ValueError(f"{key_name}[{i}] must be a dict")
            if set(entry.keys()) != expected_entry_keys:
                missing = expected_entry_keys - set(entry.keys())
                extra = set(entry.keys()) - expected_entry_keys
                raise ValueError(
                    f"{key_name}[{i}] has missing keys {missing} and unexpected keys {extra}"
                )
            for k in ('id', 'title', 'prompt'):
                if not isinstance(entry[k], str) or not entry[k]:
                    raise ValueError(f"{key_name}[{i}]['{k}'] must be a non-empty string")
            if entry['id'] in seen:
                raise ValueError(f"{key_name} has duplicate id '{entry['id']}'")
            seen.add(entry['id'])

    def validate_coach_templates(value, key_name: str) -> None:
        # Coach templates: domain + id + version + title + focus. The domain
        # ("security" or "augmentation") selects which coach payload the core
        # builds so the Security Coach and Enlightenment Coach evidence
        # surfaces stay disjoint. The version participates in the insight
        # cache key so a template bump invalidates cached envelopes.
        expected_entry_keys = {'domain', 'id', 'version', 'title', 'focus'}
        allowed_domains = {'security', 'augmentation'}
        if not isinstance(value, list):
            raise ValueError(f"'{key_name}' must be a list")
        seen = set()
        for i, entry in enumerate(value):
            if not isinstance(entry, dict):
                raise ValueError(f"{key_name}[{i}] must be a dict")
            if set(entry.keys()) != expected_entry_keys:
                missing = expected_entry_keys - set(entry.keys())
                extra = set(entry.keys()) - expected_entry_keys
                raise ValueError(
                    f"{key_name}[{i}] has missing keys {missing} and unexpected keys {extra}"
                )
            for k in ('id', 'title', 'focus'):
                if not isinstance(entry[k], str) or not entry[k]:
                    raise ValueError(f"{key_name}[{i}]['{k}'] must be a non-empty string")
            if entry['domain'] not in allowed_domains:
                raise ValueError(
                    f"{key_name}[{i}]['domain'] must be one of {sorted(allowed_domains)}"
                )
            v = entry['version']
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                raise ValueError(f"{key_name}[{i}]['version'] must be a positive integer")
            if entry['id'] in seen:
                raise ValueError(f"{key_name} has duplicate id '{entry['id']}'")
            seen.add(entry['id'])

    def validate_history_retention(value, key_name: str) -> None:
        # Unified history-retention policy applied across agents-tab history
        # stores (divergence verdicts/incidents, behavioral models,
        # subprocess exposure, visibility operator logs, coach insight
        # cache). Age limit in days plus per-store entry caps.
        expected_keys = {
            'history_retention_days',
            'divergence_verdict_max_entries',
            'divergence_incident_max_entries',
            'behavioral_model_max_entries',
            'subprocess_max_observations',
            'visibility_log_max_entries',
            'coach_max_cached_insights',
        }
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for subkey in sorted(expected_keys):
            sub = value[subkey]
            if isinstance(sub, bool) or not isinstance(sub, int) or sub < 1:
                raise ValueError(f"{key_name}['{subkey}'] must be a positive integer")

    def validate_transcript_hints(value, key_name: str) -> None:
        expected_keys = {'content_input_keys', 'remote_shell_programs'}
        if not isinstance(value, dict) or set(value.keys()) != expected_keys:
            raise ValueError(f"'{key_name}' must be a dict with keys {expected_keys}")
        keys = value['content_input_keys']
        validate_string_list(keys, f"{key_name}['content_input_keys']")
        if not keys:
            raise ValueError(f"{key_name}['content_input_keys'] must be non-empty")
        for k in keys:
            if k != k.lower():
                raise ValueError(f"{key_name}['content_input_keys'] entries are lowercase: '{k}'")
        programs = value['remote_shell_programs']
        if not isinstance(programs, list) or not programs:
            raise ValueError(f"{key_name}['remote_shell_programs'] must be a non-empty list")
        for i, entry in enumerate(programs):
            if not isinstance(entry, dict) or set(entry.keys()) != {'program', 'options'}:
                raise ValueError(f"{key_name}['remote_shell_programs'][{i}] must be {{program, options}}")
            if not isinstance(entry['program'], str) or not entry['program']:
                raise ValueError(f"{key_name}['remote_shell_programs'][{i}]['program'] must be a non-empty string")
            validate_string_list(entry['options'], f"{key_name}['remote_shell_programs'][{i}]['options']")
            for option in entry['options']:
                if not option.startswith('-'):
                    raise ValueError(f"{key_name}['remote_shell_programs'][{i}]['options'] entries are options: '{option}'")

    def validate_workspace_attribution(value, key_name: str) -> None:
        # Which workspace an agent session is filed under on the Agents view
        # (edamame_foundation::agent_workspaces): the agent-CLI launch
        # vocabulary read from launching transcripts, the harness markers of
        # a programmatic start, the temporary roots grouped per agent, path
        # conventions, time windows and label wording.
        string_list_keys = {
            'agent_cli_programs', 'agent_cli_package_markers',
            'package_runner_programs', 'package_exec_programs',
            'package_exec_subcommands', 'shell_programs',
            'powershell_programs', 'powershell_script_options',
            'interpreter_program_prefixes', 'source_programs',
            'wrapper_programs', 'wrapper_slash_option_programs',
            'wrapper_duration_programs', 'wrapper_title_programs',
            'detaching_programs', 'change_directory_programs',
            'executable_extensions', 'script_extensions', 'command_keys',
            'working_directory_keys', 'write_path_keys', 'write_content_keys',
            'write_edit_list_keys', 'background_flag_keys',
            'background_wait_keys', 'patch_file_headers', 'home_variables',
            'temp_variables', 'headless_entrypoint_prefixes',
            'headless_originators', 'headless_sources', 'temp_roots',
            'home_parent_directories', 'project_directories',
        }
        option_list_keys = {
            'wrapper_value_options', 'wrapper_program_options', 'lookup_options',
        }
        positive_int_keys = {
            'launch_clock_slack_secs', 'background_launch_window_secs',
            'subagent_lookback_margin_secs', 'max_launch_chain',
        }
        string_keys = {'subagent_directory', 'temporary_workspace_label'}
        expected_keys = (
            string_list_keys | option_list_keys | positive_int_keys | string_keys
            | {'agent_cli_subcommands', 'path_aliases', 'agent_labels',
               'fleet_workspace_references'}
        )
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for sub in sorted(string_list_keys):
            validate_string_list(value[sub], f"{key_name}['{sub}']")
            if not value[sub]:
                raise ValueError(f"{key_name}['{sub}'] must be non-empty")
        for sub in sorted(option_list_keys):
            entries = value[sub]
            if not isinstance(entries, list):
                raise ValueError(f"{key_name}['{sub}'] must be a list")
            for i, entry in enumerate(entries):
                if not isinstance(entry, dict) or set(entry.keys()) != {'program', 'options'}:
                    raise ValueError(f"{key_name}['{sub}'][{i}] must be {{program, options}}")
                if not isinstance(entry['program'], str) or not entry['program']:
                    raise ValueError(f"{key_name}['{sub}'][{i}]['program'] must be a non-empty string")
                validate_string_list(entry['options'], f"{key_name}['{sub}'][{i}]['options']")
        for sub in sorted(positive_int_keys):
            v = value[sub]
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                raise ValueError(f"{key_name}['{sub}'] must be a positive integer")
        for sub in sorted(string_keys):
            if not isinstance(value[sub], str) or not value[sub]:
                raise ValueError(f"{key_name}['{sub}'] must be a non-empty string")
        subcommands = value['agent_cli_subcommands']
        if not isinstance(subcommands, list):
            raise ValueError(f"{key_name}['agent_cli_subcommands'] must be a list")
        for i, entry in enumerate(subcommands):
            if (not isinstance(entry, dict) or set(entry.keys()) != {'program', 'subcommand'}
                    or not all(isinstance(entry[k], str) and entry[k] for k in entry)):
                raise ValueError(f"{key_name}['agent_cli_subcommands'][{i}] must be {{program, subcommand}}")
        aliases = value['path_aliases']
        if not isinstance(aliases, list):
            raise ValueError(f"{key_name}['path_aliases'] must be a list")
        for i, entry in enumerate(aliases):
            if (not isinstance(entry, dict) or set(entry.keys()) != {'prefix', 'canonical'}
                    or not all(isinstance(entry[k], str) and entry[k].startswith('/') for k in entry)):
                raise ValueError(f"{key_name}['path_aliases'][{i}] must be {{prefix, canonical}} absolute paths")
        labels = value['agent_labels']
        if not isinstance(labels, dict) or not labels:
            raise ValueError(f"{key_name}['agent_labels'] must be a non-empty dict")
        for agent, label in labels.items():
            if not isinstance(label, str) or not label:
                raise ValueError(f"{key_name}['agent_labels']['{agent}'] must be a non-empty string")
        for i, root in enumerate(value['temp_roots'] + value['home_parent_directories']):
            if not (root.startswith('/') or root.startswith('?:/')):
                raise ValueError(f"{key_name}: '{root}' must be an absolute path or start with '?:/'")
        for directory in value['project_directories']:
            # One path component, matched exactly against a transcript path's.
            if not directory or '/' in directory or '\\' in directory:
                raise ValueError(f"{key_name}['project_directories']: '{directory}' must be one path component")
        references = value['fleet_workspace_references']
        if not isinstance(references, list) or not references:
            raise ValueError(f"{key_name}['fleet_workspace_references'] must be a non-empty list")
        reference_keys = {'agent_type', 'equals', 'contains', 'ends_with', 'conditional_suffixes'}
        for i, entry in enumerate(references):
            where = f"{key_name}['fleet_workspace_references'][{i}]"
            if not isinstance(entry, dict) or set(entry.keys()) != reference_keys:
                raise ValueError(f"{where} must be {{{', '.join(sorted(reference_keys))}}}")
            if not isinstance(entry['agent_type'], str) or not entry['agent_type']:
                raise ValueError(f"{where}['agent_type'] must be a non-empty string")
            matchers = 0
            for sub in ('equals', 'contains', 'ends_with'):
                validate_string_list(entry[sub], f"{where}['{sub}']")
                for needle in entry[sub]:
                    # Matched against the lowercased reference with '/' separators.
                    if not needle or needle != needle.lower() or '\\' in needle:
                        raise ValueError(f"{where}['{sub}']: '{needle}' must be a non-empty lowercase string without '\\'")
                matchers += len(entry[sub])
            suffixes = entry['conditional_suffixes']
            if not isinstance(suffixes, list):
                raise ValueError(f"{where}['conditional_suffixes'] must be a list")
            for j, suffix in enumerate(suffixes):
                if (not isinstance(suffix, dict) or set(suffix.keys()) != {'suffix', 'when_contains'}
                        or not all(isinstance(suffix[k], str) and suffix[k] and suffix[k] == suffix[k].lower()
                                   for k in suffix)):
                    raise ValueError(f"{where}['conditional_suffixes'][{j}] must be {{suffix, when_contains}} lowercase strings")
            matchers += len(suffixes)
            if matchers == 0:
                raise ValueError(f"{where} must carry at least one matcher")

    # Component kinds the Agents view and the augmentation report key on.
    instruction_kinds = INSTRUCTION_KINDS

    def validate_relative_path(path, key_name: str) -> None:
        # Joined onto a root the code resolves (a home, an agent's own root,
        # a workspace): relative, '/'-separated, never climbing out.
        if (not isinstance(path, str) or not path or path.startswith('/')
                or '\\' in path or '..' in path.split('/')):
            raise ValueError(f"{key_name} must be a relative '/'-separated path, got {path!r}")

    def validate_lowercase_list(value, key_name: str) -> None:
        # Compared against lowercased names, so an uppercase entry never matches.
        validate_string_list(value, key_name)
        if not value:
            raise ValueError(f"{key_name} must be non-empty")
        for item in value:
            if not item or item != item.lower():
                raise ValueError(f"{key_name}: '{item}' must be a non-empty lowercase string")

    def validate_instruction_inventory(value, key_name: str) -> None:
        # What the instruction inventory (edamame_foundation::agent_visibility)
        # walks and reads: the instruction directories under an agent's root
        # and under a workspace root with the component kind each projects
        # to, the top-level instruction files, the extensions, the skill
        # package markers and the nested roots.
        directory_list_keys = {'agent_subdirectories', 'workspace_subdirectories'}
        lowercase_list_keys = {
            'artifact_extensions', 'document_extensions',
            'toplevel_instruction_files', 'toplevel_rule_extensions',
            'skill_entry_files', 'skill_tree_directories',
        }
        expected_keys = directory_list_keys | lowercase_list_keys | {
            'nested_roots', 'workspace_toplevel_files', 'workspace_config_directories',
        }
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for sub in sorted(directory_list_keys):
            entries = value[sub]
            if not isinstance(entries, list) or not entries:
                raise ValueError(f"{key_name}['{sub}'] must be a non-empty list")
            for i, entry in enumerate(entries):
                if not isinstance(entry, dict) or set(entry.keys()) != {'directory', 'kind'}:
                    raise ValueError(f"{key_name}['{sub}'][{i}] must be {{directory, kind}}")
                directory = entry['directory']
                # One path component, matched against lowercased components.
                if (not isinstance(directory, str) or not directory
                        or directory != directory.lower() or '/' in directory
                        or '\\' in directory or directory == '..'):
                    raise ValueError(f"{key_name}['{sub}'][{i}]['directory'] must be one lowercase path component")
                if entry['kind'] not in instruction_kinds:
                    raise ValueError(f"{key_name}['{sub}'][{i}]['kind'] must be one of {sorted(instruction_kinds)}")
        for sub in sorted(lowercase_list_keys):
            validate_lowercase_list(value[sub], f"{key_name}['{sub}']")
        for sub in ('artifact_extensions', 'document_extensions', 'toplevel_rule_extensions'):
            for ext in value[sub]:
                if ext.startswith('.') or '/' in ext:
                    raise ValueError(f"{key_name}['{sub}']: '{ext}' must be an extension without its dot")
        roots = value['nested_roots']
        if not isinstance(roots, dict):
            raise ValueError(f"{key_name}['nested_roots'] must be a dict")
        for agent, patterns in roots.items():
            validate_string_list(patterns, f"{key_name}['nested_roots']['{agent}']")
            for pattern in patterns:
                validate_relative_path(pattern, f"{key_name}['nested_roots']['{agent}']")
        files = value['workspace_toplevel_files']
        if not isinstance(files, list) or not files:
            raise ValueError(f"{key_name}['workspace_toplevel_files'] must be a non-empty list")
        for i, entry in enumerate(files):
            if not isinstance(entry, dict) or set(entry.keys()) != {'path', 'kind'}:
                raise ValueError(f"{key_name}['workspace_toplevel_files'][{i}] must be {{path, kind}}")
            validate_relative_path(entry['path'], f"{key_name}['workspace_toplevel_files'][{i}]['path']")
            if entry['kind'] not in instruction_kinds:
                raise ValueError(f"{key_name}['workspace_toplevel_files'][{i}]['kind'] must be one of {sorted(instruction_kinds)}")
        directories = value['workspace_config_directories']
        validate_string_list(directories, f"{key_name}['workspace_config_directories']")
        if not directories:
            raise ValueError(f"{key_name}['workspace_config_directories'] must be non-empty")
        for directory in directories:
            validate_relative_path(directory, f"{key_name}['workspace_config_directories']")

    def validate_instruction_references(value, key_name: str) -> None:
        # What makes a path in an instruction body a reference to another
        # instruction artifact (edamame_foundation::agent_visibility, the
        # skill reference graph).
        expected_keys = {'basenames', 'folder_segments', 'file_segments', 'document_extensions'}
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for sub in sorted(expected_keys):
            validate_lowercase_list(value[sub], f"{key_name}['{sub}']")
        for sub in ('folder_segments', 'file_segments'):
            for segment in value[sub]:
                # Matched as a substring of a '/'-separated path: a directory
                # name followed by its separator.
                if not segment.endswith('/') or segment == '/':
                    raise ValueError(f"{key_name}['{sub}']: '{segment}' must be a directory name ending with '/'")
        for ext in value['document_extensions']:
            if ext.startswith('.') or '/' in ext:
                raise ValueError(f"{key_name}['document_extensions']: '{ext}' must be an extension without its dot")

    def validate_agent_harnesses(value, key_name: str) -> None:
        # The agent-governance harness catalog the Agents view detects from a
        # per-user footprint (edamame_foundation::agent_visibility), and the
        # bin and config directories searched.
        expected_keys = {
            'catalog', 'config_directories', 'home_bin_directories',
            'versioned_bin_directories', 'system_bin_directories',
            'windows_binary_extensions', 'identity_keys',
        }
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        catalog = value['catalog']
        if not isinstance(catalog, list) or not catalog:
            raise ValueError(f"{key_name}['catalog'] must be a non-empty list")
        entry_keys = {'slug', 'display_name', 'homepage', 'markers', 'binaries', 'identity_files'}
        slugs = set()
        for i, entry in enumerate(catalog):
            where = f"{key_name}['catalog'][{i}]"
            if not isinstance(entry, dict) or set(entry.keys()) != entry_keys:
                raise ValueError(f"{where} must be {{{', '.join(sorted(entry_keys))}}}")
            slug = entry['slug']
            # Fills `{slug}` in a path and names the harness in facts.
            if (not isinstance(slug, str) or not slug
                    or not all(c.islower() or c.isdigit() or c in '-_' for c in slug)):
                raise ValueError(f"{where}['slug'] must be lowercase letters, digits, '-' or '_'")
            if slug in slugs:
                raise ValueError(f"{where}['slug'] '{slug}' is listed twice")
            slugs.add(slug)
            if not isinstance(entry['display_name'], str) or not entry['display_name']:
                raise ValueError(f"{where}['display_name'] must be a non-empty string")
            if not isinstance(entry['homepage'], str) or not entry['homepage'].startswith('https://'):
                raise ValueError(f"{where}['homepage'] must be an https URL")
            for sub in ('markers', 'identity_files'):
                validate_string_list(entry[sub], f"{where}['{sub}']")
                for path in entry[sub]:
                    validate_relative_path(path, f"{where}['{sub}']")
            validate_string_list(entry['binaries'], f"{where}['binaries']")
            for binary in entry['binaries']:
                if not binary or '/' in binary or '\\' in binary:
                    raise ValueError(f"{where}['binaries']: '{binary}' must be a file name")
            if not entry['markers'] and not entry['binaries']:
                raise ValueError(f"{where} must carry a marker or a binary")
        for template in value['config_directories']:
            validate_relative_path(template, f"{key_name}['config_directories']")
            # Without the slug, one directory would mark every harness present.
            if '{slug}' not in template:
                raise ValueError(f"{key_name}['config_directories']: '{template}' must contain {{slug}}")
        validate_string_list(value['home_bin_directories'], f"{key_name}['home_bin_directories']")
        for directory in value['home_bin_directories']:
            validate_relative_path(directory, f"{key_name}['home_bin_directories']")
        versioned = value['versioned_bin_directories']
        if not isinstance(versioned, list):
            raise ValueError(f"{key_name}['versioned_bin_directories'] must be a list")
        for i, entry in enumerate(versioned):
            if not isinstance(entry, dict) or set(entry.keys()) != {'root', 'bin'}:
                raise ValueError(f"{key_name}['versioned_bin_directories'][{i}] must be {{root, bin}}")
            validate_relative_path(entry['root'], f"{key_name}['versioned_bin_directories'][{i}]['root']")
            validate_relative_path(entry['bin'], f"{key_name}['versioned_bin_directories'][{i}]['bin']")
        system = value['system_bin_directories']
        if not isinstance(system, dict) or set(system.keys()) != {'macos', 'linux', 'windows'}:
            raise ValueError(f"{key_name}['system_bin_directories'] must be {{macos, linux, windows}}")
        for platform, directories in system.items():
            validate_string_list(directories, f"{key_name}['system_bin_directories']['{platform}']")
            for directory in directories:
                if not (directory.startswith('/') or directory[1:3] == ':/'):
                    raise ValueError(f"{key_name}['system_bin_directories']['{platform}']: '{directory}' must be absolute")
        validate_lowercase_list(value['windows_binary_extensions'], f"{key_name}['windows_binary_extensions']")
        for ext in value['windows_binary_extensions']:
            if ext.startswith('.') or '/' in ext:
                raise ValueError(f"{key_name}['windows_binary_extensions']: '{ext}' must be an extension without its dot")
        validate_string_list(value['identity_keys'], f"{key_name}['identity_keys']")
        if not value['identity_keys'] or not all(value['identity_keys']):
            raise ValueError(f"{key_name}['identity_keys'] must be non-empty strings")

    def validate_agent_confinement(value, key_name: str) -> None:
        # Where an agent's OS confinement shows on disk, where each agent
        # declares its own confinement and enforcement plane, and how Claude
        # Code's approval modes rank (edamame_foundation::agent_visibility).
        expected_keys = {
            'container_name_needles', 'macos_container_directories',
            'macos_vm_bundles', 'linux_confinement_directories', 'config_files',
            'permission_mode_ranks', 'default_permission_mode_rank',
            'sandbox_modes_on', 'sandbox_modes_off',
        }
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        needles = value['container_name_needles']
        if not isinstance(needles, dict) or not needles:
            raise ValueError(f"{key_name}['container_name_needles'] must be a non-empty dict")
        for agent, agent_needles in needles.items():
            validate_string_list(agent_needles, f"{key_name}['container_name_needles']['{agent}']")
            for needle in agent_needles:
                # Matched as a substring of a lowercased directory name.
                if not needle or needle != needle.lower() or '/' in needle:
                    raise ValueError(f"{key_name}['container_name_needles']['{agent}']: '{needle}' must be a lowercase name fragment")
        validate_string_list(value['macos_container_directories'], f"{key_name}['macos_container_directories']")
        for directory in value['macos_container_directories']:
            validate_relative_path(directory, f"{key_name}['macos_container_directories']")
        bundles = value['macos_vm_bundles']
        if not isinstance(bundles, dict):
            raise ValueError(f"{key_name}['macos_vm_bundles'] must be a dict")
        for agent, paths in bundles.items():
            validate_string_list(paths, f"{key_name}['macos_vm_bundles']['{agent}']")
            for path in paths:
                validate_relative_path(path, f"{key_name}['macos_vm_bundles']['{agent}']")
        confined = value['linux_confinement_directories']
        if not isinstance(confined, list):
            raise ValueError(f"{key_name}['linux_confinement_directories'] must be a list")
        for i, entry in enumerate(confined):
            where = f"{key_name}['linux_confinement_directories'][{i}]"
            if not isinstance(entry, dict) or set(entry.keys()) != {'directory', 'mechanism'}:
                raise ValueError(f"{where} must be {{directory, mechanism}}")
            validate_relative_path(entry['directory'], f"{where}['directory']")
            if not isinstance(entry['mechanism'], str) or not entry['mechanism']:
                raise ValueError(f"{where}['mechanism'] must be a non-empty string")
        files = value['config_files']
        if not isinstance(files, dict):
            raise ValueError(f"{key_name}['config_files'] must be a dict")
        for agent, path in files.items():
            validate_relative_path(path, f"{key_name}['config_files']['{agent}']")
        ranks = value['permission_mode_ranks']
        if not isinstance(ranks, dict) or not ranks:
            raise ValueError(f"{key_name}['permission_mode_ranks'] must be a non-empty dict")
        for mode, rank in list(ranks.items()) + [('default', value['default_permission_mode_rank'])]:
            if isinstance(rank, bool) or not isinstance(rank, int) or not 0 <= rank <= 255:
                raise ValueError(f"{key_name}: the rank of '{mode}' must be an integer 0..255")
        # The values of an agent's own sandbox setting (Cursor sandbox.mode,
        # Codex sandbox_mode) that turn command confinement on and off.
        for side in ('sandbox_modes_on', 'sandbox_modes_off'):
            modes = value[side]
            if not isinstance(modes, dict) or not modes:
                raise ValueError(f"{key_name}['{side}'] must be a non-empty dict")
            for agent, values in modes.items():
                validate_string_list(values, f"{key_name}['{side}']['{agent}']")
                if not values or any(not v for v in values):
                    raise ValueError(f"{key_name}['{side}']['{agent}'] must list non-empty values")
        for agent in value['sandbox_modes_on'].keys() & value['sandbox_modes_off'].keys():
            both = set(value['sandbox_modes_on'][agent]) & set(value['sandbox_modes_off'][agent])
            if both:
                raise ValueError(f"{key_name}: {sorted(both)} cannot turn {agent}'s sandbox both on and off")

    def validate_host_privilege(value, key_name: str) -> None:
        # What the macOS / Linux host-privilege assessment reads and matches
        # (edamame_foundation::agent_visibility, sudoers_grading): elevated
        # users, administrator groups, the group database, the sudoers
        # policy, and what a passwordless sudo rule may allow before it
        # counts as root (escalatable binaries, their versioned families, and
        # the environment variables whose env_keep reaches root).
        name_keys = {'elevated_users', 'macos_admin_groups', 'linux_admin_groups'}
        path_keys = {'group_files', 'sudoers_files', 'sudoers_directories'}
        binary_keys = {'escalatable_binaries', 'escalatable_binary_families'}
        env_keys = {'escalatable_environment_variables'}
        expected_keys = name_keys | path_keys | binary_keys | env_keys
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for sub in sorted(name_keys):
            validate_string_list(value[sub], f"{key_name}['{sub}']")
            if not value[sub]:
                raise ValueError(f"{key_name}['{sub}'] must be non-empty")
            for name in value[sub]:
                # A user or group name as the group database writes it.
                if not name or any(c in name for c in ':,/ \t%'):
                    raise ValueError(f"{key_name}['{sub}']: '{name}' must be a user or group name")
        for sub in sorted(path_keys):
            validate_string_list(value[sub], f"{key_name}['{sub}']")
            if not value[sub]:
                raise ValueError(f"{key_name}['{sub}'] must be non-empty")
            for path in value[sub]:
                if not path.startswith('/') or '..' in path.split('/'):
                    raise ValueError(f"{key_name}['{sub}']: '{path}' must be an absolute path")
        for sub in sorted(binary_keys):
            validate_string_list(value[sub], f"{key_name}['{sub}']")
            if not value[sub]:
                raise ValueError(f"{key_name}['{sub}'] must be non-empty")
            if len(set(value[sub])) != len(value[sub]):
                raise ValueError(f"{key_name}['{sub}'] has duplicate entries")
            for name in value[sub]:
                # A lowercase executable basename (compared with the
                # lowercased basename of the command a rule allows).
                if (not name or name != name.lower() or name.strip() != name
                        or any(c in name for c in '/\\ \t*?[]')):
                    raise ValueError(f"{key_name}['{sub}']: '{name}' must be a lowercase basename")
        for sub in sorted(env_keys):
            validate_string_list(value[sub], f"{key_name}['{sub}']")
            if not value[sub]:
                raise ValueError(f"{key_name}['{sub}'] must be non-empty")
            if len(set(value[sub])) != len(value[sub]):
                raise ValueError(f"{key_name}['{sub}'] has duplicate entries")
            for name in value[sub]:
                if not re.fullmatch(r'[A-Z_][A-Z0-9_]*', name):
                    raise ValueError(f"{key_name}['{sub}']: '{name}' must be an uppercase environment variable name")

    def validate_mcp_discovery(value, key_name: str) -> None:
        # Where the MCP servers an agent acquires outside its global MCP
        # config are declared (edamame_foundation::agent_visibility): plugin
        # trees, project configs, installed-plugin manifests, extensions.
        list_keys = {
            'plugin_config_suffixes', 'plugin_skip_directories',
            'cursor_plugin_directories', 'claude_code_plugin_manifests',
            'claude_code_project_directories', 'claude_code_project_config_files',
            'claude_desktop_extension_directories', 'openclaw_extension_directories',
        }
        file_keys = {'claude_desktop_extension_manifest', 'openclaw_extension_manifest'}
        expected_keys = list_keys | file_keys
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for sub in sorted(list_keys):
            validate_string_list(value[sub], f"{key_name}['{sub}']")
            if not value[sub]:
                raise ValueError(f"{key_name}['{sub}'] must be non-empty")
        validate_lowercase_list(value['plugin_config_suffixes'], f"{key_name}['plugin_config_suffixes']")
        for sub in ('plugin_config_suffixes', 'plugin_skip_directories'):
            for name in value[sub]:
                # Compared with one path component.
                if not name or '/' in name or '\\' in name:
                    raise ValueError(f"{key_name}['{sub}']: '{name}' must be a file or directory name")
        for sub in sorted(list_keys - {'plugin_config_suffixes', 'plugin_skip_directories'}):
            for path in value[sub]:
                validate_relative_path(path, f"{key_name}['{sub}']")
        for sub in sorted(file_keys):
            name = value[sub]
            if not isinstance(name, str) or not name or '/' in name or '\\' in name:
                raise ValueError(f"{key_name}['{sub}'] must be a file name")

    def validate_mcp_credential_markers(value, key_name: str) -> None:
        # The header and environment-variable names that make an MCP server's
        # authentication a shared secret (edamame_foundation::agent_visibility).
        expected_keys = {'header_names', 'header_needles', 'env_key_needles', 'env_key_words'}
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        # Compared with the lowercased header name.
        validate_lowercase_list(value['header_names'], f"{key_name}['header_names']")
        validate_lowercase_list(value['header_needles'], f"{key_name}['header_needles']")
        needles = value['env_key_needles']
        validate_string_list(needles, f"{key_name}['env_key_needles']")
        if not needles:
            raise ValueError(f"{key_name}['env_key_needles'] must be non-empty")
        for needle in needles:
            # Compared with the uppercased variable name.
            if not needle or needle != needle.upper():
                raise ValueError(f"{key_name}['env_key_needles']: '{needle}' must be a non-empty uppercase string")
        # Compared with whole words of the name. A client older than this list
        # reads the needles alone, so each word stays among them.
        words = value['env_key_words']
        validate_string_list(words, f"{key_name}['env_key_words']")
        for word in words:
            if not word.isalnum() or word not in needles:
                raise ValueError(f"{key_name}['env_key_words']: '{word}' must be one word and one of the needles")

    def validate_delegation_markers(value, key_name: str) -> None:
        # The agent vocabulary that marks a sub-agent spawn in a transcript
        # (edamame_foundation::agent_visibility, recursion / delegation).
        expected_keys = {
            'spawn_tool_names', 'spawn_target_keys', 'spawn_goal_keys',
            'text_markers', 'text_reason_keys',
        }
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        # Compared with a lowercased tool name / transcript line.
        for sub in ('spawn_tool_names', 'text_markers', 'text_reason_keys'):
            validate_lowercase_list(value[sub], f"{key_name}['{sub}']")
        # JSON keys, matched as written.
        for sub in ('spawn_target_keys', 'spawn_goal_keys'):
            validate_string_list(value[sub], f"{key_name}['{sub}']")
            if not value[sub] or not all(value[sub]):
                raise ValueError(f"{key_name}['{sub}'] must be non-empty strings")

    def validate_agent_llm_traffic(value, key_name: str) -> None:
        # Per agent type (edamame_foundation::agent_transcripts collectors):
        # `llm_hosts` is what the transcript parser declares as the agent's
        # own model traffic (`host:port`, a bare host meaning :443, or an
        # `asn:OWNER`); `provider_endpoints` are the dedicated model-API
        # endpoints among them. The divergence engine never applies a
        # declared not-expected traffic pattern to the agent's session to
        # one of its provider endpoints (or a subdomain of one), so an
        # endpoint must name one host and port exactly: no ASN, no
        # wildcard, no shared cloud suffix the agent's tools could also
        # reach (amazonaws.com, googleapis.com stay in llm_hosts only).
        required_agents = {
            'claude_code', 'claude_desktop', 'cline', 'codex', 'cursor', 'hermes', 'openclaw',
            'paseo', 'pi',
        }
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        missing = required_agents - set(value.keys())
        if missing:
            raise ValueError(f"{key_name} is missing agents {sorted(missing)}")
        host_re = re.compile(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+')

        def parse_host_port(entry: str, where: str):
            host, sep, port = entry.rpartition(':')
            if not sep:
                host, port = entry, '443'
            if not host_re.fullmatch(host):
                raise ValueError(f"{where}: '{entry}' must be a lowercase host name with an optional :port")
            if not port.isdigit() or not 1 <= int(port) <= 65535:
                raise ValueError(f"{where}: '{entry}' must carry a port 1..65535")
            return host, int(port)

        for agent, entry in value.items():
            where = f"{key_name}['{agent}']"
            if not re.fullmatch(r'[a-z][a-z0-9_]*', agent):
                raise ValueError(f"{where}: the agent type must be a lowercase slug")
            if not isinstance(entry, dict) or set(entry.keys()) != {'llm_hosts', 'provider_endpoints'}:
                raise ValueError(f"{where} must be {{llm_hosts, provider_endpoints}}")
            hosts = entry['llm_hosts']
            validate_string_list(hosts, f"{where}['llm_hosts']")
            if not hosts:
                raise ValueError(f"{where}['llm_hosts'] must be non-empty")
            if len(set(hosts)) != len(hosts):
                raise ValueError(f"{where}['llm_hosts'] has duplicate entries")
            for host in hosts:
                if host.startswith('asn:'):
                    owner = host[len('asn:'):]
                    if not owner or owner.strip() != owner:
                        raise ValueError(f"{where}['llm_hosts']: '{host}' must name an ASN owner")
                else:
                    parse_host_port(host, f"{where}['llm_hosts']")
            endpoints = entry['provider_endpoints']
            validate_string_list(endpoints, f"{where}['provider_endpoints']")
            if len(set(endpoints)) != len(endpoints):
                raise ValueError(f"{where}['provider_endpoints'] has duplicate entries")
            for endpoint in endpoints:
                if ':' not in endpoint:
                    raise ValueError(f"{where}['provider_endpoints']: '{endpoint}' must be host:port")
                parse_host_port(endpoint, f"{where}['provider_endpoints']")
                # An exemption from a prohibition is never wider than what
                # the parser already declares as the agent's model traffic.
                if endpoint not in hosts:
                    raise ValueError(f"{where}['provider_endpoints']: '{endpoint}' is not in llm_hosts")

    def validate_agent_harness_confinement_scopes(value, key_name: str, catalog) -> None:
        classes = {
            'shell_exec', 'filesystem_write', 'credential_access', 'network_egress',
            'privilege_escalation',
        }
        slugs = {entry['slug'] for entry in catalog}
        if not isinstance(value, dict) or set(value) != slugs:
            raise ValueError(f"'{key_name}' must have one entry per harness of the catalog: {sorted(slugs)}")
        for slug, scope in value.items():
            validate_string_list(scope, f"{key_name}['{slug}']")
            if not scope or len(set(scope)) != len(scope) or not set(scope) <= classes:
                raise ValueError(f"{key_name}['{slug}'] must be a non-empty list out of {sorted(classes)}")

    def validate_observed_instruction_paths(value, key_name: str) -> None:
        if not isinstance(value, dict) or set(value) != {'config_directories', 'instruction_subdirectories'}:
            raise ValueError(f"'{key_name}' must be {{config_directories, instruction_subdirectories}}")
        directories = value['config_directories']
        if not isinstance(directories, dict) or not directories:
            raise ValueError(f"{key_name}['config_directories'] must be a non-empty dict")
        for directory, agent in directories.items():
            if not re.fullmatch(r'\.[a-z0-9-]+', directory):
                raise ValueError(f"{key_name}['config_directories']: '{directory}' must be a lower-case dot folder")
            if not isinstance(agent, str) or not re.fullmatch(r'[a-z][a-z0-9_]*', agent):
                raise ValueError(f"{key_name}['config_directories']['{directory}'] must be an agent type")
        subdirectories = value['instruction_subdirectories']
        validate_string_list(subdirectories, f"{key_name}['instruction_subdirectories']")
        if not subdirectories or not all(re.fullmatch(r'[a-z0-9_-]+', d) for d in subdirectories):
            raise ValueError(f"{key_name}['instruction_subdirectories'] must be lower-case folder names")

    def validate_agent_account_model_endpoints(value, key_name: str, traffic) -> None:
        # The same rule as `provider_endpoints`: one exact host:port each, and
        # never an endpoint the agent's own llm_hosts does not declare. An
        # endpoint already in provider_endpoints is not repeated here.
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        for agent, endpoints in value.items():
            where = f"{key_name}['{agent}']"
            if agent not in traffic:
                raise ValueError(f"{where}: no such agent in agent_llm_traffic")
            validate_string_list(endpoints, where)
            if not endpoints or len(set(endpoints)) != len(endpoints):
                raise ValueError(f"{where} must be a non-empty list without duplicates")
            for endpoint in endpoints:
                if not re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+:[1-9][0-9]{0,4}', endpoint):
                    raise ValueError(f"{where}: '{endpoint}' must be a lowercase host:port")
                if endpoint not in traffic[agent]['llm_hosts']:
                    raise ValueError(f"{where}: '{endpoint}' is not in llm_hosts")
                if endpoint in traffic[agent]['provider_endpoints']:
                    raise ValueError(f"{where}: '{endpoint}' is already in provider_endpoints")

    def validate_agent_identity_paths(value, key_name: str, agents) -> None:
        # Which agent a process belongs to, by name and path
        # (edamame_foundation::agent_subprocess and the transcript adapters):
        # - `lineage_needles`: lower-case texts searched in order in the
        #   lower-cased paths, names and command line of a process and its
        #   ancestors, the first found naming the agent. A needle matches
        #   inside any text, so it is long, or carries a separator: never a
        #   short bare word (`pi`, `cline`) that an unrelated name holds
        #   (`pip`, `raspberry-pi`, `decline`). A needle after another
        #   agent's needle that it contains could never be reached. A needle
        #   written `title:<text>`, `image:<name>` or `script:<dir>/<name>` is
        #   compared whole, with the title a runtime's program gave itself,
        #   the program's file name, or the script a runtime runs; that is
        #   anyone's name, so it carries `with_store`: it counts only on a
        #   host that has the agent's own store;
        # - `title_runtimes`: the runtimes whose programs replace their
        #   command line with a title;
        # - `scope_parent_paths` / `scope_lineage_paths`: per agent type, the
        #   globs of the images its sessions are scoped to. A pattern without
        #   a wildcard matches as a substring, so every one starts with `*`
        #   and a separator, and names at least three letters. The lineage
        #   patterns are among the parent patterns and name no interpreter:
        #   one there would own the traffic of every program that runs on it.
        expected = {'lineage_needles', 'title_runtimes', 'scope_parent_paths', 'scope_lineage_paths'}
        if not isinstance(value, dict) or set(value.keys()) != expected:
            raise ValueError(f"'{key_name}' must be a dict of {sorted(expected)}")
        needles = value['lineage_needles']
        where = f"{key_name}['lineage_needles']"
        if not isinstance(needles, list) or not needles:
            raise ValueError(f"{where} must be a non-empty list")
        interpreters = {'node', 'bun', 'deno', 'python', 'python3', 'npx', 'uv', 'uvx', 'bash', 'sh', 'zsh'}
        seen = []
        for i, entry in enumerate(needles):
            if not isinstance(entry, dict) or set(entry.keys()) != {'needle', 'agent_type', 'with_store'}:
                raise ValueError(f"{where}[{i}] must be {{needle, agent_type, with_store}}")
            needle, agent = entry['needle'], entry['agent_type']
            if not isinstance(entry['with_store'], bool):
                raise ValueError(f"{where}[{i}]: with_store must be true or false")
            if agent not in agents:
                raise ValueError(f"{where}[{i}]: '{agent}' is not an agent of agent_llm_traffic")
            if not isinstance(needle, str) or needle != needle.lower() or needle != needle.strip():
                raise ValueError(f"{where}[{i}]: {needle!r} must be lower case, without outer spaces")
            mark, _, named = needle.partition(':')
            if mark in ('title', 'image', 'script'):
                if not named or named != named.strip() or not entry['with_store']:
                    raise ValueError(
                        f"{where}[{i}]: '{needle}' must hold a name and count with the agent's store only")
                if mark == 'script':
                    # npm's link to a package's program, and no other place.
                    directory, _, named = named.partition('/')
                    if directory not in ('bin', '.bin'):
                        raise ValueError(f"{where}[{i}]: '{needle}' must name a script of bin/ or .bin/")
                if not named or named in interpreters or named.endswith('.exe') or re.search(r'[/\\]', named):
                    raise ValueError(f"{where}[{i}]: '{needle}' must be an agent's own name, without a path")
                if needle in (earlier for earlier, _ in seen):
                    raise ValueError(f"{where}[{i}]: '{needle}' is listed twice")
                seen.append((needle, agent))
                continue
            if len(needle) < 6 or (needle.isalnum() and len(needle) < 8):
                raise ValueError(
                    f"{where}[{i}]: '{needle}' is too short a text to name one agent only")
            for earlier, owner in seen:
                if earlier == needle:
                    raise ValueError(f"{where}[{i}]: '{needle}' is listed twice")
                if owner != agent and earlier in needle:
                    raise ValueError(
                        f"{where}[{i}]: '{needle}' ({agent}) is never reached behind "
                        f"'{earlier}' ({owner})")
            seen.append((needle, agent))
        runtimes = value['title_runtimes']
        validate_string_list(runtimes, f"{key_name}['title_runtimes']")
        if not runtimes or not set(runtimes) <= {'node', 'bun', 'deno'} or len(set(runtimes)) != len(runtimes):
            raise ValueError(f"{key_name}['title_runtimes'] must name JavaScript runtimes, each once")
        for sub in ('scope_parent_paths', 'scope_lineage_paths'):
            lists = value[sub]
            if not isinstance(lists, dict):
                raise ValueError(f"{key_name}['{sub}'] must be a dict")
            for agent, patterns in lists.items():
                where = f"{key_name}['{sub}']['{agent}']"
                if agent not in agents:
                    raise ValueError(f"{where}: not an agent of agent_llm_traffic")
                validate_string_list(patterns, where)
                if not patterns or len(set(patterns)) != len(patterns):
                    raise ValueError(f"{where} must be non-empty, without repeats")
                for pattern in patterns:
                    if not re.match(r'\*[/\\]', pattern) or len(re.findall(r'[A-Za-z]', pattern)) < 3:
                        raise ValueError(
                            f"{where}: '{pattern}' must start with '*/' or '*\\' and name at least "
                            "three letters")
                    image = re.split(r'[/\\]', pattern)[-1].lower().removesuffix('.exe')
                    if sub == 'scope_lineage_paths' and image in interpreters:
                        raise ValueError(f"{where}: '{pattern}' is an interpreter, not the agent")
        if set(value['scope_parent_paths']) != set(value['scope_lineage_paths']):
            raise ValueError(f"{key_name}: the two scope lists must name the same agents")
        for agent, patterns in value['scope_lineage_paths'].items():
            extra = set(patterns) - set(value['scope_parent_paths'][agent])
            if extra:
                raise ValueError(
                    f"{key_name}['scope_lineage_paths']['{agent}']: {sorted(extra)} not among its "
                    "parent paths")

    def validate_transcript_stores(value, key_name: str, cve_params, harnesses) -> None:
        # Per agent type (edamame_foundation::agent_transcripts collectors),
        # its transcript store:
        # - `roots`: the store's directories, relative to a home, on every
        #   platform (`common`) and per platform;
        # - `path_segment`: a directory name a transcript's path carries
        #   below the root, or empty;
        # - `excluded_segments`: directory names below the root whose files
        #   are not transcripts (never the `path_segment` itself);
        # - `subagent_segment`: the directory name whose files are a
        #   subagent's transcripts, the main conversation's being the
        #   directory above it, or empty;
        # - `file_suffixes`: the endings of a transcript file;
        # - `pid_file_roots` / `pid_file_suffixes`: the directories and
        #   endings of the files that name a harness process;
        # - `writer_images`: tool names of the images that write the store,
        #   besides the agent's own process names: only an image measured
        #   writing that store (`measured_writer_images` below, none so far),
        #   and never a general-purpose interpreter, shell or program runner
        #   (a general-purpose interpreter, shell or runner is not a store
        #   writer);
        # - `launcher_images`: the launchers in the shape 2.3.3 clients parse,
        #   each a lowercase tool name or a lowercase '/'-separated path
        #   pattern where '*' stands for any characters (a file they cannot
        #   parse leaves them on their embedded snapshot). 2.3.4 clients do
        #   not read it;
        # - `launcher_identities`: images that start the store's harness and
        #   are not the agent, as 2.3.4 clients read them, each {image,
        #   team_id, signing_id,
        #   signing_id_prefix}: the image a lowercase tool name or a lowercase
        #   '/'-separated path pattern where '*' stands for any characters of
        #   one segment and a whole segment '**' for any number of segments,
        #   and the code signer the process must be measured with (a measured
        #   process is never a launcher by its image alone). An entry with no
        #   signer at all (team, identifier and prefix empty) is read by its
        #   image for a process no sensor measured a signer of (Linux,
        #   Windows), as 2.3.2 read every launcher. Never the store agent
        #   itself: not one of its process names, as a tool name or as the
        #   pattern's last segment (with or without '.exe') behind wildcards
        #   only, not one of its signers, and for an image-only entry not
        #   its process name in a directory where agent CLIs install
        #   (`agent_harnesses`' home, versioned and system bin directories);
        # - `append_only`, `call_logged_before_spawn`: measured per agent,
        #   each a boolean;
        # - `finding_mode`: `off`, `shadow` or `alert`. `alert` only once the
        #   transcript tampering check is among `alerting_checks` below.
        required_agents = {
            'claude_code', 'claude_desktop', 'codex', 'cursor', 'hermes', 'openclaw',
        }
        entry_keys = {
            'roots', 'path_segment', 'excluded_segments', 'subagent_segment', 'file_suffixes',
            'pid_file_roots', 'pid_file_suffixes', 'writer_images', 'launcher_images',
            'launcher_identities', 'append_only', 'call_logged_before_spawn', 'finding_mode',
        }
        finding_modes = ('off', 'shadow', 'alert')
        # The detector checks a params change may switch to raising findings.
        # A check joins this list in a validator change, once an attack
        # corpus entry and a security-gate trigger make it fire, so that a
        # params-only change cannot put a check that nothing tests on the
        # alerting path. The transcript tampering check
        # (`agent_transcript_tampering`), which `finding_mode` drives, has
        # neither yet: its stores are `off` or `shadow` (counted, raising
        # nothing).
        alerting_checks = set()
        transcript_tampering_check = 'agent_transcript_tampering'
        # Images that run anything they are given: never one store's writer
        # or launcher. Interpreters and shells, versioned interpreters
        # (`python3.12`, `pypy3`, `node22`), package runners, and programs
        # that run another program (`xargs`, `nohup`, `timeout`, `busybox`,
        # a terminal multiplexer, the Windows script and library hosts).
        general_purpose_images = {
            'bash', 'sh', 'zsh', 'dash', 'fish', 'ksh', 'csh', 'tcsh', 'pwsh', 'powershell', 'cmd',
            'node', 'nodejs', 'deno', 'bun', 'python', 'python3', 'pythonw', 'ruby', 'perl', 'php',
            'java', 'dotnet', 'osascript', 'env', 'sudo',
            'pypy', 'pypy3', 'lua', 'luajit', 'tclsh', 'wish', 'rscript', 'julia', 'swift', 'go',
            'npx', 'npm', 'pnpm', 'pnpx', 'yarn', 'bunx', 'uv', 'uvx', 'pipx', 'tsx', 'ts-node',
            'xargs', 'nohup', 'timeout', 'nice', 'stdbuf', 'script', 'busybox', 'doas', 'su',
            'tmux', 'screen', 'expect', 'watch', 'parallel', 'launchctl', 'open', 'systemd-run',
            'cscript', 'wscript', 'mshta', 'rundll32', 'regsvr32', 'wsl', 'conhost', 'start',
            'py', 'pyw', 'ipython', 'irb', 'nu', 'xonsh', 'pwsh-preview',
            'xcrun', 'arch', 'caffeinate', 'sandbox-exec', 'taskpolicy', 'setsid', 'flock',
            'make', 'just', 'mise', 'poetry', 'conda', 'direnv', 'nix', 'nix-shell',
            'lldb', 'gdb', 'strace', 'dtruss', 'ltrace',
        }
        # A versioned interpreter, with a build suffix (`python3.12t`,
        # `python3.13-intel64`) or not.
        versioned_interpreter = re.compile(
            r'(python|pythonw|pypy|ruby|perl|php|lua|node|nodejs|deno|bun|tclsh|java)'
            r'[0-9]+(\.[0-9]+)*(t|-[a-z0-9_]+)?')

        def is_general_purpose(image: str) -> bool:
            name = image.removesuffix('.exe')
            return name in general_purpose_images or bool(versioned_interpreter.fullmatch(name))

        # The agents whose own application starts a store's harness as its
        # launcher: a launcher signed as any other agent's process is
        # refused (the Claude desktop application starts Claude Code), and so
        # is one signed with an agent's team but not as one of these agents.
        launcher_host_agents = {'claude_code': {'claude_desktop'}}

        # Writer images measured writing a store, per agent: an image here is
        # one the lab saw write that store, by process instance, on each
        # platform the store has roots on. None so far: every store's
        # writer is its agent's own process.
        measured_writer_images = {agent: set() for agent in required_agents}
        platform_keys = {'common', 'macos', 'linux', 'windows'}
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        # The checks that a launcher is not the store's agent and that a
        # reporting store has its agent's signer read the agents' process
        # names and signers, which the cve-detection params beside this file
        # hold: without them those checks would be skipped, so the file is
        # not validated alone.
        if cve_params is None:
            raise ValueError(
                f"'{key_name}' is validated with cve-detection-params-db.json beside it: "
                "the agents' process names and code signers are read from it")
        if set(value.keys()) != required_agents:
            missing = required_agents - set(value.keys())
            extra = set(value.keys()) - required_agents
            raise ValueError(f"{key_name} has missing agents {sorted(missing)} and unexpected agents {sorted(extra)}")

        def validate_suffixes(suffixes, where: str) -> None:
            validate_string_list(suffixes, where)
            if len(set(suffixes)) != len(suffixes):
                raise ValueError(f"{where} has duplicate entries")
            for suffix in suffixes:
                if (len(suffix) < 2 or not suffix.startswith('.') or suffix != suffix.lower()
                        or '/' in suffix or '\\' in suffix
                        or any(ch.isspace() for ch in suffix)):
                    raise ValueError(f"{where}: '{suffix}' must be a lowercase file ending starting with '.'")

        def validate_store_root(root, where: str) -> None:
            # Joined onto a home: relative, '/'-separated, normalized (no
            # empty, '.', '..' or '~' component, no leading or trailing
            # separator, no drive, no whitespace at either end of a part).
            if not isinstance(root, str) or not root:
                raise ValueError(f"{where}: a root must be a non-empty string")
            if (root.startswith('/') or root.endswith('/') or '\\' in root
                    or (len(root) >= 2 and root[1] == ':')):
                raise ValueError(f"{where}: '{root}' must be a relative '/'-separated path")
            for part in root.split('/'):
                if part in ('', '.', '..') or part.startswith('~') or part != part.strip():
                    raise ValueError(f"{where}: '{root}' must be a normalized relative path")

        def validate_directory_names(names, where: str) -> None:
            validate_string_list(names, where)
            if len(set(n.lower() for n in names)) != len(names):
                raise ValueError(f"{where} has duplicate entries")
            for name in names:
                if (not name or '/' in name or '\\' in name or name in ('.', '..')
                        or name != name.strip()):
                    raise ValueError(f"{where}: '{name}' must be one directory name")

        def nested(a: str, b: str) -> bool:
            a, b = a.lower(), b.lower()
            return a == b or a.startswith(b + '/') or b.startswith(a + '/')

        owners = {}
        for agent in sorted(value):
            entry = value[agent]
            where = f"{key_name}['{agent}']"
            if not isinstance(entry, dict) or set(entry.keys()) != entry_keys:
                raise ValueError(f"{where} must hold exactly {sorted(entry_keys)}")
            roots = entry['roots']
            if not isinstance(roots, dict) or set(roots.keys()) != platform_keys:
                raise ValueError(f"{where}['roots'] must hold exactly {sorted(platform_keys)}")
            for platform in sorted(platform_keys):
                validate_string_list(roots[platform], f"{where}['roots']['{platform}']")
                for root in roots[platform]:
                    validate_store_root(root, f"{where}['roots']['{platform}']")
            # A store is found on every desktop platform. The platform lists
            # in the cve-detection params switch the write provenance and the
            # session binding by tool-call time on, so no store needs its
            # roots narrowed to one platform; and 2.3.3 clients read these
            # roots for the transcript tampering check on every platform, so
            # a root removed from one would stop that check there.
            for platform in ('macos', 'linux', 'windows'):
                if not roots['common'] and not roots[platform]:
                    raise ValueError(f"{where}['roots'] names no root on {platform}")
            segment = entry['path_segment']
            if not isinstance(segment, str) or '/' in segment or '\\' in segment or segment in ('.', '..'):
                raise ValueError(f"{where}['path_segment'] must be one directory name or empty")
            validate_directory_names(entry['excluded_segments'], f"{where}['excluded_segments']")
            excluded = {name.lower() for name in entry['excluded_segments']}
            if segment and segment.lower() in excluded:
                raise ValueError(
                    f"{where}['excluded_segments'] names the path_segment '{segment}': no file would be a transcript")
            subagent = entry['subagent_segment']
            if (not isinstance(subagent, str) or '/' in subagent or '\\' in subagent
                    or subagent in ('.', '..') or subagent != subagent.strip()):
                raise ValueError(f"{where}['subagent_segment'] must be one directory name or empty")
            if subagent and subagent.lower() in excluded:
                raise ValueError(
                    f"{where}['subagent_segment'] '{subagent}' is excluded: a subagent's file would be no transcript")
            if subagent and segment and subagent.lower() == segment.lower():
                raise ValueError(
                    f"{where}['subagent_segment'] equals the path_segment '{segment}'")
            validate_suffixes(entry['file_suffixes'], f"{where}['file_suffixes']")
            if not entry['file_suffixes']:
                raise ValueError(f"{where}['file_suffixes'] must be non-empty")
            validate_string_list(entry['pid_file_roots'], f"{where}['pid_file_roots']")
            for root in entry['pid_file_roots']:
                validate_store_root(root, f"{where}['pid_file_roots']")
            validate_suffixes(entry['pid_file_suffixes'], f"{where}['pid_file_suffixes']")
            if bool(entry['pid_file_roots']) != bool(entry['pid_file_suffixes']):
                raise ValueError(f"{where}: pid_file_roots and pid_file_suffixes are given together")
            validate_string_list(entry['writer_images'], f"{where}['writer_images']")
            for image in entry['writer_images']:
                if (not image or image != image.lower() or image != image.strip()
                        or '/' in image or '\\' in image):
                    raise ValueError(f"{where}['writer_images']: '{image}' must be a lowercase tool name")
                if is_general_purpose(image):
                    raise ValueError(
                        f"{where}['writer_images']: '{image}' is a general-purpose interpreter, "
                        "shell or program runner")
                if image not in measured_writer_images[agent]:
                    raise ValueError(
                        f"{where}['writer_images']: '{image}' was not measured writing the "
                        f"'{agent}' store (measured_writer_images)")
            agent_names = set(cve_params.get('agent_process_names', {}).get(agent, []))
            version_layout_directories = {
                directory.strip().lower()
                for directory in cve_params.get('version_layout_directories', [])}

            def names_the_agent_where_its_cli_installs(launcher: str, matches=_image_pattern_matches):
                # An image-only pattern named like the store's agent (any
                # Windows binary extension aside, or by the directory naming
                # a version-named image), matched against where the agent's
                # CLI installs: the harness catalog's bin directories and the
                # layouts of _INSTALL_LAYOUT_FAMILIES the pattern names. The
                # probe that matches, or None.
                segments = launcher.split('/')
                last = segments[-1]
                stem = last
                for extension in harnesses['windows_binary_extensions']:
                    stem = stem.removesuffix('.' + extension.lower())
                tool = _image_tool_name(segments, version_layout_directories)
                if not (last in agent_names or stem in agent_names or tool in agent_names):
                    return None
                for probe in _agent_install_probes(harnesses, launcher):
                    if matches(launcher, probe):
                        return probe
                return None

            # The launchers in the shape 2.3.3 clients parse (strings), which
            # they match by image alone on every platform: a pattern is
            # probed like an image-only launcher. A tool name keeps the
            # released rules (the published `openclaw` of the openclaw store
            # is its agent's own name; 2.3.3's write trust, the one reader,
            # is published off for good).
            legacy_launchers = entry['launcher_images']
            validate_string_list(legacy_launchers, f"{where}['launcher_images']")
            if len(set(legacy_launchers)) != len(legacy_launchers):
                raise ValueError(f"{where}['launcher_images'] has duplicate entries")
            for launcher in legacy_launchers:
                if (not launcher or launcher != launcher.lower() or launcher != launcher.strip()
                        or '\\' in launcher):
                    raise ValueError(
                        f"{where}['launcher_images']: '{launcher}' must be a lowercase tool name or '/'-separated pattern")
                if '/' not in launcher and '*' in launcher:
                    raise ValueError(
                        f"{where}['launcher_images']: '{launcher}' is a tool name and takes no '*'")
                if '/' in launcher and not launcher.replace('*', '').replace('/', ''):
                    raise ValueError(f"{where}['launcher_images']: '{launcher}' matches every path")
                if '/' not in launcher and (launcher in entry['writer_images'] or is_general_purpose(launcher)):
                    raise ValueError(
                        f"{where}['launcher_images']: '{launcher}' is a writer image or a general-purpose interpreter")
                # A path names one file: its last segment is literal, as in
                # the new field (`*/python*` would otherwise pass the next
                # rule and name every interpreter).
                if '/' in launcher and (not launcher.rsplit('/', 1)[-1]
                                        or '*' in launcher.rsplit('/', 1)[-1]):
                    raise ValueError(
                        f"{where}['launcher_images']: '{launcher}' must end with a literal file name")
                # A path ending in a general-purpose image names every
                # program that image runs, in that directory or any.
                if '/' in launcher and is_general_purpose(launcher.rsplit('/', 1)[-1]):
                    raise ValueError(
                        f"{where}['launcher_images']: '{launcher}' ends in a general-purpose "
                        "interpreter, shell or program runner")
                if '/' in launcher:
                    probe = names_the_agent_where_its_cli_installs(
                        launcher, _legacy_image_pattern_matches)
                    if probe is not None:
                        raise ValueError(
                            f"{where}['launcher_images']: '{launcher}' names '{agent}''s binary "
                            f"where its CLI installs ('{probe}'): read by image alone, the "
                            "agent's own harness there would be a launcher")
            # The launchers as 2.3.4 clients read them.
            launchers = entry['launcher_identities']
            if not isinstance(launchers, list):
                raise ValueError(f"{where}['launcher_identities'] must be a list")
            agent_signers = cve_params.get('agent_code_signers', {}).get(agent, [])
            seen_launchers = set()
            launcher_keys = {'image', 'team_id', 'signing_id', 'signing_id_prefix'}
            for i, spec in enumerate(launchers):
                spec_where = f"{where}['launcher_identities'][{i}]"
                # A launcher with no signer at all (team, identifier and
                # prefix empty) is read by its image, for a process whose
                # signer no sensor measured (Linux, Windows, a macOS row
                # without a measurement): the 2.3.2 reading of an image. A
                # measured process is a launcher only on its signer.
                image_only = (isinstance(spec, dict) and set(spec.keys()) == launcher_keys
                              and spec['team_id'] == '' and spec['signing_id'] == ''
                              and spec['signing_id_prefix'] is False)
                if not image_only:
                    _validate_code_signer(spec, spec_where, launcher_keys)
                launcher = spec['image']
                if (not isinstance(launcher, str) or not launcher or launcher != launcher.lower()
                        or launcher != launcher.strip() or '\\' in launcher):
                    raise ValueError(
                        f"{spec_where}: '{launcher}' must be a lowercase tool name or '/'-separated pattern")
                if launcher in seen_launchers:
                    raise ValueError(f"{where}['launcher_identities'] has duplicate entries")
                seen_launchers.add(launcher)
                if '/' not in launcher and '*' in launcher:
                    raise ValueError(f"{spec_where}: '{launcher}' is a tool name and takes no '*'")
                if '/' in launcher:
                    segments = launcher.split('/')
                    if not launcher.replace('*', '').replace('/', ''):
                        raise ValueError(f"{spec_where}: '{launcher}' matches every path")
                    for segment in segments:
                        if '**' in segment and segment != '**':
                            raise ValueError(
                                f"{spec_where}: '{launcher}': '**' stands for whole segments only")
                    last = segments[-1]
                    if '*' in last or not last:
                        raise ValueError(
                            f"{spec_where}: '{launcher}' must end with a literal file name")
                    # A path ending in a general-purpose image names every
                    # program that image runs, in that directory or any.
                    if is_general_purpose(last):
                        raise ValueError(
                            f"{spec_where}: '{launcher}' ends in '{last}', a general-purpose "
                            "interpreter, shell or program runner")
                    # A pattern that is the agent's own process name behind
                    # nothing but wildcards (`*/claude`, `**/claude`,
                    # `**/claude.exe`: a name compares without '.exe') names
                    # every harness of the store.
                    if (last in agent_names or last.removesuffix('.exe') in agent_names) and all(
                            segment in ('', '*', '**') for segment in segments[:-1]):
                        raise ValueError(
                            f"{spec_where}: '{launcher}' is '{last}', a process name of "
                            f"'{agent}' itself, in any directory: every harness of the store "
                            "would be a launcher")
                    # An image-only launcher is matched by its image alone
                    # for every process whose signer no sensor measured
                    # (Linux, Windows). Named like the store's agent (any
                    # Windows binary extension aside, or by the directory
                    # that names a version-named image) where the agent's
                    # CLI installs (the harness catalog's bin directories,
                    # and the editor-extension and package-manager layouts
                    # of _INSTALL_LAYOUT_FAMILIES the pattern names), it
                    # would match the agent's own harness installed there.
                    probe = names_the_agent_where_its_cli_installs(launcher) if image_only else None
                    if probe is not None:
                        raise ValueError(
                            f"{spec_where}: image-only '{launcher}' names '{agent}''s "
                            f"binary where its CLI installs ('{probe}'): the agent's own "
                            "harness there would be a launcher")
                else:
                    if launcher in entry['writer_images'] or is_general_purpose(launcher):
                        raise ValueError(
                            f"{spec_where}: '{launcher}' is a writer image or a general-purpose interpreter")
                    if launcher in agent_names or launcher.removesuffix('.exe') in agent_names:
                        raise ValueError(
                            f"{spec_where}: '{launcher}' is a process name of '{agent}' itself")
                for signer in agent_signers:
                    if not image_only and _signers_overlap(signer, spec):
                        raise ValueError(
                            f"{spec_where}: its signer is one of '{agent}''s own: the agent "
                            "would be its own launcher")
                # A launcher signed as another agent's process is that agent:
                # only the application a store's harness is published to be
                # started by (launcher_host_agents) may be one.
                for other, signers in sorted(cve_params.get('agent_code_signers', {}).items()):
                    if other == agent or image_only:
                        continue
                    if other in launcher_host_agents.get(agent, set()):
                        continue
                    for signer in signers:
                        if _signers_overlap(signer, spec):
                            raise ValueError(
                                f"{spec_where}: its signer is one of '{other}''s, another agent: "
                                f"only {sorted(launcher_host_agents.get(agent, set()))} may "
                                f"start '{agent}''s harness as a launcher")
                # A launcher signed with the team of another agent's published
                # signer, or, where the store names agents that start its
                # harness (launcher_host_agents), with any agent's team (the
                # store's own included), carries the published signer of one
                # of those agents. Otherwise a process it matches can be
                # measured with that team and an identifier no agent's list
                # carries, neither confirmed nor refuted as an agent, while
                # being the launcher, the store's agent under neither reading.
                if not image_only:
                    all_signers = cve_params.get('agent_code_signers', {})
                    hosts = launcher_host_agents.get(agent, set())
                    governed_teams = {signer['team_id'] for other, signers in all_signers.items()
                                      if other != agent for signer in signers}
                    if hosts:
                        governed_teams |= {signer['team_id'] for signer in agent_signers}
                    host_signers = [signer for other in sorted(hosts)
                                    for signer in all_signers.get(other, [])]
                    if spec['team_id'] in governed_teams and not any(
                            _signer_within(spec, host) for host in host_signers):
                        raise ValueError(
                            f"{spec_where}: signed with team '{spec['team_id']}', an agent's, "
                            f"but not with the published signer of an agent that starts "
                            f"'{agent}''s harness ({sorted(hosts)})")
            # A store that reports writes needs its agent's signer: a writer
            # is the agent only when measured as signed by it.
            if entry['finding_mode'] != 'off' and not agent_signers:
                raise ValueError(
                    f"{where}: finding_mode '{entry['finding_mode']}' needs a code signer for "
                    f"'{agent}' in cve-detection-params' agent_code_signers")
            for flag in ('append_only', 'call_logged_before_spawn'):
                if not isinstance(entry[flag], bool):
                    raise ValueError(f"{where}['{flag}'] must be a boolean")
            mode = entry['finding_mode']
            if not isinstance(mode, str) or mode not in finding_modes:
                raise ValueError(f"{where}['finding_mode'] must be one of {list(finding_modes)}")
            if mode == 'alert' and transcript_tampering_check not in alerting_checks:
                raise ValueError(
                    f"{where}['finding_mode']: 'alert' needs the check "
                    f"'{transcript_tampering_check}' among the checks that may alert, which it "
                    f"joins with an attack corpus entry and a security-gate trigger; publish "
                    f"'shadow' until then")
            # A directory belongs to one agent and one use, and no root lies
            # in another (of any agent, any use), whatever the letter case:
            # the same file never belongs to two stores.
            pid_roots = entry['pid_file_roots']
            for i, pid_root in enumerate(pid_roots):
                for other in pid_roots[i + 1:]:
                    if nested(pid_root, other):
                        raise ValueError(f"{where}['pid_file_roots']: '{pid_root}' and '{other}' overlap")
            for platform in ('macos', 'linux', 'windows'):
                listed = roots['common'] + roots[platform]
                for i, root in enumerate(listed):
                    for other in listed[i + 1:]:
                        if nested(root, other):
                            raise ValueError(
                                f"{where}['roots']: '{root}' and '{other}' overlap on {platform}")
                    for pid_root in pid_roots:
                        if nested(root, pid_root):
                            raise ValueError(
                                f"{where}: '{pid_root}' is both a store root and a pid-file root")
            every_root = [root for platform in sorted(platform_keys) for root in roots[platform]]
            mine = every_root + pid_roots
            for root in mine:
                for other_agent, other_roots in owners.items():
                    for other in other_roots:
                        if nested(root, other):
                            raise ValueError(
                                f"{key_name}: '{root}' ({agent}) and '{other}' ({other_agent}) overlap")
            owners[agent] = mine

    def validate_print_mode_markers(value, key_name: str) -> None:
        # Per agent type (a lower-case slug), the options (each starting with
        # '-', no whitespace) and the subcommands (no '-' first, no
        # whitespace) that say print mode on its command line. Both lists
        # are present; either may be empty, not both: an agent with no
        # marker to find would read every command line as measured without
        # one, the answer that may narrow.
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be an object")
        for agent, markers in value.items():
            where = f"{key_name}.{agent}"
            if not isinstance(agent, str) or agent != agent.strip().lower() or not agent:
                raise ValueError(f"'{where}' must be a lower-case agent type")
            if not isinstance(markers, dict) or set(markers) != {'flags', 'subcommands'}:
                raise ValueError(f"'{where}' must hold exactly 'flags' and 'subcommands'")
            for list_key in ('flags', 'subcommands'):
                validate_string_list(markers[list_key], f"{where}.{list_key}")
                for item in markers[list_key]:
                    if not item or any(c.isspace() for c in item):
                        raise ValueError(f"'{where}.{list_key}' holds an empty or spaced item")
            for flag in markers['flags']:
                if not flag.startswith('-') or flag in ('-', '--'):
                    raise ValueError(f"'{where}.flags' item '{flag}' is not an option")
            for sub in markers['subcommands']:
                if sub.startswith('-'):
                    raise ValueError(f"'{where}.subcommands' item '{sub}' is an option")
            if not markers['flags'] and not markers['subcommands']:
                raise ValueError(f"'{where}' must list at least one marker")
            for list_key in ('flags', 'subcommands'):
                if len(set(markers[list_key])) != len(markers[list_key]):
                    raise ValueError(f"'{where}.{list_key}' must not repeat a marker")

    def validate_transcript_capture(value, key_name: str) -> None:
        # The bounds of the reader of a growing transcript: the longest line
        # it parses, how much it reads in one pass, how far behind it may
        # fall (bytes, seconds), how far a file's own creation time may
        # differ from its recorded creation, how long after a line was read
        # a report may still name the process that wrote it, and how long
        # after the first report for a file the report of its creation is
        # still taken as its creation (milliseconds; 0: never), and how many
        # transcripts the reader holds at once, and how long a file whose
        # creator the lineage does not hold yet is looked up again.
        expected_keys = {
            'max_line_bytes', 'max_pass_bytes', 'max_backlog_bytes',
            'max_backlog_secs', 'creation_time_slack_ms', 'late_report_ms',
            'creation_reorder_ms', 'max_files_held', 'creator_retry_ms',
        }
        # The largest sane value of each bound.
        maxima = {
            'max_line_bytes': 64 * 1024 * 1024,
            'max_pass_bytes': 256 * 1024 * 1024,
            'max_backlog_bytes': 4 * 1024 * 1024 * 1024,
            'max_backlog_secs': 3600,
            'creation_time_slack_ms': 60000,
            'late_report_ms': 300000,
            'max_files_held': 65536,
            'creator_retry_ms': 600000,
        }
        # A report is delivered within seconds or not at all: a longer wait
        # is a typing error.
        max_creation_reorder_ms = 60000
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be a dict")
        if set(value.keys()) != expected_keys:
            missing = expected_keys - set(value.keys())
            extra = set(value.keys()) - expected_keys
            raise ValueError(f"{key_name} has missing keys {missing} and unexpected keys {extra}")
        for subkey in sorted(expected_keys - {'creation_reorder_ms'}):
            sub = value[subkey]
            if isinstance(sub, bool) or not isinstance(sub, int) or sub < 1:
                raise ValueError(f"{key_name}['{subkey}'] must be a positive integer")
            if sub > maxima[subkey]:
                raise ValueError(f"{key_name}['{subkey}'] must be at most {maxima[subkey]}")
        reorder = value['creation_reorder_ms']
        if (isinstance(reorder, bool) or not isinstance(reorder, int)
                or not 0 <= reorder <= max_creation_reorder_ms):
            raise ValueError(
                f"{key_name}['creation_reorder_ms'] must be an integer from 0 to {max_creation_reorder_ms}")
        if not value['max_line_bytes'] <= value['max_pass_bytes'] <= value['max_backlog_bytes']:
            raise ValueError(f"{key_name}: max_line_bytes <= max_pass_bytes <= max_backlog_bytes must hold")

    def validate_agent_stop_plans(value, key_name: str, cve_params, title_runtimes) -> None:
        # Per agent type, how its running processes are found when they are
        # to be stopped (edamame_foundation process_control). A plan stops
        # programs, so every way it could name a program that is not the
        # agent's is refused here:
        # - `separable`: the agent's own programs; `host`: the program the
        #   agent cannot be separated from, closed only when no separable
        #   process runs. A platform is in one of the two only: with both, the
        #   host would be closed on the look after the agent was stopped;
        # - an entry holds exactly `platforms`, `names`, `path_needles`,
        #   `path_excludes`, `script_needles`, `titles`. A name is the tool an
        #   image names: lower case, no separator, no `.exe`, never a program
        #   of ours, a session root or a system process. A needle is lower
        #   case, written with `/`, and long enough to be in no unrelated
        #   path;
        # - a script runtime's name is every program that runs on it: an
        #   entry that names one lists evidence, and titles belong to the
        #   runtimes of `title_runtimes` only;
        # - two agents never claim the same program: where their entries
        #   share a platform and a name, one excludes the places the other
        #   asks for, or both ask for evidence and share none;
        # - `signers` are the agent's `agent_code_signers`;
        # - a plan not measured on every platform it names says what is
        #   still to measure.
        entry_keys = {'platforms', 'names', 'path_needles', 'path_excludes', 'script_needles', 'titles'}
        plan_keys = {'separable', 'host', 'signers', 'include_privileged', 'validated_platforms', 'to_measure'}
        platforms_known = {'macos', 'linux', 'windows'}
        if not isinstance(value, dict):
            raise ValueError(f"'{key_name}' must be an object")
        if cve_params is None:
            raise ValueError(
                f"'{key_name}' is checked against the agents of cve-detection-params-db.json, "
                "which must lie beside this file")
        agents = cve_params['agent_process_names']
        runtimes = set(cve_params['script_runtime_basenames'])
        session_roots = set(cve_params['desktop_session_root_roles'])
        if set(value) != set(agents):
            raise ValueError(
                f"'{key_name}' must hold one plan per agent of agent_process_names: "
                f"missing {sorted(set(agents) - set(value))}, unknown {sorted(set(value) - set(agents))}")

        def check_text(item, where: str) -> None:
            if (not isinstance(item, str) or not item or item != item.strip()
                    or item != item.lower()):
                raise ValueError(f"{where}: {item!r} must be non-empty lower case without outer spaces")

        def check_needle(item, where: str, shortest: int) -> None:
            check_text(item, where)
            if '\\' in item or '*' in item or '?' in item:
                raise ValueError(f"{where}: '{item}' must be written with '/' and without a wildcard")
            if '/' not in item or len(item) < shortest:
                raise ValueError(f"{where}: '{item}' is too short a text to name one product only")

        claims = []
        for agent, plan in value.items():
            where = f"{key_name}.{agent}"
            if not isinstance(plan, dict) or set(plan.keys()) != plan_keys:
                raise ValueError(f"'{where}' must hold exactly {sorted(plan_keys)}")
            if not isinstance(plan['include_privileged'], bool):
                raise ValueError(f"'{where}.include_privileged' must be true or false")
            used_platforms = {}
            for role in ('separable', 'host'):
                entries = plan[role]
                if not isinstance(entries, list):
                    raise ValueError(f"'{where}.{role}' must be a list")
                for i, entry in enumerate(entries):
                    at = f"{where}.{role}[{i}]"
                    if not isinstance(entry, dict) or set(entry.keys()) != entry_keys:
                        raise ValueError(f"'{at}' must hold exactly {sorted(entry_keys)}")
                    for list_key in sorted(entry_keys):
                        validate_string_list(entry[list_key], f"{at}.{list_key}")
                        if len(set(entry[list_key])) != len(entry[list_key]):
                            raise ValueError(f"'{at}.{list_key}' must not repeat an item")
                    platforms = entry['platforms']
                    if not platforms or not set(platforms) <= platforms_known:
                        raise ValueError(f"'{at}.platforms' must name some of {sorted(platforms_known)}")
                    for platform in platforms:
                        if used_platforms.setdefault(platform, role) != role:
                            raise ValueError(
                                f"'{where}' lists {platform} under both separable and host: "
                                "the host would be closed once the agent's own programs are stopped")
                    names = entry['names']
                    if not names:
                        raise ValueError(f"'{at}.names' must not be empty")
                    for name in names:
                        check_text(name, f"'{at}.names'")
                        if (re.search(r'[/\\:*?]', name) or name.endswith('.exe') or len(name) < 2
                                or name.startswith('edamame') or name in AGENT_STOP_SYSTEM_NAMES
                                or name in session_roots):
                            raise ValueError(
                                f"'{at}.names': '{name}' must be an agent's own program name, "
                                "without a path or '.exe'")
                    for needle in entry['path_needles'] + entry['path_excludes']:
                        check_needle(needle, f"'{at}' path needles", 6)
                    for needle in entry['script_needles']:
                        check_needle(needle, f"'{at}.script_needles'", 8)
                    for title in entry['titles']:
                        check_text(title, f"'{at}.titles'")
                        if title in runtimes or re.search(r'[/\\]', title):
                            raise ValueError(f"'{at}.titles': '{title}' is not a title a program gives itself")
                    if set(entry['path_needles']) & set(entry['path_excludes']):
                        raise ValueError(f"'{at}' asks for and excludes the same place")
                    evidence = entry['path_needles'] or entry['script_needles'] or entry['titles']
                    named_runtimes = [name for name in names if name in runtimes]
                    if named_runtimes and len(named_runtimes) != len(names):
                        raise ValueError(f"'{at}.names' mixes a script runtime with a program")
                    if named_runtimes and not evidence:
                        raise ValueError(
                            f"'{at}' names the script runtime '{named_runtimes[0]}' without evidence: "
                            "every program that runs on it would be stopped")
                    if entry['script_needles'] and not named_runtimes:
                        raise ValueError(f"'{at}.script_needles' is read for a script runtime only")
                    if entry['titles'] and not set(names) <= set(title_runtimes):
                        raise ValueError(f"'{at}.titles' is read for the runtimes of title_runtimes only")
                    claims.append((agent, at, entry))
            if not plan['separable'] and not plan['host']:
                raise ValueError(f"'{where}' must list at least one entry")
            signers = plan['signers']
            if not isinstance(signers, list):
                raise ValueError(f"'{where}.signers' must be a list")
            for i, signer in enumerate(signers):
                _validate_code_signer(
                    signer, f"{where}.signers[{i}]", {'team_id', 'signing_id', 'signing_id_prefix'})
            published = cve_params['agent_code_signers'].get(agent, [])
            as_set = lambda specs: {json.dumps(spec, sort_keys=True) for spec in specs}
            if as_set(signers) != as_set(published) or len(signers) != len(published):
                raise ValueError(f"'{where}.signers' must be the agent's agent_code_signers")
            validated = plan['validated_platforms']
            validate_string_list(validated, f"{where}.validated_platforms")
            if not set(validated) <= platforms_known or len(set(validated)) != len(validated):
                raise ValueError(f"'{where}.validated_platforms' must name some of {sorted(platforms_known)}, each once")
            to_measure = plan['to_measure']
            validate_string_list(to_measure, f"{where}.to_measure")
            if any(not note.strip() for note in to_measure):
                raise ValueError(f"'{where}.to_measure' holds an empty note")
            if not set(used_platforms) <= set(validated) and not to_measure:
                raise ValueError(
                    f"'{where}' is not validated on {sorted(set(used_platforms) - set(validated))} "
                    "and does not say what is still to measure")
        for index, (agent, at, entry) in enumerate(claims):
            for other_agent, other_at, other in claims[index + 1:]:
                if other_agent == agent:
                    continue
                if not set(entry['platforms']) & set(other['platforms']):
                    continue
                shared = set(entry['names']) & set(other['names'])
                if not shared:
                    continue

                def kept_apart(one, two) -> bool:
                    # `two` excludes every place `one` asks for.
                    return bool(one['path_needles']) and set(one['path_needles']) <= set(two['path_excludes'])

                def evidence_of(e) -> set:
                    return ({('path', n) for n in e['path_needles']}
                            | {('script', n) for n in e['script_needles']}
                            | {('title', n) for n in e['titles']})

                apart = kept_apart(entry, other) or kept_apart(other, entry) or (
                    evidence_of(entry) and evidence_of(other)
                    and not evidence_of(entry) & evidence_of(other))
                if not apart:
                    raise ValueError(
                        f"'{at}' and '{other_at}' both claim a program named "
                        f"'{sorted(shared)[0]}': two agents never share a program")

    with open(filename, 'r', encoding='utf-8') as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Data is not a valid JSON object")

    actual_keys = set(data.keys())
    if actual_keys != allowed_top_keys:
        unexpected = actual_keys - allowed_top_keys
        missing = allowed_top_keys - actual_keys
        raise ValueError(f"Unexpected keys {unexpected}, missing keys {missing}")

    _validate_date_string(data.get('date'), 'agent-visibility-params')
    _validate_signature_and_sidecar(filename, data, signature_required=True)

    for list_key in (
        'agent_secret_env_key_needles',
        'agent_model_family_prefixes',
        'agent_model_field_keys',
        'agent_model_container_keys',
    ):
        validate_string_list(data[list_key], list_key)

    validate_agent_critical_subprocess_catalog(
        data['agent_critical_subprocess_catalog'],
        'agent_critical_subprocess_catalog',
    )
    validate_agent_tool_privilege_keywords(
        data['agent_tool_privilege_keywords'],
        'agent_tool_privilege_keywords',
    )
    validate_agent_recursion_thresholds(
        data['agent_recursion_thresholds'],
        'agent_recursion_thresholds',
    )
    validate_model_pricing(
        data['model_pricing'],
        'model_pricing',
    )
    validate_signature_list(
        data['transcript_secret_signatures'],
        'transcript_secret_signatures',
    )
    validate_signature_list(
        data['prompt_injection_signatures'],
        'prompt_injection_signatures',
    )
    validate_prompt_templates(
        data['augmentation_prompt_templates'],
        'augmentation_prompt_templates',
    )
    validate_coach_templates(
        data['augmentation_coach_templates'],
        'augmentation_coach_templates',
    )
    validate_history_retention(
        data['history_retention'],
        'history_retention',
    )
    validate_workspace_attribution(
        data['workspace_attribution'],
        'workspace_attribution',
    )
    validate_transcript_hints(
        data['transcript_hints'],
        'transcript_hints',
    )
    validate_instruction_inventory(
        data['instruction_inventory'],
        'instruction_inventory',
    )
    validate_instruction_references(
        data['instruction_references'],
        'instruction_references',
    )
    validate_agent_harnesses(
        data['agent_harnesses'],
        'agent_harnesses',
    )
    validate_agent_confinement(
        data['agent_confinement'],
        'agent_confinement',
    )
    validate_host_privilege(
        data['host_privilege'],
        'host_privilege',
    )
    validate_mcp_discovery(
        data['mcp_discovery'],
        'mcp_discovery',
    )
    validate_mcp_credential_markers(
        data['mcp_credential_markers'],
        'mcp_credential_markers',
    )
    validate_delegation_markers(
        data['delegation_markers'],
        'delegation_markers',
    )
    validate_agent_llm_traffic(
        data['agent_llm_traffic'],
        'agent_llm_traffic',
    )
    validate_agent_harness_confinement_scopes(
        data['agent_harness_confinement_scopes'],
        'agent_harness_confinement_scopes',
        data['agent_harnesses']['catalog'],
    )
    validate_observed_instruction_paths(
        data['observed_instruction_paths'],
        'observed_instruction_paths',
    )
    validate_agent_account_model_endpoints(
        data['agent_account_model_endpoints'],
        'agent_account_model_endpoints',
        data['agent_llm_traffic'],
    )
    validate_transcript_stores(
        data['transcript_stores'],
        'transcript_stores',
        _sibling_cve_detection_params(filename),
        data['agent_harnesses'],
    )
    validate_transcript_capture(
        data['transcript_capture'],
        'transcript_capture',
    )
    validate_print_mode_markers(
        data['print_mode_markers'],
        'print_mode_markers',
    )
    validate_agent_identity_paths(
        data['agent_identity_paths'],
        'agent_identity_paths',
        set(data['agent_llm_traffic']),
    )
    validate_agent_stop_plans(
        data['agent_stop_plans'],
        'agent_stop_plans',
        _sibling_cve_detection_params(filename),
        data['agent_identity_paths']['title_runtimes'],
    )
    validate_agent_embedded_hosts(
        data['agent_embedded_hosts'],
        'agent_embedded_hosts',
        data['agent_stop_plans'],
    )
    validate_agent_stop_services(
        data['agent_stop_services'],
        'agent_stop_services',
        data['agent_stop_plans'],
    )
    validate_agent_opened_browsers(
        data['agent_opened_browsers'],
        'agent_opened_browsers',
        data['agent_stop_plans'],
    )
    validate_agent_quarantine_plans(
        data['agent_quarantine_plans'],
        'agent_quarantine_plans',
        _sibling_cve_detection_params(filename),
        data['agent_stop_plans'],
    )
    validate_agent_quarantine_command_folders(
        data['agent_quarantine_command_folders'],
        'agent_quarantine_command_folders',
    )
    process_names = _sibling_cve_detection_params(filename)['agent_process_names']
    validate_agent_install_markers(
        data['agent_install_markers'],
        'agent_install_markers',
        process_names,
        data['workspace_attribution']['agent_labels'],
    )
    validate_agent_configuration_places(
        data['agent_configuration_places'],
        'agent_configuration_places',
        data['agent_install_markers'],
        data['observed_instruction_paths']['config_directories'],
    )
    validate_plans_of_published_agents(data, process_names)
    validate_agent_folders(data['agent_folders'], 'agent_folders')

    print("Agent visibility params validation successful")


if __name__ == "__main__":
    validation_errors = []
    for arg in sys.argv[1:]: # Skip the script name itself
        filename = os.path.basename(arg)
        try:
            print(f"Validating {arg}...")
            if filename.startswith("lanscan-port-vulns"):
                validate_lanscan_port_vulns(arg)
            elif filename.startswith("lanscan-profiles") or filename.startswith("lanscan_profiles"): # Match both patterns
                validate_lanscan_profiles(arg)
            elif filename.startswith("threatmodel"):
                validate_threat_model(arg)
            elif filename.startswith("whitelist"):
                 validate_whitelist(arg)
            elif filename.startswith("blacklist"):
                 validate_blacklist(arg)
            elif filename.startswith("shared-infrastructure"):
                 validate_shared_infrastructure(arg)
            elif filename.startswith("lanscan-vendor-vulns"):
                 validate_vendor_vulns(arg)
            elif filename.startswith("sensitive-paths"):
                 validate_sensitive_paths(arg)
            elif filename.startswith("cve-detection-params"):
                 validate_cve_detection_params(arg)
            elif filename.startswith("agent-visibility-params"):
                 validate_agent_visibility_params(arg)
            else:
                print(f"Warning: No specific validation logic found for prefix of file '{arg}'. Skipping.")
            refuse_repeats(arg)
            print(f"Validation successful for {arg}")
        except Exception as e:
            error_msg = f"Validation failed for {arg}: {e}"
            print(error_msg)
            validation_errors.append(error_msg)

    if validation_errors:
        print("\n--- Validation Summary: FAILURES --- GITHUB_ACTION_ERRORS --- START") # Marker for GH Action error parsing
        for error in validation_errors:
            print(error)
        print("--- Validation Summary: FAILURES --- GITHUB_ACTION_ERRORS --- END") # Marker for GH Action error parsing
        sys.exit(1) # Exit with non-zero code if any validation failed
    else:
        print("\n--- Validation Summary: All files validated successfully! ---")
