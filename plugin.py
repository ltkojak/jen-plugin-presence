"""
Presence plugin for Jen.
Publishes tracked devices' online/offline state to Home Assistant (a
webhook), MQTT, or any HTTP endpoint, so the house can react to a
phone joining or leaving. Opt-in per MAC — nothing is published for a
device that hasn't been explicitly tracked. Version lives in
manifest.json — not duplicated here.

Verify-first (read 2026-09-24, pinned here per CLAUDE.md's round-5
recipe — every byte value below is quoted from the spec itself):

MQTT 3.1.1 — OASIS standard,
http://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html
  * §2.2.3 Remaining Length: a variable-length, big-endian-ish,
    7-bits-per-byte encoding with the top bit as a continuation flag:
    `encodedByte = X % 128; X //= 128; if X > 0: encodedByte |= 0x80`,
    looped while X > 0.
  * §2.4 / §1.5.3: every UTF-8 string field (protocol name, client
    id, topic, username) is a 2-byte big-endian length prefix
    followed by the UTF-8 bytes — no null terminator.
  * §3.1 CONNECT: fixed header byte `0x10` (type 1, reserved flags
    0000). Variable header: Protocol Name `"MQTT"` (length-prefixed,
    6 bytes total), Protocol Level `0x04` (v3.1.1), Connect Flags (1
    byte: bit7 Username, bit6 Password, bit5 Will Retain, bits4-3
    Will QoS, bit2 Will Flag, bit1 Clean Session, bit0 reserved-0),
    Keep Alive (2-byte big-endian seconds). Payload, in this fixed
    order when the matching flag is set: Client Identifier, Will
    Topic, Will Message, User Name, Password (this plugin sends no
    Will). CONNACK reply: 4 bytes, `0x20 0x02 <ack flags> <return
    code>` — return code `0x00` is the only success value.
  * §3.3 PUBLISH at QoS 0: fixed header byte `0x30 | (retain ? 1 : 0)`
    — DUP "MUST be set to 0 for all QoS 0 messages", QoS bits `00`.
    Variable header is the length-prefixed Topic Name only — "a
    PUBLISH Packet MUST NOT contain a Packet Identifier if its QoS
    value is set to 0". Payload is the raw application bytes,
    un-prefixed (its length is Remaining Length minus the variable
    header's length).
  * §3.14 DISCONNECT: fixed header byte `0xE0` (type 14), "has no
    variable header" and "has no payload" — Remaining Length `0x00`.
    The whole packet is exactly `b"\\xe0\\x00"`.

Home Assistant webhook —
https://www.home-assistant.io/docs/automation/trigger/#webhook-trigger
  * `POST <ha>/api/webhook/<webhook_id>` with header
    `Content-Type: application/json` and a JSON body — no separate
    auth token; knowing the webhook id is what authorizes the call.

Home Assistant MQTT discovery (device_tracker) —
https://www.home-assistant.io/integrations/device_tracker.mqtt/
  * Discovery topic: `homeassistant/device_tracker/<object_id>/config`
    (retained). Payload (JSON): `state_topic`, `name`, `payload_home`,
    `payload_not_home`, `unique_id`, `source_type`. `payload_home`/
    `payload_not_home` must match whatever the state topic actually
    publishes — this plugin's own state topic publishes the literal
    strings `"online"`/`"offline"` (see the design note below), so
    the discovery payload sets `payload_home`/`payload_not_home` to
    those exact strings, not HA's own `"home"`/`"not_home"` defaults.

Design notes
────────────
**Two debounce regimes, on purpose.** A lease event (`lease.new`/
`lease.expired`) is itself a transition — Kea has already decided the
device is there or gone, so it's applied immediately, no debounce. The
periodic neighbor-table pass is a fuzzier signal (a phone can miss
one ARP probe cycle for all sorts of reasons), so `next_presence_state()`
below only flips an online device offline after
`_OFFLINE_MISS_THRESHOLD` CONSECUTIVE passes that didn't see it — a
single missed pass never flips it early. Any sighting, from either
signal, flips a device online at once.

**Only what Jen can see from where it sits (v1.0.1).** The neighbor pass reads
`ip -4 neigh`, which only ever holds hosts on a segment the Jen host has an
interface on. A tracked device anywhere else was never in it, so it "missed" three
passes and went offline fifteen minutes after joining, and stayed there (a renewal
emits nothing). A pass now reads the host's own interface subnets first
(`ip -4 -o addr show`); a miss counts only for a MAC that is on one of them. For
every other device the state follows lease events alone, and the page says
"lease-based" beside it.

**Who may do what.** Sinks are global integrations with a credential, and
every transition publishes every tracked client's MAC, label, IP, hostname and state
to every enabled sink, so configuring one (add, pause/enable, test, remove) is a
superadmin action; admins who may not configure them see the list read-only. A tracked
device is a STORED object (the rule is in plugins/README.md, "Stored data", which is the
source - this paragraph only points at it): it belongs to the OWNER subnet in
`pr_tracked.subnet_id`, written when the device is tracked and changed only by an explicit
Move by a caller who can see both subnets (audited), and every surface (the list, relabel,
untrack, the card) judges on that column alone. Where the device is NOW is derived at read
time and shown only to a caller who may see that subnet; it never widens access. Tracking a
MAC that is already tracked authorises the existing row first and only changes its label.
A device with no owner subnet is for unrestricted callers only. A lookup that decides
whether a row exists has three outcomes - found, not found, failed - and a failed one
refuses without writing or auditing anything (v1.2.1). Judging and writing are ONE
transaction (v1.2.2): the row is read FOR UPDATE, judged, and written with the judged owner as
a predicate and the count checked (track, relabel, move, untrack); a new row is a plain INSERT
whose lost race is judged again on the row that won. The transition event carries the owner
subnet, so the owner-scoped user sees their own device go online and offline in Timeline.

**IPv6 (v1.4.0), only while IPv6 is on in Jen.** A tracked device is also followed by IPv6, in the two ways it is followed by
IPv4. Its IPv6 LEASES: kea-dhcp6 names a client by DUID, and a lease is matched to a tracked device only where kea-dhcp6
recorded the client's hardware address with it (`leases6` gives `mac_hex`, empty otherwise). A DUID is not a MAC and none is
ever derived from one, so a client kea-dhcp6 knows only by DUID cannot be matched. Its IPv6 NEIGHBOR entries: `ip -6 neigh show`
on the Jen host, the same unprivileged read as `ip -4 neigh show`. A device that uses privacy addresses holds no lease for
them, so it is seen by its neighbor entry and not by a lease. A device the first read does not show is asked once, as by
IPv4: one empty UDP datagram to the discard port of each address the neighbor table or a lease gives for it, which makes the
kernel ask by neighbor discovery; nothing is sent to an address Jen does not already hold for that device, and never to a
multicast address or across a prefix. A device present by IPv6 alone is present. What the pass saw it by is stored
(`pr_state.seen_family`, migration 4: `ipv4`, `ipv6`, `ipv4+ipv6`) and the audit row of a transition says it. An IPv4 lease
that expires does not publish a device offline while it still holds an IPv6 lease. That event is the only one there is (Jen emits
none for an IPv6 lease), so (1.4.1) it is remembered in `pr_held` (migration 5; stored, so a restart does not lose it) and looked at
again on every pass: an IPv4 lease that is back, or a device the neighbor tables show, ends the hold; while kea-dhcp6 holds a lease
or its leases cannot be read it waits; when neither family holds one the device goes offline. With IPv6 off no IPv6 command
is executed, `seen_family` is not touched, and no hold is made; one that was made while IPv6 was on is judged once on IPv4
alone and removed (1.4.2), so that switching IPv6 off leaves nobody online for good. Every page is the one of 1.3.1.

**One connect-publish-disconnect cycle per transition.** This plugin
never holds an MQTT connection open — each transition opens a fresh
TCP (optionally TLS) connection, sends CONNECT, waits for CONNACK,
PUBLISHes, sends DISCONNECT, and closes. Presence transitions are rare
(a device joining or leaving), so the extra round trip is immaterial,
and a short-lived connection needs no keep-alive PINGREQ loop, no
reconnect logic, and can't leak a stale open socket.
"""

import ipaddress
import json
import logging
import os as _os
import queue
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from jen.plugin_api import is_admin_or_above, is_superadmin, require_write

logger = logging.getLogger(__name__)

PLUGIN_ID = "presence"

_VIEWER_MESSAGE = "Viewers can look at Presence but not change it."

bp = Blueprint(
    "presence",
    __name__,
    template_folder="templates",
    root_path=_os.path.dirname(_os.path.abspath(__file__)),
    url_prefix="/management/presence",
)

_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_SEEN_STATES = ("REACHABLE", "DELAY", "PROBE")
_OFFLINE_MISS_THRESHOLD = 3
# v1.2.6 (PR-1) - the probe of a device the first read did not show (see `_confirmed_by_probe`). The wait is what the kernel needs to
# answer with its defaults: a STALE entry is DELAY for 5 s (delay_first_probe_time), then asked up to 3 times a second apart
# (ucast_solicit, retrans_time_ms), so it is REACHABLE after about 6 s when the device answers and FAILED after about 8 s when it does not.
_PROBE_PORT = 9  # discard: nothing is expected to listen, and nothing needs to
_PROBE_WAIT_S = 9
_PROBE_MAX = 64
# 5, not the design's literal "every 2 min" — jen.services.background's
# PERIODIC_MIN_MINUTES has enforced a 5-minute floor since Jen v5.30.0,
# well before this plugin was written; register_periodic() raises below
# it, the exact class of bug that made Host Watchdog 1.0.0 never load
# (Q89). 3 consecutive misses at 5 minutes is 15 minutes before an
# entirely unreachable device is called offline, against 6 minutes at a
# literal 2-minute tick — a real, deliberate trade against Jen's own
# floor, not an oversight.
_NEIGH_TICK_MINUTES = 5
_HTTP_TIMEOUT_S = 10
_MQTT_TIMEOUT_S = 10
_PUBLISH_QUEUE_MAX = 200
_MQTT_KEEP_ALIVE_S = 30


class _PresenceError(Exception):
    pass


# ── Pure: MQTT packet encoding (see module docstring for the verified spec) ────


def encode_remaining_length(n):
    """Pure: MQTT §2.2.3 variable-length Remaining Length encoding."""
    if n < 0:
        raise ValueError("remaining length must be >= 0")
    out = bytearray()
    x = n
    while True:
        encoded = x % 128
        x //= 128
        if x > 0:
            encoded |= 0x80
        out.append(encoded)
        if x <= 0:
            break
    return bytes(out)


def encode_utf8_string(s):
    """Pure: a 2-byte big-endian length prefix followed by the UTF-8
    bytes — the encoding every MQTT string field uses."""
    b = s.encode("utf-8")
    return len(b).to_bytes(2, "big") + b


def build_connect_packet(client_id, username=None, password=None, keep_alive=_MQTT_KEEP_ALIVE_S, clean_session=True):
    """Pure: a full MQTT 3.1.1 CONNECT packet, no Will fields."""
    variable_header = encode_utf8_string("MQTT") + bytes([0x04])
    flags = 0
    if clean_session:
        flags |= 0x02
    if username:
        flags |= 0x80
    if password:
        flags |= 0x40
    if password and not username:
        raise ValueError("an MQTT password needs a user name (MQTT-3.1.2-22)")
    variable_header += bytes([flags])
    variable_header += keep_alive.to_bytes(2, "big")

    payload = encode_utf8_string(client_id)
    if username:
        payload += encode_utf8_string(username)
    if password:
        payload += encode_utf8_string(password)

    remaining = variable_header + payload
    return bytes([0x10]) + encode_remaining_length(len(remaining)) + remaining


def build_publish_packet(topic, payload_bytes, retain=False):
    """Pure: a QoS-0 MQTT 3.1.1 PUBLISH packet — no Packet Identifier."""
    variable_header = encode_utf8_string(topic)
    remaining = variable_header + payload_bytes
    first_byte = 0x30 | (0x01 if retain else 0x00)
    return bytes([first_byte]) + encode_remaining_length(len(remaining)) + remaining


def build_disconnect_packet():
    """Pure: the fixed, two-byte MQTT 3.1.1 DISCONNECT packet."""
    return b"\xe0\x00"


def parse_mqtt_url(url):
    """Pure: 'mqtt://[user[:pass]@]host[:port]' or 'mqtts://...' -> {"host",
    "port", "use_tls", "username", "password"} | None if malformed. Port defaults
    to 1883 (mqtt) / 8883 (mqtts) when omitted. `.port` raises ValueError for
    `host:abc` and `host:99999`, so it is read INSIDE the try — outside it the
    Add Sink form answered a bad port with a 500 instead of its message."""
    try:
        parsed = urllib.parse.urlparse(url or "")
        if parsed.scheme not in ("mqtt", "mqtts"):
            return None
        if not parsed.hostname:
            return None
        use_tls = parsed.scheme == "mqtts"
        explicit_port = parsed.port
        if explicit_port == 0:
            return None
        port = explicit_port or (8883 if use_tls else 1883)
        return {
            "host": parsed.hostname,
            "port": port,
            "use_tls": use_tls,
            "username": parsed.username,
            "password": parsed.password,
        }
    except ValueError:
        return None


def strip_url_password(url):
    """Pure: 'mqtt://user:pass@host:1883' -> 'mqtt://user@host:1883'. The password
    belongs in the encrypted credential, not in the `url` column, which is shown
    and stored in clear. A URL without a password comes back unchanged."""
    parsed = urllib.parse.urlparse(url)
    if parsed.password is None:
        return url
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    netloc = host + (f":{parsed.port}" if parsed.port else "")
    if parsed.username:
        netloc = f"{parsed.username}@{netloc}"
    return urllib.parse.urlunparse(parsed._replace(netloc=netloc))


def valid_http_url(url):
    """Pure: an http:// or https:// URL with a host. The webhook and HTTP sinks are
    handed to urllib, which would just as happily open file:// or ftp:// URLs."""
    try:
        parsed = urllib.parse.urlparse(url or "")
        return parsed.scheme in ("http", "https") and bool(parsed.hostname)
    except ValueError:
        return False


def mqtt_client_id(mac):
    """Pure: the MQTT client identifier for a device. MQTT 3.1.1 §3.1.3.1 says a server
    MUST accept 1-23 characters and MAY refuse more; 'jen-presence-' plus 12 hex digits
    was 25 and some brokers do refuse it."""
    return f"jen-pr-{mac.replace(':', '')}"


# ── Pure: neighbor-table parsing, the offline debounce ─────────────────────────


def parse_neighbor_table(text):
    """Pure: `ip -4 neigh show` output -> {mac: seen}. A line like
    '10.0.0.5 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE' — the same
    shape Network Discovery's own neighbor read parses. `seen=True`
    only for REACHABLE/DELAY/PROBE (per the design: actively confirmed
    or being actively reconfirmed right now); STALE and everything
    else is NOT 'seen' for presence purposes, even though Discovery's
    own looser 'alive enough to report' definition would include it."""
    out = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if not parts or "lladdr" not in parts:
            continue
        i = parts.index("lladdr")
        if i + 1 >= len(parts):
            continue
        mac = parts[i + 1].lower()
        if not _MAC_RE.match(mac):
            continue
        state = parts[-1].upper()
        seen = state in _SEEN_STATES
        out[mac] = out.get(mac, False) or seen
    return out


def confirmed_macs(text):
    """Pure: `ip -4 neigh show` output -> the set of MACs whose entry is REACHABLE, and only that: the kernel heard from the device.
    Read after a probe, where DELAY and PROBE mean "asked, no answer yet" and must not count."""
    out = set()
    for line in (text or "").splitlines():
        parts = line.split()
        if not parts or "lladdr" not in parts or parts[-1].upper() != "REACHABLE":
            continue
        i = parts.index("lladdr")
        if i + 1 < len(parts) and _MAC_RE.match(parts[i + 1].lower()):
            out.add(parts[i + 1].lower())
    return out


def parse_interface_networks(text):
    """Pure: `ip -4 -o addr show` output -> [IPv4Network] of the subnets the Jen host
    has an interface on (loopback excluded). One line looks like
    '2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0'."""
    nets = []
    for line in (text or "").splitlines():
        parts = line.split()
        if "inet" not in parts:
            continue
        i = parts.index("inet")
        if i + 1 >= len(parts):
            continue
        try:
            net = ipaddress.ip_interface(parts[i + 1]).network
        except ValueError:
            continue
        if net.is_loopback:
            continue
        nets.append(net)
    return nets


def mac_is_local(ip, subnet_cidr, local_nets):
    """Pure: is a tracked device on a segment the Jen host has an interface on, i.e. one
    whose ARP entries `ip -4 neigh` can actually contain? Judged on the device's current
    address when it has one, else on its subnet; a device that is neither is not local."""
    if ip:
        try:
            addr = ipaddress.IPv4Address(ip)
            return any(addr in net for net in local_nets)
        except ValueError:
            pass
    if subnet_cidr:
        try:
            net = ipaddress.IPv4Network(subnet_cidr, strict=False)
            return any(net.overlaps(local) for local in local_nets)
        except ValueError:
            return False
    return False


# ── Pure: IPv6 (v1.4.0) ─────────────────────────────────────────────────────────


def parse_neighbor_entries6(text):
    """Pure: `ip -6 neigh show` output -> [{"address", "dev", "mac", "state", "link_local"}], one per line that carries a hardware
    address. A line looks like 'fe80::1c2d:3eff:fe4f:5a6b dev eth0 lladdr aa:bb:cc:dd:ee:ff router REACHABLE'; one with no
    `lladdr` (FAILED, INCOMPLETE) names no device and is left out, and so is a line whose first word is not an IPv6 address.
    The address is compressed."""
    out = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 2 or "lladdr" not in parts:
            continue
        try:
            addr = ipaddress.IPv6Address(parts[0].split("%", 1)[0])
        except ValueError:
            continue
        i = parts.index("lladdr")
        mac = parts[i + 1].lower() if i + 1 < len(parts) else ""
        if not _MAC_RE.match(mac):
            continue
        dev = parts[parts.index("dev") + 1] if "dev" in parts and parts.index("dev") + 1 < len(parts) else ""
        out.append(
            {"address": str(addr), "dev": dev, "mac": mac, "state": parts[-1].upper(), "link_local": addr.is_link_local}
        )
    return out


def parse_interface_networks6(text):
    """Pure: `ip -6 -o addr show` output -> [IPv6Network] of the prefixes the Jen host has an address in (loopback and link-local
    left out: every interface has fe80::/64, so it says nothing about which link a device is on)."""
    nets = []
    for line in (text or "").splitlines():
        parts = line.split()
        if "inet6" not in parts:
            continue
        i = parts.index("inet6")
        if i + 1 >= len(parts):
            continue
        try:
            net = ipaddress.IPv6Interface(parts[i + 1]).network
        except ValueError:
            continue
        if net.is_loopback or net.is_link_local:
            continue
        nets.append(net)
    return nets


def seen_family(by_ipv4, by_ipv6):
    """Pure: what a pass saw a device by, as stored in `pr_state.seen_family`: 'ipv4', 'ipv6', 'ipv4+ipv6', or None for neither."""
    if by_ipv4 and by_ipv6:
        return "ipv4+ipv6"
    if by_ipv4:
        return "ipv4"
    return "ipv6" if by_ipv6 else None


FAMILY_WORDS = {"ipv4": "IPv4", "ipv6": "IPv6", "ipv4+ipv6": "IPv4 and IPv6"}


def probe_targets6(entries, leases):
    """Pure: {mac: [address to ask]} for the IPv6 probe. An address is one the neighbor table holds for that hardware address,
    or one a lease of kea-dhcp6 gives it (an address lease, never a delegated prefix). A link-local address carries the
    interface it was seen on ('fe80::1%eth0'): it means nothing without it. Nothing else is ever asked: no address is made up,
    no prefix is walked."""
    out = {}
    for e in entries:
        text = f"{e['address']}%{e['dev']}" if e["link_local"] and e["dev"] else e["address"]
        if e["link_local"] and not e["dev"]:
            continue
        out.setdefault(e["mac"], [])
        if text not in out[e["mac"]]:
            out[e["mac"]].append(text)
    for mac, rows in (leases or {}).items():
        for row in rows:
            if (
                "/" in str(row.get("address") or "")
                or row.get("lease_type") == "IA_PD"
                or int(row.get("prefix_len") or 128) != 128
            ):
                continue
            try:
                text = str(ipaddress.IPv6Address(row["address"]))
            except ValueError:
                continue
            out.setdefault(mac, [])
            if text not in out[mac]:
                out[mac].append(text)
    return out


def combine_passes(four, six):
    """Pure: `(judged, seen)` of one pass from its two halves. Each half is None (it did not run or could not be read: it says
    nothing about anybody) or `{"local": the devices it can judge, "seen": the ones it saw, "waiting": the ones it could not
    ask}`. `seen` is {mac: family}. A device seen by either half is seen. A device seen by neither is judged (a miss is
    counted) only when a half could judge it and NO half has it waiting: one family not having been asked is not an answer.
    With `six` None the result is the IPv4 pass exactly as 1.3.1 judged it."""
    judged4 = (four["local"] - four["waiting"]) if four else set()
    judged6 = (six["local"] - six["waiting"]) if six else set()
    seen4 = (four["seen"] & judged4) if four else set()
    seen6 = (six["seen"] & judged6) if six else set()
    waiting = (four["waiting"] if four else set()) | (six["waiting"] if six else set())
    seen = {mac: seen_family(mac in seen4, mac in seen6) for mac in seen4 | seen6}
    judged = [mac for mac in judged4 | judged6 if mac in seen or mac not in waiting]
    return judged, seen


def next_presence_state(state, misses, seen, miss_threshold=_OFFLINE_MISS_THRESHOLD):
    """Pure: (new_state, new_misses, transitioned). Any sighting flips
    to 'online' at once, misses reset to 0. A miss only flips an
    'online' device to 'offline' after `miss_threshold` CONSECUTIVE
    misses — a lone missed pass never flips it early, and an
    already-'offline' device just keeps accumulating misses without
    re-transitioning."""
    if seen:
        return "online", 0, (state != "online")
    misses = misses + 1
    if state == "online" and misses >= miss_threshold:
        return "offline", misses, True
    return state, misses, False


# ── Pure: sink topic/payload builders ────────────────────────────────────────────


def mqtt_state_topic(prefix, mac):
    return f"{prefix}/{mac.replace(':', '-')}"


def mqtt_attributes_topic(prefix, mac):
    return f"{mqtt_state_topic(prefix, mac)}/attributes"


def mqtt_discovery_topic(mac):
    return f"homeassistant/device_tracker/jen_{mac.replace(':', '')}/config"


def mqtt_discovery_payload(mac, label, prefix):
    return {
        "state_topic": mqtt_state_topic(prefix, mac),
        "json_attributes_topic": mqtt_attributes_topic(prefix, mac),
        "name": label or mac,
        "payload_home": "online",
        "payload_not_home": "offline",
        "unique_id": f"jen_presence_{mac.replace(':', '')}",
        "source_type": "router",
    }


def build_sink_payload(mac, label, online, since_iso, ip, hostname):
    """Pure: the JSON body every HA-webhook/generic-HTTP sink gets,
    and the content of MQTT's own .../attributes topic."""
    return {
        "mac": mac,
        "label": label,
        "online": online,
        "since": since_iso,
        "ip": ip,
        "hostname": hostname,
    }


# ── DB helpers (same shape as every other bundled plugin) ──────────────────────


def _get_db():
    from jen.plugin_api import get_jen_db

    return get_jen_db()


def _leases4():
    from jen.plugin_api import leases4

    return leases4()


def _leases4_of_mac(mac):
    from jen.plugin_api import leases4_of_mac

    return leases4_of_mac(mac)


def _mac_hex(mac):
    """A hardware address as twelve hex digits in capitals, the key `jen.plugin_api.leases4_of_macs` answers by."""
    return str(mac).replace(":", "").replace("-", "").upper()


def _leases4_of_macs(macs):
    """{mac_hex: [lease, ...]} for every address of `macs` that holds a current lease, newest first. Raises when the store cannot be read."""
    try:
        from jen.plugin_api import leases4_of_macs
    except ImportError:  # Jen 7.3.0-beta.7: the per-address read is all it has
        return {_mac_hex(mac): rows for mac in macs if (rows := _leases4_of_mac(mac))}
    return leases4_of_macs(macs)


def _can(subnet_id):
    """May the session user act on something in `subnet_id`? None ("no attributable
    subnet") is for unrestricted users only — plugin_api decides (v5.65.2)."""
    from jen.plugin_api import can_access_subnet

    return can_access_subnet(subnet_id)


def _ipv6_on():
    """(1.4.0) Is IPv6 on in Jen? The one question this plugin asks before it does anything IPv6. Jen's own answer fails closed
    (off) when the setting cannot be read."""
    from jen.plugin_api import ipv6_enabled

    return bool(ipv6_enabled())


def _leases6():
    from jen.plugin_api import leases6

    return leases6()


def _subnet6_map():
    from jen.plugin_api import subnet6_map

    return subnet6_map()


def _can6(subnet6_id):
    """(1.4.0) May the session user see something in IPv6 subnet `subnet6_id`? Jen's own rule (`can_access_subnet6`)."""
    if subnet6_id is None:
        return _can(None)
    from jen.plugin_api import can_access_subnet6

    return bool(can_access_subnet6(subnet6_id))


def _leases6_by_mac(macs):
    """(1.4.0) {mac: [lease, ...]} for every hardware address of `macs` that kea-dhcp6 holds a current lease for AND recorded the
    hardware address of. One read of Jen. Raises when the store cannot be read (or IPv6 is off in Jen): "could not ask" is never
    "holds none". A lease kea-dhcp6 knows only by DUID carries no `mac_hex` and matches nobody."""
    want = {_mac_hex(mac): mac for mac in macs if mac}
    out = {}
    for row in _leases6():
        mac = want.get(row.get("mac_hex") or "")
        if mac:
            out.setdefault(mac, []).append(row)
    return out


def _subnet_map():
    from jen.plugin_api import subnet_map

    return subnet_map()


def _require_superadmin():
    """Sinks are global integrations with a credential that receive every tracked
    client's state, so configuring one is a superadmin action (like Alerts channels)."""
    if is_superadmin():
        return True
    flash("Destinations are global integration settings: only a superadmin can change them.", "error")
    return False


def _audit(action, target, detail):
    try:
        from jen.plugin_api import audit

        audit(action, target, detail)
    except Exception as e:
        logger.error(f"Presence: audit failed: {e}")


def _normalize_mac(raw):
    from jen.plugin_api import normalize_mac

    return normalize_mac(raw) or ""


def _current_subnet_for_mac(mac):
    """The MAC's current subnet, by Jen's ONE precedence (current lease, then reservation, then the
    device's last known subnet, else None) - `plugin_api.client_subnet_for_mac`, v5.65.6. Three plugins
    used to carry private variants that disagreed on the order."""
    from jen.plugin_api import client_subnet_for_mac

    subnet_id = client_subnet_for_mac(mac)
    if subnet_id is not None:
        return subnet_id
    return _paired_subnet_for_mac6(mac)


def _paired_subnet_for_mac6(mac):
    """(1.4.0) For a hardware address Jen's IPv4 side does not know: the IPv4 subnet that the IPv6 subnet of its kea-dhcp6 lease
    is PAIRED with (the lowest IPv6 subnet id where it holds several), asked only while IPv6 is on in Jen. None with IPv6 off
    (nothing is read), with no such lease, with no pair, and when kea-dhcp6 could not be asked: "no attributable subnet", which
    every caller already treats as for accounts that can see every subnet. It never widens access."""
    try:
        if not _ipv6_on():
            return None
        rows = _leases6_by_mac([mac]).get(mac) or []
        smap = _subnet6_map()
        pairs = [
            (row["subnet_id"], smap[row["subnet_id"]].get("paired_subnet4_id"))
            for row in rows
            if row.get("subnet_id") in smap and smap[row["subnet_id"]].get("paired_subnet4_id") is not None
        ]
        return min(pairs)[1] if pairs else None
    except Exception as e:
        logger.warning(f"Presence: could not ask kea-dhcp6 where {mac} is: {type(e).__name__}")
        return None


def _current_ip_hostname(mac):
    """Best-effort current IP/hostname for a tracked MAC, from an
    active lease. Never raises — presence still publishes without
    this context if it fails."""
    try:
        # v1.0.3 - the newest current lease first (a past-expiry row or an arbitrary one among several used to be able to win).
        rows = _leases4_of_mac(mac)
        if rows:
            row = rows[0]
            return row.get("ip"), row.get("hostname")
    except Exception as e:
        logger.warning(f"Presence: lease lookup for {mac} failed: {e}")
        return None, None
    # (1.4.0) no IPv4 lease: while IPv6 is on in Jen, the address and name of an IPv6 lease kea-dhcp6 recorded this hardware
    # address with. With IPv6 off nothing is asked and the answer is the one of 1.3.1.
    try:
        if _ipv6_on():
            for row in _leases6_by_mac([mac]).get(mac) or []:
                if row.get("lease_type") != "IA_PD":
                    return str(ipaddress.IPv6Address(row["address"])), row.get("hostname")
    except Exception as e:
        logger.warning(f"Presence: IPv6 lease lookup for {mac} failed: {type(e).__name__}")
    return None, None


class _LeaseLookupFailed(Exception):
    """v1.2.8 (BG2) - the lease lookup did not answer (Kea's database away, or the query raised). That is not "no device holds a
    lease": a caller that decides from the lookup asks `_current_ip_hostname_bulk(..., strict=True)` and gets this."""


def _current_ip_hostname_bulk(macs, strict=False):
    """{mac: (ip, hostname)} for every MAC in `macs` that currently holds an active lease, in ONE
    pass (one read of Jen for all of them since 1.3.1; one read per MAC in 1.3.0) — `_local_macs` (behind both the neighbor pass and every page render of the tracked
    list) used to call `_current_ip_hostname` once per tracked MAC. Same rule as that function
    (state 0, not past expiry, newest lease wins); a MAC with no active lease is simply absent
    from the result rather than mapped to (None, None).

    When the lookup itself fails it is logged, and (v1.2.8, BG2) with `strict` it raises
    `_LeaseLookupFailed`, for the caller that decides from the answer (`_confirmed_by_probe`).
    Without `strict` it never raises and answers `{}`, as it always did."""
    macs = [m for m in macs if m]
    if not macs:
        return {}
    try:
        by_hex = _leases4_of_macs(macs)  # the newest current lease first: the first row per MAC is the one to keep
        out = {}
        for mac in macs:
            rows = by_hex.get(_mac_hex(mac))
            if rows:
                out[mac] = (rows[0].get("ip"), rows[0].get("hostname"))
        return out
    except Exception as e:
        logger.warning(f"Presence: bulk lease lookup failed: {e}")
        if strict:
            raise _LeaseLookupFailed() from e
        return {}


# ── Candidates for the Track picker ──────────────────────────────────────────


def _candidate_hosts():
    out = []
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT mac, device_name, last_subnet_id FROM devices WHERE mac IS NOT NULL")
            for row in cur.fetchall():
                mac = _normalize_mac(row["mac"])
                if not mac:
                    continue
                sid = row.get("last_subnet_id")
                if not _can(sid):
                    continue
                out.append({"mac": mac, "label": row.get("device_name") or "", "subnet_id": sid})
    except Exception as e:
        logger.warning(f"Presence: device candidates failed: {e}")
    finally:
        if db:
            db.close()

    try:
        for row in _leases4():
            hex_mac = row.get("mac_hex") or ""
            if len(hex_mac) != 12:
                continue
            mac = ":".join(hex_mac[i : i + 2] for i in range(0, 12, 2)).lower()
            sid = row.get("subnet_id")
            if not _can(sid):
                continue
            if any(c["mac"] == mac for c in out):
                continue
            out.append({"mac": mac, "label": row.get("hostname") or "", "subnet_id": sid})
    except Exception as e:
        logger.warning(f"Presence: lease candidates failed: {e}")
    # (1.4.0) while IPv6 is on in Jen: the hardware addresses kea-dhcp6 recorded with a lease, in the IPv6 subnets the caller may see
    try:
        if _ipv6_on():
            for row in _leases6():
                hex_mac = row.get("mac_hex") or ""
                if len(hex_mac) != 12 or not _can6(row.get("subnet_id")):
                    continue
                mac = ":".join(hex_mac[i : i + 2] for i in range(0, 12, 2)).lower()
                if any(c["mac"] == mac for c in out):
                    continue
                out.append({"mac": mac, "label": row.get("hostname") or "", "subnet_id": None})
    except Exception as e:
        logger.warning(f"Presence: IPv6 lease candidates failed: {type(e).__name__}")
    return out


# ── MQTT client (impure: one connect-publish-disconnect cycle) ──────────────────


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise _PresenceError("MQTT connection closed before CONNACK")
        buf += chunk
    return buf


def _mqtt_publish(mqtt_info, username, password, client_id, messages):
    """messages: [(topic, payload_bytes, retain)]. Raises _PresenceError
    on any failure; never leaves a socket open."""
    sock = None
    try:
        # v1.0.3 — create_connection() used to run OUTSIDE this try: a refused or unreachable
        # broker raised a bare OSError straight past every caller (including test_sink, whose
        # except is now narrowed to _PresenceError) instead of the friendly message below.
        sock = socket.create_connection((mqtt_info["host"], mqtt_info["port"]), timeout=_MQTT_TIMEOUT_S)
        if mqtt_info["use_tls"]:
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=mqtt_info["host"])
        sock.sendall(build_connect_packet(client_id, username, password))
        connack = _recv_exact(sock, 4)
        if connack[0] != 0x20 or connack[3] != 0x00:
            raise _PresenceError(f"MQTT CONNECT refused (return code {connack[3]})")
        for topic, payload_bytes, retain in messages:
            sock.sendall(build_publish_packet(topic, payload_bytes, retain))
        sock.sendall(build_disconnect_packet())
    except OSError as e:
        raise _PresenceError(str(e)[:200]) from e
    finally:
        if sock:
            sock.close()


# ── HTTP sinks (impure: urllib only) ─────────────────────────────────────────────


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is never followed: the request carries a credential that belongs to the configured address alone."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_no_redirect(req, timeout, context):
    handlers = [_NoRedirect()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers).open(req, timeout=timeout)


def _http_post_json(url, body, bearer=None):
    if not valid_http_url(url):
        raise _PresenceError("sink URL must be http:// or https://")
    data = json.dumps(body).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    req = urllib.request.Request(url, data=data, method="POST", headers=headers)
    ctx = ssl.create_default_context() if url.startswith("https://") else None
    try:
        with _open_no_redirect(req, _HTTP_TIMEOUT_S, ctx) as resp:
            status = resp.status
    except urllib.error.HTTPError as e:
        status = e.code
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise _PresenceError(str(e)[:200]) from e
    if 300 <= status < 400:
        raise _PresenceError(
            f"The endpoint answered with a redirect (HTTP {status}). Jen does not follow a redirect: check the sink's address."
        )
    if status >= 400:
        raise _PresenceError(f"HTTP {status}")


def _send_to_sink(sink, mac, label, online, since_iso, ip, hostname, test=False):
    """One state message to one sink. `test=True` is the Send-test button: an HTTP sink's body
    carries `"test": true`, and an MQTT sink gets ONE non-retained message on `<prefix>/test`
    — no discovery, nothing on the device's real topics, so a test of a fake MAC never leaves a
    retained entity behind in Home Assistant."""
    payload = build_sink_payload(mac, label, online, since_iso, ip, hostname)
    if test:
        payload["test"] = True
    if sink["kind"] in ("ha_webhook", "http"):
        bearer = None
        if sink.get("credential"):
            from jen.plugin_api import decrypt_secret

            bearer = decrypt_secret(sink["credential"])
        _http_post_json(sink["url"], payload, bearer)
        return

    # kind == "mqtt"
    mqtt_info = parse_mqtt_url(sink["url"])
    if not mqtt_info:
        raise _PresenceError(f"invalid MQTT url {sink['url']!r}")
    password = None
    if sink.get("credential"):
        from jen.plugin_api import decrypt_secret

        password = decrypt_secret(sink["credential"])
    prefix = sink.get("topic_prefix") or "jen/presence"
    if test:
        client_id = mqtt_client_id(mac)
        _mqtt_publish(
            mqtt_info,
            mqtt_info.get("username"),
            password,
            client_id,
            [(f"{prefix}/test", json.dumps(payload).encode("utf-8"), False)],
        )
        return
    retain = bool(sink.get("retain"))
    state_payload = b"online" if online else b"offline"
    attrs_payload = json.dumps(payload).encode("utf-8")
    messages = [
        (mqtt_state_topic(prefix, mac), state_payload, retain),
        (mqtt_attributes_topic(prefix, mac), attrs_payload, retain),
    ]
    if sink.get("discovery"):
        disc_payload = json.dumps(mqtt_discovery_payload(mac, label, prefix)).encode("utf-8")
        messages.insert(0, (mqtt_discovery_topic(mac), disc_payload, True))
    client_id = mqtt_client_id(mac)
    _mqtt_publish(mqtt_info, mqtt_info.get("username"), password, client_id, messages)


def _valid_topic_prefix(prefix):
    """A PUBLISH topic prefix, never a SUBSCRIBE filter: '#' and '+' are MQTT wildcard characters —
    used here, some brokers refuse or disconnect the PUBLISH outright, and where they don't, every
    topic built from it (state/attributes/discovery) silently stops matching what a subscriber
    actually asked for. A space is not spec-illegal but no broker's own examples use one in a topic;
    treated as a mistake here too."""
    return bool(prefix) and not any(c in prefix for c in "#+ ")


def _enabled_sinks():
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute(
                "SELECT id, name, kind, url, credential, topic_prefix, retain, discovery FROM pr_sinks WHERE enabled=1"
            )
            return cur.fetchall()
    except Exception as e:
        logger.error(f"Presence: could not list sinks: {e}")
        return []
    finally:
        if db:
            db.close()


def _record_sink_error(sink_id, error):
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("UPDATE pr_sinks SET last_error=%s WHERE id=%s", (error[:300], sink_id))
        db.commit()
    except Exception as e:
        logger.error(f"Presence: could not record sink error: {e}")
    finally:
        if db:
            db.close()


def _clear_sink_error(sink_id):
    """v1.0.4 (Q101 c, found by system scenario 13) — nothing cleared `last_error` once a sink had
    one; a broker that had gone down and come back kept showing its old failure on the Presence
    page indefinitely, with no way to tell "still down" from "recovered days ago". Called after
    every send that does NOT raise; a no-op UPDATE (already NULL) is cheap and always correct."""
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("UPDATE pr_sinks SET last_error=NULL WHERE id=%s AND last_error IS NOT NULL", (sink_id,))
        db.commit()
    except Exception as e:
        logger.error(f"Presence: could not clear sink error: {e}")
    finally:
        if db:
            db.close()


# ── Transitions ───────────────────────────────────────────────────────────────


def _tracked_label_and_subnet(mac):
    """(label, owner subnet id) of the tracked row for `mac`; ("", None) when there is none or the lookup fails."""
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT label, subnet_id FROM pr_tracked WHERE mac=%s", (mac,))
            row = cur.fetchone()
            return (row["label"], row["subnet_id"]) if row else ("", None)
    except Exception:
        return "", None
    finally:
        if db:
            db.close()


_publish_queue = None
_publish_thread = None
_publish_lock = threading.Lock()


def _ensure_publish_worker():
    """Starts the plugin's own single publish-worker thread on the FIRST transition — never at
    register(), which must stay pure (v5.5.0). A sink send is up to 10 s of HTTP, or 10 s plus TLS
    and a CONNACK round trip for MQTT; running it inline on Jen's shared event-dispatcher thread
    (`_on_lease_event` runs there) stalled every other plugin's subscriber behind one unreachable
    broker, and risked overflowing the dispatcher's 1000-event queue during a lease storm."""
    global _publish_queue, _publish_thread
    with _publish_lock:
        if _publish_thread is not None and _publish_thread.is_alive():
            return
        _publish_queue = queue.Queue(maxsize=_PUBLISH_QUEUE_MAX)

        def _worker():
            while True:
                job = _publish_queue.get()
                if job is None:
                    _publish_queue.task_done()
                    return
                sink, mac, label, online, since_iso, ip, hostname = job
                try:
                    _send_to_sink(sink, mac, label, online, since_iso, ip, hostname)
                except Exception as e:
                    logger.warning(f"Presence: sink {sink.get('name')!r} failed for {mac}: {e}")
                    _record_sink_error(sink["id"], str(e)[:300])
                else:
                    _clear_sink_error(sink["id"])
                finally:
                    _publish_queue.task_done()

        _publish_thread = threading.Thread(target=_worker, name="presence-publish", daemon=True)
        _publish_thread.start()


def _queue_publish(sink, mac, label, online, since_iso, ip, hostname):
    _ensure_publish_worker()
    try:
        _publish_queue.put_nowait((sink, mac, label, online, since_iso, ip, hostname))
    except queue.Full:
        logger.warning(f"Presence: publish queue is full — dropping the update for sink {sink.get('name')!r} / {mac}")


def _apply_transition(mac, online, family=None):
    """The one place a transition is recorded and published, whichever
    signal (a lease event or the periodic neighbor pass) triggered
    it.

    `family` (1.4.0) is what the device was seen by ('ipv4', 'ipv6', 'ipv4+ipv6'), given only while IPv6 is on in Jen and only
    for a device that was SEEN: it is stored in `pr_state.seen_family` and said in the audit row. With None (IPv6 off, or a
    device going offline) the statement is the one of 1.3.1 and the column keeps what it held: the last family it was seen by."""
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            if family and online:
                cur.execute(
                    "INSERT INTO pr_state (mac, online, since, last_seen, misses, seen_family) "
                    "VALUES (%s, 1, UTC_TIMESTAMP(), UTC_TIMESTAMP(), 0, %s) "
                    "ON DUPLICATE KEY UPDATE online=VALUES(online), since=UTC_TIMESTAMP(), "
                    "last_seen=UTC_TIMESTAMP(), misses=0, seen_family=VALUES(seen_family)",
                    (mac, family),
                )
            else:
                cur.execute(
                    "INSERT INTO pr_state (mac, online, since, last_seen, misses) "
                    "VALUES (%s, %s, UTC_TIMESTAMP(), UTC_TIMESTAMP(), 0) "
                    "ON DUPLICATE KEY UPDATE online=VALUES(online), since=UTC_TIMESTAMP(), "
                    "last_seen=UTC_TIMESTAMP(), misses=0",
                    (mac, 1 if online else 0),
                )
        db.commit()
    except Exception as e:
        logger.error(f"Presence: could not record transition for {mac}: {e}")
        return False
    finally:
        if db:
            db.close()

    label, owner_subnet = _tracked_label_and_subnet(mac)
    ip, hostname = _current_ip_hostname(mac)
    since_iso = datetime.now(timezone.utc).isoformat()
    # v1.0.3 — queued to the plugin's own worker thread instead of sent inline here; see
    # _ensure_publish_worker.
    for sink in _enabled_sinks():
        _queue_publish(sink, mac, label, online, since_iso, ip, hostname)
    detail = "online" if online else "offline"
    if family and online:
        detail = f"online (seen by {FAMILY_WORDS.get(family, family)})"
    _audit("PRESENCE_TRANSITION", mac, detail)
    try:
        from jen.plugin_api import emit

        # v1.2.2: the event carries the tracking's OWNER subnet, so the owner-scoped user sees their own device go online and
        # offline in Timeline (it carried none: unrestricted viewers only). A row with no owner subnet stays unrestricted-only.
        emit("plugin.presence.transition", mac=mac, subnet_id=owner_subnet, detail="online" if online else "offline")
    except Exception as e:
        logger.warning(f"Presence: could not emit transition event: {e}")


def _tracked_macs():
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT mac FROM pr_tracked")
            return {r["mac"] for r in cur.fetchall()}
    except Exception as e:
        logger.error(f"Presence: could not list tracked macs: {e}")
        return set()
    finally:
        if db:
            db.close()


def _recorded_online(mac):
    """True / False for a device's recorded state, None when it has none yet."""
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT online FROM pr_state WHERE mac=%s", (mac,))
            row = cur.fetchone()
            return None if row is None else bool(row["online"])
    except Exception as e:
        logger.warning(f"Presence: could not read recorded state for {mac}: {e}")
        return None
    finally:
        if db:
            db.close()


def _has_active_lease(mac):
    """Does Kea still hold an active lease (state 0, not past its expiry - Jen's own definition of
    active) for this MAC? An unreadable lease store counts as "yes" (1.3.1): the caller then leaves the
    recorded state alone, and the next neighbor pass or lease event decides, rather than marking the client away."""
    try:
        if _leases4_of_mac(mac):
            return True
    except Exception as e:
        logger.warning(f"Presence: could not check {mac} for another active lease: {e}")
        return True
    # (1.4.0) while IPv6 is on in Jen an IPv6 lease kea-dhcp6 recorded this hardware address with is a lease too: the device is
    # still there. Unreadable counts as "yes", by the same rule. With IPv6 off nothing is asked.
    try:
        return bool(_ipv6_on() and _leases6_by_mac([mac]).get(mac))
    except Exception as e:
        logger.warning(f"Presence: could not check {mac} for an IPv6 lease: {type(e).__name__}")
        return True


# ── An expiry that was held back (1.4.1) ──────────────────────────────────────


def _held_by_ipv6(mac):
    """Was a `lease.expired` of `mac` held back by IPv6 alone? Only while IPv6 is on in Jen, and only when the IPv4 leases
    were read and there is none (an unreadable IPv4 store is 1.3.1's own rule: nothing is changed, nothing is remembered)."""
    try:
        return bool(_ipv6_on()) and not _leases4_of_mac(mac)
    except Exception as e:
        logger.warning(f"Presence: could not tell why the expiry of {mac} was held back: {type(e).__name__}")
        return False


def _held_write(sql, macs):
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            for mac in macs:
                cur.execute(sql, (mac,))
        db.commit()
    except Exception as e:
        logger.error(f"Presence: could not save a held-back lease expiry: {type(e).__name__}")
    finally:
        if db:
            db.close()


def _hold_expiry(mac):
    _held_write(
        "INSERT INTO pr_held (mac, held_at) VALUES (%s, UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE held_at=VALUES(held_at)",
        [mac],
    )


def _drop_held(macs):
    if macs:
        _held_write("DELETE FROM pr_held WHERE mac=%s", sorted(macs))


def _held_macs():
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT mac FROM pr_held")
            return {r["mac"] for r in cur.fetchall()}
    except Exception as e:
        logger.warning(f"Presence: could not read the held-back lease expiries: {type(e).__name__}")
        return set()
    finally:
        if db:
            db.close()


def _held_pass(tracked, seen, ipv6=True):
    """Look again at every held-back expiry. `tracked` is every tracked MAC, `seen` the ones this pass saw by a neighbor
    table. A hold ends when the device is no longer tracked, was seen, has an IPv4 lease again, or holds no lease in either
    family (then it goes offline). A lease store that cannot be read keeps the hold: "could not ask" is never "holds none".
    `ipv6` False (1.4.2: IPv6 was switched off in Jen) asks kea-dhcp6 nothing: the IPv4 lease alone decides, so the first pass
    that can read IPv4 empties the table."""
    held = _held_macs()
    if not held:
        return
    done = {mac for mac in held if mac not in tracked or mac in seen}
    waiting = sorted(held - done)
    if waiting:
        try:
            four = _leases4_of_macs(waiting)
            six = _leases6_by_mac(waiting) if ipv6 else {}
        except Exception as e:
            logger.warning(f"Presence: leases could not be read for a held-back expiry: {type(e).__name__}")
            _drop_held(done)
            return
        for mac in waiting:
            if (
                four.get(_mac_hex(mac))
                or not six.get(mac)
                and (_recorded_online(mac) is False or _apply_transition(mac, False) is not False)
            ):
                done.add(mac)
    _drop_held(done)


def _on_lease_event(event):
    # v1.2.0 - a lease event updates STATE only. `pr_tracked.subnet_id` is the OWNER subnet, written when the device is
    # tracked and changed only by an explicit, scoped move (`move_subnet`); the old `_refresh_subnet` re-filed it under the
    # client's current subnet on every event, so a device tracked in B was handed to A by its next lease and its label and
    # state showed to an A-scoped user - while the card, the page and untrack all judged on that column as if it were stored.
    mac = (event.get("mac") or "").lower()
    if not mac or mac not in _tracked_macs():
        return
    kind = event.get("kind")
    if kind == "lease.expired":
        # One lease ending is not the client leaving: a device that moved subnet, or holds a second lease,
        # is still there. Offline only when no active lease remains.
        if _has_active_lease(mac):
            if _held_by_ipv6(mac):
                _hold_expiry(mac)
            return
        online = False
    else:  # lease.new, or lease.ip_changed (the client is present, at a new address)
        online = True
        if _ipv6_on():
            _drop_held([mac])  # the IPv4 lease is back
    # A lease.new for a device already recorded online (a renewal is reported the same way) is not a
    # transition: publishing it again would re-send, re-audit and re-emit an unchanged state.
    if _recorded_online(mac) is online:
        return
    # the events are kea-dhcp4's: a device this brings online was seen by IPv4 (said only while IPv6 is on in Jen)
    _apply_transition(mac, online, "ipv4" if online and _ipv6_on() else None)


# ── Periodic neighbor-table pass ────────────────────────────────────────────


def _ip_binary():
    for candidate in ("ip", "/usr/sbin/ip", "/sbin/ip", "/bin/ip"):
        found = (
            shutil.which(candidate)
            if "/" not in candidate
            else (candidate if _os.access(candidate, _os.X_OK) else None)
        )
        if found:
            return found
    return None


def _local_networks(ip_bin):
    """The subnets the Jen host has an interface on, or None when they cannot be read."""
    try:
        result = subprocess.run([ip_bin, "-4", "-o", "addr", "show"], capture_output=True, text=True, timeout=10)
    except Exception as e:
        logger.warning(f"Presence: could not read the host's interface subnets: {e}")
        return None
    if result.returncode != 0:
        return None
    return parse_interface_networks(result.stdout)


def _tracked_subnets():
    """{mac: subnet_id} for every tracked device."""
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT mac, subnet_id FROM pr_tracked")
            return {r["mac"]: r["subnet_id"] for r in cur.fetchall()}
    except Exception as e:
        logger.error(f"Presence: could not list tracked subnets: {e}")
        return {}
    finally:
        if db:
            db.close()


def _local_macs(tracked, local_nets):
    """The subset of `tracked` whose ARP entries this host can see (see mac_is_local)."""
    subnets = _tracked_subnets()
    cidrs = {sid: info.get("cidr") for sid, info in _subnet_map().items()}
    ips = _current_ip_hostname_bulk(tracked)
    out = set()
    for mac in tracked:
        ip, _hostname = ips.get(mac, (None, None))
        # whether the device is on the Jen host's segment is a question about where it is NOW (its address; failing that
        # its current subnet), not about who owns the tracking: the owner subnet is only the last resort
        where = None if ip else _current_subnet_for_mac(mac)
        if where is None:
            where = subnets.get(mac)
        if mac_is_local(ip, cidrs.get(where), local_nets):
            out.add(mac)
    return out


def _send_probes(addresses):
    """One empty UDP datagram to the discard port of each address; returns the set of addresses whose datagram was sent (empty when
    none was). Nothing is read back and nothing needs to listen there: sending makes the kernel resolve the address, which is what
    asks the device whether it is still there. Needs no privilege and no extra program.

    v1.2.10 (BI8) - 1.2.9 and earlier returned a count, so the caller could not tell which addresses of a batch had been asked."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError as e:
        logger.warning(f"Presence: could not open a socket to probe with: {type(e).__name__}")
        return set()
    sent = set()
    try:
        sock.setblocking(False)
        for ip in addresses:
            try:
                sock.sendto(b"", (ip, _PROBE_PORT))
                sent.add(ip)
            except OSError:
                continue
    finally:
        sock.close()
    return sent


def probe_batch(addresses, last_asked, limit):
    """Pure: the at most `limit` of `addresses` to ask on this pass - the distinct addresses, the one asked longest ago first.

    `last_asked` maps an address to the number of the pass that last asked it; it is read, never changed. An address that was never
    asked goes first, then the one asked longest ago; addresses asked on the same pass go in numeric order (`10.0.0.9` before
    `10.0.0.11`).

    v1.2.8 (BG4) - 1.2.7 kept a position in the ordered list and moved it on by `limit` each pass. The list changes length from pass
    to pass, so the position meant a different device each time: with the unseen set alternating between 187 and 126 devices one
    device was asked twice in 200 passes. Ordering by when each address was last asked does not depend on what the other addresses
    do. (1.2.6 sorted the addresses as text and took the first 64, the same 64 on every pass.)"""

    def order(ip):
        # (1.4.0) an IPv6 address (with or without '%interface') sorts by its number too, after every IPv4 one; the IPv4 order
        # is the one of 1.2.8. `int(part)` over the dotted parts raised on an IPv6 address.
        try:
            addr = ipaddress.ip_address(str(ip).split("%", 1)[0])
            number = (addr.version, int(addr), str(ip))
        except ValueError:
            number = (9, 0, str(ip))
        return last_asked.get(ip, -1), number

    return sorted(set(addresses), key=order)[:limit]


# v1.2.8 (BG4) - "pass" counts the passes that reached the batch and "asked" is {address: the pass that last asked it}. In memory
# only: a restart starts again with nobody asked. "asked" is kept to `_ASKED_KEEP` addresses, the ones asked longest ago dropped first.
_probe_rotation = {"pass": 0, "asked": {}}
_ASKED_KEEP = 4096


def _confirmed_by_probe(ip_bin, macs):
    """v1.2.6 (PR-1) - `(confirmed, waiting)`: the subset of `macs` that answer when asked, and (v1.2.7) the subset that hold a lease
    and were NOT asked on this pass because the batch was full. The first read of the neighbor table shows a device only when the Jen
    host itself exchanged traffic with it in the last half minute or so; a phone at home that Jen never talks to is STALE or absent, so
    it missed every pass, was published offline after three, and a lease renewal (which is no event) never brought it back. Each such
    device that holds a lease is sent one datagram, the kernel asks it by ARP, and after `_PROBE_WAIT_S` the table is read again: only a
    REACHABLE entry with the device's own MAC counts. A device with no current lease has no address to ask and is a miss as before.
    At most `_PROBE_MAX` are asked a pass (`probe_batch`); a device that is `waiting` is neither seen nor missed on this pass.

    v1.2.9 (BH3) - when the question could not be put (`_send_probes` sent nothing) or its answer could not be read (the neighbor read
    after it raised or failed), nobody was asked, and that is not "nobody answered": every device is `waiting`, the ones past the
    batch and the ones with no lease included, so no miss is counted on this pass. 1.2.6 to 1.2.8 returned two empty sets here, which
    counted a miss for every unseen device and after three such passes published all of them offline.

    v1.2.10 (BI8) - the same for ONE device whose datagram could not be sent while others of the batch could: it was not asked, so it
    is `waiting` and takes no miss on this pass. 1.2.9 and earlier counted it as asked and not answering whenever at least one datagram
    of the batch went out. Its address is still stamped with the pass, like the rest of the batch, so it waits its turn like the rest.

    v1.2.8 (BG2) - when the lease lookup FAILED (Kea's database away) nobody can be asked, and that is not "no device holds a lease":
    every device is `waiting`, so no miss is counted on this pass. 1.2.7 counted a miss for all of them and after three passes
    published every device offline, the ones that would have answered included.

    v1.2.8 (BG4) - the batch is the addresses asked longest ago (`probe_batch`). An address is stamped with the number of this pass
    only after `_send_probes` reported that something was sent, so a pass that could send nothing uses up nobody's turn."""
    try:
        leases = _current_ip_hostname_bulk(macs, strict=True)
    except _LeaseLookupFailed:
        logger.warning("Presence: the lease lookup failed - no device is counted as missed on this pass")
        return set(), set(macs)
    by_mac = {mac: ip for mac, (ip, _hostname) in leases.items() if ip}
    _probe_rotation["pass"] += 1
    asked_at = _probe_rotation["asked"]
    addresses = probe_batch(by_mac.values(), asked_at, _PROBE_MAX)
    if not addresses:
        return set(), set()
    sent = _send_probes(addresses)
    if not sent:
        logger.warning("Presence: the probe could not be sent - no device is counted as missed on this pass")
        return set(), set(macs)
    if len(sent) < len(addresses):
        logger.warning(
            f"Presence: the probe could not be sent to {len(addresses) - len(sent)} of {len(addresses)} addresses - "
            "those devices are not counted as missed on this pass"
        )
    for ip in addresses:
        asked_at[ip] = _probe_rotation["pass"]
    if len(asked_at) > _ASKED_KEEP:
        for ip in sorted(asked_at, key=asked_at.get)[: len(asked_at) - _ASKED_KEEP]:
            del asked_at[ip]
    time.sleep(_PROBE_WAIT_S)
    try:
        result = subprocess.run([ip_bin, "-4", "neigh", "show"], capture_output=True, text=True, timeout=10)
    except Exception as e:
        logger.warning(
            f"Presence: could not read the neighbor table after the probe - no device is counted as missed on this pass: {e}"
        )
        return set(), set(macs)
    if result.returncode != 0:
        logger.warning(
            "Presence: the neighbor table could not be read after the probe - no device is counted as missed on this pass"
        )
        return set(), set(macs)
    asked = set(sent)
    return confirmed_macs(result.stdout) & set(macs), {mac for mac, ip in by_mac.items() if ip not in asked}


def _ipv4_pass(ip_bin, tracked):
    """The IPv4 half of a pass, as 1.3.1 ran it: None when it says nothing about anybody (the host's subnets could not be read,
    no tracked device is on one of them, the neighbor table could not be read), else `{"local", "seen", "waiting"}`."""
    local_nets = _local_networks(ip_bin)
    if not local_nets:
        # Without the host's own subnets a miss cannot be told from "not on my segment": count none.
        logger.warning("Presence: could not determine the host's interface subnets — skipping this neighbor pass")
        return None
    # Only a device on a segment this host has an interface on can ever appear in its neighbor table.
    # For every other device the state follows lease events alone.
    tracked = _local_macs(tracked, local_nets)
    if not tracked:
        return None
    try:
        result = subprocess.run([ip_bin, "-4", "neigh", "show"], capture_output=True, text=True, timeout=10)
    except Exception as e:
        logger.warning(f"Presence: could not read the neighbor table: {e}")
        return None
    seen_by_mac = parse_neighbor_table(result.stdout if result.returncode == 0 else "")
    unseen = [mac for mac in tracked if not seen_by_mac.get(mac)]
    waiting = set()
    if unseen:
        confirmed, waiting = _confirmed_by_probe(ip_bin, unseen)
        for mac in confirmed:
            seen_by_mac[mac] = True
    # v1.2.7 - a device that was not asked on this pass (more unseen devices than one pass asks) is neither seen nor missed:
    # its state and its miss count stay as they are until its turn. A miss is counted only for a device that was asked.
    # v1.2.8 (BG2) - the same when the lease lookup failed: every unseen device waits, and only the seen ones are written.
    # v1.2.9 (BH3) - and the same when the probe could not be sent or the neighbor table could not be read after it.
    return {"local": set(tracked), "seen": {mac for mac in tracked if seen_by_mac.get(mac)}, "waiting": set(waiting)}


def _read_neighbors6(ip_bin):
    """`ip -6 neigh show` on the Jen host, parsed, or None when it could not be read. List arguments, no shell, no privilege: the
    same read as the IPv4 one."""
    try:
        result = subprocess.run([ip_bin, "-6", "neigh", "show"], capture_output=True, text=True, timeout=10)
    except Exception as e:
        logger.warning(f"Presence: could not read the IPv6 neighbor table: {type(e).__name__}")
        return None
    if result.returncode != 0:
        logger.warning("Presence: the IPv6 neighbor table could not be read")
        return None
    return parse_neighbor_entries6(result.stdout)


def _local_networks6(ip_bin):
    """The IPv6 prefixes the Jen host has an address in; [] when they cannot be read (then a lease alone places nobody)."""
    try:
        result = subprocess.run([ip_bin, "-6", "-o", "addr", "show"], capture_output=True, text=True, timeout=10)
    except Exception as e:
        logger.warning(f"Presence: could not read the host's IPv6 prefixes: {type(e).__name__}")
        return []
    return parse_interface_networks6(result.stdout) if result.returncode == 0 else []


def _seen_by_ipv6_before(tracked):
    """The tracked devices recorded online and last seen by IPv6: this host could see them by IPv6, so their absence is a miss."""
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT mac FROM pr_state WHERE online=1 AND seen_family IN ('ipv6', 'ipv4+ipv6')")
            return {r["mac"] for r in cur.fetchall()} & set(tracked)
    except Exception as e:
        logger.warning(f"Presence: could not read which devices were seen by IPv6: {type(e).__name__}")
        return set()
    finally:
        if db:
            db.close()


def _send_probes6(addresses):
    """`_send_probes` for IPv6: one empty UDP datagram to the discard port of each address ('fe80::1%eth0' names its interface),
    which makes the kernel ask the device by neighbor discovery. Returns the addresses whose datagram was sent. Unicast only."""
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    except OSError as e:
        logger.warning(f"Presence: could not open an IPv6 socket to probe with: {type(e).__name__}")
        return set()
    sent = set()
    try:
        sock.setblocking(False)
        for text in addresses:
            try:
                info = socket.getaddrinfo(
                    text, _PROBE_PORT, socket.AF_INET6, socket.SOCK_DGRAM, 0, socket.AI_NUMERICHOST
                )
                if ipaddress.IPv6Address(info[0][4][0].split("%", 1)[0]).is_multicast:
                    continue
                sock.sendto(b"", info[0][4])
                sent.add(text)
            except (OSError, ValueError):
                continue
    finally:
        sock.close()
    return sent


def _ipv6_pass(ip_bin, tracked):
    """(1.4.0) The IPv6 half of a pass, run only while IPv6 is on in Jen: None when it says nothing about anybody (IPv6 is off,
    or the IPv6 neighbor table could not be read), else `{"local", "seen", "waiting"}` like the IPv4 half.

    `local` is the devices this host can judge by IPv6: one with an entry in the IPv6 neighbor table (whatever its state), one
    whose kea-dhcp6 lease is in a prefix the host has an address in, and one recorded online and last seen by IPv6. `seen` is
    the ones with an entry the kernel is sure of (REACHABLE, DELAY, PROBE) and the ones that answered when asked. The ones not
    seen are asked once at the addresses the table and their leases give (`probe_targets6`, at most `_PROBE_MAX` a pass, the
    ones asked longest ago first), and after `_PROBE_WAIT_S` only a REACHABLE entry counts. `waiting` is the ones that could
    not be asked: past the batch, the datagram not sent, the table unreadable after the probe, or the lease read failed and the
    table holds no address for them. A device with no address at all to ask is a miss, as by IPv4."""
    try:
        if not _ipv6_on():
            return None
    except Exception as e:
        logger.warning(f"Presence: could not ask whether IPv6 is on: {type(e).__name__}")
        return None
    entries = _read_neighbors6(ip_bin)
    if entries is None:
        return None
    tracked = set(tracked)
    entries = [e for e in entries if e["mac"] in tracked]
    seen = {e["mac"] for e in entries if e["state"] in _SEEN_STATES}
    leases, leases_read = {}, True
    try:
        leases = _leases6_by_mac(tracked)
    except Exception as e:
        logger.warning(f"Presence: kea-dhcp6's leases could not be read on this pass: {type(e).__name__}")
        leases_read = False
    nets = _local_networks6(ip_bin) if leases else []
    on_prefix = set()
    for mac, rows in leases.items():
        for row in rows:
            try:
                addr = ipaddress.IPv6Address(row["address"])
            except ValueError:
                continue
            if row.get("lease_type") != "IA_PD" and any(addr in net for net in nets):
                on_prefix.add(mac)
    local = {e["mac"] for e in entries} | on_prefix | _seen_by_ipv6_before(tracked)
    unseen = local - seen
    waiting = set()
    if unseen:
        targets = probe_targets6([e for e in entries if e["mac"] in unseen], {m: leases.get(m, []) for m in unseen})
        if not leases_read:
            waiting |= {mac for mac in unseen if not targets.get(mac)}
        _probe_rotation["pass"] += 1
        asked_at = _probe_rotation["asked"]
        batch = probe_batch([a for mac in unseen for a in targets.get(mac, [])], asked_at, _PROBE_MAX)
        sent = _send_probes6(batch) if batch else set()
        for text in batch:
            asked_at[text] = _probe_rotation["pass"]
        if batch and not sent:
            logger.warning(
                "Presence: the IPv6 probe could not be sent - no device is counted as missed by IPv6 on this pass"
            )
            waiting |= unseen
        elif batch:
            time.sleep(_PROBE_WAIT_S)
            after = _read_neighbors6(ip_bin)
            if after is None:
                waiting |= unseen
            else:
                seen |= {e["mac"] for e in after if e["state"] == "REACHABLE" and e["mac"] in unseen}
                waiting |= {mac for mac in unseen if targets.get(mac) and not (set(targets[mac]) & sent)}
    return {"local": local, "seen": seen, "waiting": waiting - seen}


def _neighbor_tick():
    tracked = _tracked_macs()
    if not tracked:
        return
    seen = _neighbor_pass(tracked)
    # 1.4.2: a hold outlives the switch. With IPv6 off nothing of IPv6 is asked, and what was held is judged on IPv4 alone.
    _held_pass(tracked, seen, ipv6=bool(_ipv6_on()))


def _neighbor_pass(tracked):
    """The pass over the neighbor tables. Returns the tracked MACs it saw."""
    ip_bin = _ip_binary()
    if not ip_bin:
        logger.warning("Presence: no 'ip' binary found — skipping this neighbor pass")
        return set()
    four = _ipv4_pass(ip_bin, tracked)
    # (1.4.0) the IPv6 half: None while IPv6 is off in Jen, and then the pass is the IPv4 one of 1.3.1, statement for statement
    six = _ipv6_pass(ip_bin, tracked)
    tracked, seen_by = combine_passes(four, six)
    if not tracked:
        return set()

    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            # `tracked` is never empty here — the early return above
            # already handles that case.
            placeholders = ",".join(["%s"] * len(tracked))
            cur.execute(
                f"SELECT mac, online, misses FROM pr_state WHERE mac IN ({placeholders})",  # nosec B608 - only `%s` placeholders are interpolated; every value is bound
                tuple(tracked),
            )
            states = {r["mac"]: r for r in cur.fetchall()}
    except Exception as e:
        logger.error(f"Presence: could not read state for the neighbor pass: {e}")
        return set(seen_by)
    finally:
        if db:
            db.close()

    transitions = []
    updates = []
    for mac in tracked:
        row = states.get(mac)
        state = "online" if (row and row["online"]) else "offline"
        misses = row["misses"] if row else 0
        seen = mac in seen_by
        new_state, new_misses, transitioned = next_presence_state(state, misses, seen)
        if transitioned:
            transitions.append((mac, new_state == "online"))
        elif new_misses != misses:
            updates.append((mac, new_misses))

    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            for mac, new_misses in updates:
                cur.execute("UPDATE pr_state SET misses=%s WHERE mac=%s", (new_misses, mac))
            for mac in tracked:
                if mac in seen_by and not any(t[0] == mac for t in transitions):
                    if six is None:
                        cur.execute("UPDATE pr_state SET last_seen=UTC_TIMESTAMP() WHERE mac=%s", (mac,))
                    else:
                        cur.execute(
                            "UPDATE pr_state SET last_seen=UTC_TIMESTAMP(), seen_family=%s WHERE mac=%s",
                            (seen_by[mac], mac),
                        )
        db.commit()
    except Exception as e:
        logger.error(f"Presence: could not save neighbor-pass misses: {e}")
    finally:
        if db:
            db.close()

    for mac, online in transitions:
        _apply_transition(mac, online, seen_by.get(mac) if six is not None else None)
    return set(seen_by)


# ── Investigation provider (v1.1.0, Jen 5.68.0) ──────────────────────────────


def in_scope(subnet_id, accessible_subnet_ids, all_subnets):
    """Pure: may a caller with this scope see something whose subnet is `subnet_id`? An unrestricted caller may; a
    restricted one only for a subnet in its own set - and a subnet of None ("no attributable subnet") is for unrestricted
    callers only, never read as allow."""
    if all_subnets:
        return True
    return subnet_id is not None and subnet_id in set(accessible_subnet_ids or ())


def _when(value):
    if hasattr(value, "strftime"):
        return value.strftime("%Y-%m-%d %H:%M UTC")
    return str(value) if value else ""


def subnet_label(subnet_id, subnet_map):
    """Pure: a subnet's name for a person ("Servers (10.0.1.0/24)"), its CIDR alone when it has no name, "" when Jen does not
    know it."""
    info = (subnet_map or {}).get(subnet_id)
    if not info:
        return ""
    name, cidr = info.get("name") or "", info.get("cidr") or ""
    return f"{name} ({cidr})" if name and cidr else name or cidr


def now_in(current_subnet_id, stored_subnet_id, subnet_map, accessible_subnet_ids, all_subnets):
    """Pure: where the client is NOW, as a fact to show beside a tracked row saved in `stored_subnet_id` - "" when there is
    nothing to add (it is still there, Jen does not know, or the caller may not see that subnet: naming a subnet is access to
    it, so a hidden one is simply not said). It is only ever shown; what the caller may see of the tracked row was decided on
    the stored subnet before this is asked."""
    if current_subnet_id is None or current_subnet_id == stored_subnet_id:
        return ""
    if not in_scope(current_subnet_id, accessible_subnet_ids, all_subnets):
        return ""
    return subnet_label(current_subnet_id, subnet_map)


def investigation_card(tracked, sink_names=None, now_in_label=""):
    """Pure: the Investigation page's card from this MAC's tracked row (joined with its state), or None when it is not
    tracked. `sink_names` is None when the caller may not see where presence is published (sinks are an admin's), else the
    names of the enabled sinks - names only, never an address or a credential."""
    if not tracked:
        return None
    label = tracked.get("label") or ""
    online = tracked.get("online")
    if online is None:
        summary = "Tracked, with no state recorded yet"
        state = "no state yet"
    elif online:
        summary = "Online" + (f" since {_when(tracked.get('since'))}" if tracked.get("since") else "")
        state = "online"
    else:
        summary = "Offline" + (f", last seen {_when(tracked.get('last_seen'))}" if tracked.get("last_seen") else "")
        state = "offline"
    rows = [{"label": "State", "value": state}]
    if label:
        rows.insert(0, {"label": "Tracked as", "value": label})
    if tracked.get("since"):
        rows.append({"label": "In this state since", "value": _when(tracked["since"])})
    if tracked.get("last_seen"):
        rows.append({"label": "Last seen", "value": _when(tracked["last_seen"])})
    if sink_names is not None:
        rows.append(
            {"label": "Published to", "value": ", ".join(sink_names) if sink_names else "no enabled destination"}
        )
    if now_in_label:
        rows.append({"label": "Now in", "value": now_in_label})
    return {"summary": summary, "status": "ok", "rows": rows}


def _tracked_for_mac(mac):
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute(
                "SELECT t.label, t.subnet_id, s.online, s.since, s.last_seen "
                "FROM pr_tracked t LEFT JOIN pr_state s ON s.mac = t.mac WHERE t.mac=%s",
                (mac,),
            )
            return cur.fetchone()
    finally:
        if db:
            db.close()


def _enabled_sink_names():
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT name FROM pr_sinks WHERE enabled=1 ORDER BY name LIMIT 10")
            return [r["name"] for r in cur.fetchall()]
    finally:
        if db:
            db.close()


def _investigate(subject, accessible_subnet_ids, all_subnets):
    """The Investigation page's card for the client Jen resolved. A tracked row is a STORED object, so it is judged by its own
    stored subnet (v1.1.1): the subnet the client is in now is shown ("Now in ...") when the caller may see it, and never
    widens anything - a row tracked in a subnet the caller cannot see is not shown just because the client has since moved
    into one they can. A row with no subnet is for an unrestricted caller only. Where presence is published is shown to an
    admin only."""
    mac = _normalize_mac(getattr(subject, "mac", "") or "")
    if not mac:
        return None
    tracked = _tracked_for_mac(mac)
    if not tracked:
        return None
    stored = tracked.get("subnet_id")
    if not in_scope(stored, accessible_subnet_ids, all_subnets):
        return None
    try:
        where_now = now_in(_current_subnet_for_mac(mac), stored, _subnet_map(), accessible_subnet_ids, all_subnets)
    except Exception as e:
        # only the "Now in" fact is lost: the tracked row itself was already judged on its own subnet above
        logger.error(f"Presence: could not work out where {mac} is now: {e}")
        where_now = ""
    card = investigation_card(tracked, _enabled_sink_names() if is_admin_or_above() else None, where_now)
    card["href"] = "/management/presence"
    return card


# ── Routes: page ────────────────────────────────────────────────────────────


def _tracked_rows():
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute(
                "SELECT t.mac, t.label, t.subnet_id, s.online, s.since, s.last_seen, s.seen_family "
                "FROM pr_tracked t LEFT JOIN pr_state s ON s.mac = t.mac ORDER BY t.label, t.mac"
            )
            return cur.fetchall()
    except Exception as e:
        logger.error(f"Presence: index error: {e}")
        return []
    finally:
        if db:
            db.close()


def _mark_lease_based(rows):
    """Add `lease_based` to each row: True when the device is not on a segment the Jen host has an
    interface on, so its state follows lease events only. None (unknown) when the host's own subnets
    cannot be read — the page then says nothing rather than guess."""
    ip_bin = _ip_binary()
    local_nets = _local_networks(ip_bin) if ip_bin else None
    if not local_nets:
        for r in rows:
            r["lease_based"] = None
        return rows
    local = _local_macs({r["mac"] for r in rows}, local_nets)
    for r in rows:
        r["lease_based"] = r["mac"] not in local
    return rows


IPV6_UNREAD = "kea-dhcp6's leases could not be read, so no IPv6 address is shown; the details are in Jen's log."


def _ipv6_view(rows):
    """(1.4.0) What the page shows of IPv6, or None while IPv6 is off in Jen (nothing is asked and the page is the page of
    1.3.1). Each row gets `ip6` (the addresses of its IPv6 leases in the IPv6 subnets the caller may see, compressed: an address
    in a subnet they may not see is left out, as a row of that subnet would be) and `seen_words` (what an online device was
    last seen by). A device last seen by IPv6 is not "lease-based". Returns `{"unread": the sentence when kea-dhcp6's leases
    could not be read, else ""}`."""
    if not _ipv6_on():
        return None
    unread = ""
    try:
        leases = _leases6_by_mac([r["mac"] for r in rows])
    except Exception as e:
        logger.warning(f"Presence: kea-dhcp6's leases could not be read for the page: {type(e).__name__}")
        leases, unread = {}, IPV6_UNREAD
    for r in rows:
        shown = []
        for lease in leases.get(r["mac"], []):
            if lease.get("lease_type") == "IA_PD" or not _can6(lease.get("subnet_id")):
                continue
            try:
                text = str(ipaddress.IPv6Address(lease["address"]))
            except ValueError:
                continue
            if text not in shown:
                shown.append(text)
        r["ip6"] = shown
        family = r.get("seen_family") or ""
        r["seen_words"] = FAMILY_WORDS.get(family, "") if r.get("online") else ""
        if "ipv6" in family and r.get("lease_based"):
            r["lease_based"] = False
    return {"unread": unread}


def _sink_rows():
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute(
                "SELECT id, name, kind, url, topic_prefix, retain, discovery, enabled, last_error FROM pr_sinks ORDER BY name"
            )
            return cur.fetchall()
    except Exception as e:
        logger.error(f"Presence: sink list error: {e}")
        return []
    finally:
        if db:
            db.close()


def _where_now(mac, owner_subnet_id, subnet_map):
    """Where the device is NOW, as text, for a row owned by `owner_subnet_id` - "" when it is still there, is not known, or is a
    subnet the caller may not see (naming a subnet is access to it). Derived at read time and only ever shown."""
    try:
        current = _current_subnet_for_mac(mac)
    except Exception as e:
        logger.error(f"Presence: could not work out where {mac} is now: {e}")
        return ""
    if current is None or current == owner_subnet_id or not _can(current):
        return ""
    return subnet_label(current, subnet_map)


def move_refusal(old_subnet_id, new_subnet_id, can, subnet_map):
    """Pure: why a tracked device may NOT be moved from the owner subnet `old_subnet_id` to `new_subnet_id`, or "". The caller
    needs BOTH subnets (the device is theirs, and so is where it is going); the target must be a subnet Jen knows; moving a
    device to the subnet it already has is not a move. `can` is the caller's predicate on a subnet id (None is never allow)."""
    if not can(old_subnet_id):
        return "Device not found."
    if new_subnet_id not in (subnet_map or {}) or not can(new_subnet_id):
        return "That subnet is not available to you."
    if new_subnet_id == old_subnet_id:
        return "That device already belongs to that subnet."
    return ""


@bp.route("/")
@login_required
def index():
    # v1.2.0 - judged on the OWNER subnet (`pr_tracked.subnet_id`), which only a track or an explicit move writes; where the
    # device is now is derived here and shown only when the caller may see that subnet
    rows = [r for r in _tracked_rows() if _can(r["subnet_id"])]
    subnet_map = _subnet_map()
    for r in rows:
        sid = r["subnet_id"]
        r["subnet_name"] = subnet_map.get(sid, {}).get("name", "") if sid else ""
        r["now_in"] = _where_now(r["mac"], sid, subnet_map)
    rows = _mark_lease_based(rows)
    v6 = _ipv6_view(rows)
    move_choices = (
        [
            {"id": sid, "name": info.get("name") or info.get("cidr") or str(sid)}
            for sid, info in subnet_map.items()
            if _can(sid)
        ]
        if is_admin_or_above()
        else []
    )
    return render_template(
        "presence/index.html",
        rows=rows,
        move_choices=move_choices,
        sinks=_sink_rows() if is_admin_or_above() else [],
        candidates=_candidate_hosts() if is_admin_or_above() else [],
        is_admin=is_admin_or_above(),
        is_superadmin=is_superadmin(),
        v6=v6,
    )


LOOKUP_REFUSAL = "Could not check the existing record — nothing was changed."
# v1.2.4 - ONE refusal for "a tracked row the caller may not see" and "a MAC that is in no subnet the caller may see": 1.2.3 had two
# sentences, and neither was true of a MAC the caller CAN see that merely has a hidden tracked row ("not on a subnet you can access"),
# so the pair was a way to learn which MACs are tracked in a subnet one is not allowed to see. It says nothing about the MAC.
NOT_YOURS = "That tracked entry is not yours to change."
CHANGED_UNDERFOOT = "That device changed while you were saving it — nothing was changed. Try again."


class _LookupFailed(Exception):
    """The existence lookup itself raised: the third outcome, neither 'found' nor 'not found' (v1.2.1)."""


def _open_txn():
    """(db, cur) for one judge-and-write transaction. Not being able to reach the database at all is a FAILED lookup too (the third
    outcome): raises _LookupFailed, never a bare driver error the route would call 'could not track'."""
    db = None
    try:
        db = _get_db()
        return db, db.cursor()
    except Exception as e:
        if db:
            db.close()
        raise _LookupFailed(str(e)) from e


def _lock_tracked(cur, mac):
    """The pr_tracked row for `mac` read FOR UPDATE inside the caller's transaction (found), or None (the lookup worked and there is
    no such row). Raises _LookupFailed when the SELECT raises - three states, never two (v1.2.1): a lookup that raises is not "absent".
    Reading it FOR UPDATE (v1.2.2) is what makes the judgement and the write one transaction: nobody can change or create the row
    until this request commits, so what was judged is what is written."""
    try:
        cur.execute("SELECT mac, subnet_id FROM pr_tracked WHERE mac=%s FOR UPDATE", (mac,))
        return cur.fetchone()
    except Exception as e:
        raise _LookupFailed(str(e)) from e


def _save_tracked(db, cur, mac, label, added_by):
    """Judge and write one tracked row in ONE transaction (v1.2.2). Returns ("ok", "") or ("refused", the flash text); the caller commits
    or rolls back. Raises _LookupFailed when the first SELECT raises.

    The OWNER subnet is the MAC's own at the moment it is tracked, worked out here. An existing row is authorised on ITS subnet first and
    only its label is ever changed (`UPDATE ... WHERE mac=%s AND subnet_id <=> owner` - the owner that was judged, the count checked);
    the owner subnet moves only through `move_subnet`. A new row is a plain INSERT, never `ON DUPLICATE KEY UPDATE`: if another request
    created it first (1062, or a deadlock 1213 between two inserts of one MAC) the row that WON is locked and judged again."""
    for attempt in (1, 2):
        existing = _lock_tracked(cur, mac)
        if existing is not None:
            owner = existing["subnet_id"]
            if not _can(owner):
                return "refused", NOT_YOURS
            cur.execute("UPDATE pr_tracked SET label=%s WHERE mac=%s AND subnet_id <=> %s", (label, mac, owner))
            if cur.rowcount == 1:
                return "ok", ""
            # 0 rows: the label was already this (MySQL counts CHANGED rows), or the row is no longer the one that was judged.
            # Look again under the lock this transaction holds; only the same owner is a success.
            again = _lock_tracked(cur, mac)
            if again is not None and again["subnet_id"] == owner:
                return "ok", ""
            return "refused", CHANGED_UNDERFOOT
        subnet_id = _current_subnet_for_mac(mac)
        if not _can(subnet_id):
            return "refused", NOT_YOURS
        try:
            cur.execute(
                "INSERT INTO pr_tracked (mac, label, subnet_id, added_by) VALUES (%s, %s, %s, %s)",
                (mac, label, subnet_id, added_by),
            )
            return "ok", ""
        except Exception as e:
            code = getattr(e, "args", (None,))[0]
            if attempt == 1 and code in (1062, 1213):
                if code == 1213:
                    db.rollback()  # InnoDB already rolled the deadlock victim back
                continue  # another request created it first: lock and judge the row that won
            raise
    return "refused", CHANGED_UNDERFOOT


def _track(mac, label, source):
    """Track `mac` (or relabel it if it is already tracked). Returns a refusal message, or "".
    One transaction (`_save_tracked`): the row is read FOR UPDATE, judged on ITS subnet, and written under that owner. The upsert
    this replaced overwrote `subnet_id`, so a scoped admin who knew a hidden device's MAC could re-track it into their own subnet and
    read its state; the owner subnet moves only through `move_subnet`."""
    db = None
    try:
        try:
            db, cur = _open_txn()
            outcome, refusal = _save_tracked(db, cur, mac, label, current_user.username)
        except _LookupFailed as e:
            logger.warning(f"Presence: could not check for an existing tracked row for {mac}: {e}")
            return LOOKUP_REFUSAL
        if outcome != "ok":
            db.rollback()
            return refusal
        db.commit()
        _audit("PRESENCE_TRACK", mac, f"label={label}{source}")
    finally:
        if db:
            db.close()
    return ""


@bp.route("/track", methods=["POST"])
@login_required
@require_write(_VIEWER_MESSAGE, "presence.index")
def track():
    mac = _normalize_mac(request.form.get("mac", ""))
    if not mac:
        flash("Invalid MAC address.", "error")
        return redirect(url_for("presence.index"))
    label = request.form.get("label", "").strip()[:100]
    try:
        refusal = _track(mac, label, "")
    except Exception as e:
        logger.error(f"Presence: could not track {mac}: {e}")
        flash(f"Could not track {mac}; the details are in Jen's log.", "error")
        return redirect(url_for("presence.index"))
    if refusal:
        flash(refusal, "error")
    else:
        flash(f"Now tracking {label or mac}.", "success")
    return redirect(url_for("presence.index"))


@bp.route("/move/<mac>", methods=["POST"])
@login_required
@require_write(_VIEWER_MESSAGE, "presence.index")
def move_subnet(mac):
    """Re-file a tracked device under another subnet - the ONLY way its owner subnet changes after it is tracked (v1.2.0). The
    caller must be able to see both the subnet it is in and the one it is going to; the move is audited with both."""
    mac = _normalize_mac(mac)
    if not mac:
        flash("Device not found.", "error")
        return redirect(url_for("presence.index"))
    try:
        target = int(request.form.get("subnet_id", ""))
    except (TypeError, ValueError):
        target = None
    db = None
    try:
        # v1.2.2: ONE transaction - the row is read FOR UPDATE, judged (both subnets), and moved with the judged owner as a
        # predicate, the count checked
        try:
            db, cur = _open_txn()
            row = _lock_tracked(cur, mac)
        except _LookupFailed as e:
            logger.warning(f"Presence: could not check for an existing tracked row for {mac}: {e}")
            flash(LOOKUP_REFUSAL, "error")
            return redirect(url_for("presence.index"))
        if row is None:
            db.rollback()
            flash("Device not found.", "error")
            return redirect(url_for("presence.index"))
        refusal = move_refusal(row["subnet_id"], target, _can, _subnet_map())
        if refusal:
            db.rollback()
            flash(refusal, "error")
            return redirect(url_for("presence.index"))
        cur.execute(
            "UPDATE pr_tracked SET subnet_id=%s WHERE mac=%s AND subnet_id <=> %s", (target, mac, row["subnet_id"])
        )
        if cur.rowcount != 1:
            db.rollback()
            flash(CHANGED_UNDERFOOT, "error")
            return redirect(url_for("presence.index"))
        db.commit()
        flash("Moved.", "success")
        _audit("PRESENCE_MOVE", mac, f"subnet_id {row['subnet_id']} -> {target}")
    except Exception as e:
        logger.error(f"Presence: could not move {mac}: {e}")
        flash(f"Could not move {mac}; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()
    return redirect(url_for("presence.index"))


@bp.route("/untrack/<mac>", methods=["POST"])
@login_required
@require_write(_VIEWER_MESSAGE, "presence.index")
def untrack(mac):
    mac = _normalize_mac(mac)
    if not mac:
        flash("Device not found.", "error")
        return redirect(url_for("presence.index"))
    db = None
    try:
        # v1.2.2: ONE transaction - read FOR UPDATE, judged on the row's own subnet, deleted under the judged owner, count checked
        try:
            db, cur = _open_txn()
            row = _lock_tracked(cur, mac)
        except _LookupFailed as e:
            logger.warning(f"Presence: could not check for an existing tracked row for {mac}: {e}")
            flash(LOOKUP_REFUSAL, "error")
            return redirect(url_for("presence.index"))
        if row is None or not _can(row["subnet_id"]):
            db.rollback()
            flash("Device not found.", "error")
            return redirect(url_for("presence.index"))
        cur.execute("DELETE FROM pr_tracked WHERE mac=%s AND subnet_id <=> %s", (mac, row["subnet_id"]))
        if cur.rowcount != 1:
            db.rollback()
            flash(CHANGED_UNDERFOOT, "error")
            return redirect(url_for("presence.index"))
        cur.execute("DELETE FROM pr_state WHERE mac=%s", (mac,))
        if _ipv6_on():
            cur.execute("DELETE FROM pr_held WHERE mac=%s", (mac,))
        db.commit()
        flash("No longer tracked.", "success")
        _audit("PRESENCE_UNTRACK", mac, "untracked")
    except Exception as e:
        logger.error(f"Presence: could not untrack {mac}: {e}")
        flash(f"Could not untrack {mac}; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()
    return redirect(url_for("presence.index"))


# ── Row action target: "Track presence" (lease, device rows) ────────────────


@bp.route("/track-row", methods=["POST"])
@login_required
@require_write(_VIEWER_MESSAGE, "presence.index")
def track_from_row():
    mac = _normalize_mac(request.args.get("mac", ""))
    if not mac:
        flash("Invalid MAC address.", "error")
        return redirect(url_for("presence.index"))
    hostname = request.args.get("hostname", "").strip()[:100]
    # a `subnet_id` in the query string is ignored: the subnet is worked out from the MAC
    try:
        refusal = _track(mac, hostname, " source=row")
    except Exception as e:
        logger.error(f"Presence: could not track {mac}: {e}")
        flash(f"Could not track {mac}; the details are in Jen's log.", "error")
        return redirect(url_for("presence.index"))
    if refusal:
        flash(refusal, "error")
    else:
        flash(f"Now tracking {hostname or mac}.", "success")
    return redirect(url_for("presence.index"))


# ── Sinks admin ───────────────────────────────────────────────────────────────


@bp.route("/sinks/add", methods=["POST"])
@login_required
def add_sink():
    if not _require_superadmin():
        return redirect(url_for("presence.index"))
    name = request.form.get("name", "").strip()[:100]
    kind = request.form.get("kind", "")
    if kind not in ("ha_webhook", "mqtt", "http"):
        flash("Pick a supported destination type.", "error")
        return redirect(url_for("presence.index"))
    url = request.form.get("url", "").strip()[:255]
    if not url:
        flash("URL is required.", "error")
        return redirect(url_for("presence.index"))
    credential_raw = request.form.get("credential", "")
    if kind == "mqtt":
        info = parse_mqtt_url(url)
        if not info:
            flash("MQTT URL must look like mqtt://host:1883 or mqtts://host:8883 (a port from 1 to 65535).", "error")
            return redirect(url_for("presence.index"))
        if info.get("password"):
            # a password typed into the URL belongs in the encrypted credential, not in the stored URL
            credential_raw = credential_raw or info["password"]
            url = strip_url_password(url)
        if credential_raw and not info.get("username"):
            flash("An MQTT password needs a user name: use mqtt://user@host:1883.", "error")
            return redirect(url_for("presence.index"))
    elif not valid_http_url(url):
        flash("URL must start with http:// or https://.", "error")
        return redirect(url_for("presence.index"))
    topic_prefix = request.form.get("topic_prefix", "jen/presence").strip()[:100] or "jen/presence"
    if not _valid_topic_prefix(topic_prefix):
        flash("Topic prefix cannot contain '#', '+' or a space.", "error")
        return redirect(url_for("presence.index"))
    retain = 1 if request.form.get("retain") else 0
    discovery = 1 if request.form.get("discovery") else 0
    credential = ""
    if credential_raw:
        from jen.plugin_api import encrypt_secret

        credential = encrypt_secret(credential_raw)

    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO pr_sinks (name, kind, url, credential, topic_prefix, retain, discovery) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (name, kind, url, credential, topic_prefix, retain, discovery),
            )
        db.commit()
        flash(f"{name} added.", "success")
        _audit("PRESENCE_ADD_SINK", name, f"kind={kind}")
    except Exception as e:
        logger.error(f"Presence: could not add sink: {e}")
        flash("Could not add the destination; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()
    return redirect(url_for("presence.index"))


@bp.route("/sinks/<int:sink_id>/toggle", methods=["POST"])
@login_required
def toggle_sink(sink_id):
    if not _require_superadmin():
        return redirect(url_for("presence.index"))
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT enabled FROM pr_sinks WHERE id=%s", (sink_id,))
            row = cur.fetchone()
            if row is None:
                flash("Destination not found.", "error")
                return redirect(url_for("presence.index"))
            new_enabled = 0 if row["enabled"] else 1
            cur.execute("UPDATE pr_sinks SET enabled=%s WHERE id=%s", (new_enabled, sink_id))
        db.commit()
        flash("Destination enabled." if new_enabled else "Destination paused.", "success")
    except Exception as e:
        logger.error(f"Presence: could not update sink: {e}")
        flash("Could not update the destination; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()
    return redirect(url_for("presence.index"))


@bp.route("/sinks/<int:sink_id>/delete", methods=["POST"])
@login_required
def delete_sink(sink_id):
    if not _require_superadmin():
        return redirect(url_for("presence.index"))
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("DELETE FROM pr_sinks WHERE id=%s", (sink_id,))
        db.commit()
        flash("Destination removed.", "success")
        _audit("PRESENCE_DELETE_SINK", str(sink_id), "sink removed")
    except Exception as e:
        logger.error(f"Presence: could not remove sink: {e}")
        flash("Could not remove the destination; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()
    return redirect(url_for("presence.index"))


@bp.route("/sinks/<int:sink_id>/test", methods=["POST"])
@login_required
def test_sink(sink_id):
    if not _require_superadmin():
        return redirect(url_for("presence.index"))
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute(
                "SELECT id, name, kind, url, credential, topic_prefix, retain, discovery FROM pr_sinks WHERE id=%s",
                (sink_id,),
            )
            sink = cur.fetchone()
    finally:
        if db:
            db.close()
    if not sink:
        flash("Destination not found.", "error")
        return redirect(url_for("presence.index"))
    try:
        _send_to_sink(
            sink,
            "aa:bb:cc:dd:ee:ff",
            "Test device",
            True,
            datetime.now(timezone.utc).isoformat(),
            None,
            None,
            test=True,
        )
        flash(f"Test message sent to {sink['name']}.", "success")
    except _PresenceError as e:
        # v1.0.3 — narrowed from a bare `except Exception`: that also swallowed a genuine bug in
        # _send_to_sink itself (a bad sink row, say) as an indistinguishable "Test failed" message.
        # A connectivity/protocol failure is the only thing this button should report as such.
        flash(f"Test failed: {e}", "error")
        _record_sink_error(sink_id, str(e)[:300])
    return redirect(url_for("presence.index"))


def register(app):
    app.register_blueprint(bp)

    from jen.plugin_api import register_investigation_provider, register_periodic, register_row_action, subscribe

    for surface in ("lease", "device"):
        register_row_action(
            PLUGIN_ID,
            surface,
            label="Track presence",
            icon="wifi",
            href="/management/presence/track-row?mac={mac}&hostname={hostname}",
            method="POST",
        )

    subscribe("lease.new", _on_lease_event)
    subscribe("lease.expired", _on_lease_event)
    subscribe("lease.ip_changed", _on_lease_event)
    register_periodic(PLUGIN_ID, "neighbor-tick", _neighbor_tick, _NEIGH_TICK_MINUTES)

    register_investigation_provider(PLUGIN_ID, title="Presence", fn=_investigate)

    logger.info("Presence plugin registered")
