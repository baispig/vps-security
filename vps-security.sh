#!/bin/sh
set -eu
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

if [ "$#" -eq 0 ]; then
    set -- install
elif [ "$1" != --help ] && [ "${1#--}" != "$1" ]; then
    set -- install "$@"
fi

help_requested=false
for option do
    case "$option" in
        -h|--help) help_requested=true ;;
    esac
done

if "$help_requested"; then
    if [ ! -x /usr/bin/python3 ]; then
        printf '%s\n' 'Usage: bash vps-security.sh [install|preview|apply|status|check|policy|ban|unban|bans|autoban|score|report|telegram|refresh|restore|remove|audit|harden|rollback]' \
            'One-step installation: bash vps-security.sh --mode vps  (or --mode docker)' \
            'With no arguments, install using saved settings or default to vps.'
        exit 0
    fi
else
    case "$1" in
        install|apply|status|check|policy|ban|unban|bans|autoban|score|report|telegram|monitor|refresh|restore|remove|audit|harden|rollback|menu|health|profile|inspect|confirm|cancel|export|import|history|revert|trust)
            if [ "$(id -u)" -ne 0 ]; then
                if ! command -v sudo >/dev/null 2>&1; then
                    printf '%s\n' 'Run this command as root or install sudo.' >&2
                    exit 1
                fi
                exec sudo -- /usr/bin/env "SSH_CONNECTION=${SSH_CONNECTION-}" /bin/sh "$0" "$@"
            fi
            ;;
    esac

    if [ "$1" = install ] && [ ! -d /run/systemd/system ]; then
        printf '%s\n' 'systemd is not running. Use apply for a manual setup.' >&2
        exit 1
    fi
fi

if ! "$help_requested" && { [ "$1" = install ] || [ "$1" = apply ]; }; then
    packages=''
    if [ ! -x /usr/bin/python3 ]; then packages="$packages python3"; fi
    if ! command -v nft >/dev/null 2>&1; then packages="$packages nftables"; fi
    if [ ! -s /etc/ssl/certs/ca-certificates.crt ] && [ ! -s /var/lib/ca-certificates/ca-bundle.pem ]; then
        packages="$packages ca-certificates"
    fi
    if [ -n "$packages" ]; then
        . /etc/os-release
        # Split the fixed package names collected above into separate arguments.
        case "${ID-}" in
            debian|ubuntu)
                apt-get -q update
                DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l \
                    apt-get -q -y --no-install-recommends install $packages
                ;;
            opensuse|opensuse-*|suse)
                zypper --non-interactive install --no-recommends $packages || {
                    rc=$?
                    case "$rc" in 102|103) ;; *) exit "$rc" ;; esac
                }
                ;;
            *)
                printf 'Install these dependencies first:%s\n' "$packages" >&2
                exit 1
                ;;
        esac
    fi
fi

if [ ! -x /usr/bin/python3 ]; then
    printf '%s\n' 'Install Python 3 from your distribution to use this command. Firewall installation also installs it automatically.' >&2
    exit 1
fi

program=$(mktemp)
trap 'rm -f -- "$program"' 0
trap 'exit 130' INT
trap 'exit 143' TERM
cat > "$program" <<'PYTHON'

import argparse
import hashlib
import base64
import pwd
import datetime
import fcntl
import getpass
from http.client import HTTPException, HTTPSConnection
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid
import warnings
import xml.etree.ElementTree as ET
from urllib.request import Request, urlopen


NAME = "vps-security"
TABLE = "vps_security"
ORACLE_ASN = 31898
WEB_PORTS = [80, 443]
STATE_DIR = Path("/var/lib") / NAME
CACHE = STATE_DIR / "state.json"
PROGRAM = STATE_DIR / (NAME + ".py")
UNIT_DIR = Path("/etc/systemd/system")
RESTORE = NAME + "-restore.service"
REFRESH = NAME + "-refresh.service"
TIMER = NAME + "-refresh.timer"
MONITOR = NAME + "-monitor.service"
WATCH = NAME + "-monitor.timer"
GUARD = NAME + "-autoban.service"
SYSCTL_FILE = Path("/etc/sysctl.d/99-vps-security.conf")
SYSCTL_ROOT = Path("/proc/sys")
BASELINE = {
    "fs.protected_hardlinks": 1,
    "fs.protected_symlinks": 1,
    "fs.protected_fifos": 1,
    "fs.protected_regular": 1,
    "kernel.dmesg_restrict": 1,
    "kernel.kptr_restrict": 2,
    "kernel.randomize_va_space": 2,
    "net.ipv4.tcp_syncookies": 1,
    "net.ipv4.icmp_echo_ignore_broadcasts": 1,
}
RIPE = "https://stat.ripe.net/data/ris-prefixes/data.json"
DROP = "https://www.spamhaus.org/drop/drop_v{}.json"
MAX_DOWNLOAD = 8 * 1024 * 1024
IPV4_SPECIAL = tuple(map(ipaddress.ip_network, (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
)))
IPV6_UNICAST = ipaddress.ip_network("2000::/3")


def note(message):
    print(message, file=sys.stderr, flush=True)


def asn_number(value):
    value = value.upper()
    value = value[2:] if value.startswith("AS") else value
    if not value or len(value) > 10 or any(char not in "0123456789" for char in value):
        raise argparse.ArgumentTypeError("expected a public ASN such as AS14061")
    if not 1 <= int(value) <= 4294967294:
        raise argparse.ArgumentTypeError("expected a public ASN such as AS14061")
    return int(value)


def port_number(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def duration(value):
    match = re.fullmatch(r"([1-9][0-9]{0,6})([smhd])", value)
    if match:
        seconds = int(match[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[match[2]]
        if seconds <= 30 * 86400:
            return seconds
    raise argparse.ArgumentTypeError("use a duration from 1s to 30d, e.g. 1h or 24h")


def active_bans(opts):
    now = time.time()
    return {ip: expiry for ip, expiry in opts.get("temporary", {}).items() if expiry > now}


def network(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("expected an IP address or CIDR without a zone ID")
    return ipaddress.ip_network(value)


def policy_network(value):
    prefix = network(value)
    if not prefix.prefixlen:
        raise argparse.ArgumentTypeError("specify a single address or a subnet other than /0")
    return prefix


def client_address(value):
    if "%" in value:
        raise argparse.ArgumentTypeError("provide an IP address without a zone ID")
    address = ipaddress.ip_address(value)
    return getattr(address, "ipv4_mapped", None) or address


def ssh_connection():
    connection = os.environ.get("SSH_CONNECTION", "")
    # sudo may clear SSH_CONNECTION. Recover it from the login process if present.
    pid = os.getppid()
    while not connection and pid > 1:
        proc = Path("/proc") / str(pid)
        try:
            entries = (proc / "environ").read_bytes().split(b"\0")
            entry = next((item for item in entries if item.startswith(b"SSH_CONNECTION=")), b"")
            connection = os.fsdecode(entry.partition(b"=")[2])
            status = (proc / "status").read_text(encoding="utf-8", errors="replace")
            line = next(line for line in status.splitlines() if line.startswith("PPid:"))
            pid = int(line.split()[1])
        except (OSError, StopIteration):
            break
    if not connection:
        return None, None
    os.environ["SSH_CONNECTION"] = connection
    fields = connection.split()
    if len(fields) != 4:
        raise ValueError("invalid SSH_CONNECTION; correct it or unset it and specify --allow")
    peer = ipaddress.ip_address(fields[0].split("%", 1)[0])
    port = int(fields[3])
    if not 1 <= port <= 65535:
        raise ValueError("invalid SSH server port in SSH_CONNECTION")
    return getattr(peer, "ipv4_mapped", None) or peer, port


def host_mode(requested, saved):
    return requested or saved.get("mode", "vps")


def selected_options(args, saved, peer, port):
    mode = host_mode(args.mode, saved)
    ports = WEB_PORTS if mode == "docker" else []
    if saved and mode == host_mode(None, saved):
        ports = saved.get("dnat_ports", ports)
    return {
        "mode": mode,
        "dshield": saved.get("dshield", False) if args.dshield is None else args.dshield,
        "heal": saved.get("heal", False) if args.heal is None else args.heal,
        "asns": (saved.get("asns", [ORACLE_ASN]) if args.asn is None
                 else sorted({ORACLE_ASN, *args.asn})),
        "allowed": (saved.get("allowed", []) if args.allow is None else list(map(str, args.allow))),
        "blocked": saved.get("blocked", []),
        "temporary": active_bans(saved),
        "observe": saved.get("observe", False) if args.observe is None else args.observe,
        "ssh_allowed": str(peer) if peer else saved.get("ssh_allowed"),
        "ssh_port": port if peer else saved.get("ssh_port"),
        "dnat_ports": ports if args.dnat_port is None else sorted(set(args.dnat_port)),
        "ssh_limit": saved.get("ssh_limit") if args.ssh_limit is None else args.ssh_limit,
        # Existing installations may have explicitly opted out. Keep that choice on upgrade.
        "spamhaus_drop": (saved.get("spamhaus_drop", True) if args.spamhaus_drop is None
                          else args.spamhaus_drop),
    }


def download(url):
    request = Request(url, headers={"User-Agent": "VPS-Security/1.3.0"})
    try:
        with urlopen(request, timeout=20) as response:
            if response.status != 200 or not response.geturl().startswith("https://"):
                raise ValueError("expected a complete HTTPS response")
            data = response.read(MAX_DOWNLOAD + 1)
    except (OSError, ValueError, HTTPException) as error:
        raise ValueError("{}: {}".format(url, error)) from error
    if not data or len(data) > MAX_DOWNLOAD:
        raise ValueError("empty or oversized response from {}".format(url))
    return data.decode("utf-8")


def public_prefixes(values, family):
    for value in values:
        if not isinstance(value, str) or "/" not in value:
            raise ValueError("expected a CIDR prefix, got {!r}".format(value))
        prefix = network(value)
        if prefix.version != family:
            raise ValueError("unexpected address family for {}".format(prefix))
        first, last = prefix.network_address, prefix.broadcast_address
        if not (first.is_global and last.is_global):
            continue
        if family == 4 and any(prefix.overlaps(special) for special in IPV4_SPECIAL):
            continue
        if family == 6 and not (first in IPV6_UNICAST and last in IPV6_UNICAST):
            continue
        if prefix.prefixlen < (8 if family == 4 else 12):
            raise ValueError("unexpectedly broad prefix: {}".format(prefix))
        yield prefix


def ripe_prefixes(asn):
    url = (RIPE + "?resource=AS{}&list_prefixes=true&types=o"
           "&sourceapp=vps-security").format(asn)
    reply = json.loads(download(url))
    data = reply["data"]
    if reply["status"] != "ok" or str(data["resource"]).upper() not in (str(asn), "AS{}".format(asn)):
        raise ValueError("RIPEstat did not return results for AS{}".format(asn))
    result = []
    for family in (4, 6):
        key = "v{}".format(family)
        values = data["prefixes"].get(key, {}).get("originating", [])
        count = data["counts"].get(key, {}).get("originating", 0)
        if not isinstance(values, list) or len(values) != count:
            raise ValueError("incomplete RIPEstat IPv{} data for AS{}".format(family, asn))
        prefixes = list(public_prefixes(values, family))
        if asn == ORACLE_ASN and not prefixes:
            raise ValueError("RIPEstat returned no public IPv{} prefixes for AS{}".format(family, asn))
        result.extend(prefixes)
    if not result:
        raise ValueError("RIPEstat returned no public prefixes for AS{}".format(asn))
    note("RIPEstat AS{}: {} public prefixes ({})".format(asn, len(result), data["query_time"]))
    return result, valid_stamp(data["query_time"])


def spamhaus_prefixes(raw, family):
    entries = [json.loads(line) for line in raw.splitlines() if line.strip()]
    if not entries or not all(isinstance(entry, dict) for entry in entries):
        raise ValueError("empty or invalid Spamhaus DROPv{} feed".format(family))
    metadata = entries.pop()
    if (metadata.get("type") != "metadata" or metadata.get("records") != len(entries)
            or not metadata.get("timestamp") or not metadata.get("copyright")):
        raise ValueError("incomplete Spamhaus DROPv{} feed".format(family))
    valid_stamp(metadata["timestamp"], 7 * DAY)
    prefixes = list(public_prefixes((entry.get("cidr") for entry in entries), family))
    if not prefixes:
        raise ValueError("no public prefixes in Spamhaus DROPv{}".format(family))
    note("Spamhaus DROPv{}: {} public prefixes".format(family, len(prefixes)))
    return prefixes


def address_set(name, kind, prefixes):
    lines = ["    set " + name + " {", "        type " + kind, "        flags interval"]
    lines.append("        elements = {")
    for start in range(0, len(prefixes), 8):
        group = prefixes[start:start + 8]
        comma = "," if start + len(group) < len(prefixes) else ""
        lines.append("            " + ", ".join(map(str, group)) + comma)
    lines.extend(("        }", "    }"))
    return lines


def rules_for(blocked, allowed, dnat_ports, ssh_address=None, ssh_port=None, ssh_limit=None,
              observe=False, temporary=None):
    lines = ["table inet " + TABLE + " {"]
    action = "counter return" if observe else "counter drop"
    if dnat_ports:
        ports = ", ".join(map(str, dnat_ports))
        lines.extend(("    set forwarded_ports {", "        type inet_service",
                      "        elements = { " + ports + " }", "    }"))
    exceptions = []
    checks = []
    for label, prefixes, verdict in (("allowed", allowed, "return"), ("blocked", blocked, action)):
        for family, protocol, kind in ((4, "ip", "ipv4_addr"), (6, "ip6", "ipv6_addr")):
            selected = list(ipaddress.collapse_addresses(p for p in prefixes if p.version == family))
            if selected:
                name = "{}_v{}".format(label, family)
                lines.extend(address_set(name, kind, selected))
                rules = exceptions if label == "allowed" else checks
                rules.append("        {} saddr @{} {}".format(protocol, name, verdict))
    now = time.time()
    for family, proto in ((4, "ip"), (6, "ip6")):
        name = "temporary_v{}".format(family)
        elements = []
        for ip, expiry in (temporary or {}).items():
            address = client_address(ip)
            if address.version == family and expiry > now:
                seconds = min(2592000, math.ceil(expiry - now))
                elements.append("{} timeout {}s".format(address, seconds))
        if elements:
            lines.extend(("    set " + name + " {", "        type ipv%d_addr" % family,
                          "        flags timeout", "        elements = { " + ", ".join(elements) + " }", "    }"))
            checks.append("        {} saddr @{} {}".format(proto, name, action))
    if ssh_limit:
        for version in (4, 6):
            lines.extend(("    set ssh_v%d {" % version, "        type ipv%d_addr" % version,
                          "        flags dynamic,timeout", "        timeout 2m", "        size 65536", "    }"))
        lines.extend(("    chain ssh_limit {", *exceptions,
                      "        update @ssh_v4 { ip saddr limit rate over 12/minute burst 10 packets } " + action,
                      "        update @ssh_v6 { ip6 saddr limit rate over 12/minute burst 10 packets } " + action,
                      "    }"))
    lines.extend(("    chain sources {", "        ct state established,related return", *exceptions, *checks, "    }",
                  "    chain host_input {",
                  "        type filter hook input priority -5; policy accept;",
                  '        iifname "lo" return', "        ct direction reply return",
                  # Blocking on-link neighbor discovery also breaks replies and unrelated forwarding.
                  "        ip6 hoplimit 255 icmpv6 type nd-neighbor-solicit return",
                  "        ip6 hoplimit 255 icmpv6 type nd-neighbor-advert return"))
    if ssh_address and ssh_port:
        protocol = "ip" if ssh_address.version == 4 else "ip6"
        lines.append("        {} saddr {} tcp dport {} return".format(protocol, ssh_address, ssh_port))
    lines.append("        jump sources")
    if ssh_limit:
        lines.append("        ct state new tcp dport {} tcp flags & (syn | ack) == syn jump ssh_limit".format(ssh_limit))
    lines.append("    }")
    if dnat_ports:
        lines.extend(("    chain dnat_forward {",
                      "        type filter hook forward priority -5; policy accept;",
                      "        ct direction original ct status dnat meta l4proto tcp"
                      " ct original proto-dst @forwarded_ports jump sources", "    }"))
    lines.append("}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------
# Source validation and independent fallback. Keep original provider metadata.
DSHIELD = "https://feeds.dshield.org/block.txt"
DAY = 86400


def parse_stamp(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    stamp = datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=datetime.timezone.utc)
    return stamp.timestamp()


def valid_stamp(value, max_age=3 * DAY):
    stamp = parse_stamp(value)
    if not -3600 <= time.time() - stamp <= max_age:
        raise ValueError("stale or future-dated source")
    return stamp


def dshield_prefixes(raw):
    stamp = re.search(r"^#\s*updated:\s*(\S+)", raw, re.M | re.I)
    if not stamp or "DShield.org Recommended Block List" not in raw:
        raise ValueError("unrecognized DShield data")
    updated = valid_stamp(stamp[1])
    values = []
    for line in raw.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        start, end, bits, count, *_ = line.split("\t")
        prefix = network(start + "/" + bits)
        if bits != "24" or str(prefix.broadcast_address) != end or int(count) < 1:
            raise ValueError("invalid DShield range")
        values.append(str(prefix))
    values = list(public_prefixes(values, 4))
    if len(set(values)) != 20 or len(values) != 20:
        raise ValueError("expected 20 distinct DShield networks")
    return values, updated


def reject_anomaly(old, new):
    for family in (4, 6):
        def metrics(items):
            nets = [p for p in items if p.version == family]
            return len(nets), sum(n.num_addresses for n in ipaddress.collapse_addresses(nets))
        for before, after in zip(metrics(map(network, old)), metrics(new)):
            if before and (after * 2 < before or after > before * 2):
                raise ValueError("large change in IPv{} prefix count or coverage".format(family))


def fetch_drop(family, previous, persistent):
    key = "v{}".format(family)
    cache = "download-" + key + ".json"
    saved = (previous or {}).get("spamhaus", {})
    last = saved.get("times", {}).get(key, saved.get("downloaded_at", 0))
    recent = load_local(cache, {}) if persistent else {}
    if recent.get("at", 0) >= last and recent.get("at"):
        last = recent["at"]
        saved = {key: recent.get("raw")}
    if last and 0 <= time.time() - last < 3600:
        if not saved.get(key):
            raise ValueError("previous DROP request failed, retry after one hour")
        raw = saved[key]
    else:
        last = time.time()
        if persistent:
            store_local(cache, {"at": last})
        raw = download(DROP.format(family))
        if persistent:
            store_local(cache, {"at": last, "raw": raw})
    prefixes = spamhaus_prefixes(raw, family)
    stamp = json.loads(raw.strip().splitlines()[-1])["timestamp"]
    return prefixes, valid_stamp(stamp, 7 * DAY), raw, last


def build_state(options, previous=None, connection=(None, None), persistent=False, accept_change=False):
    old = previous or {}
    sources, meta, degraded = {}, {}, []
    feeds, counts = {"times": {}}, {}
    for label in required_sources(options):
        prior = old.get("sources", {}).get(label)
        info = old.get("feed_info", {}).get(label, {})
        raw = None
        try:
            fetched = time.time()
            if label.startswith("AS"):
                prefixes, stamp = ripe_prefixes(int(label[2:]))
            elif label == "DShield":
                raw = download(DSHIELD)
                prefixes, stamp = dshield_prefixes(raw)
            else:
                prefixes, stamp, raw, fetched = fetch_drop(int(label[-1]), previous, persistent)
            if prior and not accept_change:
                reject_anomaly(prior, prefixes)
            if info.get("published", 0) > stamp:
                raise ValueError("publication time went backwards")
            sources[label] = list(map(str, prefixes))
            meta[label] = {"published": stamp, "fetched": fetched}
        except (ValueError, OSError, TypeError, KeyError, IndexError, OverflowError) as exc:
            if not prior or not info.get("fetched"):
                raise ValueError("{} unavailable and no verified cache: {}".format(label, exc)) from exc
            note("{}: {}. Keeping the last validated snapshot.".format(label, exc))
            sources[label], meta[label] = prior, info
            degraded.append(label)
            raw = old.get("spamhaus", {}).get(label[-2:])
        if label.startswith("DROP"):
            key = label[-2:]
            counts[key] = len(sources[label])
            feeds[key] = raw
            feeds["times"][key] = meta[label]["fetched"]
    if len(degraded) == len(sources):
        raise ValueError("no data source could be updated; keeping current rules")
    state = {"options": options, "spamhaus": feeds, "drop_counts": counts, "sources": sources,
             "feed_info": meta, "degraded": degraded,
             "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")}
    return compile_state(state, connection)


def required_sources(opts):
    required = ["AS{}".format(asn) for asn in opts["asns"]]
    if opts["spamhaus_drop"]:
        required.extend(["DROPv4", "DROPv6"])
    if opts.get("dshield"):
        required.append("DShield")
    return required


def source_networks(state):
    opts = state["options"]
    required = required_sources(opts)
    sources = state.get("sources", {})
    if set(sources) != set(required) or any(not sources[name] for name in required):
        raise ValueError("source metadata missing or inconsistent; run install (or apply without systemd)")
    for label in required:
        for cidr in sources[label]:
            yield label, network(cidr)
    for cidr in opts.get("blocked", []):
        yield "manual", policy_network(cidr)


def compile_state(state, connection):
    options = dict(state["options"], temporary=active_bans(state["options"]))
    blocked = [prefix for _, prefix in source_networks(state)]
    allowed = list(map(network, options["allowed"]))
    address = ipaddress.ip_address(options["ssh_allowed"]) if options.get("ssh_allowed") else None
    port = options.get("ssh_port")
    if address and not port:
        # Earlier installations saved the peer but did not record the server port.
        allowed.append(network(str(address)))
        note("Legacy SSH exemption covers all ports. Run install over SSH to restrict it.")
    peer, peer_port = connection
    if not options.get("observe") and peer and (peer, peer_port) != (address, port):
        if ((str(peer) in options["temporary"] or any(peer in prefix for prefix in blocked))
                and not any(peer in prefix for prefix in allowed)):
            raise ValueError("this SSH client would be blocked on reconnect; run install from this connection")
    rules = rules_for(blocked, allowed, options["dnat_ports"], address, port,
                      options.get("ssh_limit"), options.get("observe", False), options["temporary"])
    marker = digest({"sources": state["sources"], "options": dict(options, temporary={})})[:20]
    rules = rules.replace("table inet " + TABLE + " {", "table inet " + TABLE + " {\n    chain vps_owner_" + marker + " { }", 1)
    return dict(state, options=options, rules=rules, marker=marker)


def restore_rules(state, connection):
    # Recalculate remaining lifetimes on every boot, even when the network is unavailable.
    if "sources" in state:
        state = compile_state(state, connection)
    elif state["options"].get("temporary"):
        raise ValueError("incomplete cache for temporary bans")
    managed_rules()
    replace_rules(state["rules"])
    if "marker" in state:
        seal(state)
        write_atomic(CACHE, json.dumps(state).encode())
        store_local("last-good.json", state)


def temporary_ban(state, args, connection):
    opts = state["options"].copy()
    bans = active_bans(opts)
    key = str(args.address)
    if args.action == "unban":
        if key not in bans:
            raise ValueError("no active temporary ban for " + key)
        del bans[key]
        note("Removing temporary ban only. Other blocklist matches still apply.")
    else:
        if (args.address.is_loopback or args.address.is_unspecified or args.address.is_multicast
                or args.address.is_link_local or args.address == connection[0] or key == opts.get("ssh_allowed")
                or any(args.address in network(item) for item in opts["allowed"])):
            raise ValueError("refusing to ban a protected, trusted or non-unicast address")
        bans[key] = time.time() + args.duration
        note("Temporary entry {} expires {} UTC".format(key, utc_time(bans[key])))
    opts["temporary"] = bans
    updated = compile_state(dict(state, options=opts), connection)
    note(policy_summary(opts))
    if not args.dry_run:
        if args.safe:
            save_and_apply(updated, safe=True)
        else:
            save_and_apply(updated)
    else:
        note("Preview only.")


def policy_summary(options):
    mode = "OBSERVE (count only, including SSH limit)" if options.get("observe") else "ENFORCE"
    return "Policy: {} | manual allow: {} | manual block: {} | temporary: {}".format(
        mode, len(options["allowed"]), len(options.get("blocked", [])), len(active_bans(options)))


def edit_policy(previous, args, connection):
    options = previous["options"].copy()
    if args.observe is not None:
        options["observe"] = args.observe
    for field, additions, removals in (("allowed", args.add_allow, args.del_allow),
                                        ("blocked", args.add_block, args.del_block)):
        existing = set(options.get(field, []))
        add, remove = set(map(str, additions)), set(map(str, removals))
        if add & remove:
            raise ValueError("cannot add and remove the same entry in one list")
        if remove - existing:
            raise ValueError("no exact entry in {}: {}".format(field, ", ".join(sorted(remove - existing))))
        if add or remove:
            options[field] = sorted((existing | add) - remove)
    if options == previous["options"]:
        note("Policy unchanged.")
        return
    # Rebuild from the validated local feed snapshot, retaining its original age.
    updated = compile_state(dict(previous, options=options), connection)
    note(policy_summary(options))
    for field in ("allowed", "blocked"):
        old = set(previous["options"].get(field, []))
        current = set(options.get(field, []))
        for sign, entries in (("+", current - old), ("-", old - current)):
            for cidr in sorted(entries):
                note("{} {} {}".format(sign, field, cidr))
    if args.dry_run:
        note("Preview only. No policy changes applied.")
        return
    if args.safe:
        save_and_apply(updated, safe=True)
    else:
        save_and_apply(updated)


def check_source(state, address, port, dnat):
    # Evaluate new inbound traffic against this script's saved policy only.
    options = state["options"]
    matches = [(label, prefix) for label, prefix in source_networks(state) if address in prefix]
    allowed = [cidr for cidr in options["allowed"] if address in network(cidr)]
    ssh = options.get("ssh_allowed") == str(address)
    observe = options.get("observe", False)
    print("Local policy, feed snapshot {} (new TCP connection)".format(state["updated_at"]))
    print(policy_summary(options))
    print("Source: {} | {} TCP {}".format(address, "DNAT" if dnat else "host", port))
    for label, prefix in matches:
        print("Matched {}: {}".format(label, prefix))
    expiry = active_bans(options).get(str(address))
    if expiry:
        print("Temporary entry until {} UTC".format(utc_time(expiry)))
    if dnat and port not in options["dnat_ports"]:
        return "OUT OF SCOPE: forwarded port is not filtered"
    if allowed:
        return "EXEMPT: manual allow " + ", ".join(allowed)
    if ssh and not options.get("ssh_port"):
        return "EXEMPT: legacy all-port SSH exception"
    if not dnat and ssh and port == options.get("ssh_port"):
        return "EXEMPT: automatic SSH exception"
    if matches or expiry:
        return "OBSERVE: would block" if observe else "BLOCK: source matched"
    if not dnat and port == options.get("ssh_limit"):
        return "OBSERVE: SSH rate limit" if observe else "RATE LIMITED: depends on recent SSH connections"
    return "NO MATCH: no block by this policy"


def run(command, input_text=None, capture=False):
    executable = shutil.which(command[0])
    if not executable:
        raise ValueError("required command not found: " + command[0])
    return subprocess.run([executable, *command[1:]], input=input_text, check=True,
                          stdout=subprocess.PIPE if capture else None,
                          universal_newlines=True).stdout


def replace_rules(rules):
    # add is idempotent on older nft versions. Both operations are in one batch.
    scoped_reset = "add table inet {0}\ndelete table inet {0}\n".format(TABLE)
    batch = scoped_reset + rules
    run(["nft", "-c", "-f", "-"], batch)
    try:
        sample_traffic()
    except (ValueError, OSError, KeyError, TypeError):
        note("Could not sample traffic before reload.")
    run(["nft", "-f", "-"], batch)
    try:
        ledger = load_local("traffic.json", {})
        ledger["base"] = {}
        store_local("traffic.json", ledger)
    except (ValueError, OSError, KeyError, TypeError):
        note("Could not reset the traffic baseline.")


def write_atomic(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=str(path.parent), delete=False) as file:
        staged = Path(file.name)
        try:
            file.write(data)
            os.fchmod(file.fileno(), mode)
            file.flush()
            os.fsync(file.fileno())
            os.replace(str(staged), str(path))
        finally:
            unlink_if_present(staged)


# Configuration portability. Never import commands, raw rules, service paths or credentials.
PORTABLE = ("mode", "asns", "allowed", "blocked", "dnat_ports", "observe", "spamhaus_drop", "dshield", "heal")


def export_config(opts):
    data = {k: opts.get(k, False) for k in PORTABLE}
    data["limit_ssh"] = bool(opts.get("ssh_limit"))
    return {"format": "vps-security-1", "policy": data}


def validate_import(payload, peer, port):
    obj = json.loads(payload)
    if (not isinstance(obj, dict) or set(obj) != {"format", "policy"} or obj["format"] != "vps-security-1"
            or not isinstance(obj["policy"], dict) or set(obj["policy"]) != set(PORTABLE) | {"limit_ssh"}):
        raise ValueError("unknown backup format or unexpected fields")
    opts = obj["policy"]
    if opts["mode"] not in ("vps", "docker"):
        raise ValueError("invalid host mode")
    for key in ("observe", "spamhaus_drop", "limit_ssh", "dshield", "heal"):
        if type(opts[key]) is not bool:
            raise ValueError("expected boolean for " + key)
    for key, limit in (("asns", 64), ("dnat_ports", 256), ("allowed", 4096), ("blocked", 4096)):
        if not isinstance(opts[key], list) or len(opts[key]) > limit:
            raise ValueError("invalid list: " + key)
        for value in opts[key]:
            if key in ("asns", "dnat_ports"):
                if type(value) is not int:
                    raise ValueError("integer required")
                asn_number(str(value)) if key == "asns" else port_number(value)
            else:
                policy_network(value)
        if len(set(opts[key])) != len(opts[key]):
            raise ValueError("duplicate entries in " + key)
    if ORACLE_ASN not in opts["asns"]:
        raise ValueError("backup must include AS31898")
    if opts.pop("limit_ssh"):
        opts["ssh_limit"] = port or configured_port()
    else:
        opts["ssh_limit"] = 0
    return dict(opts, ssh_allowed=str(peer) if peer else None, ssh_port=port, temporary={})


def configured_port():
    ports = set(re.findall(r"^port (\d+)$", quiet(["sshd", "-T"]) or "", re.M))
    if len(ports) != 1:
        raise ValueError("use an SSH session to identify the correct port")
    return port_number(ports.pop())


def remember(previous):
    if not previous or not valid_cache(previous):
        return
    name = "revision-{}-{}.json".format(time.time_ns(), uuid.uuid4().hex[:8])
    store_local(name, previous)
    for expired in sorted(STATE_DIR.glob("revision-*.json"))[:-5]:
        expired.unlink()


def revisions():
    for path in sorted(STATE_DIR.glob("revision-*.json"), reverse=True):
        saved = load_local(path.name, {})
        print(path.stem, saved.get("updated_at"), "verified" if valid_cache(saved) else "invalid",
              policy_summary(saved["options"]))


def profile_options(name, current, peer, port, use_dshield):
    strict = name == "strict"
    if strict and not use_dshield:
        raise ValueError("review DShield non-commercial terms and pass --accept-dshield for strict")
    if name != "light":
        port = port or configured_port()
    opts = dict(current, spamhaus_drop=True, dshield=strict, heal=True, observe=False,
                ssh_limit=port if name != "light" else 0)
    if peer:
        opts.update(ssh_allowed=str(peer), ssh_port=port)
    return opts


def session_fingerprint():
    return digest(os.environ.get("SSH_CONNECTION", ""))


def unit_snapshot():
    check_unit_ownership()
    items = {}
    for path in [PROGRAM] + [UNIT_DIR / unit for unit in unit_files()]:
        if path.is_symlink():
            raise ValueError("unsafe service path")
        items[path.name] = base64.b64encode(path.read_bytes()).decode() if path.exists() else None
    enabled = [n for n in (TIMER, WATCH, RESTORE) if quiet(["systemctl", "is-enabled", "--quiet", n]) is not None]
    running = [n for n in (TIMER, WATCH) if quiet(["systemctl", "is-active", "--quiet", n]) is not None]
    return {"files": items, "enabled": enabled, "running": running}


def restore_units(snapshot):
    check_unit_ownership()
    for name in (TIMER, WATCH, RESTORE):
        if not (UNIT_DIR / name).exists():
            continue
        if name not in snapshot["running"] and name != RESTORE:
            run(["systemctl", "stop", name])
        if name not in snapshot["enabled"]:
            run(["systemctl", "disable", name])
    for path in [PROGRAM] + [UNIT_DIR / n for n in unit_files()]:
        saved = snapshot["files"][path.name]
        if saved is None:
            unlink_if_present(path)
        else:
            write_atomic(path, base64.b64decode(saved, validate=True), 0o600 if path == PROGRAM else 0o644)
    run(["systemctl", "daemon-reload"])
    for name in snapshot["enabled"]:
        run(["systemctl", "enable", name])
    for name in snapshot["running"]:
        run(["systemctl", "start", name])


def boot_rescue(pending):
    # A transient timer does not survive reboot during a staged service upgrade.
    name = pending["id"] + "-boot.service"
    path = UNIT_DIR / name
    data = ("[Unit]\nDescription=Recover an unconfirmed VPS Security upgrade\n"
            "After=nftables.service ufw.service firewalld.service\nBefore=" + RESTORE + " " + GUARD + "\n"
            "ConditionPathExists=" + str(STATE_DIR / "pending.json") + "\n"
            "[Service]\nType=oneshot\nUMask=0077\nExecStart=/usr/bin/python3 -I " +
            str(STATE_DIR / "rescue.py") + " cancel --timer " + pending["id"] +
            "\n[Install]\nWantedBy=multi-user.target\n")
    if path.exists() or path.is_symlink():
        raise ValueError("recovery unit already exists")
    write_atomic(path, data.encode(), 0o644)
    run(["systemctl", "enable", name])


def arm(state, before, install, profile=None):
    if not Path("/run/systemd/system").is_dir():
        raise ValueError("safe changes require systemd")
    if before and not (UNIT_DIR / RESTORE).is_file() and not install:
        raise ValueError("install systemd services before using safe mode")
    if not before and not install:
        raise ValueError("first use install --safe")
    ident = "vps-security-revert-" + uuid.uuid4().hex[:12]
    pending = {"id": ident, "before": before, "live": active_table(), "marker": state["marker"],
               "units": unit_snapshot() if install else None, "profile": profile,
               "session": session_fingerprint(), "remote": bool(ssh_connection()[0]),
               "deadline": time.time() + 120, "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
    write_atomic(STATE_DIR / "rescue.py", Path(__file__).read_bytes())
    store_local("pending.json", pending)
    try:
        if install:
            boot_rescue(pending)
        run(["systemd-run", "--quiet", "--unit=" + ident, "--on-active=120s",
             "--timer-property=AccuracySec=1s", "/usr/bin/python3", "-I", str(STATE_DIR / "rescue.py"),
             "cancel", "--timer", ident])
    except BaseException:
        clear_pending(pending)
        raise
    note("Safe mode: open a NEW SSH connection and run 'bash ./vps-security.sh confirm' within 120 seconds.")


def clear_pending(pending):
    unlink_if_present(STATE_DIR / "pending.json")
    if pending:
        quiet(["systemctl", "stop", pending["id"] + ".timer"])
        path = UNIT_DIR / (pending["id"] + "-boot.service")
        if pending.get("units") and path.is_file() and not path.is_symlink() and str(
                STATE_DIR / "rescue.py") in path.read_text():
            run(["systemctl", "disable", path.name])
            path.unlink()
            run(["systemctl", "daemon-reload"])
    unlink_if_present(STATE_DIR / "rescue.py")


def finish_pending(pending, confirm):
    if confirm:
        if time.time() >= pending["deadline"]:
            finish_pending(pending, False)
            raise ValueError("confirmation expired; rolled back")
        peer, port = ssh_connection()
        if pending["remote"] and (not peer or session_fingerprint() == pending["session"]):
            raise ValueError("confirm from a different SSH connection")
        current = state_if_present()
        if firewall_status(current) not in ("enforcing", "observing"):
            raise ValueError("firewall verification failed; cancel or wait for rollback")
        profile = pending.get("profile")
        if profile == "strict":
            opts = current["options"]
            if peer and (str(peer), port) != (opts.get("ssh_allowed"), opts.get("ssh_port")):
                raise ValueError("confirm strict mode using the intended administrator address and port")
            created = not guard_enabled()
            try:
                if created:
                    guard_control(argparse.Namespace(operation="enable", port=opts["ssh_limit"]), current)
                standalone_harden(True)
            except BaseException:
                if created and guard_enabled():
                    guard_disable()
                finish_pending(pending, False)
                raise
        clear_pending(pending)
        note("Firewall change confirmed.")
        return
    before = pending["before"]
    if active_table():
        live = runtime_rules() or ""
        owned = "chain vps_owner_" + pending["marker"] in live
        if not owned and before:
            owned = ("chain vps_owner_" + before["marker"] in live if before.get("marker")
                     else "chain host_input {" in live and "chain sources {" in live)
        if not owned:
            raise ValueError("foreign table detected; refusing automatic replacement")
    if before:
        if pending["live"]:
            target = compile_state(before, (None, None))["rules"] if before.get("marker") else before["rules"]
            replace_rules(target)
        elif active_table():
            run(["nft", "delete", "table", "inet", TABLE])
        write_atomic(CACHE, json.dumps(before).encode())
        if valid_cache(before):
            store_local("last-good.json", before)
        else:
            unlink_if_present(STATE_DIR / "last-good.json")
        guard_sync(before["options"])
    else:
        if active_table():
            run(["nft", "delete", "table", "inet", TABLE])
        unlink_if_present(CACHE)
        unlink_if_present(STATE_DIR / "last-good.json")
    if pending["units"]:
        restore_units(pending["units"])
    clear_pending(pending)
    note("Restored the prior firewall configuration.")


def save_and_apply(state, install=False, safe=False, profile=None):
    old_rules = managed_rules()
    old_cache = CACHE.read_bytes() if CACHE.exists() else None
    if guard_enabled() and state["options"].get("observe"):
        raise ValueError("run autoban disable before switching to observation")
    before = json.loads(old_cache) if old_cache else None
    if before and before.get("checksum") and not valid_cache(before):
        raise ValueError("invalid previous cache; inspect local revisions")
    if old_rules and before and before.get("kernel_hash") and stable_rules(old_rules) != before["kernel_hash"]:
        raise ValueError("firewall drift detected; inspect health and use restore after review")
    remember(before)
    if safe:
        arm(state, before, install, profile)
    try:
        replace_rules(state["rules"])
        seal(state)
        write_atomic(CACHE, json.dumps(state).encode())
        guard_sync(state["options"])
        if install:
            install_units()
        store_local("last-good.json", state)
    except (OSError, ValueError, subprocess.CalledProcessError, KeyboardInterrupt):
        note("Setup failed. Restoring prior firewall rules and cache.")
        if safe:
            finish_pending(load_local("pending.json", None), False)
            raise
        if before and old_rules and "marker" in before:
            old_rules = compile_state(before, (None, None))["rules"]
        replace_rules(old_rules)
        if old_cache is None:
            unlink_if_present(CACHE)
        elif not CACHE.exists() or CACHE.read_bytes() != old_cache:
            write_atomic(CACHE, old_cache)
        if before and guard_enabled():
            guard_sync(before["options"])
        raise
    note("Loaded {} (last update {})".format(TABLE, state["updated_at"]))


def unlink_if_present(path):
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def recover_cache():
    mirror = load_local("last-good.json", None)
    if not valid_cache(mirror) or firewall_status(mirror) not in ("missing", "enforcing", "observing"):
        raise ValueError("cannot verify backup and ownership; no rules changed")
    compile_state(mirror, ssh_connection())
    write_atomic(CACHE, json.dumps(mirror).encode())
    note("Recovered a verified local cache copy.")
    return mirror


def state_if_present():
    try:
        data = json.loads(CACHE.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("options"), dict) or not data.get("rules"):
            raise ValueError("invalid state file")
        return data
    except FileNotFoundError:
        return None


def utc_time(epoch):
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def quiet(command, codes=(0,), timeout=15):
    try:
        proc = subprocess.run(command, env=dict(os.environ, LC_ALL="C"), timeout=timeout,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if proc.returncode in codes:
            return proc.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def listen_ports():
    output = quiet(["ss", "-H", "-lntu"])
    if output is None:
        return None
    ports = set()
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        host, _, port = fields[4].rpartition(":")
        host = host.strip("[]").split("%", 1)[0]
        if not port.isdigit() or host == "::1" or host.startswith("127."):
            continue
        ports.add("{}/{}".format(fields[0], port))
    return sorted(ports)


def update_count():
    # Use only local package metadata. Do not refresh repositories or install updates.
    if shutil.which("apt-get"):
        output = quiet(["apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade"])
        if output is not None and any(Path("/var/lib/apt/lists").glob("*Packages*")):
            result = re.search(r"(\d+) upgraded, .*? (\d+) not upgraded\.", output)
            if result:
                return sum(map(int, result.groups()))
    elif shutil.which("zypper"):
        output = quiet(["zypper", "--non-interactive", "--no-refresh", "--xmlout", "list-updates"], (0, 100))
        if output:
            try:
                root = ET.fromstring(output)
                if root.find(".//update-list") is not None:
                    return len(root.findall(".//update-list/update"))
            except ET.ParseError:
                pass
    return None


def score_host(state):
    ports = listen_ports()
    pending = update_count()
    ssh = quiet(["sshd", "-T"])
    config = dict(line.split(None, 1) for line in (ssh or "").splitlines() if len(line.split(None, 1)) == 2)
    current = current_settings()
    opts = (state or {}).get("options", {})
    status = firewall_status(state) if state else ("unknown" if quiet(["nft", "list", "tables"]) is None else "unconfigured")
    passed = [k for k, minimum in BASELINE.items() if current.get(k, -1) >= minimum]
    checks = {
        "firewall_enforcing": None if status == "unknown" else status == "enforcing",
        "ssh_password_off": config.get("passwordauthentication") == "no" if "passwordauthentication" in config else None,
        "ssh_root_off": config.get("permitrootlogin") == "no" if "permitrootlogin" in config else None,
        "ssh_keyboard_off": config.get("kbdinteractiveauthentication") == "no" if "kbdinteractiveauthentication" in config else None,
        "no_pending_updates": pending == 0 if pending is not None else None,
        "review_listeners": None if ports is None else not any(
            p in ports for p in ("tcp/23", "tcp/2375", "tcp/3306", "tcp/5432", "tcp/6379", "tcp/27017")),
    }
    for key in BASELINE:
        checks[key] = key in passed if key in current else None
    known = sum(v is not None for v in checks.values())
    return {"score": round(100 * len([v for v in checks.values() if v]) / known) if known else None,
            "checked": known, "total": len(checks), "checks": checks,
            "non_loopback_listeners": ports, "cached_pending_updates": pending}


def ssh_events(start, end):
    if not Path("/run/systemd/journal").exists() or start >= end:
        return None
    output = quiet(["journalctl", "--no-pager", "-q", "-o", "cat", "-n", "10001",
                    "--since=@{}".format(int(start)), "--until=@{}.999999".format(int(end) - 1),
                    "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth"])
    if output is None:
        return None
    lines = output.splitlines()
    return {"failed": sum(line.startswith("Failed ") for line in lines),
            "accepted": sum(line.startswith("Accepted ") for line in lines),
            "limited": len(lines) > 10000}


def traffic_totals():
    counters = {"dropped": 0, "observed": 0}
    for chain in ("sources", "ssh_limit"):
        output = quiet(["nft", "-n", "list", "chain", "inet", TABLE, chain])
        if output is None and chain == "sources":
            return None
        for count, verdict in re.findall(r"counter packets (\d+) bytes \d+ (drop|return)", output or ""):
            counters["dropped" if verdict == "drop" else "observed"] += int(count)
    return counters


def load_local(name, default):
    path = STATE_DIR / name
    if path.is_symlink():
        raise ValueError("unsafe local file: " + name)
    if not path.exists():
        return default
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o077:
        raise ValueError("unsafe local file: " + name)
    return json.loads(path.read_text(encoding="utf-8"))


def store_local(name, value):
    write_atomic(STATE_DIR / name, json.dumps(value, sort_keys=True).encode("ascii"))


def sample_traffic():
    ledger = load_local("traffic.json", {})
    day = utc_time(time.time())[:10]
    days = ledger.setdefault("days", {})
    total = days.setdefault(day, {"dropped": 0, "observed": 0, "samples": 0})
    latest = traffic_totals()
    if latest is not None:
        for key, count in latest.items():
            old = ledger.get("base", {}).get(key, 0)
            total[key] += count - old if count >= old else count
        total["samples"] += 1
        ledger["base"] = latest
    for expired in sorted(days)[:-32]:
        del days[expired]
    store_local("traffic.json", ledger)
    return days


def daily_report(state, traffic, day, start, end):
    return {"day_utc": day, "generated_utc": utc_time(time.time()),
            "packets": traffic.get(day), "ssh_events": ssh_events(start, end),
            "temporary_active_now": len(active_bans(state["options"])),
            "assessment_now": score_host(state)}


def display_report(data, as_json=False):
    if as_json:
        print(json.dumps(data, indent=2, sort_keys=True))
        return
    score = data.get("assessment_now", data)
    if "day_utc" in data:
        print("UTC day:", data["day_utc"], "  Generated:", data["generated_utc"])
        print("Packet counters:", data["packets"] or "unavailable")
        print("SSH log events:", data["ssh_events"] or "unavailable")
        print("Temporary bans at report time:", data["temporary_active_now"])
    print("Baseline score: {}/100 ({} of {} checks available)".format(
        score["score"] if score["score"] is not None else "?", score["checked"], score["total"]))
    for k, value in score["checks"].items():
        print("  {:7} {}".format({True: "OK", False: "REVIEW", None: "UNKNOWN"}[value], k))
    print("Non-loopback listeners:", score["non_loopback_listeners"])
    print("Pending updates (local metadata):", score["cached_pending_updates"])


def send_telegram(config, text):
    # Never log a URL, Telegram response, credential, login name or client IP.
    transport = None
    try:
        token = config["token"]
        if not re.fullmatch(r"\d{5,20}:[A-Za-z0-9_-]{25,100}", token):
            return False
        body = json.dumps({"chat_id": config["chat"], "text": text}).encode("utf-8")
        transport = HTTPSConnection("api.telegram.org", timeout=10)
        transport.request("POST", "/bot" + token + "/sendMessage", body, {"Content-Type": "application/json"})
        response = transport.getresponse()
        result = json.loads(response.read(65536))
        if response.status == 429:
            raise RetryDelivery(min(86400, max(60, int(result.get("parameters", {}).get("retry_after", 300)))))
        return response.status == 200 and result.get("ok") is True
    except (HTTPException, OSError, ValueError, TypeError, AttributeError, KeyError):
        return False
    finally:
        if transport:
            transport.close()


class RetryDelivery(Exception):
    pass


def telegram_command(action):
    path = STATE_DIR / "telegram.json"
    if action == "disable":
        unlink_if_present(STATE_DIR / "queue.json")
        unlink_if_present(STATE_DIR / "alerts.json")
        unlink_if_present(path)
        note("Telegram disabled. Local credential file removed.")
        return
    if action == "enable":
        if not sys.stdin.isatty():
            raise ValueError("use an interactive terminal to configure notifications")
        chat = input("Numeric Telegram chat ID: ").strip()
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                token = getpass.getpass("Bot token (hidden): ").strip()
            except (getpass.GetPassWarning, EOFError) as error:
                raise ValueError("could not read hidden credentials") from error
        if not re.fullmatch(r"-?[1-9]\d{0,19}", chat) or not re.fullmatch(r"\d{5,20}:[A-Za-z0-9_-]{25,100}", token):
            raise ValueError("invalid credentials format")
        unlink_if_present(STATE_DIR / "queue.json")
        unlink_if_present(STATE_DIR / "alerts.json")
        store_local("telegram.json", {"chat": chat, "token": token})
        note("Telegram enabled. Run telegram test to send a test message.")
        return
    config = load_local("telegram.json", None)
    if action == "status":
        print("Telegram:", "enabled" if config else "disabled")
        return
    if not config or not send_telegram(config, "VPS Security: notification test"):
        raise ValueError("Telegram test failed. Check the bot, chat ID and network.")
    note("Test message delivered.")


def drain_alerts():
    config = load_local("telegram.json", None)
    if not config:
        return
    queue = load_local("queue.json", {})
    recent = load_local("alerts.json", {})
    now = time.time()
    changes = False
    for key, item in list(queue.items()):
        if item["until"] < now or now - recent.get(key, -DAY) < 3600:
            del queue[key]
            changes = True
            continue
        if item["next"] > now:
            continue
        changes = True
        delay = min(3600, 300 * 2 ** min(4, item["attempt"]))
        try:
            if send_telegram(config, item["message"]):
                recent[key] = now
                store_local("alerts.json", {k: t for k, t in recent.items() if now - t < 7 * DAY})
                del queue[key]
                continue
        except RetryDelivery as exc:
            delay = int(exc.args[0])
        item.update(attempt=item["attempt"] + 1, next=now + delay)
        note("Telegram delivery failed. Queued a retry.")
    if changes:
        store_local("queue.json", queue)


def alert(key, message):
    try:
        if not load_local("telegram.json", None):
            return
        now = time.time()
        if now - load_local("alerts.json", {}).get(key, -DAY) < 3600:
            return
        queue = load_local("queue.json", {})
        if key not in queue:
            queue[key] = {"message": "VPS Security | " + message, "attempt": 0,
                          "next": now, "until": now + 2 * DAY}
            store_local("queue.json", queue)
        drain_alerts()
    except (ValueError, OSError, TypeError, KeyError):
        note("Could not process Telegram notification.")


def manager_active(name):
    enabled = quiet(["systemctl", "is-active", "--quiet", name]) is not None
    if enabled and name == "ufw":
        # The sandboxed timer cannot take /run/ufw.lock. Inspect read-only
        # configuration and kernel chains without granting broader write access.
        try:
            config = Path("/etc/ufw/ufw.conf").read_text()
        except OSError:
            config = ""
        if re.search(r"^ENABLED=no\s*$", config, re.M):
            chains = quiet(["nft", "list", "chains"])
            return chains is None or "ufw-" in chains
        return True
    return enabled


def monitor(state):
    now = int(time.time())
    midnight = now - now % 86400
    yesterday = utc_time(midnight - 86400)[:10]
    days = sample_traffic()
    if "checksum" in state:
        auto = state["options"].get("heal", False)
        if auto and now - load_local("repair.json", {}).get("last", 0) < 3600:
            auto = False
        if auto and not active_table():
            if any(manager_active(name) for name in ("firewalld", "ufw")):
                auto = False
                note("Another firewall manager is active; run health --repair after review.")
            else:
                store_local("repair.json", {"last": now})
        status, issues = health(state, fix=auto)
        if issues:
            note("Health: " + ", ".join(issues))
            alert("health", "Protection needs attention: {} check(s), firewall {}.".format(len(issues), status))
        if guard_enabled() and guard_active():
            guard_sync(state["options"])
        changes = drift()
        if changes:
            note("Local audit changes: " + ", ".join(changes))
            alert("drift", "Local host baseline changed: {} category(s).".format(len(changes)))
    elif not active_table():
        alert("missing", "Firewall table is missing.")
    if (STATE_DIR / "telegram.json").exists():
        drain_alerts()
        start = load_local("ssh-window.json", {}).get("end", now - 300)
        start = min(now - 300, max(now - DAY, start))
        recent = ssh_events(start, now)
        if recent is not None:
            store_local("ssh-window.json", {"end": now})
            if recent["failed"] >= 10:
                alert("ssh", "{} SSH failures in {} seconds.".format(recent["failed"], now - start))
        if guard_enabled() and not guard_active():
            alert("guard", "SSH auto-ban service is inactive.")
    reports = load_local("reports.json", {})
    if yesterday in reports or yesterday not in days:
        return
    data = daily_report(state, days, yesterday, midnight - 86400, midnight)
    reports[yesterday] = data
    for expired in sorted(reports)[:-30]:
        del reports[expired]
    store_local("reports.json", reports)
    events = data["ssh_events"] or {}
    alert("daily-" + yesterday, "{} UTC | dropped {} | observation matches {} | SSH failures {} | score {}/100".format(
        yesterday, data["packets"]["dropped"], data["packets"]["observed"], events.get("failed", "?"),
        data["assessment_now"]["score"]))


def show_report(state, args):
    if args.date:
        report = load_local("reports.json", {}).get(args.date)
        if not report:
            raise ValueError("no archived report for this UTC date")
    else:
        now = int(time.time())
        report = daily_report(state, sample_traffic(), utc_time(now)[:10], now - now % 86400, now)
    display_report(report, args.json)


def guard_enabled():
    return (STATE_DIR / "autoban.json").exists()


def guard_active():
    return quiet(["systemctl", "is-active", "--quiet", GUARD]) is not None


def guard_jail(options, config):
    if options.get("observe"):
        raise ValueError("disable the SSH guard with autoban disable before switching to observe")
    ignored = {"127.0.0.0/8", "::1"}
    ignored.update(str(network(cidr)) for cidr in options["allowed"])
    if options.get("ssh_allowed"):
        ignored.add(str(client_address(options["ssh_allowed"])))
    ignored.update(str(client_address(ip)) for ip, until in config.get("trusted", {}).items()
                   if time.time() < until)
    port = port_number(config["port"])
    return ("[vps-sshd]\nenabled = true\nfilter = sshd\nbackend = systemd\nusedns = no\n"
            "journalmatch = _COMM=sshd + _COMM=sshd-session + _COMM=sshd-auth + _SYSTEMD_UNIT=ssh.service + _SYSTEMD_UNIT=sshd.service\n"
            "port = {0}\nmaxretry = 5\nfindtime = 600\nbantime = 3600\nignoreip = {1}\n"
            "bantime.increment = true\nbantime.multipliers = 1 6 24 168 720\n"
            "bantime.maxtime = 2592000\n"
            "action = nftables[type=multiport, name=vpsssh, port={0}, protocol=tcp, "
            "table=vps_security_ssh, chain=vps_ssh, blocktype=drop]\n").format(port, " ".join(sorted(ignored)))


def guard_command(program):
    return [program, "-c", str(STATE_DIR / "fail2ban"), "-s", "/run/vps-security-ssh/control.sock",
            "-p", "/run/vps-security-ssh/server.pid"]


def guard_path():
    path = STATE_DIR / "fail2ban"
    if path.is_symlink() or (path.exists() and
            (not path.is_dir() or path.stat().st_uid or path.stat().st_mode & 0o077)):
        raise ValueError("unsafe private Fail2ban directory")
    return path


def guard_start(action):
    run(["systemctl", action, GUARD])
    for _ in range(20):
        if quiet(guard_command("fail2ban-client") + ["status", "vps-sshd"], timeout=2) is not None:
            return
        time.sleep(.25)
    raise ValueError("SSH guard failed to start; inspect journalctl -u " + GUARD)


def guard_sync(options):
    if not guard_enabled():
        return
    jail = guard_path() / "jail.conf"
    data = guard_jail(options, load_local("autoban.json", {})).encode()
    old = jail.read_bytes()
    if data == old:
        return
    try:
        write_atomic(jail, data)
        run(guard_command("fail2ban-server") + ["-t"])
        guard_start("restart")
        # A freshly trusted client might have been restored from the guard database.
        release_trusted(options)
        note("SSH guard synchronized trusted sources.")
    except (ValueError, OSError, subprocess.CalledProcessError, KeyboardInterrupt):
        write_atomic(jail, old)
        guard_start("restart")
        raise


def guard_disable():
    unit = UNIT_DIR / GUARD
    path = guard_path()
    if not guard_enabled():
        note("SSH guard already disabled.")
        return
    if unit.is_symlink() or (unit.exists() and "RuntimeDirectory=vps-security-ssh" not in unit.read_text()):
        raise ValueError("unrecognized guard service")
    if unit.exists():
        run(["systemctl", "disable", "--now", GUARD])
        unit.unlink()
        run(["systemctl", "daemon-reload"])
    for name in ("filter.d", "action.d", "fail2ban.conf", "jail.conf"):
        unlink_if_present(path / name)
    unlink_if_present(STATE_DIR / "autoban.json")


def release_trusted(options):
    config = load_local("autoban.json", {})
    ignored = guard_jail(options, config).split("ignoreip = ")[1].splitlines()[0].split()
    command = guard_command("fail2ban-client")
    banned = run(command + ["get", "vps-sshd", "banip"], capture=True).split()
    for ip in banned:
        if any(client_address(ip) in network(cidr) for cidr in ignored):
            run(command + ["set", "vps-sshd", "unbanip", ip])


def guard_history():
    import sqlite3
    path = STATE_DIR / "guard-db" / "bans.sqlite3"
    if not path.is_file() or path.is_symlink():
        raise ValueError("no local SSH guard history")
    try:
        con = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)
        try:
            for ip, start, seconds, times in con.execute(
                    "SELECT ip,timeofban,bantime,bancount FROM bans WHERE jail='vps-sshd' "
                    "ORDER BY timeofban DESC LIMIT 100"):
                print(utc_time(start), "UTC", ip, "seconds", seconds, "count", times)
        finally:
            con.close()
    except sqlite3.Error as error:
        raise ValueError("unavailable Fail2ban history: " + str(error)) from error


def trust_control(args, state):
    peer, port = ssh_connection()
    config = load_local("autoban.json", None)
    options = state["options"]
    if args.operation == "list":
        print("SSH exemption:", options.get("ssh_allowed"), "port", options.get("ssh_port"))
        print("Manual allow:", options["allowed"])
        for address, until in (config or {}).get("trusted", {}).items():
            if until > time.time():
                print("Guard only:", address, "until", utc_time(until), "UTC")
        return
    if args.operation == "rotate":
        if not peer:
            raise ValueError("run trust rotate in a new SSH session")
        opts = dict(options, ssh_allowed=str(peer), ssh_port=port)
        save_and_apply(compile_state(dict(state, options=opts), (peer, port)))
        return
    if not config or not guard_active():
        raise ValueError("enable the dedicated guard first")
    key = str(args.address)
    entries = {k: v for k, v in config.get("trusted", {}).items() if v > time.time()}
    if args.operation == "add":
        if args.address.is_multicast or args.address.is_unspecified:
            raise ValueError("expected a unicast address")
        entries[key] = time.time() + args.duration
    elif entries.pop(key, None) is None:
        raise ValueError("not a temporary exception; use trust rotate or policy --del-allow for saved sources")
    store_local("autoban.json", dict(config, trusted=entries))
    try:
        guard_sync(options)
    except BaseException:
        store_local("autoban.json", config)
        raise


def guard_control(args, state):
    if args.operation == "history":
        guard_history()
        return
    if args.operation == "unban":
        if not guard_enabled():
            raise ValueError("guard disabled")
        run(guard_command("fail2ban-client") + ["set", "vps-sshd", "unbanip", str(args.address)])
        return
    if args.operation == "status":
        print("SSH guard:", "disabled" if not guard_enabled() else "active" if guard_active() else "inactive")
        if guard_enabled():
            run(guard_command("fail2ban-client") + ["status", "vps-sshd"])
        return
    if args.operation == "disable":
        guard_disable()
        return
    if not state or not (UNIT_DIR / RESTORE).exists():
        raise ValueError("install the systemd firewall before enabling the SSH guard")
    server = shutil.which("fail2ban-server")
    client = shutil.which("fail2ban-client")
    base = Path("/etc/fail2ban")
    if (not server or not client or not (base / "action.d/nftables.conf").is_file()
            or not (base / "filter.d/sshd.conf").is_file()):
        raise ValueError("install Fail2ban with nftables and the Python systemd journal bindings first")
    unit = UNIT_DIR / GUARD
    if guard_enabled() or unit.exists() or unit.is_symlink():
        raise ValueError("SSH guard already configured or unit name in use")
    if "table inet vps_security_ssh" in run(["nft", "list", "tables"], capture=True).splitlines():
        raise ValueError("SSH guard table name already in use")
    peer, port = ssh_connection()
    listen = sorted(set(int(p) for p in re.findall(r"^port (\d+)$", quiet(["sshd", "-T"]) or "", re.M)))
    selected = args.port or port or (listen[0] if len(listen) == 1 else None)
    if not selected or (selected != port and selected not in listen):
        raise ValueError("specify an active SSH port with --port")
    if peer and state["options"].get("ssh_allowed") != str(peer):
        raise ValueError("rotate your administrator address with trust rotate before enabling")
    config = {"port": selected, "trusted": {}, "persistent": True}
    jail = guard_jail(state["options"], config)
    path = guard_path()
    path.mkdir(mode=0o700, exist_ok=True)
    if any(path.iterdir()):
        raise ValueError("private Fail2ban directory is not empty")
    service = ("[Unit]\nDescription=VPS Security SSH guard\nAfter=network.target " + RESTORE + "\n"
               "[Service]\nType=simple\nRuntimeDirectory=vps-security-ssh\nRuntimeDirectoryMode=0700\n"
               "ExecStart=" + " ".join(guard_command(server)) + " -f -x start\n"
               "Restart=on-failure\nRestartSec=10s\nNoNewPrivileges=yes\nProtectSystem=strict\n"
               "ProtectHome=yes\nPrivateTmp=yes\nCapabilityBoundingSet=CAP_NET_ADMIN\nUMask=0077\n"
               "ReadWritePaths=" + str(STATE_DIR / "guard-db") + "\n"
               "[Install]\nWantedBy=multi-user.target\n")
    db = STATE_DIR / "guard-db"
    if db.is_symlink() or (db.exists() and (db.stat().st_uid or db.stat().st_mode & 0o077)):
        raise ValueError("unsafe SSH database path")
    db.mkdir(mode=0o700, exist_ok=True)
    store_local("autoban.json", config)
    try:
        for directory in ("filter.d", "action.d"):
            (path / directory).symlink_to(base / directory, target_is_directory=True)
        write_atomic(path / "fail2ban.conf", b"[Definition]\nlogtarget = STDOUT\nloglevel = INFO\n"
                     b"socket = /run/vps-security-ssh/control.sock\npidfile = /run/vps-security-ssh/server.pid\n"
                     b"syslogsocket = auto\nallowipv6 = auto\ndbfile = " +
                     os.fsencode(db / "bans.sqlite3") + b"\ndbpurgeage = 31d\n")
        write_atomic(path / "jail.conf", jail.encode())
        run(guard_command(server) + ["-t"])
        write_atomic(unit, service.encode(), 0o644)
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "enable", GUARD])
        guard_start("start")
        release_trusted(state["options"])
    except (ValueError, OSError, subprocess.CalledProcessError, KeyboardInterrupt):
        guard_disable()
        raise
    note("SSH guard active on TCP {}. Other Fail2ban services are independent.".format(selected))


def unit_files():
    command = "/usr/bin/python3 -I " + str(PROGRAM)
    service = ("\n[Service]\nType=oneshot\nNoNewPrivileges=yes\nPrivateTmp=yes\n"
               "ProtectHome=yes\nProtectSystem=strict\nReadWritePaths=" + str(STATE_DIR) + "\n"
               "CapabilityBoundingSet=CAP_NET_ADMIN\nUMask=0077\n")
    return {
        RESTORE: ("[Unit]\nDescription=Restore VPS IP blocklist from disk\n"
                  "After=nftables.service ufw.service firewalld.service\n"
                  + service + "ExecStart=" + command + " restore\n"
                  "\n[Install]\nWantedBy=multi-user.target\n"),
        REFRESH: ("[Unit]\nDescription=Refresh VPS IP blocklist\n"
                  "Wants=network-online.target\nAfter=network-online.target " + RESTORE + "\n"
                  + service + "TimeoutStartSec=10min\nExecStart=" + command + " refresh\n"),
        TIMER: ("[Unit]\nDescription=Refresh VPS IP blocklist daily\n"
                "\n[Timer]\nOnCalendar=daily\nPersistent=true\nRandomizedDelaySec=15min\n"
                "\n[Install]\nWantedBy=timers.target\n"),
        MONITOR: ("[Unit]\nDescription=Sample VPS security counters and create reports\n"
                  "After=" + RESTORE + "\n" + service + "ExecStart=" + command + " monitor\n"),
        WATCH: ("[Unit]\nDescription=Monitor VPS security every five minutes\n"
                "\n[Timer]\nOnBootSec=2min\nOnUnitActiveSec=5min\nAccuracySec=10s\n"
                "\n[Install]\nWantedBy=timers.target\n"),
    }


def check_unit_ownership():
    for name in unit_files():
        path = UNIT_DIR / name
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError("unsafe unit path: {}".format(path))
        if path.exists():
            marker = {TIMER: "Description=Refresh VPS IP blocklist daily",
                      WATCH: "Description=Monitor VPS security every five minutes"}.get(name, str(PROGRAM))
            if marker not in path.read_text(encoding="utf-8"):
                raise ValueError("unrecognized unit; inspect " + str(path))


def install_units():
    check_unit_ownership()
    files = {PROGRAM: Path(__file__).read_bytes()}
    files.update({UNIT_DIR / name: value.encode("ascii") for name, value in unit_files().items()})
    backup = {}
    for path in files:
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError("unsafe install path: {}".format(path))
        if path.exists():
            backup[path] = (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
    enabled = set()
    for unit in (RESTORE, TIMER, WATCH):
        result = subprocess.run(["systemctl", "is-enabled", "--quiet", unit], stderr=subprocess.DEVNULL)
        if result.returncode == 0:
            enabled.add(unit)
    running = {unit for unit in (TIMER, WATCH)
               if subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode == 0}
    written = []
    try:
        for path, data in files.items():
            write_atomic(path, data, 0o600 if path == PROGRAM else 0o644)
            written.append(path)
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "enable", RESTORE])
        for unit in (TIMER, WATCH):
            run(["systemctl", "enable", "--now", unit])
            run(["systemctl", "is-active", "--quiet", unit])
    except (OSError, subprocess.CalledProcessError, KeyboardInterrupt):
        for unit in (TIMER, WATCH):
            if unit not in running and (UNIT_DIR / unit) in written:
                subprocess.run(["systemctl", "stop", unit], check=False)
        for unit in (WATCH, TIMER, RESTORE):
            if unit not in enabled and (UNIT_DIR / unit) in written:
                subprocess.run(["systemctl", "disable", unit], check=False)
        for path in reversed(written):
            if path in backup:
                write_atomic(path, *backup[path])
            else:
                unlink_if_present(path)
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        raise
    note("Enabled boot restore, daily refresh and local security reports")


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def stable_rules(rules):
    # Counters, temporary elements and SSH rate buckets change without a policy update.
    rules = re.sub(r"counter packets \d+ bytes \d+", "counter", rules)
    rules = re.sub(r"(?ms)^\s*set (ssh_v[46]|temporary_v[46]) \{.*?^\s*\}", "", rules)
    rules = re.sub(r"(?m)^.*@temporary_v[46].*$", "", rules)
    return hashlib.sha256(" ".join(rules.split()).encode()).hexdigest()


def runtime_rules():
    return quiet(["nft", "-n", "list", "table", "inet", TABLE])


def seal(state):
    live = runtime_rules()
    if not live or "chain vps_owner_" + state["marker"] not in live:
        raise ValueError("could not verify newly loaded rules")
    state["kernel_hash"] = stable_rules(live)
    state["checksum"] = digest({k: v for k, v in state.items() if k != "checksum"})


def valid_cache(state):
    if not isinstance(state, dict) or not state.get("checksum"):
        return False
    return state["checksum"] == digest({k: v for k, v in state.items() if k != "checksum"})


def firewall_status(state):
    if not state:
        return "unconfigured"
    if not valid_cache(state):
        return "cache-invalid" if "checksum" in state else "upgrade-needed"
    tables = quiet(["nft", "list", "tables"])
    if tables is None:
        return "unknown"
    if "table inet " + TABLE not in tables.splitlines():
        return "missing"
    live = runtime_rules()
    if not live or "chain vps_owner_" + state["marker"] not in live:
        return "ownership-conflict"
    if stable_rules(live) != state["kernel_hash"]:
        return "rules-changed"
    verdict = "return" if state["options"].get("observe") else "drop"
    for ip, expiry in active_bans(state["options"]).items():
        if expiry < time.time() + 2:
            continue
        name = "temporary_v" + str(client_address(ip).version)
        if (not re.search("@" + name + r" counter packets \d+ bytes \d+ " + verdict, live)
                or not re.search(r"(?<![0-9a-f:.])" + re.escape(ip) + r"\s+timeout ", live)):
            return "temporary-missing"
    return "observing" if state["options"].get("observe") else "enforcing"


def health(state, fix=False):
    result = firewall_status(state)
    issues = []
    if result == "missing" and fix and valid_cache(state):
        # Exclusive create prevents overwriting a table installed concurrently.
        updated = compile_state(state, (None, None))
        rules = "create table inet " + TABLE + "\n" + updated["rules"]
        run(["nft", "-c", "-f", "-"], rules)
        run(["nft", "-f", "-"], rules)
        seal(updated)
        write_atomic(CACHE, json.dumps(updated).encode())
        store_local("last-good.json", updated)
        state.update(updated)
        ledger = load_local("traffic.json", {})
        ledger["base"] = {}
        store_local("traffic.json", ledger)
        result = firewall_status(updated)
        note("Recreated missing managed table from verified cache.")
    if result not in ("enforcing", "observing"):
        issues.append(result)
    if guard_enabled() and (not guard_active() or quiet(guard_command("fail2ban-client") +
                                                     ["status", "vps-sshd"]) is None):
        issues.append("SSH guard unavailable")
    if (UNIT_DIR / TIMER).exists():
        for name in (TIMER, WATCH):
            if quiet(["systemctl", "is-active", "--quiet", name]) is None:
                issues.append(name + " inactive")
        if quiet(["systemctl", "is-failed", "--quiet", REFRESH]) is not None:
            issues.append("last refresh failed")
    for label, info in state.get("feed_info", {}).items():
        if (label in state.get("degraded", []) or time.time() - info["fetched"] > 2 * DAY
                or time.time() - info["published"] > (7 if label.startswith("DROP") else 3) * DAY):
            issues.append(label + " stale or cached")
    return result, issues


def active_table():
    tables = run(["nft", "list", "tables"], capture=True)
    return "table inet " + TABLE in tables.splitlines()


def managed_rules():
    if not active_table():
        return ""
    rules = run(["nft", "-n", "list", "table", "inet", TABLE], capture=True)
    cached = state_if_present()
    if cached and cached.get("marker") and "chain vps_owner_" + cached["marker"] not in rules:
        raise ValueError("ownership marker mismatch, refusing to replace or delete this table")
    if not cached or (not cached.get("marker") and (
            "chain host_input {" not in rules or "chain sources {" not in rules)):
        raise ValueError("cannot verify ownership of inet " + TABLE + "; check it with nft list table inet " + TABLE)
    return rules


def current_settings():
    values = {}
    for key in BASELINE:
        path = SYSCTL_ROOT / key.replace(".", "/")
        try:
            values[key] = int(path.read_text())
        except FileNotFoundError:
            continue
    return values


def baseline_file(settings):
    lines = ["# Managed by vps-security.sh (VPS baseline)"]
    for key, value in sorted(settings.items()):
        if key not in BASELINE or type(value) is not int or not 0 <= value <= 2:
            raise ValueError("invalid baseline entry: " + key)
        lines.append("{} = {}".format(key, value))
    return ("\n".join(lines) + "\n").encode("ascii")


def read_baseline():
    directory = SYSCTL_FILE.parent
    if directory.is_symlink() or (directory.exists() and
            (directory.stat().st_uid or directory.stat().st_mode & 0o022)):
        raise ValueError("unsafe sysctl directory: " + str(directory))
    if SYSCTL_FILE.is_symlink():
        raise ValueError("refusing symlink: " + str(SYSCTL_FILE))
    if not SYSCTL_FILE.exists():
        return {}
    info = SYSCTL_FILE.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o022:
        raise ValueError("unsafe sysctl file: " + str(SYSCTL_FILE))
    data = SYSCTL_FILE.read_bytes()
    if not data.startswith(baseline_file({})):
        raise ValueError("refusing to overwrite an unrelated file: " + str(SYSCTL_FILE))
    settings = {}
    for line in data.decode("ascii").splitlines()[1:]:
        key, value = line.split(" = ")
        settings[key] = int(value)
    if not settings or data != baseline_file(settings):
        raise ValueError("unrecognized or modified file: " + str(SYSCTL_FILE))
    return settings


def set_kernel_value(key, value):
    path = SYSCTL_ROOT / key.replace(".", "/")
    path.write_text(str(value) + "\n", encoding="ascii")
    if int(path.read_text()) != value:
        raise ValueError("kernel did not accept " + key)


def change_baseline(before, after, policy):
    # Only touch individual keys. Loading all sysctl files can reapply unrelated tuning.
    changed = []
    try:
        for key, value in after.items():
            if value != before[key]:
                changed.append(key)
                set_kernel_value(key, value)
        if policy:
            SYSCTL_FILE.parent.mkdir(mode=0o755, exist_ok=True)
            write_atomic(SYSCTL_FILE, baseline_file(policy), 0o644)
        else:
            unlink_if_present(SYSCTL_FILE)
    except (OSError, ValueError, KeyboardInterrupt):
        for key in reversed(changed):
            try:
                if int((SYSCTL_ROOT / key.replace(".", "/")).read_text()) != before[key]:
                    set_kernel_value(key, before[key])
            except (OSError, ValueError) as error:
                note("Recovery failed for {}: {}".format(key, error))
        raise


def standalone_harden(apply):
    current = current_settings()
    previous = read_baseline()
    policy = dict(previous)
    changes = {}
    for key, minimum in BASELINE.items():
        if key not in current:
            note("Unsupported, skipped: " + key)
            continue
        target = max(minimum, previous.get(key, 0))
        if current[key] < target:
            changes[key] = target
        if key in previous or key in changes:
            policy[key] = max(current[key], target)
    if not current:
        raise ValueError("no supported sysctl entries are readable")
    if not changes and policy == previous:
        note("VPS baseline already satisfied. No changes needed.")
        return
    before = {key: current[key] for key in changes}
    for key in changes:
        note("{}: {} -> {}".format(key, before[key], changes[key]))
    for key in sorted(policy):
        if key not in changes and previous.get(key) != policy[key]:
            note("{} (on boot): {} -> {}".format(key, previous.get(key), policy[key]))
    note("Managed kernel settings: " + str(SYSCTL_FILE))
    if apply:
        snapshot = "vps-" + uuid.uuid4().hex
        record = {"before": before, "after": changes, "old_policy": previous, "new_policy": policy}
        write_atomic(STATE_DIR / (snapshot + ".json"), json.dumps(record).encode("ascii"))
        note("Rollback snapshot: " + snapshot)
        change_baseline(before, changes, policy)
        note("VPS hardening applied.")


def standalone_rollback(snapshot, apply):
    if len(snapshot) != 36 or not snapshot.startswith("vps-") or any(c not in "0123456789abcdef" for c in snapshot[4:]):
        raise ValueError("expected a VPS snapshot ID printed by harden")
    path = STATE_DIR / (snapshot + ".json")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o077:
        raise ValueError("unsafe snapshot file")
    data = json.loads(path.read_text())
    original, applied = data["before"], data["after"]
    old_policy, new_policy = data["old_policy"], data["new_policy"]
    for settings in (original, applied, old_policy, new_policy):
        baseline_file(settings)
    if original.keys() != applied.keys():
        raise ValueError("inconsistent snapshot")
    policy = read_baseline()
    live = current_settings()
    if policy not in (old_policy, new_policy):
        raise ValueError("managed sysctl file changed since this snapshot")
    if any(live.get(key) not in (original[key], applied[key]) for key in original):
        raise ValueError("kernel settings changed since this snapshot; inspect before rolling back")
    if policy == old_policy and all(live[k] == value for k, value in original.items()):
        note("VPS baseline already restored.")
        return
    for key, value in original.items():
        note("{}: {} -> {}".format(key, live[key], value))
    note("Restore managed file: " + str(SYSCTL_FILE))
    if apply:
        change_baseline(live, original, old_policy)
        note("VPS settings restored from " + snapshot)


def host_action(args):
    phrase = "VPS-HOST-" + args.action.upper()
    apply = bool(args.confirm) and not args.dry_run
    if not apply:
        note("Preview only. To apply, use --confirm " + phrase)
    if args.action == "harden":
        standalone_harden(apply)
    else:
        standalone_rollback(args.snapshot, apply)


def drop_status(state):
    if not state["options"].get("spamhaus_drop"):
        return "Spamhaus DROP: off (enable with install --spamhaus-drop)"
    counts = state.get("drop_counts")
    if not counts:
        return "Spamhaus DROP: on (counts available after next refresh)"
    return "Spamhaus DROP: on ({} IPv4, {} IPv6 prefixes before merging)".format(counts["v4"], counts["v6"])


def host_inventory():
    # Fixed system paths only. Do not persist key material or session logs.
    files = {}
    for pattern in ("passwd", "group", "sudoers", "sudoers.d/*", "ssh/sshd_config",
                    "ssh/sshd_config.d/*.conf", "docker/daemon.json", "sysctl.d/99-vps-security.conf"):
        for path in Path("/etc").glob(pattern):
            try:
                info = path.lstat()
                if stat.S_ISREG(info.st_mode) and not info.st_uid and info.st_size <= 2**20:
                    files[str(path)] = [stat.S_IMODE(info.st_mode), hashlib.sha256(path.read_bytes()).hexdigest()]
            except OSError:
                continue
    return {"listeners": listen_ports(), "files": files}


def drift():
    before = load_local("baseline.json", None)
    if not before:
        return {}
    now = host_inventory()
    result = {}
    for key in ("files", "listeners"):
        if before[key] is None or now[key] is None:
            continue
        a, b = before[key], now[key]
        changed = (set(a) ^ set(b)) if key == "listeners" else {
            k for k in set(a) | set(b) if a.get(k) != b.get(k)}
        if changed:
            result[key] = sorted(changed)
    return result


def security_updates():
    # Package origins are hints, not proof that a system is patched.
    if shutil.which("apt-get") and any(Path("/var/lib/apt/lists").glob("*Packages*")):
        output = quiet(["apt-get", "-s", "-o", "Debug::NoLocking=true", "dist-upgrade"])
        if output is not None:
            return sum("security" in line.lower() for line in output.splitlines() if line.startswith("Inst "))
    elif shutil.which("zypper"):
        output = quiet(["zypper", "--non-interactive", "--no-refresh", "--xmlout",
                        "list-patches", "--category", "security"], (0, 100, 101))
        if output:
            try:
                updates = ET.fromstring(output).find(".//update-list")
                if updates is not None:
                    return len(updates.findall("update"))
            except ET.ParseError:
                pass
    return None


def inspect_host(record=False):
    if record:
        store_local("baseline.json", host_inventory())
        note("Local file and listener baseline recorded.")
        return
    print("Changed files / listeners:", json.dumps(drift()) if (STATE_DIR / "baseline.json").exists()
          else "no baseline; use inspect --record")
    accounts = pwd.getpwall()
    print("UID 0 accounts:", [p.pw_name for p in accounts if p.pw_uid == 0])
    print("SSH permission review:")
    paths = [(p, 0, 0o077) for p in Path("/etc/ssh").glob("ssh_host_*_key")]
    paths += [(p, 0, 0o022) for p in Path("/etc/ssh").glob("sshd_config*")]
    paths += [(p, 0, 0o022) for p in Path("/etc/ssh/sshd_config.d").glob("*.conf")]
    for entry in accounts:
        if entry.pw_uid == 0 or 1000 <= entry.pw_uid < 65534:
            folder = Path(entry.pw_dir) / ".ssh"
            paths.extend((p, entry.pw_uid, 0o077) for p in (folder, folder / "authorized_keys"))
            paths.extend((p, entry.pw_uid, 0o077) for p in folder.glob("id_*") if p.suffix != ".pub")
    for path, owner, mask in paths:
        try:
            st = path.lstat()
            if st.st_uid not in (0, owner) or st.st_mode & mask or stat.S_ISLNK(st.st_mode):
                print(" REVIEW", ascii(str(path)), oct(stat.S_IMODE(st.st_mode)), "uid", st.st_uid)
        except FileNotFoundError:
            pass
        except OSError:
            print(" UNKNOWN", ascii(str(path)))
    for directory in ("/", "/var/log"):
        usage = shutil.disk_usage(directory)
        print(directory, "free MiB", usage.free // 2**20, "REVIEW" if usage.free < usage.total / 10 else "OK")
    print("Journal:", (quiet(["journalctl", "--disk-usage"]) or "unknown").strip())
    print("Firewall managers to review:", [name for name in ("ufw", "firewalld", "nftables", "fail2ban")
                                          if manager_active(name)])
    ports = listen_ports()
    print("Non-loopback listeners:", ports)
    print("Docker TCP management port review:", [p for p in ("tcp/2375", "tcp/2376") if p in ports]
          if ports is not None else "unknown")
    print("Available updates (cached):", update_count())
    print("Security-labelled updates or patches (cached estimate):", security_updates())
    lines = quiet(["journalctl", "--no-pager", "-q", "-o", "short-iso", "-n", "10", "-g", "^Accepted ",
                   "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth"])
    print("Recent accepted SSH logins (local only):")
    for line in (lines or "no entries or unavailable").splitlines():
        print("".join(c for c in line if c.isprintable())[:300])


def audit(state):
    print("=== VPS Security ===", flush=True)
    print("SSH guard:", "disabled" if not guard_enabled() else "active" if guard_active() else "inactive")
    print("Telegram:", "configured" if (STATE_DIR / "telegram.json").is_file() else "disabled")
    if shutil.which("nft"):
        try:
            present = active_table()
            print("inet {}: {}".format(TABLE, "present" if present else "missing"))
        except subprocess.CalledProcessError:
            print("nft: unable to inspect rules, check CAP_NET_ADMIN")
    else:
        print("nft: unavailable")
    if state:
        opts = state["options"]
        print("Last successful update:", state["updated_at"])
        print("Installed mode:", host_mode(None, opts), "  ASNs:", opts["asns"], "  DNAT TCP ports:", opts["dnat_ports"])
        print(policy_summary(opts))
        print(drop_status(state))
        print("SSH connection limit port:", opts.get("ssh_limit") or "off")
        print("Verified firewall:", firewall_status(state))
        if opts.get("ssh_allowed"):
            print("Automatic SSH exemption:", opts["ssh_allowed"], "port",
                  opts.get("ssh_port") or "ALL (legacy, reinstall over SSH)")
    else:
        print("No cached rules")
    if Path("/run/systemd/system").is_dir() and shutil.which("systemctl"):
        for unit, query in ((TIMER, "is-active"), (RESTORE, "is-enabled"), (WATCH, "is-active"),
                            ("firewalld.service", "is-active"), ("fail2ban.service", "is-active")):
            result = subprocess.run(["systemctl", query, unit], stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, universal_newlines=True)
            print(unit, result.stdout.strip() or "unknown")
    print("=== Built-in VPS baseline ===")
    current = current_settings()
    for key, minimum in BASELINE.items():
        value = current.get(key)
        result = "unavailable" if value is None else ("ok" if value >= minimum else "below baseline")
        print("{} = {}  [{}; minimum {}]".format(key, value, result, minimum))
    print("=== Local SSH and firewall ===")
    if shutil.which("ufw"):
        result = subprocess.run(["ufw", "status"], stdout=subprocess.PIPE, universal_newlines=True)
        print("UFW:", result.stdout.partition("\n")[0] or "unknown")
    if not shutil.which("sshd"):
        print("sshd: unavailable")
        return
    settings = run(["sshd", "-T"], capture=True)
    for line in settings.splitlines():
        if line.partition(" ")[0] in ("port", "permitrootlogin", "passwordauthentication",
                                      "pubkeyauthentication", "kbdinteractiveauthentication"):
            print(line)


def remove():
    rules = managed_rules()
    check_unit_ownership()
    if guard_enabled():
        guard_disable()
    installed = any((UNIT_DIR / unit).exists() for unit in unit_files())
    if installed:
        owned = [unit for unit in (TIMER, RESTORE, WATCH) if (UNIT_DIR / unit).exists()]
        if owned:
            run(["systemctl", "disable", "--now", *owned])
        unlink_if_present(Path("/var/lib/systemd/timers") / ("stamp-" + TIMER))
    if rules:
        run(["nft", "delete", "table", "inet", TABLE])
    unlink_if_present(CACHE)
    for path in STATE_DIR.glob("revision-*.json"):
        path.unlink()
    for suffix in ("", "-wal", "-shm", "-journal"):
        unlink_if_present(STATE_DIR / "guard-db" / ("bans.sqlite3" + suffix))
    for local in ("telegram.json", "alerts.json", "traffic.json", "reports.json", "queue.json", "last-good.json",
                  "ssh-window.json", "baseline.json", "repair.json", "download-v4.json", "download-v6.json"):
        unlink_if_present(STATE_DIR / local)
    if installed:
        for unit in unit_files():
            unlink_if_present(UNIT_DIR / unit)
        run(["systemctl", "daemon-reload"])
    unlink_if_present(PROGRAM)
    note("Removed {} firewall, local reports and managed services. Host settings and snapshots are retained.".format(TABLE))


def add_mode(command):
    command.add_argument("--mode", choices=["vps", "docker"],
                         help="choose host-only or Docker DNAT defaults (default: saved mode or vps)")


def add_enforcement(command):
    group = command.add_mutually_exclusive_group()
    group.add_argument("--observe", dest="observe", action="store_true", default=None,
                       help="count matches without dropping packets, including the SSH limit")
    group.add_argument("--enforce", dest="observe", action="store_false",
                       help="drop matching packets (default on new installations)")


def parse_options():
    parser = argparse.ArgumentParser(prog=NAME + ".sh", description="Block inbound AS31898 and Spamhaus DROP traffic with nftables. "
                                     "Run with no arguments to install using the saved mode or vps.",
                                     epilog="One-step install: --mode vps (host only) or --mode docker "
                                     "(also forwarded TCP 80/443). Host hardening is a separate command.")
    commands = parser.add_subparsers(dest="action")
    commands.add_parser("audit", help="inspect firewall state and host settings")
    for action in ("ban", "unban"):
        command = commands.add_parser(action, allow_abbrev=False, help="add or remove a temporary host ban")
        command.add_argument("address", type=client_address, help="single IPv4 or IPv6 address")
        if action == "ban":
            command.add_argument("--for", dest="duration", type=duration, required=True,
                                 help="lifetime such as 30m, 1h or 7d (maximum 30 days)")
        command.add_argument("--safe", action="store_true", help="roll back unless confirmed within 120s")
        command.add_argument("--dry-run", action="store_true", help="preview without committing changes")
    commands.add_parser("bans", help="list unexpired temporary bans")
    guard = commands.add_parser("autoban", allow_abbrev=False, help="optional isolated Fail2ban SSH guard")
    guard.add_argument("operation", choices=["enable", "disable", "status", "history", "unban"])
    guard.add_argument("address", nargs="?", type=client_address)
    guard.add_argument("--port", type=port_number, help="SSH port to protect when enabling")
    score = commands.add_parser("score", help="assess local settings, listeners and cached package updates")
    report = commands.add_parser("report", help="show today's counters or an archived UTC report")
    report.add_argument("--date", help="read an archived UTC day (YYYY-MM-DD)")
    for command in (score, report):
        command.add_argument("--json", action="store_true", help="machine-readable output")
    notify = commands.add_parser("telegram", help="configure optional aggregate notifications")
    notify.add_argument("operation", choices=["enable", "disable", "status", "test"])
    commands.add_parser("monitor", help="sample local counters and process configured alerts")
    check = commands.add_parser("check", allow_abbrev=False, help="explain the cached policy for a new TCP connection")
    check.add_argument("address", type=client_address, help="source IPv4 or IPv6 address")
    check.add_argument("--port", required=True, type=port_number, help="destination TCP port on this host")
    check.add_argument("--dnat", action="store_true", help="check forwarded traffic instead of host input")
    policy = commands.add_parser("policy", allow_abbrev=False, help="edit local policy without fetching feeds")
    add_enforcement(policy)
    policy.add_argument("--safe", action="store_true", help="require a fresh login and confirmation")
    commands.add_parser("menu", help="interactive Chinese console")
    inspect = commands.add_parser("inspect", help="host inspection and configuration drift")
    inspect.add_argument("--record", action="store_true", help="accept the current local audit baseline")
    health_cmd = commands.add_parser("health", help="verify live firewall, cache and services")
    health_cmd.add_argument("--repair", action="store_true", help="only recreate a missing owned table")
    commands.add_parser("confirm", help="confirm a pending safe change")
    cancel = commands.add_parser("cancel", help="roll back the pending safe change")
    cancel.add_argument("--timer", help=argparse.SUPPRESS)
    commands.add_parser("history", help="show the last five policy revisions")
    commands.add_parser("export", help="write portable JSON to stdout")
    trust = commands.add_parser("trust", help="manage saved SSH and temporary guard exemptions")
    trust.add_argument("operation", choices=["list", "rotate", "add", "revoke"])
    trust.add_argument("address", nargs="?", type=client_address)
    trust.add_argument("--for", dest="duration", type=duration)
    for op in ("import", "profile", "revert"):
        cmd = commands.add_parser(op, allow_abbrev=False, help="preview or stage a " + op + " change")
        cmd.add_argument("--confirm", action="store_true", help="stage for 120s, then run confirm")
        if op == "profile":
            cmd.add_argument("level", choices=["light", "standard", "strict"])
        if op != "revert":
            cmd.add_argument("--accept-dshield", action="store_true", help="accept DShield non-commercial terms")
        else:
            cmd.add_argument("revision")
    policy.add_argument("--dry-run", action="store_true", help="show policy changes without applying them")
    for name in ("allow", "block"):
        for action in ("add", "del"):
            policy.add_argument("--{}-{}".format(action, name), type=policy_network, action="append",
                                default=[], metavar="IP/CIDR", help="{} a manual {} entry (repeatable)".format(
                                    "add" if action == "add" else "remove", name))
    for action in ("harden", "rollback"):
        message = "host hardening" if action == "harden" else "a host snapshot rollback"
        command = commands.add_parser(action, allow_abbrev=False, help="preview or confirm " + message)
        if action == "rollback":
            command.add_argument("snapshot", help="snapshot ID printed by harden")
        command.add_argument("--dry-run", action="store_true", help="preview only (default)")
        command.add_argument("--confirm", choices=["VPS-HOST-" + action.upper()],
                             help="apply using the confirmation printed by the preview")
    for action, help_text in (
        ("preview", "fetch and display the proposed rules without applying them"),
        ("apply", "apply now and save the last good rules"),
        ("install", "apply now, restore at boot, and refresh daily using systemd"),
        ("refresh", "fetch and apply updated prefixes with the saved options"),
        ("restore", "reapply the last good rules without network access"),
        ("status", "show saved options and packet counters"),
        ("remove", "disable automatic updates and remove this script's rules"),
    ):
        command = commands.add_parser(action, help=help_text)
        if action == "refresh":
            command.add_argument("--accept-change", action="store_true", help="accept large verified feed changes")
        if action in ("apply", "install"):
            command.add_argument("--safe", action="store_true", help="automatically roll back unless confirmed")
        if action in ("preview", "apply", "install"):
            add_mode(command)
            for key in ("dshield", "heal"):
                choice = command.add_mutually_exclusive_group()
                choice.add_argument("--" + key, action="store_true", default=None,
                                    help="enable DShield (non-commercial use)" if key == "dshield"
                                    else "auto-recreate missing owned table")
                choice.add_argument("--no-" + key, dest=key, action="store_false")
            add_enforcement(command)
            limit = command.add_mutually_exclusive_group()
            limit.add_argument("--ssh-limit", type=port_number, metavar="PORT",
                               help="limit new TCP SYNs per source on the given host SSH port")
            limit.add_argument("--no-ssh-limit", dest="ssh_limit", action="store_const", const=0,
                               help="turn off the optional SSH connection limit")
            command.add_argument("--asn", type=asn_number, action="append",
                                 help="additional ASN to block, repeatable; AS31898 is always included")
            allow = command.add_mutually_exclusive_group()
            allow.add_argument("--allow", type=policy_network, action="append",
                               help="source IP or CIDR excluded from this blocklist, repeatable")
            allow.add_argument("--clear-allow", dest="allow", action="store_const", const=[],
                               help="clear manual exceptions and retain the SSH exemption")
            forwarding = command.add_mutually_exclusive_group()
            forwarding.add_argument("--dnat-port", dest="dnat_port", type=port_number, action="append",
                                    help="forwarded TCP host port, repeatable (default: none for VPS, 80/443 for docker)")
            forwarding.add_argument("--host-only", dest="dnat_port", action="store_const", const=[],
                                    help="filter traffic to the host only")
            reputation = command.add_mutually_exclusive_group()
            reputation.add_argument("--spamhaus-drop", action="store_true", default=None,
                                    help="include Spamhaus DROP IPv4 and IPv6 (default for new installations)")
            reputation.add_argument("--no-spamhaus-drop", dest="spamhaus_drop", action="store_false",
                                    help="disable Spamhaus DROP")
    args = parser.parse_args(sys.argv[1:] or ["install"])
    if args.action == "trust" and ((args.operation in ("revoke", "add")) != bool(args.address)
                                   or (args.operation == "add") != bool(args.duration)):
        parser.error("trust add IP --for 1h, trust revoke IP, trust rotate or trust list")
    if args.action == "autoban" and (args.operation == "unban") != bool(args.address):
        parser.error("only autoban unban takes one address")
    if args.action == "autoban" and args.operation != "enable" and args.port:
        parser.error("--port is only available with autoban enable")
    if args.action == "policy" and args.observe is None and not any(
            (args.add_allow, args.del_allow, args.add_block, args.del_block)):
        parser.error("specify an action with policy; see policy --help")
    return args


def stage(args, previous):
    peer, port = ssh_connection()
    profile = None
    candidate = None
    if args.action == "import":
        if sys.stdin.isatty():
            raise ValueError("redirect a JSON backup into import")
        raw = sys.stdin.buffer.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("backup exceeds 1 MiB")
        opts = validate_import(raw, peer, port)
        if opts["dshield"] and args.confirm and not args.accept_dshield:
            raise ValueError("review DShield license and pass --accept-dshield")
        opts["temporary"] = active_bans(previous["options"])
        if not peer:
            opts.update(ssh_allowed=previous["options"].get("ssh_allowed"),
                        ssh_port=previous["options"].get("ssh_port"))
    elif args.action == "profile":
        profile = args.level
        opts = profile_options(profile, previous["options"], peer, port,
                               args.accept_dshield or not args.confirm)
        if profile == "strict":
            note("Strict includes DShield (CC BY-NC-SA 2.5), persistent SSH guard and kernel hardening.")
            standalone_harden(False)
            if args.confirm and not (shutil.which("fail2ban-client") and shutil.which("fail2ban-server")):
                raise ValueError("install Fail2ban and python systemd bindings first")
            if guard_enabled() and (not guard_active() or
                                    load_local("autoban.json", {})["port"] != opts["ssh_limit"]):
                raise ValueError("check the existing SSH guard and its port before switching to strict")
    else:
        if not re.fullmatch(r"revision-\d{10,22}-[a-f0-9]{8}", args.revision):
            raise ValueError("use an exact ID from history")
        saved = load_local(args.revision + ".json", None)
        if not valid_cache(saved):
            raise ValueError("missing or damaged revision")
        opts = dict(saved["options"])
        if peer:
            opts.update(ssh_allowed=str(peer), ssh_port=port)
        candidate = compile_state(dict(saved, options=opts), (peer, port))
    print("Proposed local settings:", json.dumps(opts, sort_keys=True))
    if not args.confirm:
        note("Preview only. Pass --confirm to start the 120-second confirmation period.")
        return
    if not (UNIT_DIR / RESTORE).is_file():
        raise ValueError("run install first")
    if candidate is None:
        candidate = build_state(opts, previous, (peer, port), persistent=True)
    save_and_apply(candidate, safe=True, profile=profile)


def handle_pending(args):
    pending = load_local("pending.json", None)
    if args.action == "cancel" and args.timer and (not pending or args.timer != pending["id"]):
        return True
    if args.action in ("confirm", "cancel"):
        if not pending:
            raise ValueError("no pending change")
        finish_pending(pending, args.action == "confirm")
        return True
    if pending:
        if args.action == "restore" or time.time() >= pending["deadline"] or (
                pending["boot"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip()):
            finish_pending(pending, False)
            return True
        if args.action in ("monitor", "refresh"):
            return True
        if args.action not in ("status", "check", "bans", "report", "history", "export"):
            raise ValueError("pending safe change; confirm from a new SSH connection or run cancel")
        note("Pending change. Confirm by " + utc_time(pending["deadline"]) + " UTC.")
    return False


def menu():
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("menu requires a terminal")
    script = Path(os.environ.get("VPS_SECURITY_FILE", "")).resolve(strict=True)
    def call(*argv, **streams):
        return subprocess.run(["/bin/sh", str(script), *argv], **streams).returncode
    def ask(prompt):
        return input(prompt + " > ").strip()
    def yes(prompt):
        return ask(prompt + "，输入 YES 继续") == "YES"
    while True:
        try:
            try:
                state = state_if_present()
            except (OSError, ValueError):
                note("本机缓存损坏，可选择 10 检查并尝试恢复。")
                state = None
            opts = (state or {}).get("options", {})
            print("\n  VPS Security   主机安全管理")
            print("  防火墙", firewall_status(state), " 模式", opts.get("mode", "未安装"),
                  " 临时封禁", len(active_bans(opts)), " SSH 自动防护", "运行中" if guard_active() else "未运行")
            print("  1  安装或升级        2  状态与安全评分     3  黑名单管理")
            print("  4  白名单管理        5  临时封禁           6  SSH 自动防护")
            print("  7  系统巡检与加固    8  安全日报           9  Telegram 通知")
            print(" 10  诊断与修复       11  备份与恢复        12  卸载")
            print(" 13  选择防护等级     14  确认变更          15  撤销变更       0 退出")
            op = ask("选择编号").lstrip("0")
            if not op:
                break
            if op == "1":
                mode = ask("输入 vps 或 docker，直接回车沿用现有设置")
                if mode not in ("", "docker", "vps"):
                    continue
                if yes("将使用 120 秒自动回滚，安装后请另开 SSH 连接确认"):
                    call("install", "--safe", *(["--mode", mode] if mode else []))
            elif op == "2":
                call("status")
                call("score")
            elif op in ("3", "4"):
                key = "block" if op == "3" else "allow"
                print("手动名单", opts.get(key + "ed", []))
                action = ask("1 添加  2 删除  3 查询来源")
                if action == "3":
                    call("check", ask("来源 IP"), "--port", ask("端口"))
                elif action in ("1", "2"):
                    change = ["policy", ("--add-" if action == "1" else "--del-") + key, ask("IP 或网段")]
                    if call(*change, "--dry-run") == 0 and yes("应用并等待新连接确认"):
                        call(*change, "--safe")
            elif op == "5":
                call("bans")
                action = ask("1 封禁  2 解封")
                if action == "1":
                    call("ban", ask("IP"), "--for", ask("时长，如 1h 或 7d"))
                elif action == "2":
                    call("unban", ask("IP"))
            elif op == "6":
                call("autoban", "status")
                action = ask("1 启用  2 关闭  3 历史  4 解封  5 信任列表  6 更新管理来源  7 临时信任  8 撤销信任")
                if action in ("1", "2") and yes("变更独立 SSH 防护"):
                    call("autoban", "enable" if action == "1" else "disable")
                elif action == "3":
                    call("autoban", "history")
                elif action == "4":
                    call("autoban", "unban", ask("IP"))
                elif action == "5":
                    call("trust", "list")
                elif action == "6" and yes("将管理来源更换为当前 SSH 地址"):
                    call("trust", "rotate")
                elif action == "7":
                    call("trust", "add", ask("IP"), "--for", ask("时长"))
                elif action == "8":
                    call("trust", "revoke", ask("IP"))
            elif op == "7":
                choice = ask("1 巡检  2 记录基线  3 加固  4 回滚内核参数")
                if choice == "1":
                    call("inspect")
                elif choice == "2" and yes("替换本机巡检基线"):
                    call("inspect", "--record")
                elif choice in ("3", "4"):
                    cmd = ["harden"] if choice == "3" else ["rollback", ask("快照编号")]
                    if call(*cmd) == 0 and yes("应用以上内核参数变更"):
                        call(*cmd, "--confirm", "VPS-HOST-" + cmd[0].upper())
            elif op == "8":
                day = ask("日期 YYYY-MM-DD，直接回车查看今日")
                call("report", *(["--date", day] if day else []))
            elif op == "9":
                action = ask("1 配置  2 关闭  3 状态  4 发送测试消息")
                if action in ("1", "2", "3", "4"):
                    call("telegram", ["enable", "disable", "status", "test"][int(action)-1])
            elif op == "10":
                if call("health") and yes("使用校验过的副本恢复损坏的缓存或重建缺失的表"):
                    call("health", "--repair")
            elif op == "11":
                choice = ask("1 导出  2 导入  3 从本机历史回滚")
                if choice == "1":
                    path = STATE_DIR / ("export-" + uuid.uuid4().hex[:10] + ".json")
                    with path.open("x", encoding="utf8") as output:
                        if not call("export", stdout=output):
                            print("已导出至", path)
                elif choice == "2":
                    with open(ask("备份文件路径"), "rb") as src:
                        if not call("import", stdin=src) and yes("确认配置，如启用 DShield 须接受其非商业条款"):
                            src.seek(0)
                            call("import", "--confirm", "--accept-dshield", stdin=src)
                elif choice == "3":
                    call("history")
                    rev = ask("版本编号")
                    if rev and not call("revert", rev) and yes("恢复此版本"):
                        call("revert", rev, "--confirm")
            elif op == "12" and yes("删除防火墙、定时服务、自动封禁和日报，保留内核加固"):
                call("remove")
            elif op == "13":
                level = ask("1 轻量  2 标准  3 严格")
                if level in ("1", "2", "3"):
                    cmd = ["profile", ["light", "standard", "strict"][int(level)-1]]
                    if not call(*cmd) and yes("启用所选方案，严格模式含 DShield 非商业条款、SSH 防护及内核加固"):
                        call(*cmd, "--confirm", "--accept-dshield")
            elif op in ("14", "15"):
                call("confirm" if op == "14" else "cancel")
        except (EOFError, KeyboardInterrupt):
            return
        except (OSError, ValueError, KeyError) as exc:
            note("请检查输入或主机状态 " + str(exc))


def main():
    args = parse_options()
    if args.action == "preview":
        sys.stdout.write(build_state(selected_options(args, {}, *ssh_connection()))["rules"])
        return
    if os.geteuid() != 0:
        raise ValueError("run this command as root (sudo)")
    if STATE_DIR.is_symlink() or (STATE_DIR.exists() and
            (STATE_DIR.stat().st_uid != 0 or STATE_DIR.stat().st_mode & 0o022)):
        raise ValueError("unsafe directory: " + str(STATE_DIR))
    for path in (CACHE, STATE_DIR / "lock"):
        if path.is_symlink() or (path.exists() and
                (not path.is_file() or path.stat().st_uid or path.stat().st_mode & 0o022)):
            raise ValueError("unsafe state path: " + str(path))
    if args.action == "menu":
        os.umask(0o077)
        menu()
        return
    if args.action == "inspect" and not args.record:
        inspect_host()
        return
    if args.action == "score":
        display_report(score_host(state_if_present()), args.json)
        return
    if args.action == "audit":
        previous = state_if_present()
        audit(previous)
        return
    if args.action == "check":
        previous = state_if_present()
        if not previous:
            raise ValueError("no saved rules; run apply or install first")
        if not active_table():
            note("WARNING: no active table. Showing the cached decision only.")
        print(check_source(previous, args.address, args.port, args.dnat))
        return
    if args.action in ("harden", "rollback") and (not args.confirm or args.dry_run):
        host_action(args)
        return
    if args.action == "install" and not Path("/run/systemd/system").is_dir():
        raise ValueError("systemd is not running; use apply for a manual setup")
    os.umask(0o077)
    STATE_DIR.mkdir(mode=0o700, exist_ok=True)
    with (STATE_DIR / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if handle_pending(args):
            return
        if args.action == "inspect":
            inspect_host(True)
            return
        if args.action == "history":
            revisions()
            return
        if args.action == "remove":
            remove()
            return
        if args.action in ("harden", "rollback"):
            host_action(args)
            return
        try:
            previous = state_if_present()
            if not previous and (STATE_DIR / "last-good.json").exists():
                raise ValueError("missing state file; use health --repair")
            if previous and "checksum" in previous and not valid_cache(previous):
                raise ValueError("cache checksum mismatch; inspect history")
        except (ValueError, OSError, TypeError):
            if args.action == "monitor":
                alert("cache", "Invalid local firewall cache. Review local revisions.")
            if args.action == "health" and args.repair:
                previous = recover_cache()
            else:
                raise
        update = args.action in ("policy", "ban", "unban", "apply", "refresh", "import", "revert",
                                 "profile", "trust", "restore") or (
            args.action in ("autoban", "telegram") and args.operation == "enable")
        if update and (UNIT_DIR / REFRESH).exists():
            if not PROGRAM.is_file() or PROGRAM.read_bytes() != Path(__file__).read_bytes():
                raise ValueError("installed service uses a different script; run install first")
        if args.action == "autoban":
            guard_control(args, previous)
            return
        if args.action == "telegram":
            if args.operation == "enable" and not (UNIT_DIR / WATCH).is_file():
                raise ValueError("install the monitoring timer before enabling notifications")
            telegram_command(args.operation)
            return
        if args.action in ("install", "apply"):
            peer, port = ssh_connection()
            options = selected_options(args, (previous or {}).get("options", {}), peer, port)
            note("Mode: {}. Forwarded TCP ports: {}".format(options["mode"], options["dnat_ports"] or "none"))
            note(policy_summary(options))
            if not options["spamhaus_drop"]:
                note("Spamhaus DROP is disabled. Use --spamhaus-drop to enable it.")
            save_and_apply(build_state(options, previous, persistent=True),
                           install=args.action == "install", safe=args.safe)
            if peer:
                note("SSH exemption for {} on TCP {}".format(peer, port))
        elif args.action == "status":
            if previous:
                print(previous["updated_at"], json.dumps(dict(previous["options"], temporary=active_bans(previous["options"]))))
                print(policy_summary(previous["options"]))
                print(drop_status(previous), flush=True)
            if active_table():
                run(["nft", "list", "chain", "inet", TABLE, "sources"])
                if previous and previous["options"].get("ssh_limit"):
                    run(["nft", "list", "chain", "inet", TABLE, "ssh_limit"])
            else:
                print("No active {} table".format(TABLE))
            if (UNIT_DIR / TIMER).exists():
                run(["systemctl", "list-timers", "--all", "--no-pager", TIMER, WATCH])
        elif not previous:
            raise ValueError("no saved rules; run apply or install first")
        elif args.action in ("profile", "revert", "import"):
            stage(args, previous)
        elif args.action == "export":
            print(json.dumps(export_config(previous["options"]), indent=2, sort_keys=True))
        elif args.action == "trust":
            trust_control(args, previous)
        elif args.action == "health":
            status, issues = health(previous, args.repair)
            print("Firewall:", status, "| Issues:", issues or "none")
            for label, item in previous.get("feed_info", {}).items():
                print(label, "fetched", utc_time(item["fetched"]), "published", utc_time(item["published"]), "UTC")
            if issues:
                raise SystemExit(1)
        elif args.action == "monitor":
            monitor(previous)
        elif args.action == "report":
            show_report(previous, args)
        elif args.action in ("ban", "unban"):
            temporary_ban(previous, args, ssh_connection())
        elif args.action == "bans":
            print(policy_summary(previous["options"]))
            for ip, expiry in sorted(active_bans(previous["options"]).items(), key=lambda item: item[1]):
                print(ip, "expires", utc_time(expiry), "UTC")
        elif args.action == "policy":
            edit_policy(previous, args, ssh_connection())
        elif args.action == "restore":
            restore_rules(previous, ssh_connection())
        else:
            try:
                if not active_table():
                    restore_rules(previous, ssh_connection())
                next_state = build_state(previous["options"], previous, ssh_connection(),
                                         persistent=True, accept_change=args.accept_change)
                save_and_apply(next_state)
                if next_state["degraded"]:
                    alert("partial", "Some sources unavailable. Retained their last verified data.")
            except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError):
                alert("refresh", "Blocklist refresh failed. Check the local service log.")
                raise


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, EOFError, RetryDelivery, argparse.ArgumentTypeError, subprocess.CalledProcessError) as error:
        note("{}: {}".format(NAME, error))
        sys.exit(1)
PYTHON
VPS_SECURITY_FILE="$0" /usr/bin/python3 -I "$program" "$@"
