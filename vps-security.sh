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
        printf '%s\n' 'Usage: bash vps-security.sh [install|preview|apply|status|refresh|restore|remove|audit|harden|rollback]' \
            'One-step installation: bash vps-security.sh --mode vps  (or --mode docker)' \
            'With no arguments, install using saved settings or default to vps.'
        exit 0
    fi
else
    case "$1" in
        install|apply|status|refresh|restore|remove|audit|harden|rollback)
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
import datetime
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid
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


def network(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("expected an IP address or CIDR without a zone ID")
    return ipaddress.ip_network(value)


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
        "asns": (saved.get("asns", [ORACLE_ASN]) if args.asn is None
                 else sorted({ORACLE_ASN, *args.asn})),
        "allowed": (saved.get("allowed", []) if args.allow is None else list(map(str, args.allow))),
        "ssh_allowed": str(peer) if peer else saved.get("ssh_allowed"),
        "ssh_port": port if peer else saved.get("ssh_port"),
        "dnat_ports": ports if args.dnat_port is None else sorted(set(args.dnat_port)),
        "ssh_limit": saved.get("ssh_limit") if args.ssh_limit is None else args.ssh_limit,
        # Existing installations may have explicitly opted out. Keep that choice on upgrade.
        "spamhaus_drop": (saved.get("spamhaus_drop", True) if args.spamhaus_drop is None
                          else args.spamhaus_drop),
    }


def download(url):
    request = Request(url, headers={"User-Agent": "VPS-Security/1.0.0"})
    try:
        with urlopen(request, timeout=20) as response:
            if response.status != 200 or not response.geturl().startswith("https://"):
                raise ValueError("expected a complete HTTPS response")
            data = response.read(MAX_DOWNLOAD + 1)
    except (OSError, ValueError) as error:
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
    return result


def spamhaus_prefixes(raw, family):
    entries = [json.loads(line) for line in raw.splitlines() if line.strip()]
    if not entries or not all(isinstance(entry, dict) for entry in entries):
        raise ValueError("empty or invalid Spamhaus DROPv{} feed".format(family))
    metadata = entries.pop()
    if (metadata.get("type") != "metadata" or metadata.get("records") != len(entries)
            or not metadata.get("timestamp") or not metadata.get("copyright")):
        raise ValueError("incomplete Spamhaus DROPv{} feed".format(family))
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


def rules_for(blocked, allowed, dnat_ports, ssh_address=None, ssh_port=None, ssh_limit=None):
    lines = ["table inet " + TABLE + " {"]
    if dnat_ports:
        ports = ", ".join(map(str, dnat_ports))
        lines.extend(("    set forwarded_ports {", "        type inet_service",
                      "        elements = { " + ports + " }", "    }"))
    exceptions = []
    checks = []
    for label, prefixes, verdict in (("allowed", allowed, "return"), ("blocked", blocked, "counter drop")):
        for family, protocol, kind in ((4, "ip", "ipv4_addr"), (6, "ip6", "ipv6_addr")):
            selected = list(ipaddress.collapse_addresses(p for p in prefixes if p.version == family))
            if selected:
                name = "{}_v{}".format(label, family)
                lines.extend(address_set(name, kind, selected))
                rules = exceptions if label == "allowed" else checks
                rules.append("        {} saddr @{} {}".format(protocol, name, verdict))
    if ssh_limit:
        for version in (4, 6):
            lines.extend(("    set ssh_v%d {" % version, "        type ipv%d_addr" % version,
                          "        flags dynamic,timeout", "        timeout 2m", "        size 65536", "    }"))
        lines.extend(("    chain ssh_limit {", *exceptions,
                      "        update @ssh_v4 { ip saddr limit rate over 12/minute burst 10 packets } counter drop",
                      "        update @ssh_v6 { ip6 saddr limit rate over 12/minute burst 10 packets } counter drop",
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


def build_state(options, previous=None, connection=(None, None)):
    blocked = []
    for asn in options["asns"]:
        blocked.extend(ripe_prefixes(asn))
    feeds = {}
    drop_counts = {}
    if options["spamhaus_drop"]:
        try:
            old_feeds = (previous or {}).get("spamhaus", {})
            if old_feeds and 0 <= time.time() - old_feeds["downloaded_at"] < 3600:
                feeds = old_feeds
            else:
                # Retain both original files, including dates and copyright metadata.
                feeds = {"v4": download(DROP.format(4)), "v6": download(DROP.format(6)),
                         "downloaded_at": time.time()}
            for family in (4, 6):
                key = "v{}".format(family)
                prefixes = spamhaus_prefixes(feeds[key], family)
                drop_counts[key] = len(prefixes)
                blocked.extend(prefixes)
        except (OSError, KeyError, ValueError, TypeError) as error:
            raise ValueError("Spamhaus DROP update failed: {}. No partial rules applied. "
                             "To exclude DROP explicitly, use --no-spamhaus-drop.".format(error)) from error
    allowed = list(map(network, options["allowed"]))
    address = ipaddress.ip_address(options["ssh_allowed"]) if options.get("ssh_allowed") else None
    port = options.get("ssh_port")
    if address and not port:
        # Earlier installations saved the peer but did not record the server port.
        allowed.append(network(str(address)))
        note("Legacy SSH exemption covers all ports. Run install over SSH to restrict it.")
    peer, peer_port = connection
    if peer and (peer, peer_port) != (address, port):
        if any(peer in prefix for prefix in blocked) and not any(peer in prefix for prefix in allowed):
            raise ValueError("this SSH client would be blocked on reconnect; run install from this connection")
    return {"options": options, "spamhaus": feeds, "drop_counts": drop_counts,
            "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "rules": rules_for(blocked, allowed, options["dnat_ports"], address, port, options.get("ssh_limit"))}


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
    run(["nft", "-f", "-"], batch)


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


def save_and_apply(state, install=False):
    old_rules = managed_rules()
    old_cache = CACHE.read_bytes() if CACHE.exists() else None
    replace_rules(state["rules"])
    try:
        write_atomic(CACHE, json.dumps(state).encode())
        if install:
            install_units()
    except (OSError, ValueError, subprocess.CalledProcessError, KeyboardInterrupt):
        note("Setup failed. Restoring prior firewall rules and cache.")
        replace_rules(old_rules)
        if old_cache is None:
            unlink_if_present(CACHE)
        elif CACHE.read_bytes() != old_cache:
            write_atomic(CACHE, old_cache)
        raise
    note("Loaded {} (last update {})".format(TABLE, state["updated_at"]))


def unlink_if_present(path):
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def state_if_present():
    try:
        return json.loads(CACHE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None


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
    }


def check_unit_ownership():
    for name in unit_files():
        path = UNIT_DIR / name
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError("unsafe unit path: {}".format(path))
        if path.exists():
            marker = "Description=Refresh VPS IP blocklist daily" if name == TIMER else str(PROGRAM)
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
    for unit in (RESTORE, TIMER):
        result = subprocess.run(["systemctl", "is-enabled", "--quiet", unit], stderr=subprocess.DEVNULL)
        if result.returncode == 0:
            enabled.add(unit)
    running = subprocess.run(["systemctl", "is-active", "--quiet", TIMER]).returncode == 0
    written = []
    try:
        for path, data in files.items():
            write_atomic(path, data, 0o600 if path == PROGRAM else 0o644)
            written.append(path)
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "enable", RESTORE])
        run(["systemctl", "enable", "--now", TIMER])
        run(["systemctl", "is-active", "--quiet", TIMER])
    except (OSError, subprocess.CalledProcessError, KeyboardInterrupt):
        if not running:
            subprocess.run(["systemctl", "stop", TIMER], check=False)
        for unit in (TIMER, RESTORE):
            if unit not in enabled and (UNIT_DIR / unit) in written:
                subprocess.run(["systemctl", "disable", unit], check=False)
        for path in reversed(written):
            if path in backup:
                write_atomic(path, *backup[path])
            else:
                unlink_if_present(path)
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        raise
    note("Enabled boot restore and daily refresh")


def active_table():
    tables = run(["nft", "list", "tables"], capture=True)
    return "table inet " + TABLE in tables.splitlines()


def managed_rules():
    if not active_table():
        return ""
    rules = run(["nft", "-n", "list", "table", "inet", TABLE], capture=True)
    if not CACHE.is_file() or "chain host_input {" not in rules or "chain sources {" not in rules:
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


def audit(state):
    print("=== VPS Security ===", flush=True)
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
        print(drop_status(state))
        print("SSH connection limit port:", opts.get("ssh_limit") or "off")
        if opts.get("ssh_allowed"):
            print("Automatic SSH exemption:", opts["ssh_allowed"], "port",
                  opts.get("ssh_port") or "ALL (legacy, reinstall over SSH)")
    else:
        print("No cached rules")
    if Path("/run/systemd/system").is_dir() and shutil.which("systemctl"):
        for unit, query in ((TIMER, "is-active"), (RESTORE, "is-enabled"),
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
    installed = any((UNIT_DIR / unit).exists() for unit in unit_files())
    if installed:
        run(["systemctl", "disable", "--now", TIMER, RESTORE])
        unlink_if_present(Path("/var/lib/systemd/timers") / ("stamp-" + TIMER))
    if rules:
        run(["nft", "delete", "table", "inet", TABLE])
    unlink_if_present(CACHE)
    if installed:
        for unit in unit_files():
            unlink_if_present(UNIT_DIR / unit)
        run(["systemctl", "daemon-reload"])
    unlink_if_present(PROGRAM)
    note("Removed {} firewall rules and cache. Host settings and snapshots are retained.".format(TABLE))


def add_mode(command):
    command.add_argument("--mode", choices=["vps", "docker"],
                         help="choose host-only or Docker DNAT defaults (default: saved mode or vps)")


def parse_options():
    parser = argparse.ArgumentParser(prog=NAME + ".sh", description="Block inbound AS31898 and Spamhaus DROP traffic with nftables. "
                                     "Run with no arguments to install using the saved mode or vps.",
                                     epilog="One-step install: --mode vps (host only) or --mode docker "
                                     "(also forwarded TCP 80/443). Host hardening is a separate command.")
    commands = parser.add_subparsers(dest="action")
    commands.add_parser("audit", help="inspect firewall state and host settings")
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
        if action in ("preview", "apply", "install"):
            add_mode(command)
            limit = command.add_mutually_exclusive_group()
            limit.add_argument("--ssh-limit", type=port_number, metavar="PORT",
                               help="limit new TCP SYNs per source on the given host SSH port")
            limit.add_argument("--no-ssh-limit", dest="ssh_limit", action="store_const", const=0,
                               help="turn off the optional SSH connection limit")
            command.add_argument("--asn", type=asn_number, action="append",
                                 help="additional ASN to block, repeatable; AS31898 is always included")
            allow = command.add_mutually_exclusive_group()
            allow.add_argument("--allow", type=network, action="append",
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
    if any(prefix.prefixlen == 0 for prefix in (getattr(args, "allow", None) or [])):
        parser.error("--allow requires a specific address or subnet")
    return args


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
    if args.action == "audit":
        previous = state_if_present()
        audit(previous)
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
        if args.action == "remove":
            remove()
            return
        if args.action in ("harden", "rollback"):
            host_action(args)
            return
        previous = state_if_present()
        if args.action in ("install", "apply"):
            peer, port = ssh_connection()
            options = selected_options(args, (previous or {}).get("options", {}), peer, port)
            note("Mode: {}. Forwarded TCP ports: {}".format(options["mode"], options["dnat_ports"] or "none"))
            if not options["spamhaus_drop"]:
                note("Spamhaus DROP is disabled. Use --spamhaus-drop to enable it.")
            save_and_apply(build_state(options, previous), install=args.action == "install")
            if peer:
                note("SSH exemption for {} on TCP {}".format(peer, port))
        elif args.action == "status":
            if previous:
                print(previous["updated_at"], json.dumps(previous["options"]))
                print(drop_status(previous), flush=True)
            if active_table():
                run(["nft", "list", "chain", "inet", TABLE, "sources"])
                if previous and previous["options"].get("ssh_limit"):
                    run(["nft", "list", "chain", "inet", TABLE, "ssh_limit"])
            else:
                print("No active {} table".format(TABLE))
            if (UNIT_DIR / TIMER).exists():
                run(["systemctl", "list-timers", "--all", "--no-pager", TIMER])
        elif not previous:
            raise ValueError("no saved rules; run apply or install first")
        elif args.action == "restore":
            managed_rules()
            replace_rules(previous["rules"])
        else:
            if not active_table():
                replace_rules(previous["rules"])
            save_and_apply(build_state(previous["options"], previous, ssh_connection()))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        note("{}: {}".format(NAME, error))
        sys.exit(1)
PYTHON
/usr/bin/python3 -I "$program" "$@"
