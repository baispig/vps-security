"""Offline regression tests for the actual embedded Python payload."""

import contextlib
import ipaddress
import io
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "vps-security.sh"
PAYLOAD = SCRIPT.read_text().split("<<'PYTHON'\n", 1)[1].split("\nPYTHON\n")[0]


def fixture(url):
    # Synthetic public addresses only. No traffic is sent to these addresses.
    if "ris-prefixes" in url:
        data = dict(resource="AS31898", query_time=int(time.time()), prefixes={}, counts={})
        for family, value in [("v4", "1.1.1.1/32"), ("v6", "2606:4700:4700::1111/128")]:
            data["prefixes"][family] = {"originating": [value]}
            data["counts"][family] = {"originating": 1}
        return json.dumps(dict(status="ok", data=data))
    if "drop_v" not in url:
        raise AssertionError("unexpected source")
    cidr = "8.8.8.8/32" if "drop_v4" in url else "2001:4860:4860::8888/128"
    return "\n".join([json.dumps(dict(cidr=cidr))] * 2 + [
        json.dumps(dict(type="metadata", timestamp=int(time.time()), copyright="fixture", records=2))])


class SecurityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        p = self.directory
        self.g = dict(__name__="offline", __file__=str(SCRIPT))
        exec(compile(PAYLOAD, str(SCRIPT), "exec"), self.g)
        self.g.update(STATE_DIR=p, CACHE=p / "state.json", PROGRAM=p / "runner.py",
                      UNIT_DIR=p / "units", SYSCTL_ROOT=p / "sys",
                      SYSCTL_FILE=p / "etc" / "99-vps-security.conf", download=fixture)

    def parse(self, *args):
        with patch.object(sys, "argv", ["test", *args]):
            return self.g["parse_options"]()

    def options(self, *args, saved=None):
        return self.g["selected_options"](self.parse("apply", *args), saved or {}, None, None)

    def test_defaults_and_switch(self):
        options = self.options()
        self.assertEqual(options["asns"], [31898])
        self.assertTrue(options["spamhaus_drop"])
        self.assertEqual(options["dnat_ports"], [])
        docker = self.options("--mode", "docker", "--no-spamhaus-drop", saved=options)
        self.assertEqual(docker["dnat_ports"], [80, 443])
        self.assertFalse(self.options(saved=docker)["spamhaus_drop"])
        self.assertEqual(self.options("--mode", "vps", saved=docker)["dnat_ports"], [])
        self.assertTrue(self.options("--spamhaus-drop", saved=docker)["spamhaus_drop"])

    def test_reject_invalid_options(self):
        for args in [("--allow", "0.0.0.0/0"), ("--allow", "::/0"), ("--ssh-limit", "0"),
                     ("--dnat-port", "65536"), ("--asn", "bad"), ("--mode", "invalid")]:
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                self.options(*args)

    def test_sources_and_exceptions(self):
        opts = self.options("--mode", "docker", "--ssh-limit", "2222", "--allow", "192.0.2.5")
        opts.update(ssh_allowed="1.1.1.1", ssh_port=2222)
        state = self.g["build_state"](opts)
        self.assertEqual(state["drop_counts"], {"v4": 2, "v6": 2})
        rules = state["rules"]
        self.assertEqual(rules.count("8.8.8.8/32"), 1)
        for expected in ("ip saddr 1.1.1.1 tcp dport 2222 return", "chain dnat_forward",
                         "nd-neighbor-advert", "chain ssh_limit", "192.0.2.5/32", "ip6 saddr @blocked_v6"):
            self.assertIn(expected, rules)
        self.assertLess(rules.index("ip saddr @allowed_v4"), rules.index("ip saddr @blocked_v4"))
        self.g["download"] = lambda url: fixture(url) if "ris-prefixes" in url else self.fail("re-fetch")
        self.assertEqual(self.g["build_state"](opts, state)["rules"], rules)

    def test_reject_incomplete_or_wrong_family(self):
        for invalid in ("", "[]", "{}", fixture("drop_v6"), fixture("drop_v4").split("\n", 1)[1]):
            with self.assertRaises(ValueError):
                self.g["spamhaus_prefixes"](invalid, 4)
        self.assertEqual(list(self.g["public_prefixes"](["10.0.0.0/8", "127.0.0.1/32"], 4)), [])

    def decision(self, state, source, port=443, dnat=False):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = self.g["check_source"](state, ipaddress.ip_address(source), port, dnat)
        return result + "\n" + output.getvalue()

    def test_explain_priority_and_scope(self):
        opts = self.options("--mode", "docker", "--allow", "8.8.8.8", "--ssh-limit", "2222")
        opts.update(ssh_allowed="1.1.1.1", ssh_port=2222, blocked=["1.1.1.0/24"])
        state = self.g["build_state"](opts)
        for key in ("Matched AS31898", "Matched manual", "BLOCK:"):
            self.assertIn(key, self.decision(state, "1.1.1.1"))
        self.assertIn("EXEMPT: automatic SSH", self.decision(state, "1.1.1.1", 2222))
        self.assertIn("OUT OF SCOPE", self.decision(state, "1.1.1.1", 2222, True))
        self.assertIn("EXEMPT: manual", self.decision(state, "8.8.8.8", 443, True))
        self.assertIn("Matched DROPv6", self.decision(state, "2001:4860:4860::8888", 80, True))
        self.assertIn("RATE LIMITED", self.decision(state, "192.0.2.1", 2222))
        self.assertIn("NO MATCH", self.decision(state, "192.0.2.1"))

    def test_offline_policy_is_incremental(self):
        initial = self.g["build_state"](self.options("--allow", "192.0.2.2"))
        saved = []
        self.g["save_and_apply"] = saved.append
        self.g["download"] = lambda url: self.fail("unexpected network request")
        edit = self.g["edit_policy"]
        change = ["policy", "--add-allow", "192.0.2.3", "--add-block", "2001:db8::/32", "--observe"]
        edit(initial, self.parse(*change, "--dry-run"), (None, None))
        self.assertFalse(saved)
        edit(initial, self.parse(*change), (None, None))
        updated = saved[-1]
        self.assertEqual(updated["updated_at"], initial["updated_at"])
        self.assertEqual(updated["options"]["allowed"], ["192.0.2.2/32", "192.0.2.3/32"])
        self.assertIn("OBSERVE: would block", self.decision(updated, "2001:db8::5"))
        self.assertNotIn("counter drop", updated["rules"])
        self.assertIn("counter return", updated["rules"])
        self.assertFalse(initial["options"]["blocked"])
        edit(updated, self.parse("policy", "--enforce", "--del-allow", "192.0.2.3"), (None, None))
        self.assertIn("BLOCK:", self.decision(saved[-1], "2001:db8::5"))
        edit(saved[-1], self.parse("policy", "--del-block", "2001:db8::/32"), (None, None))
        self.assertIn("NO MATCH", self.decision(saved[-1], "2001:db8::5"))

    def test_guard_reconnect_and_invalid_edits(self):
        state = self.g["build_state"](self.options("--observe", "--ssh-limit", "2222"))
        self.assertNotIn("counter drop", state["rules"])
        self.g["save_and_apply"] = lambda data: self.fail("unexpected write")
        peer = (ipaddress.ip_address("1.1.1.1"), 2222)
        with self.assertRaisesRegex(ValueError, "blocked on reconnect"):
            self.g["edit_policy"](state, self.parse("policy", "--enforce"), peer)
        for args in [("--del-block", "192.0.2.10"), ("--add-allow", "::1", "--del-allow", "::1")]:
            with self.assertRaises(ValueError):
                self.g["edit_policy"](state, self.parse("policy", *args), peer)
        for args in [("--add-block", "::/0"), ("--add-allow", "0.0.0.0/0"),
                     ("--observe", "--enforce"), ()]:
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                self.parse("policy", *args)
        del state["sources"]
        with self.assertRaisesRegex(ValueError, "source metadata"):
            self.g["edit_policy"](state, self.parse("policy", "--add-allow", "192.0.2.3"), peer)

    def test_temporary_expiry_recompile_and_ssh_safety(self):
        g = self.g
        opts = self.options("--allow", "192.0.2.0/24")
        opts.update(ssh_allowed="198.51.100.1", ssh_port=22)
        with patch("time.time", return_value=99999):
            state = g["build_state"](opts)
        saved = []
        g["save_and_apply"] = saved.append
        connection = (ipaddress.ip_address("198.51.100.2"), 22)
        for address in ("127.0.0.1", "::1", "192.0.2.11", "198.51.100.1", "198.51.100.2"):
            with self.assertRaises(ValueError):
                g["temporary_ban"](state, self.parse("ban", address, "--for", "1h"), connection)
        for bad in ("0s", "31d", "1", "-1", "100h1m"):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                self.parse("ban", "192.0.2.3", "--for", bad)
        with patch("time.time", return_value=100000):
            args = ["ban", "2001:db8::42", "--for", "1h"]
            g["temporary_ban"](state, self.parse(*args, "--dry-run"), connection)
            self.assertFalse(saved)
            g["temporary_ban"](state, self.parse(*args), connection)
            self.assertIn("timeout 3600s", saved[0]["rules"])
            self.assertIn("BLOCK:", self.decision(saved[0], "2001:db8::42"))
        with patch("time.time", return_value=103500):
            refreshed = g["build_state"](self.options(saved=saved[0]["options"]), saved[0])
            self.assertIn("timeout 100s", refreshed["rules"])
            g["temporary_ban"](refreshed, self.parse("unban", "2001:db8::42"), connection)
            self.assertNotIn("temporary_v6", saved[-1]["rules"])
        with patch("time.time", return_value=103601):
            self.assertIn("NO MATCH", self.decision(saved[0], "2001:db8::42"))
            restored = []
            g.update(managed_rules=lambda: "", replace_rules=restored.append)
            g["seal"] = lambda state: None
            g["restore_rules"](saved[0], connection)
            self.assertNotIn("temporary_v6", restored[0])

    def test_daily_rollover_and_alert_deduplication(self):
        g = self.g
        data, messages = {}, []
        g.update(load_local=lambda key, default: data.get(key, default),
                 store_local=lambda key, value: data.update({key: value}),
                 active_table=lambda: True, send_telegram=lambda cfg, text: messages.append(text) or True,
                 score_host=lambda _: {"score": 80}, ssh_events=lambda *_: {"failed": 13},
                 traffic_totals=lambda: {"dropped": 7, "observed": 3})
        state = g["build_state"](self.options())
        with patch("time.time", return_value=1704153590):
            g["monitor"](state)
            g["monitor"](state)
            self.assertFalse(messages)
            g["traffic_totals"] = lambda: {"dropped": 9, "observed": 5}
            g["monitor"](state)
        data["telegram.json"] = {"chat": "-100", "token": "never-disclose"}
        (self.directory / "telegram.json").touch()
        with patch("time.time", return_value=1704153650):
            g["monitor"](state)
            g["monitor"](state)
            record = data["reports.json"]["2024-01-01"]
            self.assertEqual(record["packets"]["dropped"], 9)
            self.assertEqual(record["packets"]["observed"], 5)
            self.assertEqual(len(messages), 2)
            self.assertNotIn("never-disclose", str(messages))
            self.assertNotIn("1.1.1.1", str(messages))
            g["traffic_totals"] = lambda: {"dropped": 1, "observed": 0}
            today = g["sample_traffic"]()["2024-01-02"]
            self.assertEqual(today["dropped"], 1)

    def test_telegram_privacy_and_failure(self):
        g = self.g
        config = {"chat": "-1001", "token": "123456:" + "x" * 35}
        transport = Mock()
        transport.getresponse.return_value.status = 200
        transport.getresponse.return_value.read.return_value = b'{"ok":true}'
        g["HTTPSConnection"] = Mock(return_value=transport)
        self.assertTrue(g["send_telegram"](config, "sample"))
        self.assertEqual(g["HTTPSConnection"].call_args[0], ("api.telegram.org",))
        self.assertNotIn(config["token"], str(transport.request.call_args[0][2]))
        transport.request.side_effect = OSError(config["token"])
        store = {"telegram.json": config}
        original_store = g["store_local"]
        g["load_local"] = lambda name, default: store.get(name, default)
        g["store_local"] = lambda name, value: store.update({name: value})
        output = io.StringIO()
        with contextlib.redirect_stderr(output):
            g["alert"]("ssh", "synthetic failure count")
        self.assertNotIn(config["token"], output.getvalue())
        self.assertIn("delivery failed", output.getvalue())
        g["store_local"] = original_store
        with patch("sys.stdin.isatty", return_value=True), patch("builtins.input", return_value="-1001"), \
                patch("getpass.getpass", return_value=config["token"]):
            g["telegram_command"]("enable")
        path = self.directory / "telegram.json"
        self.assertEqual(json.loads(path.read_text()), config)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        g["telegram_command"]("disable")
        self.assertFalse(path.exists())

    def test_assessment_and_guard(self):
        g = self.g
        g.update(quiet=lambda *a, **kw: None, update_count=lambda: None)
        result = g["score_host"](None)
        self.assertEqual(result["checked"], 0)
        self.assertIsNone(result["score"])
        g["quiet"] = lambda *a, **kw: "tcp LISTEN 0 16 0.0.0.0:6379 0.0.0.0:*\nudp UNCONN 0 0 [::1]:53 [::]:*"
        self.assertEqual(g["listen_ports"](), ["tcp/6379"])
        self.assertFalse(g["score_host"](None)["checks"]["review_listeners"])
        config = {"port": 2222, "peer": "192.0.2.21"}
        opts = self.options("--allow", "192.0.2.10")
        opts.update(ssh_allowed="2001:db8::1")
        rules = g["guard_jail"](opts, config)
        self.assertNotIn("192.0.2.21", rules)
        for value in ("192.0.2.10", "2001:db8::1", "bantime.increment = true", "port=2222",
                      "maxretry = 5", "bantime = 3600", "table=vps_security_ssh"):
            self.assertIn(value, rules)
        with self.assertRaises(ValueError):
            g["guard_jail"](dict(opts, observe=True), config)

    def test_feed_age_coverage_and_independent_retry(self):
        g = self.g
        g["valid_stamp"](time.time())
        for stamp in (0, time.time() + 7200, float("nan")):
            with self.assertRaises(ValueError):
                g["valid_stamp"](stamp)
        with self.assertRaisesRegex(ValueError, "coverage"):
            g["reject_anomaly"](["1.1.1.0/24"], [g["network"]("1.0.0.0/8")])
        data = {}
        g.update(load_local=lambda k, d: data.get(k, d),
                 store_local=lambda k, v: data.update({k: v}))
        g["download"] = Mock(side_effect=OSError("no connection"))
        with self.assertRaises(OSError):
            g["fetch_drop"](4, None, True)
        with self.assertRaisesRegex(ValueError, "retry"):
            g["fetch_drop"](4, None, True)
        self.assertEqual(g["download"].call_count, 1)
        g["download"] = fixture
        state = g["build_state"](self.options())
        g["download"] = lambda url: "{}" if "ris-" in url else fixture(url)
        again = g["build_state"](state["options"], state)
        self.assertEqual(again["degraded"], ["AS31898"])
        self.assertEqual(again["sources"]["AS31898"], state["sources"]["AS31898"])

    def test_optional_intelligence(self):
        g = self.g
        data = "# DShield.org Recommended Block List\n# updated: " + g["utc_time"](time.time()).replace(" ", "T")
        data += "".join("\n1.1.{0}.0\t1.1.{0}.255\t24\t100\tProvider".format(v) for v in range(20))
        self.assertEqual(len(g["dshield_prefixes"](data)[0]), 20)
        with self.assertRaises(ValueError):
            g["dshield_prefixes"](data.split("\n", 1)[0])
        self.assertNotIn("DShield", g["required_sources"](self.options()))
        self.assertIn("DShield", g["required_sources"](self.options("--dshield")))

    def test_portable_settings_do_not_import_execution_or_credentials(self):
        g = self.g
        opts = self.options("--mode", "docker", "--allow", "192.0.2.5", "--ssh-limit", "22")
        opts.update(ssh_allowed="192.0.2.10", temporary={"192.0.2.42": 4102444800}, token="secret")
        obj = g["export_config"](opts)
        data = json.dumps(obj)
        for value in ("192.0.2.10", "192.0.2.42", "secret", "token", "ssh_allowed"):
            self.assertNotIn(value, data)
        new = g["validate_import"](data, "2001:db8::2", 2222)
        self.assertEqual(new["ssh_limit"], 2222)
        self.assertEqual(new["ssh_allowed"], "2001:db8::2")
        self.assertEqual(new["allowed"], opts["allowed"])
        for k, v in [("rules", "foreign"), ("dnat_ports", ["443"]), ("asns", []),
                     ("allowed", ["0.0.0.0/0"]), ("observe", "true"), ("blocked", ["bad"])]:
            with self.assertRaises((ValueError, g["argparse"].ArgumentTypeError)):
                g["validate_import"](json.dumps(dict(obj, policy=dict(obj["policy"], **{k:v}))), None, 22)

    def test_firewall_presence_does_not_prove_protection(self):
        g = self.g
        state = g["build_state"](self.options())
        live = state["rules"]
        g.update(runtime_rules=lambda: live, quiet=lambda *args: "table inet vps_security\n",
                 listen_ports=lambda: [], update_count=lambda: 0)
        g["seal"](state)
        self.assertEqual(g["firewall_status"](state), "enforcing")
        live = live.replace("counter drop", "counter return")
        self.assertEqual(g["firewall_status"](state), "rules-changed")
        live = "table inet vps_security {}"
        self.assertFalse(g["score_host"](state)["checks"]["firewall_enforcing"])
        g["run"] = Mock(side_effect=AssertionError("no writes to foreign tables"))
        self.assertEqual(g["health"](state, True)[0], "ownership-conflict")
        state["sources"]["AS31898"] = []
        self.assertEqual(g["firewall_status"](state), "cache-invalid")

    def test_guard_escalation_and_expiring_exceptions(self):
        g = self.g
        opts = self.options()
        config = {"port": 22, "peer": "192.0.2.3", "trusted": {"192.0.2.2": 100}}
        with patch("time.time", return_value=1):
            rules = g["guard_jail"](opts, config)
            self.assertIn("192.0.2.2", rules)
            self.assertNotIn("192.0.2.3", rules)
            self.assertIn("1 6 24 168 720", rules)
        self.assertNotIn("192.0.2.2", g["guard_jail"](opts, config))

    def test_alarm_retry_and_sampling_delay(self):
        g, data, windows = self.g, {"telegram.json": {"chat": "test"}}, []
        (self.directory / "telegram.json").touch()
        g.update(load_local=lambda k, d: data.get(k, d), store_local=lambda k, v: data.update({k: v}),
                 send_telegram=Mock(side_effect=[False, True]), active_table=lambda: True,
                 sample_traffic=lambda: {}, ssh_events=lambda a, b: windows.append((a,b)) or {"failed": 0})
        with patch("time.time", return_value=100000):
            g["alert"]("daily-test", "summary")
            g["monitor"]({})
        self.assertTrue(data["queue.json"])
        with patch("time.time", return_value=100308):
            g["monitor"]({})
        self.assertFalse(data["queue.json"])
        self.assertEqual(windows[0][1], windows[1][0])
        self.assertEqual(g["send_telegram"].call_count, 2)

    def test_profiles_and_confirmation(self):
        g = self.g
        current = self.options("--mode", "docker")
        for level, limit in [("light", 0), ("standard", 2222), ("strict", 2222)]:
            opts = g["profile_options"](level, current, "192.0.2.1", 2222, True)
            self.assertEqual(opts["ssh_limit"], limit)
            self.assertEqual(opts["dshield"], level == "strict")
            self.assertEqual(opts["mode"], "docker")
        with self.assertRaises(ValueError):
            g["profile_options"]("strict", current, None, 2222, False)
        pending = {"remote": True, "session": "same", "deadline": time.time()+120}
        g.update(ssh_connection=lambda: ("192.0.2.1",22), session_fingerprint=lambda:"same")
        with self.assertRaisesRegex(ValueError, "different SSH"):
            g["finish_pending"](pending, True)
        g.update(load_local=lambda *_: dict(pending, id="new"))
        self.assertTrue(g["handle_pending"](self.parse("cancel", "--timer", "expired")))

    def test_host_baseline_drift(self):
        g = self.g
        g.update(load_local=lambda *_: {"files": {"x": "before"}, "listeners":["tcp/22"]},
                 host_inventory=lambda: {"files": {"x":"after"}, "listeners":["tcp/22", "tcp/80"]})
        self.assertEqual(g["drift"](), {"files":["x"], "listeners":["tcp/80"]})

    def test_guard_aware_automatic_repair(self):
        g, info = self.g, {}
        g.update(load_local=lambda k, d: info.get(k,d), store_local=lambda k,v: info.update({k:v}),
                 sample_traffic=lambda: {}, active_table=lambda: False,
                 health=Mock(return_value=("missing", ["missing"])), alert=Mock(), quiet=lambda cmd:"")
        state = {"options":{"heal":True}, "checksum":"fixture"}
        g["monitor"](state)
        g["health"].assert_called_with(state, fix=False)
        g["quiet"] = lambda cmd: "" if cmd[-1] in ("chains", "ufw") else None
        with patch.object(Path, "read_text", return_value="ENABLED=no\n"):
            self.assertFalse(g["manager_active"]("ufw"))
            g["monitor"](state)
        g["health"].assert_called_with(state, fix=True)
        g["monitor"](state)
        g["health"].assert_called_with(state, fix=False)
        with patch.object(Path, "read_text", return_value="ENABLED=no\n"):
            g["quiet"] = lambda cmd: "chain ufw-before-input" if cmd[-1] == "chains" else ""
            self.assertTrue(g["manager_active"]("ufw"))

    def test_documented_commands(self):
        doc = (ROOT / "README.md").read_text(encoding="utf-8")
        commands = re.findall(r"bash \./vps-security\.sh[^\x60\n]*", doc)
        self.assertGreaterEqual(len(commands), 10)
        for line in commands:
            args = shlex.split(re.split(r"\s+[<>]\s+", line, maxsplit=1)[0])[2:]
            if "--help" in args:
                subprocess.run(["bash", str(SCRIPT), *args], check=True, stdout=subprocess.PIPE)
                continue
            if not args or args[0].startswith("--"):
                args.insert(0, "install")
            self.parse(*args)
        for block in re.findall(r"^\x60{3}bash\n(.*?)^\x60{3}$", doc, re.M | re.S):
            subprocess.run(["bash", "-n"], input=block.encode(), check=True)

    @unittest.skipUnless(os.geteuid() == 0, "ownership checks require a root-owned fixture")
    def test_harden_rollback_and_conflict(self):
        path = self.g["SYSCTL_ROOT"] / "kernel/kptr_restrict"
        path.parent.mkdir(parents=True)
        path.write_text("0\n")
        stronger = self.g["SYSCTL_ROOT"] / "fs/protected_regular"
        stronger.parent.mkdir()
        stronger.write_text("2\n")
        self.g["standalone_harden"](False)
        self.assertEqual(path.read_text(), "0\n")
        self.g["standalone_harden"](True)
        self.assertEqual(path.read_text(), "2\n")
        snapshot, = self.directory.glob("vps-*.json")
        self.assertEqual(snapshot.stat().st_mode & 0o777, 0o600)
        path.write_text("1\n")
        with self.assertRaises(ValueError):
            self.g["standalone_rollback"](snapshot.stem, True)
        path.write_text("2\n")
        self.g["standalone_rollback"](snapshot.stem, True)
        self.assertEqual(path.read_text(), "0\n")
        self.assertEqual(stronger.read_text(), "2\n")
        self.assertFalse(self.g["SYSCTL_FILE"].exists())

    @unittest.skipUnless(os.getenv("TEST_ISOLATED_NFT") == "1" and Path("/.dockerenv").exists(),
                         "requires a disposable Docker network namespace")
    def test_live_nft_lifecycle(self):
        g = self.g
        self.assertFalse(g["active_table"]())
        g["run"](["nft", "add", "table", "inet", "unrelated"])
        options = self.options("--mode", "docker", "--ssh-limit", "2222")
        options.update(ssh_allowed="1.1.1.1", ssh_port=2222)
        g["save_and_apply"](g["build_state"](options))
        g["CACHE"].write_text("broken")
        self.assertEqual(g["recover_cache"](), g["state_if_present"]())
        for address in ("192.0.2.21", "2001:db8::123"):
            with patch.object(sys, "argv", ["test", "ban", address, "--for", "24h"]):
                g["main"]()
            self.assertIn(address, g["managed_rules"]())
            self.assertEqual(g["firewall_status"](g["state_if_present"]()), "enforcing")
        with patch.object(sys, "argv", ["test", "unban", "192.0.2.21"]):
            g["main"]()
        self.assertNotIn("192.0.2.21", g["managed_rules"]())
        for args in [("--observe", "--add-block", "192.0.2.10"), ("--enforce",)]:
            with patch.object(sys, "argv", ["test", "policy", *args]):
                g["main"]()
            rules = g["managed_rules"]()
            self.assertIn("192.0.2.10", rules)
            self.assertEqual(" drop" in rules, "--enforce" in args)
        original = g["CACHE"].read_bytes()
        self.assertIn("chain dnat_forward", g["managed_rules"]())
        g["download"] = lambda url: "null" if "drop_v6" in url else fixture(url)
        with patch.object(sys, "argv", ["test", "refresh"]), patch("time.time", return_value=4102444800):
            g["main"]()
        updated = g["state_if_present"]()
        self.assertEqual(updated["degraded"], ["DROPv6"])
        self.assertEqual(updated["sources"]["DROPv6"], json.loads(original)["sources"]["DROPv6"])
        self.assertNotEqual(updated["feed_info"]["DROPv4"], json.loads(original)["feed_info"]["DROPv4"])
        self.assertTrue(g["active_table"]())
        g["run"](["nft", "delete", "table", "inet", g["TABLE"]])
        with patch.object(sys, "argv", ["test", "restore"]):
            g["main"]()
        self.assertIn("chain ssh_limit", g["managed_rules"]())
        g["run"](["nft", "delete", "table", "inet", g["TABLE"]])
        self.assertEqual(g["health"](g["state_if_present"](), True)[0], "enforcing")
        g["run"](["nft", "flush", "chain", "inet", g["TABLE"], "sources"])
        self.assertEqual(g["health"](g["state_if_present"](), True)[0], "rules-changed")
        g["restore_rules"](g["state_if_present"](), (None, None))
        g["download"] = fixture
        g["save_and_apply"](g["build_state"](self.options()))
        self.assertNotIn("dnat_forward", g["managed_rules"]())
        g["remove"]()
        self.assertFalse(g["active_table"]())
        self.assertFalse(g["CACHE"].exists())
        self.assertIn("table inet unrelated", g["run"](["nft", "list", "tables"], capture=True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
