"""Offline regression tests for the actual embedded Python payload."""

import contextlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "vps-security.sh"
PAYLOAD = SCRIPT.read_text().split("<<'PYTHON'\n", 1)[1].split("\nPYTHON\n")[0]


def fixture(url):
    # Synthetic public addresses only. No traffic is sent to these addresses.
    if "ris-prefixes" in url:
        data = dict(resource="AS31898", query_time="fixture", prefixes={}, counts={})
        for family, value in [("v4", "1.1.1.1/32"), ("v6", "2606:4700:4700::1111/128")]:
            data["prefixes"][family] = {"originating": [value]}
            data["counts"][family] = {"originating": 1}
        return json.dumps(dict(status="ok", data=data))
    if "drop_v" not in url:
        raise AssertionError("unexpected source")
    cidr = "8.8.8.8/32" if "drop_v4" in url else "2001:4860:4860::8888/128"
    return "\n".join([json.dumps(dict(cidr=cidr))] * 2 + [
        json.dumps(dict(type="metadata", timestamp=1, copyright="fixture", records=2))])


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

    def test_documented_commands(self):
        doc = (ROOT / "README.md").read_text(encoding="utf-8")
        commands = re.findall(r"bash \./vps-security\.sh[^\x60\n]*", doc)
        self.assertGreaterEqual(len(commands), 10)
        for line in commands:
            args = shlex.split(line.partition(">")[0])[2:]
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
        original = g["CACHE"].read_bytes()
        self.assertIn("chain dnat_forward", g["managed_rules"]())
        g["download"] = lambda url: "null" if "drop_v6" in url else fixture(url)
        with patch.object(sys, "argv", ["test", "refresh"]), patch("time.time", return_value=4102444800):
            with self.assertRaisesRegex(ValueError, "Spamhaus DROP update failed"):
                g["main"]()
        self.assertEqual(g["CACHE"].read_bytes(), original)
        self.assertTrue(g["active_table"]())
        g["run"](["nft", "delete", "table", "inet", g["TABLE"]])
        with patch.object(sys, "argv", ["test", "restore"]):
            g["main"]()
        self.assertIn("chain ssh_limit", g["managed_rules"]())
        g["download"] = fixture
        g["save_and_apply"](g["build_state"](self.options()))
        self.assertNotIn("dnat_forward", g["managed_rules"]())
        g["remove"]()
        self.assertFalse(g["active_table"]())
        self.assertFalse(g["CACHE"].exists())
        self.assertIn("table inet unrelated", g["run"](["nft", "list", "tables"], capture=True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
