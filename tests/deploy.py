"""Crash and retry the installer without exposing the runner's files or services."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time

candidate = str(Path(sys.argv[1]).resolve())
if len(sys.argv) == 2:
    os.execvp("unshare", ["unshare", "--net", "--mount", "--propagation", "private",
                          sys.executable, __file__, candidate, "private"])

if len(sys.argv) != 3 or sys.argv[2] != "private" or os.geteuid() != 0:
    sys.exit("Use sudo python3 tests/deploy.py /path/to/vps-security")
for ns in ("net", "mnt"):
    if os.readlink("/proc/self/ns/"+ns) == os.readlink("/proc/1/ns/"+ns):
        sys.exit("isolated namespaces required")
for directory in ("/run", "/var/lib", "/etc/systemd/system", "/usr/local/sbin", "/etc/sysctl.d"):
    sp.run(["mount", "-t", "tmpfs", "tmpfs", directory], check=True)
os.environ.pop("SSH_CONNECTION", None)
Path("/run/systemd/system").mkdir(parents=True)
tool = Path("/usr/local/sbin/systemctl")
tool.write_text("""#!/bin/sh
if [ "$1" = daemon-reload ] && [ -f /run/pause ]; then
    touch /run/held
    for i in $(seq 1 200); do
        test -f /run/pause || exit 0
        sleep 0.05
    done
    exit 1
fi
exit 0
""")
tool.chmod(0o755)
binary = Path("/usr/local/sbin/vps-security")
boot = Path("/etc/systemd/system/vps-security-v6-boot.service")


def invoke(*args):
    return json.loads(sp.check_output([candidate, "--json", *args]))


def interrupted():
    hold = Path("/run/pause")
    held = Path("/run/held")
    hold.touch()
    with sp.Popen([candidate, "install"]) as process:
        try:
            timeout = time.monotonic()+15
            while not held.is_file():
                assert time.monotonic()<timeout and process.poll() is None
                time.sleep(.05)
            assert binary.is_file() and boot.is_file()
        finally:
            process.kill()
            process.wait()
            hold.unlink()
            held.unlink(missing_ok=True)
    assert invoke("status")["interrupted_install"]


interrupted()
# Do not replace a unit modified by a different manager after the crash.
original = boot.read_bytes()
boot.write_bytes(original+b"# changed independently\n")
assert sp.run([candidate, "install"], stderr=sp.PIPE).returncode != 0
assert boot.read_bytes().endswith(b"# changed independently\n")
boot.write_bytes(original)
sp.run([binary, "install"], check=True, stdout=sp.DEVNULL)
assert binary.read_bytes() == Path(candidate).read_bytes()
assert "interrupted_install" not in invoke("status")
invoke("init", "--offline", "--mode", "ssh", "--ssh-port", "22")
interrupted()
assert invoke("health", "--repair")["ok"]
assert "interrupted_install" not in invoke("status")
assert boot.read_bytes() == original and binary.read_bytes() == Path(candidate).read_bytes()
assert not list(Path("/var/lib/vps-security-v6").glob("install-*.bin"))
print("PASS interrupted installation, ownership conflict, retry and previous deployment recovery")
