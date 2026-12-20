"""Exercise the interactive password command only inside the disposable lab VM."""
import os
import pty
import re
import select
import sys
import time
from pathlib import Path

assert Path("/var/lib/cloud/data/instance-id").read_text().strip() == "vps-security-600"
assert os.geteuid() == 0 and os.environ.get("SUDO_USER") == "lab"
pid, master = pty.fork()
if not pid:
    os.execv("/usr/local/sbin/vps-security", ["vps-security", "credentials", "generate"])
data = b""
deadline = time.monotonic() + 20
sent = False
while time.monotonic() < deadline:
    if not select.select([master], [], [], 1)[0]:
        continue
    try:
        line = os.read(master, 4096)
    except OSError:
        break
    if not line:
        break
    data += line
    if not sent and b" > " in data:
        os.write(master, b"lab\n")
        sent = True
os.close(master)
assert sent and os.waitpid(pid, 0)[1] == 0
passwords = re.findall(rb"(?m)^[a-zA-Z0-9!@%+=_-]{28}\r?$", data)
assert len(passwords) == 1
# Caller redirects this to a private file in the temporary test namespace.
sys.stdout.buffer.write(passwords[0].strip() + b"\n")
