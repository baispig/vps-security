"""Exercise confirmation keys through a new controlling terminal in the test guest."""
import fcntl
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import sys
import termios
import time

assert os.geteuid() == 0 and os.environ.get("SSH_CONNECTION")
assert Path("/var/lib/cloud/data/instance-id").read_text().strip() == "vps-security-400"
operation = sys.argv[1]
assert operation in {"reject", "confirm", "cancel"}


def own_tty():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def expect(part):
    end = time.monotonic()+20
    buf = b""
    while part.encode() not in buf:
        assert select.select([master], [], [], max(0, end-time.monotonic()))[0], part
        buf += os.read(master, 65536)
    return buf.decode(errors="replace")


master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
p = subprocess.Popen(["/usr/local/sbin/vps-security", "menu"], preexec_fn=own_tty,
                     env=dict(os.environ, TERM="xterm-256color", NO_COLOR="1"),
                     stdin=slave, stdout=slave, stderr=slave)
try:
    first = expect("选择 > ")
    assert "待确认" in first and "X 撤销" in first
    os.write(master, b"x\r" if operation == "cancel" else b"c\r")
    if operation != "reject":
        expect("[y/N] > ")
        os.write(master, b"y\r")
    result = expect("回车返回首页 > ")
    if operation == "reject":
        assert "本窗口不能确认" in result
    os.write(master, b"\r")
    expect("选择 > ")
    os.write(master, b"0\r")
    assert p.wait(timeout=10) == 0
    print("PASS menu SSH", operation)
finally:
    if p.poll() is None:
        p.kill()
        p.wait()
    os.close(master)
    os.close(slave)
