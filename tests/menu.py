"""Exercise the real terminal in the isolated regression namespace."""
import fcntl
import os
import pty
import re
import select
import struct
import subprocess
import termios
import time
import unicodedata

assert os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net")
master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 24, 80, 0, 0))
p = subprocess.Popen([os.environ["APP"], "menu"], stdin=slave, stdout=slave, stderr=slave)


def wait_for(text):
    deadline = time.monotonic() + 15
    buf = b''
    while text.encode() not in buf:
        assert select.select([master], [], [], max(0, deadline - time.monotonic()))[0], buf
        buf += os.read(master, 32768)
    return buf.decode()


try:
    screen = wait_for("选择 >")
    assert "每日丢包" in screen and "24 尝试修复" in screen and "30 卸载" in screen, screen
    for n in range(1, 31):
        assert re.search(rf"(?<!\d){n} ", screen), n
    plain = re.sub(r"\x1b\[[\d;]*[A-Za-z]", "", screen)
    widths = [sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in line)
              for line in plain.splitlines()]
    rows = sum(max(1, (n+79)//80) for n in widths)
    assert rows <= 24, (rows, screen)
    print(plain)
    for group in ['状态与诊断', '服务防护', '名单与来源', '主机审计', '事件与通知', '变更与维护']:
        assert group in plain
    os.write(master,"解封\n".encode())
    matches = wait_for("回车返回")
    assert "解除临时封禁" in matches and "查 IP 拦截原因" in matches, matches
    os.write(master,b"18\n")
    wait_for("IP >")
    os.write(master,b"192.0.2.77\n\n")
    detail=wait_for("回车返回")
    assert "策略判断" in detail and "未命中" in detail, detail
    os.write(master,b"\n")
    wait_for("选择 >")
    os.write(master, b"1")
    time.sleep(5.2)
    os.write(master, b"7\n")
    assert "\x1b[2J" not in wait_for("白名单")
    os.write(master, b"2\n1\n198.51.100.9 198.51.100.10\n\n")
    wait_for("[y/N]")
    os.write(master, b"n\n")
    wait_for("选择 >")
    os.write(master,b"25\n2\nhost/udp/443\n\n1\n")
    detail=wait_for("[y/N]")
    assert "host/udp/443" in detail and "观察" in detail, detail
    os.write(master,b"n\n")
    wait_for("选择 >")
    os.write(master,b"18\n192.0.2.77\nudp/443\n")
    detail=wait_for("回车返回")
    assert "UDP 443" in detail and "host/tcp/443" in detail, detail
    os.write(master,b"\n")
    wait_for("选择 >")
    fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',40,48,0,0))
    os.write(master,b"\n")
    narrow=wait_for("选择 >")
    for n in range(1,31):
        assert re.search(rf"(?<!\d){n} ",narrow), narrow
    os.write(master, b"0\n")
    assert p.wait(timeout=5) == 0
    print(f"PASS 80x24 menu, {rows} rows, 30 actions, no redraw during input, batch preview")
finally:
    if p.poll() is None:
        p.kill()
        p.wait()
    os.close(slave)
    os.close(master)
