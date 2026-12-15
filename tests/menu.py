"""Drive the shipping menu through a real PTY in the isolated regression lab."""
import fcntl
import json
import os
import pty
import re
import select
import struct
import subprocess
import termios
import time
import unicodedata
from pathlib import Path

for namespace in ("net", "mnt"):
    assert os.readlink(f"/proc/self/ns/{namespace}") != os.readlink(f"/proc/1/ns/{namespace}")
assert Path.cwd() == Path("/run")
app = os.environ["APP"]
master, slave = pty.openpty()
saved = termios.tcgetattr(slave)
ansi = re.compile(r"\x1b\[[\d;]*[A-Za-z]")
home = "选择 > "


def size(rows, cols):
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def read(end, timeout=12):
    deadline = time.monotonic() + timeout
    buf = b""
    while end.encode() not in buf:
        assert select.select([master], [], [], max(0, deadline-time.monotonic()))[0], buf[-500:]
        buf += os.read(master, 65536)
    return ansi.sub("", buf.decode()).replace("\r", "")


def send(keys, end, submit=True):
    os.write(master, keys.encode() + (b"\r" if submit else b""))
    return read(end)


def command(*args):
    return json.loads(subprocess.check_output([app, "--json", *args]))


def check_screen(screen, rows, cols, ids):
    lines = screen.splitlines()
    widths = [sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in line)
              for line in lines]
    assert len(lines) <= rows and max(widths) <= cols, (rows, cols, widths, screen)
    # Check the actual column order, not just the presence of the numbers.
    grid = [re.findall(r"(?<!\d)(\d\d)  (?=\S)", line) for line in lines if re.match(r"^\s+\d\d  ",line)]
    grid = [row for row in grid if row]
    order = []
    for i in range(0, len(grid), 5):
        for column in zip(*grid[i:i+5]):
            order.extend(map(int, column))
    assert order == ids, (order, ids, screen)


def own_tty():
    # Give the child the same controlling terminal and stdout, just like SSH.
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def start(term="xterm-256color", *options):
    return subprocess.Popen([app, *options, "menu"], stdin=slave, stdout=slave,
                            stderr=slave, preexec_fn=own_tty, env=dict(os.environ, TERM=term, NO_COLOR="1"))


def finish(proc):
    os.write(master, b"0\r")
    assert proc.wait(timeout=5) == 0
    assert termios.tcgetattr(slave) == saved


size(24, 80)
p = start()
try:
    screen = read(home)
    check_screen(screen, 24, 80, list(range(1, 41)))
    assert "每日丢包" in screen and "40  卸载程序" in screen and "W Web" in screen
    print(screen)
    for query, expected in [("Podman", "16  转发范围"), ("误封", "08  解除封禁"),
                            ("网站", "17  端口规则"), ("AS31898", "21  名单与重试")]:
        os.write(master, query.encode())
        result = read(home + query)
        assert "搜索结果" in result and expected in result, (query, result)
        send("\x1b", home, False)
    send("\x1b[B", "› 01", False)
    send("\x1b[B", "› 02", False)
    send("", "来源 IP > ")
    wrong = send("bad-ip", "来源 IP > ")
    assert "格式无效" in wrong and "每日丢包" not in wrong
    send("192.0.2.77", "本机 TCP 443] > ")
    explain = send("udp/53", "回车返回首页 > ")
    assert "UDP 53" in explain and "host/tcp/443" in explain
    send("", home)
    direct = send("192.0.2.78", "回车返回首页 > ")
    assert "入口对比" in direct and "未命中" in direct
    send("", home)

    assert "公钥成功" in send("15", "回车返回首页 > ")
    send("", home)
    assert "场景" in send("29", "检测场景 > ")
    assert "自动封禁" not in send("3", "处理方式 > ")
    send("0", home)
    assert "SSH自动防御" in screen and "今日失败" in screen and "日志监听" in screen
    initial = command("defense")
    assert initial["guard"] and initial["rate"] and initial["defense"]["slow"] == "block"
    panel = send("10", "SSH 防御 > ")
    assert "公钥记录" in panel and "公钥失败" in panel
    assert "推荐" in panel and "90 天内第 5 次" in panel and "低频失败" in panel
    send("3", "[y/N] > ")
    send("n", home)
    assert command("defense") == initial
    send("10", "SSH 防御 > ")
    send("3", "[y/N] > ")
    send("y", "回车返回首页 > ")
    assert command("defense")["ssh_defense"] == "paused"
    send("", home)
    send("10", "SSH 防御 > ")
    preview = send("1", "[y/N] > ")
    assert "第 5 次处罚" in preview and "共享出口" in preview
    send("y", "回车返回首页 > ")
    assert command("defense") == initial
    send("", home)
    send("10", "SSH 防御 > ")
    send("5", "检测场景 > ")
    send("0", home)
    assert "导出" in send("05", "事件操作 > ")
    send("0", home)
    assert "DROP4" in send("22", "或 DShield > ")
    send("0", home)
    # Never use Enter as a shortcut for applying a change to every service.
    before = command("status")["generation"]
    send("09", "名单 > ")
    send("1", "操作 > ")
    send("1", "适用范围，必须明确选择 > ")
    assert "请输入上面的编号" in send("", "适用范围，必须明确选择 > ")
    send("2", "选择入口类型 > ")
    send("1", "对外端口 > ")
    assert "65535" in send("70000", "对外端口 > ")
    send("443", "逗号分隔 > ")
    diff = send("192.0.2.9 192.0.2.10", "[y/N] > ")
    assert "host/tcp/443" in diff and "策略摘要" not in diff and "192.0.2.10" in diff
    send("", home)
    assert command("status")["generation"] == before
    send("17", "选择入口类型 > ")
    send("2", "对外端口 > ")
    send("443", "回车保留 > ")
    diff = send("1", "[y/N] > ")
    assert "host/udp/443" in diff and "仅观察" in diff
    send("n", home)
    assert command("status")["generation"] == before

    assert "永久封禁" in send("07", "封禁方式 > ")
    send("1", "来源 IP > ")
    send("192.0.2.85", "[1h] > ")
    diff = send("", "[y/N] > ")
    assert "全部受管入口" in diff and "1h" in diff
    assert not command("bans")
    send("y", "回车返回首页 > ")
    assert command("bans")
    send("", home)
    diff = send("192.0.2.85", "[y/N] > ")
    assert "限时封禁" in diff
    send("y", "确认解封？ [y/N] > ")
    send("y", "回车返回首页 > ")
    assert not command("bans")
    send("", home)
    # A persistent SSH-only block has no TTL and cannot silently widen to a CIDR.
    send("07", "封禁方式 > ")
    scopes = send("2", "适用范围，必须明确选择 > ")
    assert "仅 SSH TCP 22" in scopes
    send("1", "逗号分隔 > ")
    diff = send("192.0.2.64/27", "[y/N] > ")
    assert "不自动到期" in diff and "host/tcp/22" in diff
    send("y", "回车返回首页 > ")
    assert not command("bans")
    assert command("check", "192.0.2.78", "--port", "22")["reason"] == "service-block"
    assert command("check", "192.0.2.78", "--port", "443")["decision"] == "no-match"
    send("", home)
    detail = send("192.0.2.78", "查看可解除的封禁？ [y/N] > ")
    assert "TCP 22" in detail and "策略判断    拦截" in detail
    assert "192.0.2.64/27" in send("y", "输入完整网段确认，回车取消 > ")
    send("", home)
    assert command("check", "192.0.2.78", "--port", "22")["reason"] == "service-block"
    send("08", "IP 或网段 > ")
    diff = send("192.0.2.64/27", "[y/N] > ")
    assert "仅移除此处" in diff and "host/tcp/22" in diff
    send("y", "回车返回首页 > ")
    assert command("check", "192.0.2.78", "--port", "22")["decision"] == "rate-limited"
    command("service", "host/tcp/22", "--remove", "--commit")
    send("", home)
    send("31", "导出策略 > ")
    send("1", ".toml] > ")
    send("saved.toml", "回车返回首页 > ")
    assert Path("saved.toml").stat().st_mode & 0o777 == 0o600
    data = Path("saved.toml").read_bytes()
    assert b"schema = 6" in data
    send("", home)
    send("31", "导出策略 > ")
    send("1", ".toml] > ")
    assert "未写入" in send("saved.toml", ".toml] > ")
    send("0", home)
    assert Path("saved.toml").read_bytes() == data
    send("40", "回车取消 > ")
    send("", home)

    for cols, count in [(48, 20), (40, 10)]:
        size(24, cols)
        resized = read(home)
        check_screen(resized, 24, cols, list(range(1, count+1)))
        for start_id in range(count+1, 41, count):
            page = send("\x1b[6~", home, False)
            check_screen(page, 24, cols, list(range(start_id, min(41, start_id+count))))
        for _ in range((40-1)//count):
            send("\x1b[5~", home, False)
    finish(p)
    size(24, 80)
    termios.tcflush(master, termios.TCIFLUSH)
    p = start("dumb", "--lang", "en")
    english = read("Select > ")
    check_screen(english, 24, 80, list(range(1,41)))
    assert "Health" in english
    finish(p)
    print("PASS real PTY: sequential columns, 80/48/40 width, search, arrows, no silent global scope, timed and permanent bans, CIDR guard, safe export, terminal restore")
finally:
    if p.poll() is None:
        p.kill()
        p.wait()
    os.close(slave)
    os.close(master)
