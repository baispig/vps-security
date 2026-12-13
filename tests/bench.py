"""Local/CI benchmark. Invoked only from the private namespace test wrapper."""
import json
import os
import resource
import statistics
import subprocess
import time
from pathlib import Path

assert Path.cwd() == Path("/run") and os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net")
assert os.readlink("/proc/self/ns/mnt") != os.readlink("/proc/1/ns/mnt")
app = os.environ["APP"]


def invoke(*args):
    start = time.monotonic_ns()
    subprocess.run([app, "--json", *args], check=True, stdout=subprocess.DEVNULL)
    return (time.monotonic_ns() - start) / 1e6


def stats(data):
    return dict(samples=len(data), median_ms=round(statistics.median(data), 2),
                p95_ms=round(sorted(data)[(95*len(data)-1)//100], 2))


with open("plan.toml", "w", encoding="ascii") as f:
    print("schema=4\nbase_generation=0\nprofile='light'\nasns=[]\ndrop_feed=false\nblock=[", file=f)
    mixed=os.environ.get("VPS_MIXED")=="1"
    for i in range(100000):
        if mixed and i>=25000:
            n=i%25000
            if i<50000: item=f"10.{n//128}.{2*(n%128)}.0/24"
            elif i<75000: item=f"172.16.{n//128}.{2*(n%128)}/32"
            else: item=f"2001:db8:ee:{n:x}::/64"
            print(f'"{item}",',file=f)
            continue
        print(f'"2001:db8:ff::{i//32768:x}:{(2*i)%65536:x}/128",', file=f)
    print("]", file=f)
    if mixed:
        for port in range(8080,8088):
            print(f"[[services]]\nentry='host/tcp/{port}'\nobserve={'true' if port%2 else 'false'}", file=f)
digest = json.loads(subprocess.check_output([app, "--json", "plan", "plan.toml"]))["policy_digest"]
results = {"apply_ms": round(invoke("apply", "plan.toml", "--commit", "--digest", digest), 2)}
results["fixture"]="dual-stack-cidr-8-services" if mixed else "ipv6-hosts"
if os.environ.get("VPS_RESIDENT") == "1":
    # Model the open, idle SQLite handle held by the systemd journal listener.
    import sqlite3
    resident = sqlite3.connect("/var/lib/vps-security-v4/state.db")
    resident.execute("SELECT count(*) FROM kv").fetchone()
    results["resident"] = True
results["status"] = stats([invoke("status") for _ in range(50)])
results["preview"] = stats([invoke("list","block","del", "2001:db8:ff::2/128", "--preview") for _ in range(4)])
results["monitor"] = stats([invoke("monitor") for _ in range(3)])
subprocess.run(["/usr/bin/time", "-f", "%M", "-o", "rss", app, "--json", "monitor"],
               stdout=subprocess.DEVNULL, check=True)
results["monitor_kib"] = int(Path("rss").read_text())
results["remove"] = stats([invoke("list", "block", "del", f"2001:db8:ff::{i*2:x}/128") for i in range(8)])
times = []
checks = 0
while len(times) < 200:
    p = subprocess.Popen([app, "--json", "health"], stdout=subprocess.PIPE)
    try:
        while p.poll() is None and len(times) < 200:
            times.append(invoke("ban", f"192.0.2.{len(times)+1}", "--for", "1h"))
    finally:
        result = p.communicate()[0]
        assert p.returncode == 0, (p.returncode, result)
    checks += 1
results["concurrent_ban"] = stats(times)
results["checks"] = checks
invoke("health")
usage = resource.getrusage(resource.RUSAGE_CHILDREN)
results["child_user_s"] = round(usage.ru_utime, 3)
results["child_system_s"] = round(usage.ru_stime, 3)
print(json.dumps(results, sort_keys=True))
