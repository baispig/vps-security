"""Local/CI benchmark. Invoked only from the private namespace test wrapper."""
import json
import os
import resource
import sqlite3
import statistics
import sys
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
    print("schema=5\nbase_generation=0\nprofile='light'\nasns=[]\ndrop_feed=false\nblock=[", file=f)
    mixed=os.environ.get("VPS_MIXED")=="1"
    count=int(os.environ.get("VPS_RULES","1000000"))
    assert count in (100000,1000000)
    quarter=count//4
    for i in range(count):
        n=i%quarter
        if not mixed or i<quarter:
            item=f"2001:db8:ff::{i//32768:x}:{(2*i)%65536:x}/128"
        elif i<2*quarter:
            item=f"10.{n//2048}.{n//8%256}.{32*(n%8)}/28"
        elif i<3*quarter:
            item=f"172.{16+n//32768}.{n//128%256}.{2*(n%128)}/32"
        else:
            item=f"2001:db8:{0xee00+n//32768:x}:{2*(n%32768):x}::/64"
        print(f'"{item}",',file=f)
    print("]", file=f)
    if mixed:
        for port in range(8080,8088):
            print(f"[[services]]\nentry='host/tcp/{port}'\nobserve={'true' if port%2 else 'false'}", file=f)
start = time.monotonic()
digest = json.loads(subprocess.check_output([app, "--json", "plan", "plan.toml"]))["policy_digest"]
plan_ms = round(1000*(time.monotonic()-start),2)
print(f"Prepared {count} entries, mixed={mixed} in {plan_ms} ms", file=sys.stderr)
results = {"apply_ms": round(invoke("apply", "plan.toml", "--commit", "--digest", digest), 2)}
results["rules"]=count
results["plan_ms"]=plan_ms
results["load_child_peak_kib"]=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
invoke("health")
# Verify the real number stored. A truncated/deduplicated fixture must fail.
with sqlite3.connect("/var/lib/vps-security-v5/state.db", isolation_level=None) as verify:
    actual=verify.execute("SELECT json_array_length(val,'$.policy.block') FROM kv WHERE key='active'").fetchone()[0]
    assert actual==count,(actual,count)
    results["verified_rules"]=actual
verify.close()
if count==1000000:
    extra=subprocess.run([app,"--json","list","block","add","192.0.2.245","--preview"],capture_output=True)
    assert extra.returncode and b"1,000,000" in extra.stderr,extra.stderr
print(f"Applied and verified {count} entries {results}",file=sys.stderr)
results["fixture"]="dual-stack-cidr-8-services" if mixed else "ipv6-hosts"
if os.environ.get("VPS_RESIDENT") == "1":
    # Model the open, idle SQLite handle held by the systemd journal listener.
    resident = sqlite3.connect("/var/lib/vps-security-v5/state.db")
    resident.execute("SELECT count(*) FROM kv").fetchone()
    results["resident"] = True
results["status"] = stats([invoke("status") for _ in range(50)])
results["preview"] = stats([invoke("list","block","del", "2001:db8:ff::2/128", "--preview") for _ in range(4)])
results["monitor"] = stats([invoke("monitor") for _ in range(3)])
subprocess.run(["/usr/bin/time", "-f", "%M", "-o", "rss", app, "--json", "monitor"],
               stdout=subprocess.DEVNULL, check=True)
results["monitor_kib"] = int(Path("rss").read_text())
positions=[i*((quarter if mixed else count)-1)//7 for i in range(8)]
results["remove"] = stats([invoke("list", "block", "del", f"2001:db8:ff::{i//32768:x}:{2*i%65536:x}/128") for i in positions])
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
