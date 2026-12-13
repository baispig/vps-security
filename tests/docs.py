"""Check the public installation and navigation paths without network access."""
from pathlib import Path
import re
import tomllib


def read(file):
    return Path(file).read_text(encoding="utf-8")


tag = "v" + tomllib.loads(read("Cargo.toml"))["package"]["version"]
assert f"tag={tag}\n" in read("scripts/install.sh")
release = Path(f"docs/releases/{tag}.md")
files = [Path("README.md"), *Path("docs").glob("*.md"), release]
install = "https://github.com/baispig/vps-security/releases/download/"
for path in files:
    body = read(path)
    assert body.count("```") % 2 == 0, path
    if path.name in ("README.md", "install.md", release.name):
        urls = [word for word in body.split() if word.startswith(install)]
        assert urls and all(s.rstrip(")") == f"{install}{tag}/install.sh" for s in urls), (path, urls)
    for dest in re.findall(r"\]\(([^)]+)\)", body):
        if "://" not in dest:
            filename = dest.split("#", 1)[0]
            assert not filename or (path.parent / filename).is_file(), (path, dest)

catalog = read("docs/operations.md").split("### 键盘操作", 1)[0]
shortcuts = re.findall(r"(?:\| |，)([0-9]{2}) ([^，|\n]+)", catalog)
assert [int(n) for n, _ in shortcuts] == list(range(1, 41))
labels = dict((n, title.strip()) for n, title in shortcuts)
for line in read("README.md").splitlines():
    if line.startswith("| ") and line.count("|") == 4:
        for n, title in re.findall(r"(\d\d) ([^、]+)", line.split("|")[2].strip()):
            assert title.startswith("→") or title == labels[n], (n, title, labels[n])
print(f"PASS {tag} installation URLs, local links and 40 documented shortcuts")
