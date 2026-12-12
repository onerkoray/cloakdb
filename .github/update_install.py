"""Advance installation pins without rolling back a newer release."""
from pathlib import Path
import re
import sys

tag = sys.argv[1]
if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
    raise SystemExit("Expected a stable vX.Y.Z tag")
version = tag[1:]
prefix = "cargo install --locked cloakdb --version "
for path in map(Path, ["README.md", "README.tr.md"]):
    text = path.read_text(encoding="utf8")
    old, = re.findall(r"(?m)^" + re.escape(prefix) + r"([0-9]+\.[0-9]+\.[0-9]+)$", text)
    if tuple(map(int, old.split("."))) >= tuple(map(int, version.split("."))):
        continue
    text = text.replace(prefix + old, prefix + version)
    path.write_text(text, encoding="utf8", newline="\n")
