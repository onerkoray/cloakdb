"""Build a self-contained crates.io source tree. Run from a clean checkout:
cargo fetch --locked
python scripts/package_cli.py
cd target/crates-io
cargo test --locked
cargo publish --locked --dry-run
"""
from pathlib import Path
import re
import shutil
import subprocess
import tomllib

root = Path(__file__).resolve().parents[1]
out = root / "target/crates-io"
out.mkdir(parents=True, exist_ok=False)
def read(path):
    return (root / path).read_text(encoding="utf8")

workspace = read("Cargo.toml")
libs = ("crypto", "faker", "policy", "core", "server")
modules = []
deps = {}
assets = {"LICENSE", "README.md", "Cargo.lock", "brand/logo.svg"}
assets.update(f"examples/minimal/{item}" for item in ("blocked.yaml", "catalog.json"))
for name in (*libs, "cli"):
    base = Path("crates") / f"cloak-{name}"
    manifest = read(base / "Cargo.toml")
    # Use the server's superset of the CLI Tokio features.
    for line in manifest.split("[dependencies]\n")[1].split("\n[")[0].splitlines():
        if not line or line.startswith(("cloak-", "#")):
            continue
        key = next(iter(tomllib.loads(line)))
        if key in deps and deps[key] != line:
            if key != "tokio" or name != "cli" or not set(
                tomllib.loads(line)[key]["features"]
            ).issubset(tomllib.loads(deps[key])[key]["features"]):
                raise ValueError(f"Conflicting dependency: {key}")
            continue
        deps[key] = line
    if name != "cli":
        modules.append(f'#[path = "{base.as_posix()}/src/lib.rs"]\npub mod cloak_{name};')
    for folder in ("src", "tests"):
        for path in sorted((root / base / folder).rglob("*.rs")):
            rel = path.relative_to(root)
            code = read(rel)
            for item in re.findall(r'include_(?:bytes|str)!\("([^"]+)"', code):
                assets.add(str((path.parent / item).resolve().relative_to(root)))
            # Keep source paths for embedded files. Only rebase Rust module paths.
            if folder == "tests":
                code = code.replace('.join("../../examples', '.join("examples')
            if name == "cli" or folder == "tests":
                prefix = "cloakdb"
            else:
                prefix = "crate"
                code = re.sub(r"\bcrate::", f"crate::cloak_{name}::", code)
            code = re.sub(r"(?<!:)\bcloak_(crypto|faker|policy|core|server)::",
                          rf"{prefix}::cloak_\1::", code)
            (out / rel).parent.mkdir(parents=True, exist_ok=True)
            (out / rel).write_text(code, encoding="utf8", newline="\n")

for item in sorted(assets):
    (out / item).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(root / item, out / item)
(out / "lib.rs").write_text("\n".join(modules) + "\n", encoding="utf8")
header = workspace.split("[workspace.package]")[1].split("[workspace.dependencies]")[0]
shared = workspace.split("[workspace.dependencies]")[1].split("cloak-crypto =")[0]
release = workspace.split("[profile.release]")[1].split("# Browser")[0]
spec = f"""[package]
name = "cloakdb"
description = "Policy-driven database masking, subsetting and audit reports for test environments"
{header}
[lib]
path = "lib.rs"

[[bin]]
name = "cloak"
path = "crates/cloak-cli/src/main.rs"

[workspace]
[workspace.dependencies]
{shared}
[dependencies]
""" + "\n".join(deps.values()) + """
[features]
default = ["plugins"]
plugins = ["dep:wasmi"]

[lints.rust]
unsafe_code = "forbid"
"""
for test in sorted(out.glob("crates/*/tests/*.rs")):
    spec += f'\n[[test]]\nname = "{test.stem}"\npath = "{test.relative_to(out).as_posix()}"\n'
spec += "\n[profile.release]" + release
tomllib.loads(spec)
(out / "Cargo.toml").write_text(spec, encoding="utf8")
subprocess.run(["cargo", "tree", "--offline", "--depth", "0"], cwd=out, check=True)
# Packaging must never silently upgrade a locked dependency.
def dependencies(lock):
    return {(p["name"], p["version"], p.get("checksum"))
            for p in tomllib.loads(lock)["package"] if "source" in p}

if dependencies(read(out / "Cargo.lock")) - dependencies(read("Cargo.lock")):
    raise ValueError("Unexpected registry dependencies in CLI package")
