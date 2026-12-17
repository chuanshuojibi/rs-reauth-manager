#!/usr/bin/env python3
"""Adapt this plugin to the latest zyycn/codex-proxy-rs release.

Checks the newest upstream release against the host range declared in
plugin.json ("engines"). If the upstream version falls outside the range
(or --force is given), this script:

  * points the gateway-plugin-sdk git dependency at the upstream tag commit
  * rewrites the host range to the upstream major.minor line
  * bumps the plugin patch version in plugin.json, backend/Cargo.toml and
    frontend/package.json

Prints `key=value` lines suitable for $GITHUB_OUTPUT:
  changed, new_version, upstream_version, upstream_sha

Stdlib only.
"""
import argparse
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = "zyycn/codex-proxy-rs"
API = "https://api.github.com"


def api(path):
    req = urllib.request.Request(API + path, headers={"Accept": "application/vnd.github+json"})
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def parse_ver(text):
    return tuple(int(p) for p in text.strip().lstrip("v").split("-")[0].split("."))


def satisfies(version, range_expr):
    for part in range_expr.split(","):
        part = part.strip()
        if not part:
            continue
        m = re.match(r"(>=|<=|>|<|=)?\s*(.+)", part)
        op, target = m.group(1) or "=", parse_ver(m.group(2))
        if op == ">=" and not version >= target:
            return False
        if op == "<=" and not version <= target:
            return False
        if op == ">" and not version > target:
            return False
        if op == "<" and not version < target:
            return False
        if op == "=" and not version == target:
            return False
    return True


def resolve_tag_commit(tag):
    ref = api(f"/repos/{UPSTREAM}/git/ref/tags/{tag}")
    obj = ref["object"]
    if obj["type"] == "tag":
        obj = api(f"/repos/{UPSTREAM}/git/tags/{obj['sha']}")["object"]
    assert obj["type"] == "commit", f"tag {tag} does not resolve to a commit"
    return obj["sha"]


def sub_once(path, pattern, repl, flags=0):
    text = path.read_text(encoding="utf-8")
    new, n = re.subn(pattern, repl, text, count=1, flags=flags)
    assert n == 1, f"pattern not found in {path}: {pattern}"
    if new != text:
        path.write_text(new, encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true", help="adapt even if upstream is within range")
    args = ap.parse_args()

    # RC channel: follow highest host version incl. prereleases
    # (3.66.0-rc.x ahead of stable 3.65.0). Stable 3.66.0 outranks
    # its RCs when it ships; engines range already accepts it.
    releases = api(f"/repos/{UPSTREAM}/releases?per_page=30")
    latest = max(releases, key=lambda r: (parse_ver(r["tag_name"]), 0 if r["prerelease"] else 1))
    tag = latest["tag_name"]
    upstream_version = tag.lstrip("v")
    upstream = parse_ver(upstream_version)

    manifest_path = ROOT / "plugin.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    current_range = manifest["engines"]["codex-proxy-rs"]
    current_version = manifest["version"]

    if satisfies(upstream, current_range) and not args.force:
        print("changed=false")
        print(f"upstream_version={upstream_version}")
        return

    sha = resolve_tag_commit(tag)
    major, minor = upstream[0], upstream[1]
    new_range = f">={major}.{minor}.0-rc.0, <{major}.{minor + 1}.0"
    parts = [int(p) for p in current_version.split(".")]
    parts[-1] += 1
    new_version = ".".join(str(p) for p in parts)

    # plugin.json: version + host range
    sub_once(manifest_path, r'"version"\s*:\s*"[^"]+"', f'"version": "{new_version}"')
    sub_once(manifest_path, r'"codex-proxy-rs"\s*:\s*"[^"]+"', f'"codex-proxy-rs": "{new_range}"')

    # backend/Cargo.toml: package version + SDK revision
    cargo = ROOT / "backend" / "Cargo.toml"
    sub_once(cargo, r'(?m)^version = "[^"]+"', f'version = "{new_version}"')
    sub_once(cargo, r'(gateway-plugin-sdk[^\n]*?rev = ")[0-9a-f]{40}(")', rf"\g<1>{sha}\g<2>")

    # frontend/package.json: version
    pkg = ROOT / "frontend" / "package.json"
    if pkg.exists():
        sub_once(pkg, r'"version"\s*:\s*"[^"]+"', f'"version": "{new_version}"')

    print("changed=true")
    print(f"new_version={new_version}")
    print(f"upstream_version={upstream_version}")
    print(f"upstream_sha={sha}")


if __name__ == "__main__":
    main()
