#!/usr/bin/env python3
"""Regenerates _site/v1/stable.json and .sig from an existing GitHub Release, without rebuilding.
Uses the release asset SHA-256 digests from the GitHub API (no binary downloads).
  python3 scripts/hybrid-manifest.py v0.9.0-test2 0 Gh0st2222/WinRust-Hybrid
Needs GH_TOKEN, WINRUST_SIGNING_KEY (private key file) and target/release (or debug) winrust-sign.
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path


def fail(msg):
    print(msg, file=sys.stderr)
    sys.exit(1)


args = sys.argv[1:]
if len(args) != 3:
    fail("usage: hybrid-manifest.py <tag> <rollout_percent> <owner/repo>")
tag, rollout, repo = args
if not re.match(r"^v\d+\.\d+\.\d+", tag):
    fail("tag must look like v0.9.0 or v0.9.0-test1")
if not re.match(r"^[0-9]+$", rollout) or not 0 <= int(rollout) <= 100:
    fail("rollout_percent must be 0..100")
rollout = int(rollout)

root = Path(__file__).resolve().parent.parent
sign = next((p for p in (
    root / "target/release/winrust-sign",
    root / "target/release/winrust-sign.exe",
    root / "target/debug/winrust-sign",
    root / "target/debug/winrust-sign.exe",
) if p.exists()), None)
if sign is None:
    fail("winrust-sign is missing: run cargo build -p winrust-sign")

view = subprocess.run(
    ["gh", "release", "view", tag, "--repo", repo, "--json", "assets"],
    capture_output=True, text=True,
)
if view.returncode != 0:
    fail(f"gh release view failed: {view.stderr.strip()}")
assets = {a["name"]: a for a in json.loads(view.stdout).get("assets", [])}

# Component order: WinRust.exe first, then payload.txt order. Asset name = name with spaces -> '.'.
names = ["WinRust.exe"]
for line in (root / "payload.txt").read_text(encoding="utf-8").splitlines():
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    names.append(line.split("=", 1)[0].strip())

components = {}
for name in names:
    asset = name.replace(" ", ".")
    item = assets.get(asset)
    if item is None:
        fail(f"release {tag} is missing asset {asset}")
    sha = (item.get("digest") or "").removeprefix("sha256:")
    if not re.match(r"^[0-9a-f]{64}$", sha):
        fail(f"release asset {asset} has no sha256 digest")
    components[name] = {
        "url": f"https://github.com/{repo}/releases/download/{tag}/{asset}",
        "sha256": sha,
        "size": item["size"],
    }

manifest = {
    "version": tag,
    "min_updater_version": "0.8.0",
    "rollout_percent": rollout,
    "components": components,
}
site = root / "_site" / "v1"
site.mkdir(parents=True, exist_ok=True)
stable = site / "stable.json"
stable.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")

signed = subprocess.run([str(sign), "sign", str(stable), str(site / "stable.json.sig")])
if signed.returncode != 0:
    fail("signing failed: is WINRUST_SIGNING_KEY set to the private key file?")
print(f"stable.json signed for {tag} (rollout {rollout}%, {len(components)} components)")
