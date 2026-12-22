#!/usr/bin/env python3
"""Regenerates _site/v1/stable.json and .sig from an existing GitHub Release, without rebuilding.
Uses the release asset SHA-256 digests from the GitHub API (no binary downloads).
  python3 scripts/hybrid-manifest.py v0.9.0-test2 0 Gh0st2222/WinRust-Hybrid
Needs GH_TOKEN and WINRUST_SIGNING_KEY (private key file). No Rust build needed.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path


# Ed25519 (RFC 8032) in pure Python, same signature format as winrust-sign.
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)
B = None  # set below


def _xrecover(y):
    xx = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P:
        x = (x * I) % P
    if x % 2:
        x = P - x
    return x


B = (_xrecover(4 * pow(5, P - 2, P) % P), 4 * pow(5, P - 2, P) % P)


def _edwards_add(p, q):
    x1, y1 = p
    x2, y2 = q
    x3 = (x1 * y2 + x2 * y1) * pow(1 + D * x1 * x2 * y1 * y2, P - 2, P) % P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - D * x1 * x2 * y1 * y2, P - 2, P) % P
    return (x3, y3)


def _scalarmult(pt, e):
    q = (0, 1)
    while e:
        if e & 1:
            q = _edwards_add(q, pt)
        pt = _edwards_add(pt, pt)
        e >>= 1
    return q


def _encodepoint(pt):
    return (pt[1] | ((pt[0] & 1) << 255)).to_bytes(32, "little")


def ed25519_sign(seed, msg):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % L
    big_a = _scalarmult(B, a)
    r_point = _scalarmult(B, r)
    k = int.from_bytes(hashlib.sha512(_encodepoint(r_point) + _encodepoint(big_a) + msg).digest(), "little") % L
    s = (r + k * a) % L
    return _encodepoint(r_point) + s.to_bytes(32, "little")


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
key_path = os.environ.get("WINRUST_SIGNING_KEY")
if not key_path:
    fail("WINRUST_SIGNING_KEY must point at the private key file")
try:
    key_hex = Path(key_path).read_text(encoding="utf-8").strip()
except OSError as e:
    fail(f"cannot read private key: {e}")
if not re.match(r"^[0-9a-fA-F]{64}$", key_hex):
    fail("the key file is damaged")
seed = bytes.fromhex(key_hex)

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

sig = ed25519_sign(seed, stable.read_bytes()).hex() + "\n"
(site / "stable.json.sig").write_text(sig, encoding="utf-8", newline="\n")
print(f"stable.json signed for {tag} (rollout {rollout}%, {len(components)} components)")
