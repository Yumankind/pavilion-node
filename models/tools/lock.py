#!/usr/bin/env python3
"""Writes the hash-locked package list of a media tool (docs: node/docs/DESIGN.md, "Media tools").

  uv pip freeze --python <an environment that was tried>/bin/python | python3 lock.py > mflux.txt

Every package of that environment, at its version, with the SHA-256 of the files PyPI lists for a Mac with Apple silicon
and Python 3.12. A package with no such wheel stops it: `models add` never builds a package from source (that runs its code
with whatever build tools are newest), so find a version that has one. A `name @ https://….whl` line is fetched and hashed. docopt is left out (source
only): just num2words' own command uses it, which nobody runs."""
import hashlib, json, re, sys, urllib.request

def fits(name):
    m = re.match(r".+-([^-]+)-([^-]+)-([^-]+)\.whl$", name)
    if not m: return False
    py, abi, plat = m.groups()
    cp = [int(x[3:]) for x in py.split(".") if re.match(r"cp3\d+$", x)]
    right = "py3" in py.split(".") or "cp312" in py.split(".") or ("abi3" in abi.split(".") and any(v <= 12 for v in cp))
    right = right and (abi in ("none", "cp312") or "abi3" in abi.split("."))
    return right and (plat == "any" or (plat.startswith("macosx") and plat.endswith(("arm64", "universal2"))))

print("# Made by lock.py: Apple silicon, Python 3.12. Installed with --require-hashes and --only-binary :all:.")
for line in sys.stdin:
    line = line.strip()
    if not line or line.startswith(("#", "docopt==")): continue
    if " @ https://" in line:
        name, url = line.split(" @ ")
        assert url.endswith(".whl"), f"{line}: only a wheel can be pinned here"
        print(f"{name} @ {url} --hash=sha256:{hashlib.sha256(urllib.request.urlopen(url).read()).hexdigest()}")
        continue
    name, version = line.split("==")
    files = json.load(urllib.request.urlopen(f"https://pypi.org/pypi/{name}/{version}/json"))["urls"]
    hashes = sorted(f["digests"]["sha256"] for f in files if fits(f["filename"]) and not f["yanked"])
    if not hashes: sys.exit(f"{line}: no wheel for this platform: {[f['filename'] for f in files][:6]}")
    print(f"{name}=={version} " + " ".join(f"--hash=sha256:{h}" for h in hashes))
