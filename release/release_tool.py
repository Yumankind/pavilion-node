"""The JSON and key-format half of pavilion-node's release signing scripts (verify-release.sh, sign-freshness.sh, and in
Cloud Pavilion scripts/yubikey-sign.sh and yubikey-setup.sh). Python's standard library only; the signatures themselves
are made and checked by minisign, OpenSSL 3 or the YubiKey, and checked again by the node (src/release_keys.rs,
src/selfupdate.rs), which is what counts.

  release_tool.py key-info PEM                     a public key (SubjectPublicKeyInfo PEM): "ALG ID BASE64RAW"
  release_tool.py pem ALG BASE64RAW                the PEM for a raw public key
  release_tool.py envelope ALG ID SIGFILE OUT      writes the .sig envelope for a signature's bytes
  release_tool.py read-envelope SIG KEYS DIR       checks an envelope's shape and key; writes DIR/pub.pem, DIR/sig; prints "ALG ID"
  release_tool.py has-key KEYS ID ALG              fails unless release-keys.json lists that key
  release_tool.py minisign-keys KEYS               the transition keys' base64 lines, one per line
  release_tool.py wants-pq KEYS                    "yes" when the list has an ML-DSA-65 key, so releases need .pq.sig too
  release_tool.py add-key KEYS ALG BASE64RAW NOTE  appends a YubiKey key to release-keys.json
  release_tool.py freshness RELEASE VERSION DAYS OUT   writes freshness.json for release.json (VERSION "-": any)
  release_tool.py check-freshness FRESH RELEASE    the node's checks on freshness.json, minus the signature
"""
import base64, datetime, hashlib, json, sys

P256_SPKI = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")
MLDSA65_SPKI = bytes.fromhex("308207b2300b0609608648016503040312038207a100")
SPKI = {"ES256": P256_SPKI, "Ed25519": ED25519_SPKI, "ML-DSA-65": MLDSA65_SPKI}
ENVELOPE_MAX = 8192  # an ML-DSA-65 signature is 4412 characters in base64
MAX_DAYS = 90


def die(msg):
    sys.stderr.write(f"release_tool: {msg}\n")
    sys.exit(1)


def key_id(raw):
    return hashlib.sha256(raw).hexdigest()[:16]


def read(path, limit=64 * 1024):
    with open(path, "rb") as f:
        b = f.read(limit + 1)
    if len(b) > limit:
        die(f"{path} is too long")
    return b


def load_json(path):
    try:
        return json.loads(read(path))
    except ValueError:
        die(f"{path} isn't JSON")


def pem_to_der(text):
    lines = [l.strip() for l in text.splitlines()]
    try:
        a, b = lines.index("-----BEGIN PUBLIC KEY-----"), lines.index("-----END PUBLIC KEY-----")
    except ValueError:
        die("not a PEM public key")
    return base64.b64decode("".join(lines[a + 1:b]))


def raw_of(der):
    if der.startswith(P256_SPKI) and len(der) == len(P256_SPKI) + 65 and der[len(P256_SPKI)] == 4:
        return "ES256", der[len(P256_SPKI):]
    if der.startswith(ED25519_SPKI) and len(der) == len(ED25519_SPKI) + 32:
        return "Ed25519", der[len(ED25519_SPKI):]
    if der.startswith(MLDSA65_SPKI) and len(der) == len(MLDSA65_SPKI) + 1952:
        return "ML-DSA-65", der[len(MLDSA65_SPKI):]
    die("not a P-256 (uncompressed), Ed25519 or ML-DSA-65 public key")


def pem_of(alg, raw):
    der = SPKI[alg] + raw
    b = base64.b64encode(der).decode()
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + "\n-----END PUBLIC KEY-----\n"


def check_raw(alg, raw):
    if alg == "ES256" and (len(raw) != 65 or raw[0] != 4):
        die("an ES256 key is the 65-byte uncompressed point")
    if alg == "Ed25519" and len(raw) != 32:
        die("an Ed25519 key is 32 bytes")
    if alg == "ML-DSA-65" and len(raw) != 1952:
        die("an ML-DSA-65 key is 1952 bytes")
    if alg not in SPKI:
        die("alg is ES256, Ed25519 or ML-DSA-65")


def keys_of(path):
    keys = load_json(path)
    if not isinstance(keys, list):
        die(f"{path} is a list")
    return keys


def utc(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(s):
    if not isinstance(s, str) or len(s) != 20 or not s.endswith("Z"):
        die(f"{s!r} isn't an ISO 8601 time in UTC")
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)


def main(a):
    cmd = a[0] if a else ""
    if cmd == "key-info" and len(a) == 2:
        alg, raw = raw_of(pem_to_der(read(a[1]).decode()))
        print(alg, key_id(raw), base64.b64encode(raw).decode())
    elif cmd == "pem" and len(a) == 3:
        raw = base64.b64decode(a[2])
        check_raw(a[1], raw)
        sys.stdout.write(pem_of(a[1], raw))
    elif cmd == "envelope" and len(a) == 5:
        alg, kid, sig = a[1], a[2], read(a[3], 4096)
        if alg == "Ed25519" and len(sig) != 64:
            die("an Ed25519 signature is 64 bytes")
        if alg == "ES256" and not (8 <= len(sig) <= 72 and sig[0] == 0x30):
            die("an ES256 signature is DER, at most 72 bytes")
        if alg == "ML-DSA-65" and len(sig) != 3309:
            die("an ML-DSA-65 signature is 3309 bytes")
        env = {"v": 1, "alg": alg, "key": kid, "sig": base64.b64encode(sig).decode()}
        with open(a[4], "w") as f:
            f.write(json.dumps(env) + "\n")
    elif cmd == "read-envelope" and len(a) == 4:
        env = json.loads(read(a[1], ENVELOPE_MAX))
        if not isinstance(env, dict) or set(env) != {"v", "alg", "key", "sig"} or type(env["v"]) is not int or env["v"] != 1 or env["alg"] not in SPKI:
            die("not a version 1 signature envelope")
        match = [k for k in keys_of(a[2]) if k.get("id") == env["key"]]
        if not match:
            die(f"signed with key {env['key']}, which isn't in {a[2]}")
        k = match[0]
        if k.get("alg") != env["alg"]:
            die(f"the envelope says {env['alg']} but key {env['key']} is {k.get('alg')}")
        raw = base64.b64decode(k["public_key"])
        check_raw(k["alg"], raw)
        if key_id(raw) != k["id"]:
            die(f"key {k['id']}'s id isn't its own (should be {key_id(raw)})")
        with open(f"{a[3]}/pub.pem", "w") as f:
            f.write(pem_of(k["alg"], raw))
        with open(f"{a[3]}/sig", "wb") as f:
            f.write(base64.b64decode(env["sig"]))
        print(k["alg"], k["id"])
    elif cmd == "has-key" and len(a) == 4:
        if not any(k.get("id") == a[2] and k.get("alg") == a[3] for k in keys_of(a[1])):
            die(f"key {a[2]} ({a[3]}) isn't in {a[1]}")
    elif cmd == "minisign-keys" and len(a) == 2:
        for k in keys_of(a[1]):
            if k.get("alg") == "minisign":
                print(k["public_key"])
    elif cmd == "wants-pq" and len(a) == 2:
        print("yes" if any(k.get("alg") == "ML-DSA-65" for k in keys_of(a[1])) else "no")
    elif cmd == "add-key" and len(a) == 5:
        alg, raw = a[2], base64.b64decode(a[3])
        check_raw(alg, raw)
        keys, kid = keys_of(a[1]), key_id(raw)
        if any(k.get("id") == kid for k in keys):
            die(f"key {kid} is already listed")
        keys.append({"id": kid, "alg": alg, "public_key": base64.b64encode(raw).decode(), "note": a[4]})
        with open(a[1], "w") as f:
            f.write(json.dumps(keys, indent=2) + "\n")
        print(kid)
    elif cmd == "freshness" and len(a) == 5:
        rel_bytes = read(a[1])
        rel = json.loads(rel_bytes)
        if rel.get("v") != 1 or rel.get("product") != "pavilion-node":
            die("release.json isn't pavilion-node's")
        if a[2] != "-" and rel.get("version") != a[2]:
            die(f"release.json is for {rel.get('version')}, not {a[2]}")
        days = int(a[3])
        if not 1 <= days <= MAX_DAYS:
            die(f"freshness lasts 1 to {MAX_DAYS} days")
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        fresh = {"v": 1, "product": "pavilion-node", "release_version": rel["version"], "release_sha256": hashlib.sha256(rel_bytes).hexdigest(),
                 "issued_at": utc(now), "expires_at": utc(now + datetime.timedelta(days=days))}
        with open(a[4], "w") as f:
            f.write(json.dumps(fresh) + "\n")
        print(fresh["expires_at"])
    elif cmd == "check-freshness" and len(a) == 3:
        fresh, rel_bytes = load_json(a[1]), read(a[2])
        rel = json.loads(rel_bytes)
        if fresh.get("v") != 1 or fresh.get("product") != "pavilion-node":
            die("freshness.json isn't pavilion-node's")
        if fresh.get("release_version") != rel.get("version") or fresh.get("release_sha256") != hashlib.sha256(rel_bytes).hexdigest():
            die("freshness.json is for another release.json")
        issued, expires = parse_utc(fresh.get("issued_at")), parse_utc(fresh.get("expires_at"))
        now = datetime.datetime.now(datetime.timezone.utc)
        if not issued < expires <= issued + datetime.timedelta(days=MAX_DAYS):
            die("freshness.json's lifetime is wrong")
        if now >= expires or issued > now + datetime.timedelta(hours=1):
            die("freshness.json isn't current")
        print(fresh["expires_at"])
    else:
        sys.stderr.write(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main(sys.argv[1:])
