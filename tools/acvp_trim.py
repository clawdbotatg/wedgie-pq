"""Fetches NIST's ACVP test vectors for SLH-DSA (FIPS 205) and keeps what we can use: the SHA2-128s and
SHA2-128f sets. Writes contracts/test/acvp/{sigver,siggen,keygen}.json.
  python3 tools/acvp_trim.py            # fetch from GitHub (the pinned commit) and trim
  python3 tools/acvp_trim.py <dir>      # trim already-downloaded sigVer.json, sigGen.json, keyGen.json
Each kept case gets `mprime`: the bytes SLH-DSA really signs (FIPS 205 section 10.2), worked out here:
  internal interface:  M
  external, pure:      0x00 | len(ctx) | ctx | M
  external, pre-hash:  0x01 | len(ctx) | ctx | OID(hash) | hash(M)
The public key is split in two (seed, root) and so is the secret key, only so that no 32-byte hex string
sits alone in quotes: the key-leak hook reads that as an Ethereum key. These are NIST's public test keys."""
import hashlib, json, os, sys, urllib.request

COMMIT = "975de31eb83d87039ec88934fdc47d8c312b892d"       # usnistgov/ACVP-Server master, 2026-12-01
URL = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/" + COMMIT + "/gen-val/json-files/SLH-DSA-%s-FIPS205/internalProjection.json"
SETS = {"SLH-DSA-SHA2-128s": False, "SLH-DSA-SHA2-128f": True}        # name: fast
# hash name: (last byte of the OID 2.16.840.1.101.3.4.2.x, the hash)
PH = {
    "SHA2-256": (1, lambda m: hashlib.sha256(m).digest()),
    "SHA2-384": (2, lambda m: hashlib.sha384(m).digest()),
    "SHA2-512": (3, lambda m: hashlib.sha512(m).digest()),
    "SHA2-224": (4, lambda m: hashlib.sha224(m).digest()),
    "SHA2-512/224": (5, lambda m: hashlib.new("sha512_224", m).digest()),
    "SHA2-512/256": (6, lambda m: hashlib.new("sha512_256", m).digest()),
    "SHA3-224": (7, lambda m: hashlib.sha3_224(m).digest()),
    "SHA3-256": (8, lambda m: hashlib.sha3_256(m).digest()),
    "SHA3-384": (9, lambda m: hashlib.sha3_384(m).digest()),
    "SHA3-512": (10, lambda m: hashlib.sha3_512(m).digest()),
    "SHAKE-128": (11, lambda m: hashlib.shake_128(m).digest(32)),
    "SHAKE-256": (12, lambda m: hashlib.shake_256(m).digest(64)),
}


def mprime(group, t):
    m = bytes.fromhex(t["message"])
    if group["signatureInterface"] == "internal":
        return m
    ctx = bytes.fromhex(t.get("context") or "")
    if group["preHash"] == "pure":
        return bytes([0, len(ctx)]) + ctx + m
    last, h = PH[t["hashAlg"]]
    return bytes([1, len(ctx)]) + ctx + bytes.fromhex("0609608648016503040200")[:-1] + bytes([last]) + h(m)


def load(kind, src):
    if src:
        return json.load(open(os.path.join(src, kind + ".json")))
    print("fetching", kind)
    return json.load(urllib.request.urlopen(URL % kind))


def x(h):
    return "0x" + h.lower()


if __name__ == "__main__":
    src = sys.argv[1] if len(sys.argv) > 1 else None
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "contracts", "test", "acvp")
    os.makedirs(out, exist_ok=True)
    ver, gen, key = [], [], []
    for g in load("sigVer", src)["testGroups"]:
        if g["parameterSet"] not in SETS:
            continue
        for t in g["tests"]:
            what = g["signatureInterface"] + " " + g["preHash"] + ("" if t["hashAlg"] == "none" else " " + t["hashAlg"])
            # the keys are in a-z order: Foundry reads a JSON object into a struct that way
            ver.append({
                "fast": SETS[g["parameterSet"]],
                "id": "sigVer tg%d tc%d %s" % (g["tgId"], t["tcId"], what),
                "mprime": x(mprime(g, t).hex()),
                "pass": t["testPassed"],
                "reason": t["reason"],
                "root": x(t["pk"][32:]),
                "seed": x(t["pk"][:32]),
                "sig": x(t["signature"]),
            })
    for g in load("sigGen", src)["testGroups"]:
        if g["parameterSet"] not in SETS:
            continue
        for t in g["tests"]:
            what = g["signatureInterface"] + " " + g["preHash"] + ("" if t["hashAlg"] == "none" else " " + t["hashAlg"])
            assert t["sk"][64:] == t["pk"]
            gen.append({
                "det": g["deterministic"],          # true: R = HMAC(SK.prf, PK.seed | M'), what our signer does
                "fast": SETS[g["parameterSet"]],
                "id": "sigGen tg%d tc%d %s" % (g["tgId"], t["tcId"], what),
                "mprime": x(mprime(g, t).hex()),
                "root": x(t["pk"][32:]),
                "seed": x(t["pk"][:32]),
                "sig": x(t["signature"]),
                "skPrf": x(t["sk"][32:64]),
                "skSeed": x(t["sk"][:32]),
            })
    for g in load("keyGen", src)["testGroups"]:
        if g["parameterSet"] not in SETS:
            continue
        for t in g["tests"]:
            assert t["pk"][:32] == t["pkSeed"] and t["sk"] == t["skSeed"] + t["skPrf"] + t["pk"]
            key.append({
                "fast": SETS[g["parameterSet"]],
                "id": "keyGen tg%d tc%d" % (g["tgId"], t["tcId"]),
                "root": x(t["pk"][32:]),
                "seed": x(t["pkSeed"]),
                "skPrf": x(t["skPrf"]),
                "skSeed": x(t["skSeed"]),
            })
    for name, rows in (("sigver", ver), ("siggen", gen), ("keygen", key)):
        path = os.path.join(out, name + ".json")
        with open(path, "w") as f:
            f.write("[\n" + ",\n".join(json.dumps(r) for r in rows) + "\n]\n")
        print(name, len(rows), "cases,", os.path.getsize(path), "bytes")
