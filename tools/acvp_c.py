"""The wedgie's signer (mp/slh/slh.c) against NIST's ACVP vectors (contracts/test/acvp, see acvp_trim.py).
  python3 tools/acvp_c.py
keyGen: the root it works out must be NIST's. sigGen, deterministic groups: its signature must be NIST's,
byte for byte. sigGen with added randomness: skipped, our signer has no way to take the randomness in."""
import json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ACVP = os.path.join(HERE, "..", "contracts", "test", "acvp")

if __name__ == "__main__":
    bad, skipped, count = 0, 0, {}
    with tempfile.TemporaryDirectory() as d:
        host = os.path.join(d, "slh_acvp")
        subprocess.run(["cc", "-O2", "-o", host, os.path.join(HERE, "slh_acvp.c")], check=True)

        def sign(c, msg):
            out = subprocess.run([host, str(int(c["fast"])), c["skSeed"][2:], c["skPrf"][2:], c["seed"][2:]],
                                 input=msg, capture_output=True, text=True, check=True).stdout.split()
            return "0x" + out[0], "0x" + out[1]

        def note(c, kind, ok):
            global bad
            key = (kind, "128f" if c["fast"] else "128s", "ok" if ok else "FAIL")
            count[key] = count.get(key, 0) + 1
            if not ok:
                bad += 1
                print("FAIL", c["id"])

        for c in json.load(open(os.path.join(ACVP, "keygen.json"))):
            note(c, "keyGen: same root", sign(c, "00")[0] == c["root"])
        for c in json.load(open(os.path.join(ACVP, "siggen.json"))):
            if not c["det"]:
                skipped += 1
                continue
            root, sig = sign(c, c["mprime"][2:])
            note(c, "sigGen deterministic: same root and signature", root == c["root"] and sig == c["sig"])
    for key in sorted(count):
        print("%4d  %s  %s  %s" % (count[key], key[1], key[0], key[2]))
    print("%4d  sigGen with added randomness: skipped" % skipped)
    sys.exit(1 if bad else 0)
