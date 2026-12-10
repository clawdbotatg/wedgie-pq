"""The fault test for mp/slh/slh.c (reviews 11-30 F6, 12-01 N1, 12-02 C1-C5): flip one bit somewhere while it signs.
  cc -O2 -DSLH_HOST -DSLH_FAULT -o /tmp/slhfault mp/slh/slh.c && python3 tools/fault_slh.py /tmp/slhfault [runs]
Three kinds of fault: one bit of one hash's output (every hash a signature takes: the tweaked ones, the plain
SHA-256 ones, the digest), one bit of the state between two steps, one bit of the state in the middle of a step.
What may happen:
  found      it stops. Every part it had finished (the wedgie has sent those) is byte for byte what an unfaulted
             run makes: nothing wrong left it.
  same       the very same signature (the bit didn't matter).
  valid      another signature that OpenSSL takes for the same key and message (a flipped randomiser R: every
             check ran on it, it is a signature like any other).
  last       the steps' own checks passed it and the check of the whole signature at the end (what a wedgie
             runs before it sends a byte) stopped it. Nothing left the wedgie, but the steps should have found
             it: counted, and expected to be 0.
Anything else is the failure: a one-time key may have signed a wrong value, or a second secret came out."""
import os, random, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_slh

exe, runs = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 2000
SK, PRF, SEED = "000102030405060708090a0b0c0d0e0f", "101112131415161718191a1b1c1d1e1f", "202122232425262728292a2b2c2d2e2f"
rnd = random.Random(1202)


def run(set_, msg, env=None):
    p = subprocess.run([exe, str(set_), SK, PRF, SEED, msg], capture_output=True, text=True, env={**os.environ, **(env or {})})
    return p.returncode, p.stdout.split("\n"), p.stderr


bad = 0
for set_, name, share, steps in ((1, "128f", 0.9, 33 + 22), (0, "128s", 0.1, 14 + 7)):
    n = max(6, int(runs * share))
    hash32 = "%064x" % rnd.getrandbits(256)
    msg = "0000" + hash32
    code, out, err = run(set_, msg)
    assert code == 0 and len(out) == 3, "the signer itself fails: %d" % code
    root, good = out[0], out[1]
    pk = bytes.fromhex(SEED + root)
    assert check_slh.verify(set_, pk, bytes.fromhex(hash32), bytes.fromhex(good)), "OpenSSL doesn't take the unfaulted signature"
    hashes = int(err.split()[-1])
    count = {"found": 0, "same": 0, "valid": 0, "last": 0}
    for i in range(n):
        kind = i % 3
        if kind == 0:       # one bit of one hash
            env = {"SLH_FAULT_AT": str(rnd.randrange(1, hashes + 1)), "SLH_FAULT_BIT": str(rnd.randrange(128))}
        elif kind == 1:     # one bit of the state, before one step
            env = {"SLH_FLIP": "%d:%d:%d" % (rnd.randrange(steps), rnd.randrange(4096), rnd.randrange(8))}
        else:               # one bit of the state, in the middle of a step
            env = {"SLH_FLIPH": "%d:%d:%d" % (rnd.randrange(1, hashes + 1), rnd.randrange(4096), rnd.randrange(8))}
        code, out, _ = run(set_, msg, env)
        if code == 4 and len(out) >= 2 and out[1].startswith("partial ") and good.startswith(out[1][8:]):
            count["found"] += 1
        elif code == 0 and len(out) == 3 and out[1] == good:
            count["same"] += 1
        elif code == 0 and len(out) == 3 and out[0] == root and check_slh.verify(set_, pk, bytes.fromhex(hash32), bytes.fromhex(out[1])):
            count["valid"] += 1
        elif code == 7:     # every check inside the steps passed it, the whole-signature check at the end stopped it
            count["last"] += 1
        else:
            bad += 1
            why = "a part that left before the fault was found is NOT what an unfaulted run makes" if code == 4 else "a DIFFERENT signature came out and OpenSSL refuses it" if code == 0 else "exit %d" % code
            print("FAIL %s %s: %s" % (name, env, why))
    print("%s: %d hashes a signature. %d faults: %d found (what had left was right), %d changed nothing, %d gave another valid signature, %d found only by the check of the whole signature at the end"
          % (name, hashes, n, count["found"], count["same"], count["valid"], count["last"]))
print("FAILED" if bad else "all ok")
sys.exit(1 if bad else 0)
