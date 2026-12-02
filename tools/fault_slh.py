"""The fault test for mp/slh/slh.c (reviews 11-30 F6, 12-01 N1): flip one bit somewhere while it signs.
It must either find the fault (exit 4, nothing printed) or print the very same signature. A different signature
that it lets out is the failure: a one-time key may have signed a wrong value.
  cc -O2 -DSLH_HOST -DSLH_FAULT -o /tmp/slhfault mp/slh/slh.c && python3 tools/fault_slh.py /tmp/slhfault [runs]
Two kinds of fault: one bit of one hash's output (any of the ~hundreds of thousands a signature takes), and one bit
of the state between two steps."""
import os, random, subprocess, sys

exe, runs = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 2000
SK, PRF, SEED = "000102030405060708090a0b0c0d0e0f", "101112131415161718191a1b1c1d1e1f", "202122232425262728292a2b2c2d2e2f"
rnd = random.Random(1201)


def run(set_, msg, env=None):
    p = subprocess.run([exe, str(set_), SK, PRF, SEED, msg], capture_output=True, text=True, env={**os.environ, **(env or {})})
    return p.returncode, p.stdout, p.stderr


bad = 0
for set_, name, share, steps in ((1, "128f", 0.9, 33 + 22), (0, "128s", 0.1, 14 + 7)):
    n = max(4, int(runs * share))
    msg = "0000" + "%064x" % rnd.getrandbits(256)
    code, good, err = run(set_, msg)
    assert code == 0 and good.count("\n") == 2, "the signer itself fails: %d" % code
    hashes = int(err.split()[-1])
    found = same = 0
    for i in range(n):
        if i % 2 == 0:      # one bit of one hash
            env = {"SLH_FAULT_AT": str(rnd.randrange(1, hashes + 1)), "SLH_FAULT_BIT": str(rnd.randrange(128))}
        else:               # one bit of the state, before one step
            env = {"SLH_FLIP": "%d:%d:%d" % (rnd.randrange(steps), rnd.randrange(4096), rnd.randrange(8))}
        code, out, _ = run(set_, msg, env)
        if code == 4 and out.count("\n") <= 1:
            found += 1
        elif code == 0 and out == good:
            same += 1
            if "SLH_FAULT_AT" in env:       # a flipped hash that changes nothing: there is no such hash
                bad += 1
                print("FAIL %s %s: a hash was flipped and nothing noticed" % (name, env))
        else:
            bad += 1
            print("FAIL %s %s: exit %d, %s" % (name, env, code, "a DIFFERENT signature came out" if out != good else "?"))
    print("%s: %d hashes a signature. %d faults: %d found, %d changed nothing, %d let out" % (name, hashes, n, found, same, n - found - same))
print("FAILED" if bad else "all ok")
sys.exit(1 if bad else 0)
