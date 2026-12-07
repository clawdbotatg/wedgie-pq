"""The leanSphincs-f signer (mp/lsf/lsf.c) against SPHINCS-'s own answers.
  python3 tools/check_lsf.py path/to/SPHINCS-        (a checkout of nconsigny/SPHINCS-; checked at 61b63f1)
1. Their six test vectors (test/fixtures/leansphincs-f-keccak-kat.json there): the same public key and the
   same signature, byte for byte. Not copied here: the commit hook takes their test seeds for real keys.
2. A random key the wedgie's way (a subtree of 2^13, the level-3 nodes kept, in steps) gives the bytes the
   plain way gives.
3. Their Python signer, the same random key and message: the same bytes. Needs uv."""
import json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "mp", "lsf", "lsf.c")


def build():
    out = os.path.join(tempfile.mkdtemp(prefix="lsf-"), "lsfhost")
    subprocess.run(["cc", "-O2", "-Wall", "-Werror", "-DLSF_HOST", "-o", out, SRC], check=True)
    return out


def run(host, *args):
    r = subprocess.run([host, *args], capture_output=True, text=True)
    if r.returncode:
        sys.exit("FAIL: lsfhost %s: %s" % (" ".join(args[:1]), r.stderr.strip()))
    return r.stdout.split()


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    host = build()
    kat = json.load(open(os.path.join(sys.argv[1], "test", "fixtures", "leansphincs-f-keccak-kat.json")))
    for v in kat["vectors"]:
        p, root, sig = run(host, "kat", v["seed"], str(v["b"]), v["message"])
        if ("0x" + p + "00" * 16, "0x" + root + "00" * 16, "0x" + sig) != (v["pkSeed"], v["pkRoot"], v["sig"]):
            sys.exit("FAIL: not their bytes: " + v["label"])
    print("OK  their %d vectors: the same keys and signatures" % len(kat["vectors"]))
    seed, msg = os.urandom(32).hex(), os.urandom(32).hex()
    dev = run(host, "dev", seed, msg)
    if dev != run(host, "kat", seed, "13", msg):
        sys.exit("FAIL: the wedgie's way differs from the plain way: seed %s msg %s" % (seed, msg))
    print("OK  a random key, the wedgie's way: the same bytes as the plain way")
    if True:
        script = os.path.join(sys.argv[1], "script", "leansphincs_s_signer.py")
        r = subprocess.run(["uv", "run", "-q", "--with", "pycryptodome", "--with", "eth-abi", "python", "-I", script,
                            "--variant", "f", "--json", seed, "13", msg], capture_output=True, text=True,
                           cwd=tempfile.mkdtemp(prefix="lsf-"))
        if r.returncode:
            sys.exit("FAIL: their signer did not run: " + r.stderr[-300:])
        t = json.loads(r.stdout)
        if (t["pkSeed"], t["pkRoot"], t["sig"]) != ("0x" + dev[0] + "00" * 16, "0x" + dev[1] + "00" * 16, "0x" + dev[2]):
            sys.exit("FAIL: not their Python signer's bytes: seed %s msg %s" % (seed, msg))
        print("OK  their Python signer, the same key and message: the same bytes")


main()
