"""The leanSPHINCS signer (mp/lsp/lsp.c) against ethereum/lean-sphincs's own answers.
  python3 tools/check_lsp.py path/to/lean-sphincs [--python]      (a checkout; checked at 1758c48)
1. The four accepted vectors of their EVM test (evm/test/LeanSphincs.t.sol, made by their Python signer from
   the two seeds in evm/gen.py): the same public key and the same signature, byte for byte. Not copied here.
2. --python: their Python signer (evm/sphincs.py), a random key and message: the same bytes. A few minutes."""
import os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "mp", "lsp", "lsp.c")


def build():
    out = os.path.join(tempfile.mkdtemp(prefix="lsp-"), "lsphost")
    subprocess.run(["cc", "-O2", "-Wall", "-Werror", "-DLSP_HOST", "-o", out, SRC], check=True)
    return out


def run(host, *args):
    r = subprocess.run([host, *args], capture_output=True, text=True)
    if r.returncode:
        sys.exit("FAIL: lsphost %s: %s" % (" ".join(args[:1]), r.stderr.strip()))
    return r.stdout.split()


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    theirs, host = sys.argv[1], build()
    test = open(os.path.join(theirs, "evm", "test", "LeanSphincs.t.sol")).read()
    seeds = {"0": bytes([9]) * 32, "1": bytes([7]) * 32}      # evm/gen.py: the two test keys
    n = 0
    for m in re.finditer(r'check\("python_key(\d)_(\d)", 0x([0-9a-f]+), 0x([0-9a-f]+), 0x([0-9a-f]+), 0x([0-9a-f]+),\s*hex"([0-9a-f]+)"', test):
        key, j, p, root, m0, m1, sig = m.groups()
        if run(host, "dev", seeds[key].hex(), m0 + m1[:8]) != [p[:36], root[:36], sig]:
            sys.exit("FAIL: not their bytes: vector %s of key %s" % (j, key))
        n += 1
    if n != 4:
        sys.exit("FAIL: %d vectors found in their test, not 4" % n)
    print("OK  their 4 vectors: the same keys and signatures")
    if "--python" in sys.argv:
        seed, msg = os.urandom(32), os.urandom(36)
        code = ("import sys; sys.path.insert(0, sys.argv[1]); import sphincs\n"
                "pk, sk = sphincs.keygen(bytes.fromhex(sys.argv[2]), sphincs.STANDARD)\n"
                "print(pk[:18].hex(), pk[18:].hex(), sphincs.sign(sk, bytes.fromhex(sys.argv[3])).hex())")
        r = subprocess.run([sys.executable, "-I", "-c", code, os.path.join(theirs, "evm"), seed.hex(), msg.hex()], capture_output=True, text=True)
        if r.returncode:
            sys.exit("FAIL: their signer did not run: " + r.stderr[-300:])
        if r.stdout.split() != run(host, "dev", seed.hex(), msg.hex()):
            sys.exit("FAIL: not their Python signer's bytes: seed %s msg %s" % (seed.hex(), msg.hex()))
        print("OK  their Python signer, a random key and message: the same bytes")


main()
