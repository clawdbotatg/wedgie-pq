"""Signs for contracts/test/Fuzz.t.sol (Foundry calls it with --ffi). Two signers that share no code:
OpenSSL (3.5 or newer) and the wedgie's own (mp/slh/slh.c, built here for this computer).
  python3 tools/fuzz_sign.py <set 0|1> <48-byte seed: SK.seed SK.prf PK.seed, hex> <hash a, hex> <hash b, hex>
Prints one hex string:
  OpenSSL's root | our root | OpenSSL's signature of a, deterministic | OpenSSL's of a, with fresh randomness
  | ours of a | OpenSSL's of b, deterministic
Every signature is the plain form with no context: what is signed is 0x00 0x00 | hash."""
import os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = {0: "SLH-DSA-SHA2-128s", 1: "SLH-DSA-SHA2-128f"}


def host():
    """Our signer, built once into contracts/cache (not in git)."""
    out = os.path.join(HERE, "..", "contracts", "cache", "slhhost")
    src = os.path.join(HERE, "..", "mp", "slh", "slh.c")
    if not os.path.exists(out) or os.path.getmtime(out) < os.path.getmtime(src):
        os.makedirs(os.path.dirname(out), exist_ok=True)
        tmp = out + ".%d" % os.getpid()
        subprocess.run(["cc", "-O2", "-DSLH_HOST", "-o", tmp, src], check=True)
        os.replace(tmp, out)
    return out


if __name__ == "__main__":
    set_, seed, a, b = int(sys.argv[1]), sys.argv[2], bytes.fromhex(sys.argv[3]), bytes.fromhex(sys.argv[4])
    assert len(seed) == 96
    with tempfile.TemporaryDirectory() as d:
        run = lambda *c: subprocess.run(c, check=True, capture_output=True, cwd=d)
        run("openssl", "genpkey", "-algorithm", NAME[set_], "-pkeyopt", "hexseed:" + seed, "-out", "sk.pem")
        root = run("openssl", "pkey", "-in", "sk.pem", "-pubout", "-outform", "DER").stdout[-16:]

        def sign(msg, *opt):
            open(os.path.join(d, "msg"), "wb").write(msg)
            run("openssl", "pkeyutl", "-sign", "-inkey", "sk.pem", "-in", "msg", "-out", "sig", *opt)
            return open(os.path.join(d, "sig"), "rb").read()

        det = ("-pkeyopt", "deterministic:1")
        o_a, o_rand, o_b = sign(a, *det), sign(a), sign(b, *det)
    ours = subprocess.run([host(), str(set_), seed[:32], seed[32:64], seed[64:], "0000" + a.hex()],
                          check=True, capture_output=True, text=True).stdout.split()
    print("0x" + root.hex() + ours[0] + o_a.hex() + o_rand.hex() + ours[1] + o_b.hex())
