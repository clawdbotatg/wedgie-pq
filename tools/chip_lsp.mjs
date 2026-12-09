// The leanSPHINCS signer (mp/lsp) on a virtual RP2040 (wedgie-dev checked out beside this repo): the time of
// each step, and the signature must be the host build's, byte for byte.   node tools/chip_lsp.mjs
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
const here = dirname(fileURLToPath(import.meta.url));
const dev = join(process.env.WEDGIE_DEV || join(here, "..", "..", "wedgie-dev"), "tools", "rp2040");      // WEDGIE_DEV: another checkout
const { host } = await import(join(dev, "chip.mjs"));
const { firmware, image } = await import(join(dev, "image.mjs"));
// a random key: the host build makes the kept leaves and the signature to match
const d = mkdtempSync(join(tmpdir(), "lsp-"));
execFileSync("cc", ["-O2", "-DLSP_HOST", "-o", join(d, "lsphost"), join(here, "..", "mp", "lsp", "lsp.c")]);
const [seed, msg] = [randomBytes(32).toString("hex"), randomBytes(32).toString("hex") + "00000000"];
const want = execFileSync(join(d, "lsphost"), ["dev", seed, msg], { env: { ...process.env, LSP_CACHE: join(d, "cache.bin") }, stdio: ["ignore", "pipe", "ignore"] }).toString().trim().split("\n");
const F = firmware();
const h = host({ fs: image(F, null, { "pq_lsp.mpy": readFileSync(join(here, "..", "mp", "lsp", "lsp.mpy")), "cache.bin": readFileSync(join(d, "cache.bin")) }, ["main.py"]) });
h.until((b) => b.includes(">>> "), 30000, 20);
const wall = Date.now();
const out = h.exec(`
import time, gc, binascii
import pq_lsp as L
td = time.ticks_diff; now = time.ticks_ms
S = bytes.fromhex('${seed}'); m = bytes.fromhex('${msg}')
P = bytearray(18); root = bytearray(18); n18 = bytearray(18)
gc.collect(); print("free before", gc.mem_free(), "state", L.size())
t = now(); L.param(S, P); print("param ms", td(now(), t), binascii.hexlify(P).decode(), "the host's" if binascii.hexlify(P).decode() == "${want[0]}" else "DIFFERENT")
t = now(); L.kept(P, S, 0, n18); k0 = td(now(), t)
f = open("/cache.bin", "rb"); c0 = f.read(18); f.close()
print("kept leaf ms", k0, "x1024 =", k0 * 1024 // 1000, "s to make a key", "same as host" if bytes(n18) == c0 else "DIFFERENT")
fo = bytearray(198); f = open("/cache.bin", "rb"); t = now()
for j in range(1024): L.fold(P, fo, j, f.read(18))
f.close(); L.root(P, S, fo, root); print("root ms", td(now(), t), binascii.hexlify(root).decode(), "the host's" if binascii.hexlify(root).decode() == "${want[1]}" else "DIFFERENT")
st = bytearray(L.size()); sig = bytearray(5646)
t0 = now(); L.begin(st, S, P, root, m)
t = now(); n = 0
while not L.grind(st, 500): n += 1
g = td(now(), t)
t = now(); L.fors(st); f1 = td(now(), t)
while L.fors(st): pass
fo = td(now(), t)
t = now(); L.low(st); l1 = td(now(), t)
t1 = now(); L.low(st); l2 = td(now(), t1)
while L.low(st): pass
lo = td(now(), t)
t = now(); L.top(st); w = td(now(), t)
t = now()
f = open("/cache.bin", "rb")
while True:
    part = f.read(1152)
    if not part: break
    L.feed(st, part)
f.close(); fe = td(now(), t)
t = now(); L.finish(st, st); fi = td(now(), t); sig[:] = st[:5646]   # in place, as PQ Safe Signer does
tot = td(now(), t0)
gc.collect()
print("R", '{"grind_ms": %d, "fors_ms": %d, "one_fors_ms": %d, "low_ms": %d, "low_sign_ms": %d, "low_leaves_ms": %d, "top_ms": %d, "feed_ms": %d, "finish_ms": %d, "sign_ms": %d, "free": %d}' % (g, fo, f1, lo, l1, l2, w, fe, fi, tot, gc.mem_free()))
print("wiped", not any(st[5646:]))
print("SIG", binascii.hexlify(sig).decode())
t = now(); print("verify", L.verify(P, root, m, sig), td(now(), t), "ms")
`, 7200000);
let sig = "";
for (const l of out.split(/\r?\n/)) { if (l.startsWith("SIG ")) sig = l.slice(4).trim(); else console.log(l); }
console.log(sig === want[2] ? "OK: the chip's signature is the host's, byte for byte" : "FAIL: signature differs", `(${((Date.now() - wall) / 1000).toFixed(0)} s to emulate)`);
process.exit(sig === want[2] ? 0 : 1);
