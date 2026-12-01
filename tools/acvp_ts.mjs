// The browser's SLH-DSA check (wedgie-dev src/pq/slh.ts) against NIST's ACVP vectors (contracts/test/acvp,
// see acvp_trim.py). Every sigVer case: its answer must be NIST's. Every sigGen signature: yes; one bit off: no.
//   node tools/acvp_ts.mjs [path to slh.ts]        (default: ../wedgie-dev/src/pq/slh.ts, beside this repo)
import { existsSync, readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
const here = dirname(fileURLToPath(import.meta.url));
const ts = resolve(process.argv[2] ?? resolve(here, "../../wedgie-dev/src/pq/slh.ts"));
if (!existsSync(ts)) { console.log("no " + ts + ": give the path to slh.ts (a wedgie-dev checkout that has src/pq)"); process.exit(2); }
const { verify } = await import(pathToFileURL(ts).href);         // node runs .ts as is (types stripped)
const load = (name) => JSON.parse(readFileSync(resolve(here, "../contracts/test/acvp", name + ".json"), "utf8"));
const hex = (h) => Buffer.from(h.slice(2), "hex");
const count = {};
let bad = 0;
const note = (c, kind, ok) => {
  const key = `${c.fast ? "128f" : "128s"}  ${kind}  ${ok ? "ok" : "FAIL"}`;
  count[key] = (count[key] ?? 0) + 1;
  if (!ok) { bad++; console.log("FAIL", c.id); }
};
const check = (c, sig) => verify(c.fast ? "128f" : "128s", Buffer.concat([hex(c.seed), hex(c.root)]), hex(c.mprime), sig);
for (const c of load("sigver")) note(c, c.pass ? "sigVer: accepted, as NIST says" : "sigVer: refused, as NIST says", check(c, hex(c.sig)) === c.pass);
for (const c of load("siggen")) {
  const sig = hex(c.sig);
  note(c, "sigGen: NIST's signature accepted", check(c, sig));
  sig[(c.mprime.length * 7919) % sig.length] ^= 0x10;
  note(c, "sigGen: one bit off, refused", !check(c, sig));
}
for (const key of Object.keys(count).sort()) console.log(String(count[key]).padStart(4), key);
process.exit(bad ? 1 : 0);
