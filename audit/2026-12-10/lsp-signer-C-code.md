## Summary
- **Verdict: do not put funds behind this build until F1–F4 are fixed.** I found no memory corruption for a normal caller (single-threaded, state from `bytearray(size())`).
- The final `lsp_verify` cannot see the most likely faults: one corrupted hash during about 90% of signing still yields a valid, released signature that makes a one-time key sign a second value (F1, F2).
- `root` is taken from the caller or file and never tied to the seed, so whoever can rewrite the "public" files can steer which FORS secrets the device reveals (F3).
- In-place `finish` returns the seed inside the "signature" if its copy loop is skipped by one glitch (F4).
- I could not compile or run anything; `LeanSphincs.sol`, `Spec.lean`, `dynruntime.h` and the Python driver were not in the text, despite the brief saying the contract was included.

## Findings

**F1 — High — A fault in a FORS tree or a lower-tree rebuild passes `lsp_verify` and is released — CONFIRMED (traced, not run)**
lsp.c:252-273, 376-379, 398-411, 298-306, 464.
- **What is wrong:** the signer takes both the path nodes and the root from the same fold (401/405/407→411; FORS 262/267/271→379). `lsp_verify` climbs from the signature's own path (298, 306), so it reproduces the same wrong root, and the layer above has signed exactly that root (304). <!-- gitleaks:allow (plain English, not a seed phrase) -->
- **Why the check cannot help:** the faulted signature is valid here and under `sphincs.py` `verify`. Only a fault on the signing leaf's own path is caught (about 11 of 2,047 hashes per FORS tree, 1 leaf of 32 per lower tree).
- **Attack:**
  1. Obtain any honest signature that uses the same one-time key. Signing the same message again works (signing is deterministic). For the top layer, any signature with the same `index>>10` works.
  2. Sign again and corrupt one hash anywhere in the 16 `fors` steps or the 16 leaf steps of `low`, for example the `wots_pk` of a leaf `j != leaf` in layer 1's tree.
  3. `finish` returns 1. The one-time key above has now signed two different values.
  4. Take the lower position of each chain and search for a digit vector that dominates it. My rough estimate is 2^45–2^55 Keccak calls (not computed exactly), far below 143 bits. The attacker then signs their own subtree and any message.
- **Demonstration on the host:** flip one bit of `node` after line 400 when `j == (leaf ^ 1)`; expect `ok 1` and a different layer-above WOTS block.
- **Fix:** compute every value a one-time key signs twice and compare before the layer above signs. This roughly doubles the `fors` and `low` time.
```c
// lsp_fors
uint8_t o2[(A + 1) * N], r2[N];
fors_tree(..., slot, root); fors_tree(..., o2, r2);
if (!same(r2, root, N) | !same(o2, slot, sizeof(o2))) { lsp_wipe(c); return -1; }
// lsp_low: lsp_t gets uint8_t chk[N]; LOW_STEPS = 1 + 2 * 8; the second pass folds again without path writes
if (c->unit == 8) cpy(c->chk, c->st[LOW], N);
if (++c->unit == LOW_STEPS) {
    if (!same(c->chk, c->st[LOW], N)) { lsp_wipe(c); return -1; }
    cpy(c->M, c->chk, N); ...
}
```
If time is tight, protect layer 1's root first: the top key that signs it is shared by one signature in 1,024.

**F2 — High — A fault in the WOTS+C counter search yields a second valid signature from the same key — CONFIRMED**
lsp.c:180-185, 202.
- **What is wrong:** line 202 (like `sphincs.py`) accepts any counter whose digits sum to 340, not only the least one.
- **Attack:** flip a high bit of `c` during the loop, or corrupt or skip the one iteration at the least counter. The loop position is the same every time for the same message. The search stops at a later valid counter, `finish` returns 1, and the key has two digit vectors on the same value. Exploitation is as in F1 step 4.
- **Fix:** check minimality in the device's release check only (about 1,700 permutations per layer).
```c
// wots_pk_from_sig(..., int least), before line 202; lsp_finish passes 1, py_verify passes 0
if (least) for (uint32_t t = 0; t < c; t++) if (enc_try(&k, t, x) == TSUM) return 0;
```

**F3 — High, given write access to the key or leaves file — `root` is not authenticated, giving chosen-digest FORS signing — CONFIRMED**
lsp.c:339-343, 360-363, 438, 464.
- **What is wrong:** only `P` is checked against the seed (339). `root` is copied as given (340) and feeds the digest (360-363). `r0` does not depend on `root` (342). `feed` checks only the signing leaf (438). The final check compares against the same supplied `root` (464).
- **Attack:**
  1. Learn `r0` for a message `m` from one honest signature (`R` minus a small number of tries).
  2. Offline, change one kept leaf `q` to a value `v`, compute `root'` (18 hashes, using the surrogates from any signature) and simulate the grind. Repeat over `v` until the digest picks a chosen FORS instance and chosen indices in one to three trees. That is about 2^38–2^58 hashes per signature.
  3. Write `root'` and the modified leaves to the device and have `m` signed. Everything verifies under `(P, root')`, so it is released.
  4. After about 6–16 such signatures of the same `m`, all 16 FORS secrets for a chosen `(R*, m*)` under the real root are known. The WOTS signatures and real paths come from the same outputs, giving a forgery under the real key.
- **Plain file corruption** only makes `finish` raise.
- **Fix:** a device-only tag made at key creation and checked in `lsp_begin`. Signatures stay byte-identical.
```c
enum { T_LOCAL_ROOT = 0x80 };
static void root_tag(const uint8_t *P, const uint8_t *S, const uint8_t *root, uint8_t *tag) {
    kec_t k; k_head(&k, P, 2, 0, T_LOCAL_ROOT, 0, 0, 0); k_add(&k, S, 32); k_add(&k, root, N);
    k_pad(&k, 0x1f); k_take(&k, tag, N); zero(&k, sizeof(k));
}
// lsp_begin: if (!same(tag2, tag, N)) return -1;
```

**F4 — Medium — In-place `finish` hands out the seed if the copy loop is skipped or cut short — CONFIRMED**
lsp.c:466-469, 317-318.
- **What is wrong:** `S` sits at state offset 4–35. If the loop at 467 ends before `i = 36` (one skipped branch, or a skipped `memmove` if the compiler emits one), line 469 still returns 1. The caller's `st[:5646]` then starts with `stage, fors, layer, unit, S…`. The separate-`out` path has no such failure.
- **Fix:**
```c
if (out == (uint8_t *)c) { zero(c, offsetof(lsp_t, sig)); for (...) out[i] = c->sig[i]; ... }
```

**F5 — Low — `ok` is one int tested once — CONFIRMED (register detail SUSPECTED)**
lsp.c:464-476, 667.
- **What is wrong:** any nonzero value releases. Skipping the branch at 465 on the in-place path returns the literal 1. On the separate path it copies the signature to `out`, then raises without zeroing it. A skipped call at 464 probably leaves a pointer in r0; settle that with `objdump -d`.
- **Impact:** this matters only together with a fault that verify would catch.
- **Fix:** run verify twice into two `volatile` words with distinct multi-bit constants, require both, and zero `out` on every non-1 path.

**F6 — Low — `STATE()` accepts a misaligned buffer — CONFIRMED**
lsp.c:578, 320-322, 354.
- **What is wrong:** `begin(memoryview(st)[1:], …)` passes, because `begin` uses bytes only. `grind` then loads `c->tries` unaligned, which is undefined behaviour and a HardFault on Cortex-M0+, with `S` left in RAM.
- **Fix:** `if ((uintptr_t)b.buf & 3) mp_raise_ValueError(...)`.

**F7 — Low — Errors leave the seed in the state; one path skips `scrub` — CONFIRMED**
lsp.c:579-584, 432, 621-622.
- **What is wrong:**
  - "out of order" from `step()` does not wipe.
  - A wrong stage or too many leaves in `feed` (432) does not wipe.
  - Any buffer error raised before a step does not wipe.
  - In `py_root`, `WR(a[3])` is evaluated after `lsp_root`, so a bad `out` raises before `scrub()`.
  - Only a leaf mismatch (438) and `finish` wipe.
- **Fix:** wipe in each wrapper when `r < 0`; fetch every buffer before doing work.

**F8 — Low — `scrub()` may not reach what it is meant to clear — SUSPECTED**
lsp.c:39-42, 106-112, 640-645; lsp_round.h:3.
- **What is wrong:** `th`'s `kec_t` and `f1600`'s `e[25]` are never zeroed explicitly. Either is a full Keccak state that can be run backwards to a chain value or FORS secret.
  - My frame estimate for `py_low→lsp_low→wots_pk→chain→th→k_end→k_pad→f1600` is 1,250–1,320 bytes against a 1,280-byte pad.
  - `lsp_fors` and `fors_tree` each have one caller, so `-Os` will likely inline them into `py_fors`. Their locals then sit above `scrub`'s frame, contrary to the comment at lines 37-38.
- **Test that settles it:** build with `-fstack-usage` and sum the chain; check inlining with `objdump -d`. Alternatively, dump RAM in the emulator after `L.low` and search for the last chain hash's 200-byte state.
- **Fix:** add `zero(&k, sizeof(k))` at the end of `th`, mark the `lsp_*` entry points `noinline`, and size the pad from the measured depth plus margin.

**F9 — Low — Only minimum lengths are checked; overlap is not handled — CONFIRMED**
lsp.c:571, 337-340, 471-475.
- **Lengths:** a longer seed, `P`, `root`, message or signature is silently truncated. A 64-byte "message" signs its first 36 bytes.
- **Aliasing in `begin`:** `lsp_begin` wipes the state before reading its inputs. Any input that is a view into the state becomes zeros, so the device can sign the all-zero message.
- **Overlap in `finish`:** an `out` that overlaps the state but does not start at it is copied and then wiped. The call returns 1 with zeros.
- **Fix:** require `b.len == len` for inputs; copy inputs to locals before line 337; reject partial overlap.

**F10 — Info — What someone who can edit the state between steps can do — CONFIRMED**
lsp.c:316-328, 375, 390, 420, 432.
- They read `S` at offset 4, so everything below adds nothing for them.
- They can set `stage` to jump anywhere. Setting `M`, `index` and `stage` gives a WOTS signing oracle for any address and value.
- They can set `u` and `index` to open any FORS secrets, set `r0` and `tries` to pick `R`, and set `m`, `root` and `P` so that `finish` verifies against the edited values.
- No out-of-bounds access results in single-threaded use:
  - `fors`, `layer` and `unit` are range-checked on every call.
  - `u >= 1024` writes nothing.
  - `fed + n` can wrap at 432, but every index is bounded by `z <= KEPT`.
- Fields are re-read after their checks (375-377). A hard-IRQ handler or a core-1 thread changing `fors` mid-call could write out of bounds.

**F11 — Info — Host test gaps, and notes that disagree with the code**
- `check_lsp.py` never sets `LSP_INPLACE`, so the device's `finish` path (466-469) is covered only by `chip_lsp.mjs`.
- `main` prints the signature (555) before checking `ok` (558).
- `unhex` (504-507) does not validate length or characters.
- Comment at 458: on the -1 path `out` is not zeroed.
- Comment at 427: -1 also means wrong stage or too many leaves, without a wipe.
- Comment at 7-8, "checked … before any of it is given out": the unverified signature and `S` sit in the Python-readable state throughout, and the check misses F1 and F2.
- The 4,000-signature test cannot show F1 or F2, because it has no faults.

## Checked and found sound
- **Sizes and offsets:** `WSIG` 652; `OFF_L0/L1/L2` 3186/3928/4670; `SIGLEN` 5646. Every write lands inside `sig`: FORS ends at 3186, the lower paths at 3928 and 4670, the kept path at 5502, the surrogates at 5646.
- **`lsp_t` layout:** `sig` at offset 694, `sizeof` 6340, two padding bytes at 126–127, no tail padding. The in-place copy runs forward with destination below source, which is correct, and line 468 zeroes exactly the rest.
- **Sponge:** `at` stays in 0..135 for `k_add` and `k_pad`. `k_add` is never called after `k_take`. Padding is right when `at == 135`. Block boundaries are right for the 688-byte, 328-byte and 144-byte uses.
- **Keccak-f:** the 24 round constants and all rotation and lane indices in `lsp_round.h` match the standard. `ROL` is never called with 0 or 64.
- **Fold arrays:** `st` rows used are at most 5 (lower trees) and at most 10 (kept leaves, `lsp_fold`). Each row is written before it is read when leaves come in order. `fors_tree`'s `st[A]` is guarded by `z < A`.
- **Arithmetic:** the grind carry is exact mod 2^144. Digest index and `u` extraction match `sphincs.py`, with `d` indices at most 23. No shift reaches the type width. Bytes are cast before `<< 24`.
- **Agreement with `sphincs.py`:** address layout, type numbers, key tag, `FRAME` (42 bytes), R0 input, FORS, WOTS, tree and surrogate addresses, and path order all match by trace.
- **Explicit zeroing:** `sec`, `x`, `o` and `prf` are zeroed on every path where they were loaded. `zero()` writes through a volatile lvalue, which GCC and Clang keep at -O2 (ISO C does not strictly guarantee this). `same()` has no data-dependent exit and only compares public values.
- **Timing:** no branch, loop count or index depends on a secret. Chain lengths, the counter, `u`, `leaf` and the try count are all public or derivable from the signature.
- **Bindings:** pointers are fetched afresh on every call. `j` is range-checked. Leaves must be a multiple of 18 bytes. There is no writable static data in the device build, so two states can coexist.
- **Kept-leaves file:** a wrong file cannot change what any one-time key signs. Apart from F3, it only causes `finish` to fail.

## Not covered
- **Compiled output:** frame sizes, inlining, and whether the compiler's `memcpy`/`memset`/`memmove` calls (line 163, `k_init`, possibly line 467) resolve in the `.mpy`. I assumed MicroPython refuses `MP_BUFFER_WRITE` on `bytes`; `dynruntime.h` was not shown.
- **Files not provided:** `LeanSphincs.sol`, `Spec.lean`, `gen_round.py`, the upstream vectors, and the wedgie-dev emulator. I did not check the byte-for-byte claim by running anything.
- **Power and EM analysis:** `S` is absorbed unmasked in about 86 permutations per signature with varying public addresses. This is a standard DPA target that I cannot judge from source.
- **The Python driver:** how it stores the seed, its use of `try/finally` with `wipe`, and whether it discards `out` on exceptions.
- **Platform:** RP2040 debug-port and flash exposure, and C stack headroom if steps run from a `_thread`.
- **F1 forgery cost:** the 2^45–2^55 figure is a hand estimate, not a computation.