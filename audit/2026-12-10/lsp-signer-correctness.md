## Summary
- With honest inputs and no fault, I found no mismatch between `lsp.c` and `Spec.lean`, `sphincs.py` or `LeanSphincs.sol`, and no call order that makes a one-time key sign two values. Nothing was run; this is from reading only.
- The "checked before release" guarantee is false for most hardware faults: one corrupted hash off the opened path yields a signature that passes `lsp_verify` and the contract while a WOTS+C key has signed a wrong value (F-1). Fix this before real funds depend on it.
- `root` is never tied to the seed at signing (F-2), and key-making will fold any leaves into a root (F-3). Both make the "nothing secret" leaves file integrity-critical.
- The module has no signature counter and signs any 36 bytes; the caller owns the 340,000 limit, the meaning of the message, and wiping the state.

## Findings

### F-1 — High — A fault off the opened path gives a valid signature in which a one-time key signed the wrong value
**CONFIRMED by trace** (not executed). It needs a hardware fault during signing; no input reaches it.

**Where:** lsp.c:260-271 (FORS fold and opening), :379, :394, :400-411 (lower-tree fold, path, `M = st[LOW]`), :421, :464; counter search :182-185 against :202.

**What is wrong:** In `fors_tree` and `lsp_low` the path nodes stored in the signature and the root that the next key signs come from the same fold values. A corrupted value that is not on the leaf's own ancestor line therefore lands consistently in both. `lsp_verify` recomputes the root from that same path, so it reproduces the corrupted root and accepts. <!-- gitleaks:allow (plain English, not a seed phrase) -->

What the final check does catch:
- corruption of `c->M`, `c->roots`, `c->index`, `c->u`, or the step counters;
- a path node corrupted after it was copied;
- any top-tree path error, because the top is anchored to `root`.

What it does not catch:
- a bad `wots_pk` for any `j != leaf` in a lower tree (62 of the 64 leaves built per signature);
- a bad secret, leaf hash or inner node off the opened path in any FORS tree (nearly all of the FORS phase);
- a flip in `c->st[z]` while it holds a node of a sibling subtree still being built;
- a fault at the iteration of the least valid counter, so the loop returns the next valid one; `lsp_verify` and the contract check only the sum.

Most of the signing time is spent in exactly these computations, so an untargeted glitch there is likely to produce a "valid" signature.

**Concrete failing case:**
1. Sign any message. In `lsp_low`, layer 0, flip one bit of `node` right after line 400 for `j == leaf ^ 1`.
2. Line 401 stores the bad node as `path[0]`; line 404 hashes it with the true leaf; line 411 makes that root `c->M`; line 394 (layer 1) signs it.
3. `lsp_verify`: `wots_pk_from_sig` at layer 0 gives the true leaf; `climb` over the stored path gives the same wrong root; the layer-1 signature was made over that root, so it yields the true layer-1 key; everything above is untouched. `lsp_finish` returns 1 and the contract accepts.
4. Sign the same message again without a fault (same R, same index). Key (layer 1, `index>>10`, `(index>>5)&31`) has now signed two values.
5. From the lower of the two chain positions per chain, an attacker searches for a value and counter whose digits dominate and sum to 340. My rough estimate from the digit distribution is about 2^50 Keccak calls, not computed exactly. Then they graft their own subtree and forge any message.

The same holds for a FORS fault (the layer-0 key signs a wrong FORS key; reused when the same message is re-signed) and a layer-1 tree fault (the top key signs a wrong root; reused by 1 in 1,024 later signatures).

**Fix:** There is no reference value for these roots, so compute them twice and compare before the next key signs. This roughly doubles the FORS and lower-tree phases.
```c
// lsp_t: add  uint8_t st2[LOW + 1][N];
#define LOW_PASS ((1 << LOW) / LOW_UNIT)
#define LOW_STEPS (1 + 2 * LOW_PASS)          // sign; build (path + root); rebuild (root only)
/* lsp_low, else-branch */
int again = c->unit > LOW_PASS;
uint32_t u0 = c->unit - 1 - (again ? LOW_PASS : 0);
uint8_t (*st)[N] = again ? c->st2 : c->st;
for (uint32_t j = u0 * LOW_UNIT; j < (u0 + 1) * LOW_UNIT; j++) {
    unsigned z = 0;
    wots_pk(c->P, c->S, c->layer, tree, j, node);
    if (!again && j == (leaf ^ 1)) cpy(path, node, N);
    while (z < LOW && ((j >> z) & 1)) {
        z++;
        tree_node(c->P, c->layer, tree, z, j >> z, st[z - 1], node, node);
        if (!again && z < LOW && (j >> z) == ((leaf >> z) ^ 1)) cpy(path + N * z, node, N);
    }
    cpy(st[z], node, N);
}
/* at ++c->unit == LOW_STEPS */
if (!same(c->st[LOW], c->st2[LOW], N)) { lsp_wipe(c); return -1; }

/* lsp_fors: each tree twice */
uint8_t open2[(A + 1) * N], root2[N];
fors_tree(..., open, rootp);
fors_tree(..., open2, root2);
if (!same(open, open2, sizeof open2) || !same(rootp, root2, N)) { lsp_wipe(c); return -1; }

/* wots_sign: after the loop, search again and compare */
uint32_t c2 = 0;
while (enc_try(&k, c2, x2) != TSUM) c2++;
if (c2 != c) return -1;
```
Add a host test that injects the flip above and requires `lsp_finish` to return 0. Today it returns 1.

### F-2 — Medium — `root` is not tied to the seed; the module will sign under any self-consistent (root', leaves')
**CONFIRMED** as a mechanism. Exploitation depends on who can write the file, which is not shown.

**Where:** lsp.c:334-346 (only P is checked at :339; root is copied at :340; `r0` at :342 does not include root), :438 (only the one used leaf is compared), :464 (verification against the caller's root).

**What is wrong:** The top key signs only `c->M`, the layer-1 root rebuilt from the seed. Fed leaves never enter a signed value, so a caller cannot get an attacker-chosen root signed. But fed leaves decide which root the path leads to, and the reference root is also the caller's.

**Attack:**
1. Take the real leaves and change one leaf `j*`.
2. Fold them with the eight stand-in nodes, which are public in the last 144 bytes of any signature. Call the result `root'`.
3. Write `root'` and the altered leaves to the file. Signing passes `feed` whenever the used leaf is not `j*`, and passes `lsp_finish`.

**Results:**
- The signature fails on chain, yet reveals a FORS opening at a different (index, indices) for the same message. Each such signature spends the 340,000 budget.
- R0 does not depend on root. After one signature of m, R0 is known to within the grind gap, so the attacker can compute offline which secrets a given `root'` will open.
- With repeated file writes and the same m re-signed (a user retrying after "failed on chain"), they steer openings to one instance and chosen indices. My estimate is under ten signings for a forgery under the real root.
- One-time keys stay safe: each key's signed value does not depend on root.

**Fix:** store a seed-keyed tag with the root at key-making and check it in `lsp_begin` before anything else.
```c
// K = 32 bytes of SHAKE256("wedgie:lsp:rootmac" (18 bytes, in P's place) || adrs(0,0,KEYS) || S)
// tag = Keccak-256(K || P || root)[0..16]
static void lsp_rootmac(const uint8_t *S, const uint8_t *P, const uint8_t *root, uint8_t *tag);
/* lsp_begin(c, S, P, root, tag, m), after the P check: */
lsp_rootmac(S, P, root, t2);
if (!same(t2, tag, 16)) return -1;
```

### F-3 — Medium — Key-making folds whatever it is given; the public key can be dead or backdoored
**CONFIRMED** at the module boundary; **SUSPECTED** as reachable on the device.

**Where:** lsp.c:480-498, :595-625; tools/chip_lsp.mjs:34-36 folds the root from a host-made `cache.bin`.

**What is wrong:**
- `kept()` does not check P against the seed.
- `fold()` takes any leaf and any `j`, with no order or count tracked.
- `root()` does not know whether 1,024 leaves went in.

**Outcomes:**
- **Dead key.** A wrong order, a skipped leaf, a stale `st` or a wrong P gives a root that can never verify. Funds sent to it cannot be moved by this signer.
- **Backdoor.** If leaves are ever folded from a file or host rather than straight from `kept()`, whoever wrote leaf `j` can plant their own WOTS+C public key for address (2, 0, j). The root commits to it. The device notices only when a message lands on `j` (1 in 1,024). The attacker grinds R until a message lands on `j` (about 2^18 digests) and signs with their own lower trees plus the public path.
- **Dead leaf.** A single fault in one kept leaf at key-making is baked into both file and root. Messages whose grind lands there can never be signed.

**Test that settles it:** read the device's key-making code. Does every leaf go from `kept()` to `fold()` in RAM in the same loop, or is it read back from the file or taken from outside?

**Fix:** make it one call that cannot be misused, and end key-making with a self-test.
```c
typedef struct { uint32_t next; uint8_t st[KEPT + 1][N]; } lsp_kg_t;
static int lsp_kg_step(lsp_kg_t *g, const uint8_t *S, uint8_t *leaf_out) {   // leaf g->next, from the seed only
    uint8_t P[N], l2[N];
    if (g->next >> KEPT) return -1;
    lsp_keys(S, P, 0);
    wots_pk(P, S, 2, 0, g->next, leaf_out);
    wots_pk(P, S, 2, 0, g->next, l2);               // twice: no dead leaf from one fault
    if (!same(leaf_out, l2, N)) return -1;
    lsp_fold(P, g->st, g->next++, leaf_out);
    return 0;
}
static int lsp_kg_root(const lsp_kg_t *g, const uint8_t *S, uint8_t *P, uint8_t *root, uint8_t *tag) {
    if (g->next != (uint32_t)1 << KEPT) return -1;
    lsp_keys(S, P, 0);
    cpy(root, g->st[KEPT], N);
    lsp_root(P, S, root);
    lsp_rootmac(S, P, root, tag);
    return 0;
}
```
Before showing the public key, sign a fixed test message from the stored file and require `verify(P, root, m, sig)`.

### F-4 — Low — `lsp_finish` checks against the state's own copy of the message
**CONFIRMED.** lsp.c:340, :464.

A flip in `c->m` after `begin` yields a signature that is valid for m', and `finish` returns 1. It fails on chain for m, but a valid signature over a message nobody approved now exists. This matters if bytes 32..35 carry structure.

**Fix:** pass m again to `finish` and require `same(c->m, m, MSG)`. Also have the caller gate release on `verify(P, root, m, sig)` with its own copies; chip_lsp.mjs:63 only prints it.

### F-5 — Low — The state is caller memory: "nothing is given out before the check" is a caller promise
**CONFIRMED.** lsp.c:568-578, :337, :351, :375, :390, :420, :432.

- The bytearray holds the seed (offset 4) and the unverified partial signature (offset 694). Python can read or change both between steps. Changing `c->M` or `c->layer` there makes a one-time key sign something else.
- Step errors return -1 without wiping. Only a feed mismatch and `finish` wipe. The caller must call `wipe` in a `finally`.
- `STATE()` does not check alignment. A view at an odd offset is an unaligned word load, which I believe hard-faults on Cortex-M0+ (not run).
- `lsp_begin` wipes the state before reading its inputs. An input that aliases the state is zeroed first; an aliased message would be signed as 36 zero bytes.

**Fix:**
```c
if ((uintptr_t)b.buf & 3) mp_raise_ValueError(MP_ERROR_TEXT("state"));
/* lsp_begin: copy S, P, root, m to locals before lsp_wipe(c); wipe on every error return of a step */
```

### F-6 — Low — `scrub()` depth is a guess
**SUSPECTED.** lsp.c:39-42.

It clears 1,280 bytes below the wrapper. By my estimate the deepest secret-bearing chain (`lsp_low` → `wots_sign` or `wots_pk` → `chain` → `th` → `k_add` → `f1600`) is about 1.1–1.3 KB on armv6-m. If it is deeper, the part left uncleared is the Keccak working state, which is invertible to the absorbed secret.

**Test:** build with `-fstack-usage` and sum that chain, or pattern-fill the stack before a step and inspect it after. Zeroing `k` inside `th()` when the type is `T_CHAIN` or `T_FORS_TREE` removes the dependency.

### F-7 — Info — What the caller must guarantee
- **The 36 bytes.** The module signs them blind. They must be exactly what the on-chain consumer passes as m0 and the first 4 bytes of m1. They must commit by a collision-resistant hash to the full action, chain, contract and nonce, and be what the user approved on screen. The scheme's context string names only the parameter set; nothing else binds a signature to a use.
- **The limit.** There is no counter (lsp.c:334-477). The caller must count every distinct (root, message) for which a signature left the device, persistently, and stop at 340,000. Re-signing the same pair is free; it gives the same bytes.
- **What the bound assumes.** Each signature picks one of the 2^20 reachable FORS instances (2^10 kept top leaves × 2^5 × 2^5) uniformly, with uniform indices. Grinding gives exactly that: the accepted digest is uniform given "kept", and the FORS bits are in bytes 0..19, disjoint from the index bytes. My own rough tally at 340,000 is about 2^-144 per forgery attempt, consistent with the claim; I did not check the Lean proof.
- **Leaf use.** One-time keys are not "used up": each always signs the same value.
- **Grinding.** The try count leaks only what R already bounds. This is harmless apart from F-2.

## Checked and found sound
Where a comment disagrees with the code, I followed the code: lsp.c:7-8 and :37-38 (see F-1, F-5, F-6), :333 (root is unchecked), :417 (only one leaf is compared), :243-244 (the third byte is never needed; harmless).

- **Address and types** (lsp.c:86-99, :30-31 vs Spec:104-105, :72-81): P(18) ‖ layer(1) ‖ tree(8, high 4 zero) ‖ type(1) ‖ key pair(4) ‖ word2(4) ‖ word3(4), big-endian, 40 bytes; types 0..9 match. Cross-checked against the contract's word layout (type at bit 96, key pair at 64, tree at 104, layer at 168).
- **Keys** (:123-134): SHAKE256("leanSPHINCS" ‖ 0^6 ‖ 0x0a ‖ adrs(0,0,9) ‖ S) is 72 bytes in, 50 out; P is the first 18, prf the next 32.
- **Secrets** (:114-119): SHAKE256(P ‖ adrs ‖ S).
  - WOTS: (layer, tree, 5, leaf).
  - FORS: (0, tree, 6, leaf, 0, c<<10).
  - Stand-ins: (2, 0, 8), 144 bytes.
- **Randomizer** (:341-343, :353-359): Keccak-256(prf ‖ P ‖ FRAME ‖ m), 128 bytes, first 18 big-endian. The carry chain for R0 + i mod 2^144 was re-derived by hand; 2^32 attempts.
- **FRAME** (:230): 42 bytes; `\x28` is followed by `l`, so the escape does not swallow more. It matches the contract's two stores at 0x36 and 0x40.
- **Digest** (:231-248): 132 bytes in one block. Index is ((d[20..22] & 0x7fffff) << 5) | (d[23] & 31), which equals the contract's `shr(72)` and `shr(64)`. FORS index c is bits 10c..10c+9, checked at c = 0, 1, 15 against `shr(246-10c)`.
- **FORS** (:252-285):
  - leaf word3 is (c<<10)+j; node word2 is z, word3 is (c<<(10-z))+(j>>z);
  - opening is secret plus 10 siblings, 198 bytes;
  - `st[z]` is written before it is read;
  - FORS key is th(adrs(0, tree, 4, leaf), 288 bytes), 328 bytes in all.
- **WOTS+C** (:138-211):
  - encoding input is 62 bytes; digits are the high nibble first of bytes 0..17;
  - least counter from 0;
  - signing walks 0→x, verifying walks x→15;
  - public-key hash is 688 bytes; the contract's sum trick gives 340 without carries.
- **Trees** (:213-227, :398-408, :433-446, :494-498): node address (0, z, i); left/right by bit z-1; path capture conditions fire exactly once per level; top tree is (2, 0); stand-ins are right siblings at heights 11..18.
- **Layout:** 18 / 3186 / 3838 / 3928 / 4580 / 4670 / 5322 / 5646, re-derived and matched to the contract's offsets.
- **Keccak-f** (lsp_round.h): all 25 lane sources, rotations and theta indices checked against `keccakPi` and `keccakRho`, both half-rounds; 24 round constants match.
- **Sponge** (:59-82):
  - rate 136; suffix 0x01 or 0x1f at `at`, 0x80 at byte 135;
  - 135 bytes gives 0x81 in one byte; 136 gives a full extra block; 137 is correct;
  - squeezing permutes lazily, so 136 bytes cost no extra permutation and 137 cost one;
  - no scheme input sits on those lengths (58, 62, 72, 76, 128, 132, 328, 688); the squeeze lengths are 50, 144, 648 and 18,432;
  - assumes a little-endian CPU with no compile-time check; add a `_Static_assert`.
- **One-time safety without faults:** each key's signed value depends only on (seed, position): the FORS key of that instance, or the rebuilt tree root. It does not depend on the message, root, FORS indices or fed leaves. The counter is deterministic. So the same message twice, steps out of order or repeated (the stage guards return -1), another message's state, or a restart after power loss (nothing is persisted) cannot produce a second signature by a key.
- **The `mine` check** (:422, :438) is only a file check on one leaf; the signature does not contain that leaf.
- **Memory safety with a garbage state:** `fors < 16`, `layer <= 1`, `unit < 9`, `z <= 10` against 11 `st` slots; the `fed + n` wrap cannot index out of bounds.
- **In-place finish** (:466-469): `sig` is at offset 694, the forward copy reads ahead of writes, the tail is zeroed, and the failure paths wipe everything.
- **Key-making,** when driven as the host `main` does (:525-530), equals `keygen` in the spec.

## Not covered
- The device's Python: seed storage, display and approval, file handling, the signature counter, wiping.
- The contract that calls `LeanSphincs.verify`: what the 36 bytes mean, replay.
- `gen_round.py`; the compiled armv6-m code (stack depth, any libc calls the compiler emits); the MicroPython loader.
- Power and EM side channels. The seed enters SHAKE256 with thousands of known addresses per signature, a known target on unprotected microcontrollers.
- The Lean proofs and the 143-bit claim.
- `LeanSphincs.sol` beyond digest layout, offsets, address layout, chain addressing and the sum check.
- The four upstream vectors and the 4,000-signature run: not reproduced, and neither exercises faults, a wrong root or wrong leaves.