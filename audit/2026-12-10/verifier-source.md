## Summary
No forgery or false-accept bug found: every hash input, address field, offset and digest-bit extraction in `LeanSphincs.sol` matches `Spec.lean` and `sphincs.py`, and I found no spec-valid signature it rejects.
Nothing here is exploitable for forgery; the findings are Low/Info.
The two that matter: a rejected signature can cost more gas than the documented "worst case", and one call has many accepted calldata encodings.
The remaining risk is in what is untested (revert paths, calldata shape, Lean-to-Python equivalence) and in how a wallet binds the 36-byte message.
Verdict: verifier logic sound as written; fix F1/F2 or document them, and close the test gaps before production.

## Findings

**F1 — Low — A rejected signature can exceed the published worst-case gas (chains run before the sum check is acted on)**
CONFIRMED (logic); SUSPECTED (magnitude).
Cites: `LeanSphincs.sol:279` (`ok` computed), `:281-426` (all 36 chains and the leaf hash run regardless), `:638/644/650` (caller checks `ok` only afterwards); `gen.py:29-32`, `gen.py:207-208`; `README.md:18`.
- **What is wrong:** `gas.json` and the README bound are maximised only over digit vectors summing to 340, i.e. 200 chain steps per layer. A call whose layer-2 counter has a low digit sum `s` runs `540 − s` steps before returning false.
- **Failing input (no secret key needed):**
  1. Take any 5,646 bytes and compute the FORS key hash publicly.
  2. Grind the layer-0 counter to sum 340 (about 1,700 tries), compute `w0` and `path5`, and do the same for layer 1.
  3. Grind the layer-2 counter over 2^32 values for the minimum sum (about 100 is reachable).
  4. Result: about 200 + 200 + 440 chain steps against 600 + 18 nodes for a valid signature. My estimate is +12–16k gas, roughly 95–100k total.
- **Impact:** a caller that forwards a stipend sized from `gas.json` gets an out-of-gas revert instead of `false`. That matters wherever revert and false are handled differently, or where execution must continue after a bad signature.
- **Fix:** in `wots`, straight after the sum (`gen.py:329`, sol line 280), add `if iszero(ok) { leave }`. `h` stays 0 and the caller already returns false, so every rejection becomes cheaper than an acceptance. Then re-measure and correct `gen.py:207-208`. Alternatively, publish a separate bound for rejected calls.
- **Settling test:** in `gen.sources()`, take the last valid `sig` of key 1 and overwrite the four bytes at offset 4670 with `min(range(1<<22), key=lambda c: sum(sphincs.digits(P, 2, 0, leaf2, M2, sphincs.be32(c))))`. Emit it as a vector, and in Foundry assert `(ok, used) = run(cd); require(!ok && used <= 82988);`. I expect that to fail today.

**F2 — Low — Calldata is not canonical: many encodings of one (key, message, signature) are accepted**
CONFIRMED in source (no check exists); the decoder behaviour is solc 0.8.x's standard `bytes calldata` decoding — pin it with the test below.
Cites: `LeanSphincs.sol:10`, `:600-601`; `gen.py:16`; `scheme.py:158-161`; `LeanSphincs.t.sol:85-106` (only the length word is varied).
- **What is wrong:** the body uses `sig.offset` and `sig.length` as decoded. The decoder only requires that the offset and length fit in calldata. So `verify` returns true for:
  - an offset other than `0xa0` (for example `0xc0` with 32 arbitrary bytes inserted before the length word);
  - any trailing bytes after the signature;
  - any non-zero value in the 18 padding bytes.
- **Impact:** not a forgery and not signature malleability, since the 5,646 signature bytes and P/root/m are identical. But `keccak(msg.data)` or a transaction hash is not a unique identifier of a verification, which matters for replay caches or dedup keyed on calldata. The line "bad calldata reverts" also over-promises.
- **Fix (if uniqueness is wanted):** before line 600 add
  `if iszero(and(eq(sig.offset, 0xc4), eq(calldatasize(), 0x16e4))) { revert(0,0) }`
  and require `iszero(shl(112, calldataload(add(sig.offset, 5632))))`. Otherwise document it and tell integrators to key on `(P, root, m, keccak(sig))`.
- **Settling test:**
  ```solidity
  bytes memory c = abi.encodeCall(v.verify,(P,root,m0,m1,sig));
  (bool a,) = run(bytes.concat(c, hex"deadbeef"));
  bytes memory s = bytes.concat(bytes4(c), P, root, m0, m1, bytes32(uint256(0xc0)),
      bytes32(type(uint256).max), bytes32(sig.length), sig, new bytes(18));
  (bool b,) = run(s);
  c[c.length-1] = 0xff; (bool d,) = run(c);
  // today a == b == d == true
  ```

**F3 — Low — Test-suite gaps that would let a real bug through**
CONFIRMED by reading.
- **No test of any revert path.** `refused` (`t.sol:23-36`) demands a non-reverting false. Nothing covers short calldata, an offset or length beyond calldata, or a call with value, so the "bad calldata reverts" behaviour is entirely compiler-provided and unpinned.
- **No test of the F2 shapes** (offset word, trailing bytes, padding), and no gas assertion on rejected calls (F1).
- **One oracle only.** Every vector and every expected result comes from `sphincs.py`. Nothing executes `Spec.lean` (or an independent implementation) on the same vectors, so the proof-to-code link rests on reading. I read both and found no difference, but no test would catch one.
- **The pure-Python sponge is barely pinned.** `gen.py:64-65` swaps in pycryptodome/hashlib. The only checks on `sphincs.py:55-67` are two empty-input KATs (`sphincs.py:264-265`); multi-block absorb (328 and 688 bytes) and multi-block squeeze (648 and 18,432 bytes) are never compared to a reference. Add KATs at 135/136/137-byte inputs and at least 137 bytes of SHAKE output.
- **`run` trusts memory word 0** (`gen.py:364-373`, `t.sol:12-20`): `and(success, mload(0))` with no `returndatasize` check. It is harmless here because `v` always has code. Against a codeless address it would report stale scratch memory as the result. Do not ship this pattern in a wallet; `refused` does it correctly.
- **Digit coverage is probabilistic.** `gen.sources()` never asserts that every digit 0..15 (every `chain()` leaf, including the no-step digit-15 path) occurs in an accepted vector. One assert fixes it.
- **No structured negative tests.** There are single-bit flips and sum ±1, but no splicing of components from another valid signature of the same key (another message's R, FORS openings swapped between trees, a layer taken from a different signature). I traced these as rejected; the suite does not show it.

**F4 — Info — Parameter coupling that the generator's assert does not cover**
CONFIRMED.
- `CONTEXT` is a hand-typed literal (`sphincs.py:13`, `Spec.lean:66`). `gen.py:68-69` compares only the numeric parameters, so changing T or k without editing the string passes every check and silently drops parameter-set domain separation. Build it from the parameters or assert equality.
- The digest split is hard-coded in `sphincs.py:191-192` and `Spec.lean:203-204` but derived in `gen.py:224-227, 346-347`. They agree only for the current parameters.
- `digit_sum4` (`gen.py:77-98`) assumes w = 16 and V divisible by 4 with no assert.

**F5 — Info — Reference signer deviations (`sphincs.py`)**
CONFIRMED.
- **No signature counter.** `sign` (`:220-243`) never enforces the 340,000 / 32,610,000 limits on which the 143-bit claim depends. A production signer needs a monotonic counter even though the scheme is called stateless.
- **Searches are not capped as in the spec.** The R loop (`:226-231`) is unbounded, and `wots_sign` (`:143-145`) raises `OverflowError` from `be32` at 2^32 instead of returning none. The docstring (`:2-3`) says otherwise. Unreachable in practice (about 1,700 expected counters, 256 expected R tries).
- **Input checks are `assert`s** (`:207`, `:222`) and vanish under `python -O`.
- **No verify-before-release.** Signing is deterministic and the lower trees are rebuilt on every call (`:238-239`). A single computation fault in a rebuilt root makes the layer above sign a second message with a one-time key. Calling `verify(pk, m, sig)` before output catches this.
- Derivations (keys, WOTS/FORS secrets, surrogates, R0), counter-from-zero search, and path/surrogate assembly match `Spec.lean` line by line.

**F6 — Info — Integration hazards for a contract calling `verify`**
- **Replay and binding.** The verifier is pure and `FRAME` only names the parameter set (`Spec.lean:66-68`). The 36-byte `m` must itself commit to chain id, wallet address, nonce and payload, or the same key replays across wallets and chains.
- **Message layout.** `m1` is the last 4 bytes left-aligned, `bytes32(bytes4(x))`. A right-aligned value fails closed.
- **Return convention.** The result is a 32-byte 0/1; malformed ABI reverts. A low-level caller must require `success && returndatasize()==32 && word==1`.
- **Do not inline.** The block overwrites 0x40/0x60 and ends in `return` (`sol:12-14`). Pasted into `validateUserOp`, a valid signature would return 1, which ERC-4337 reads as failure, and an invalid one 0, which it reads as success. Call it as an external contract only.
- **Gas.** Size the stipend with F1 in mind. Calldata is 5,860 bytes per verification.
- **Second-counter signatures.** The verifier accepts any counter reaching the sum (`test_python_second_counter`), so the key holder can produce several signatures per message. A third party cannot: a different counter needs some digit to decrease, which is a chain preimage.

## Checked and found sound

**Layout reconstructed**
- Memory: P at 0x00–0x11; address at 0x12–0x27, written as the low 22 bytes of a word at 0x08 whose top 10 bytes re-write P[8..17]; payload at 0x28. Step hash is 0x3a bytes, node hash 0x4c, encoding hash 0x3e.
- Address word: `tail | layer<<168 | tree<<104 | type<<96 | keypair<<64 | word2<<32 | word3`, equal to `adrs()`. Every field fits its place.
- Leaf buffer: P at 0x60, address at 0x68, values at 0x88 + 18i; 328 bytes hashed for FORS, 688 for WOTS.
- Calldata: selector, P, root, m0, m1, offset, length, signature at 196.

**Hash calls**
- Digest (`:603-610`): R‖P‖root‖FRAME‖m0‖m1[0:4] = 132 bytes. Both frame constants decode to the 42-byte `FRAME`. The dirty tails of R, P and root are each overwritten by the next write, and m1's tail lies past 0x84.
- Index extraction (`:612-613, 620-635`): tree is the low 23 bits of bytes 20–22, leaf the low 5 bits of byte 23, FORS index c is `shr(246−10c) & 0x3ff`. Layer transitions (`:640-642, 646-648`) equal `position()`.
- FORS (`:18-92`): leaf address word3 is `c<<10|s`; at height z it is `(c<<10|s)>>z`, equal to `c·2^(A−z)+i`. The direction bit is bit z−1 of s. Sibling offsets are 18z. Roots address is type 4 with keypair = leaf.
- WOTS (`:268-427`): encoding hash is P‖adrs(type 7, keypair)‖M[0:18]‖counter. The chain byte goes to 0x23 and the step byte to 0x27, with zeroing that keeps word2/word3 clean. Signature offsets are 4 + 18i. The public-key hash uses type 1.
- `chain()` (`:97-264`): I counted every leaf. Digit x runs exactly steps x..14 and digit 15 runs none, matching `chain(x, W−1)`. No off-by-one.
- Digit sum (`:276-279`): lanes are at most 30, 60 and 540, so nothing carries, and the top lane is the full sum. The `ok` flag is checked for all three layers before any path is climbed.
- Merkle paths (`:430-598`): `byte(bit, 0x283a…)` puts the value at 0x28 for a left child and 0x3a for a right child, with the sibling at `0x62−b`. The value's tail is either overwritten or beyond 0x4c. The parent address is written after the shift, with z from 1 to the height.
- Signature offsets: 18, 3186, 3838, 3928, 4580, 4670, 5322, ending at 5646. All reads stay inside the signature.

**Stale memory**
- P[0..7] at 0x00 and 0x60 is written once (`:611, 617`) and never overwritten; no later write goes below 0x08 or into 0x5a–0x67.
- Every FORS root and earlier chain end in the leaf buffer is overwritten before the next 688-byte hash.

**Acceptance and rejection**
- Final check (`:652`): the masked 18-byte `h` is compared to the whole `root` word; `shl(144,P)` and `shl(32,m1)` reject dirty key or message bytes. None of those bytes enters a hash, so each key and message has one encoding.
- All 5,646 signature bytes are bound by a hash. A wrong length returns false (`:600`).
- A non-canonical offset pointing into the head only changes which bytes are verified; it gives no forgery.

**Generator and parameters**
- The emitted Solidity matches the `gen.py` templates for every constant I checked (AW, PL, STEP, NODE, LEAF, offsets, masks, type shifts).
- `scheme.py`: SIZE = 5646, VERIFY_CALLS = 812, CALLDATA_HEAD = 196, and the numeric parameters agree with `sphincs.py` and `Spec.lean`.

## Not covered
- Compiled bytecode: I could not confirm solc 0.8.39's decoder, callvalue check, optimizer or via-IR output, or that it compiles without stack-too-deep. F2 and the revert claims rest on standard 0.8.x behaviour.
- The truncated hex vectors, `gas.json`, `StatementsCheck.lean.in`, `formal/README.md` and all Lean proofs. The `Spec.lean`-to-`sphincs.py` equivalence was checked by reading only.
- Whether `chain_tree`'s split points are the ones the generator would emit today (only the emitted tree's semantics were checked), and the exact gas figure in F1.
- Long hex literals were checked by digit count and against the generator formulas, not by machine.
- Side channels and the soundness of the signature limits themselves.