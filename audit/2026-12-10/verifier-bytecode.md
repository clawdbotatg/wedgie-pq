## Summary
- Verdict: the 11,581 bytes do what the source says. I traced every instruction of the dispatcher, `fors`, `chain`, `wots`, `path5`, `path18` and the main block against the source and IR and found no deviation.
- Nothing exploitable. The only `RETURN` that can carry a non-zero word is 0x2cfe, reachable only after all three WOTS sum checks and the final root comparison; it returns exactly 0 or 1.
- The compiler inserted exactly one memory write (`mstore(0x40,0x80)` at 0x00–0x04), overwritten before the first hash. There is no `MLOAD`, no stack-to-memory spill, no panic path.
- Three Info items only: non-canonical calldata is accepted, the code needs PUSH0 (Shanghai+), and reject cost varies from 0.3k to about 102k gas.
- Limits: this is a hand trace of the listing, nothing was executed; solc 0.8.39 is newer than any release I know.

## Findings

**I-1 · Info · CONFIRMED · Many calldata encodings map to one (P, root, m, sig); malformed ABI reverts while a bad signature returns false**
- Where: disasm 0x53–0x9f (IR:30–35); LeanSphincs.sol:600.
- What: the decoder checks only `offset ≤ 2^64-1`, `offset+36 ≤ calldatasize`, `length ≤ 2^64-1`, `offset+36+length ≤ calldatasize`. It does not require `offset == 0xa0`, a fixed calldatasize or zero padding. The assembly never reads a byte outside `[sig.offset, sig.offset+5646)`.
- Failing inputs, starting from canonical calldata C (5,860 bytes) that returns 1:
  1. C plus any trailing bytes returns 1.
  2. C with the 18 pad bytes non-zero, or removed (5,842 bytes), returns 1.
  3. Offset word 0xc0 with 32 junk bytes inserted before the length word returns 1.
  4. Offset below 0xa0 makes the signature alias the head (offset 0x40 makes `m0` the length word); the result is still the correct verdict for whatever bytes are addressed.
- Impact: not a forgery vector. It matters only to an integrator who uses `keccak(msg.data)` as a replay key, or who treats revert and `false` as the same thing. Out-of-gas also reverts.
- Fix, optional; it changes the bytecode and therefore the address. Replace line 600:
```solidity
if iszero(and(and(eq(sig.length, 5646), eq(sig.offset, 0xc4)),
              and(eq(calldatasize(), 5860), iszero(calldataload(add(sig.offset, 5646)))))) { mstore(0, 0) return(0, 32) }
```
  Otherwise, callers should key on (P, root, m0, m1) and require `success && returndatasize == 32 && word == 1`.

**I-2 · Info · CONFIRMED · WOTS sum flag is tested only after all 36 chains are hashed**
- Where: flag computed at 0x1a9a (LeanSphincs.sol:279); tested at 0x2ba1, 0x2c21, 0x2c94 (lines 638, 644, 650).
- What: a signature whose first WOTS digest has the wrong sum still pays for up to 540 chain hashes before rejection. No security effect.
- Input: any signature with a flipped bit in R; the reject costs about 46k gas instead of about 26k.
- Fix, optional: after line 279 add `if iszero(ok) { mstore(0, 0) return(0, 32) }`, drop the second return value and lines 638/644/650.

**I-3 · Info · CONFIRMED · PUSH0 on every path; callvalue check applies under DELEGATECALL**
- Where: 0x0d, 0x11 and throughout; 0x24.
- What: the first instruction after the size check is PUSH0, so on a chain without EIP-3855 every call aborts. That fails closed and is fine on Ethereum and Base. A DELEGATECALL from a frame with `msg.value > 0` reverts at 0x28.
- Fix: none needed. For a pre-Shanghai chain, rebuild with `evm_version = "paris"`, which gives a different address.

## Checked and found sound

**1. Entry and ABI decoding (0x00–0xa8, IR:19–41)**

| Condition | Result | Offset |
|---|---|---|
| calldatasize < 4 | revert | 0x0d |
| selector ≠ 0xf2fd7e98 | revert | 0x20 |
| callvalue ≠ 0 | revert | 0x28 |
| calldatasize − 4 < 160 (signed) | revert | 0x52 |
| offset > 2^64−1 | revert | 0x70 |
| not (offset+35 < calldatasize) | revert | 0x7b |
| length > 2^64−1 | revert | 0x90 |
| offset+length+36 > calldatasize | revert | 0x9c |
| length ≠ 5646 (`0x160e − len ≠ 0`) | return 0 | 0x28e0–0x28e7 → 0x2cff |

- Both 2^64 bounds come before any addition, so nothing wraps and the signed compares see small positive values.
- Seen by the assembly: `sig.offset = offset+36` and `sig.offset + 5646 ≤ calldatasize`, always.
- Highest byte read: path18's last copy ends at 5322+306+18 = 5646. The furthest 32-byte load is at 4670+634 and ends at 5336.
- Parameter mapping checked through the shuffles at 0x53–0xa0 and 0x28db–0x28df: P = cd[4], root = cd[0x24], m0 = cd[0x44], m1 = cd[0x64].

**2. Source → IR → bytecode**

Operand order was checked for every BYTE, SHL/SHR, SUB, LT/GT/SLT, MSTORE, KECCAK256, CALLDATACOPY and RETURN.

- **Main (0x28da–0x2d06, IR:737–801, src 600–653).**
  - Digest writes at 0x00, 0x12, 0x24, 0x36 (PUSH31, so byte 0x36 = 0x00 and 0x37 = 0x28 = 40), 0x40, 0x60, 0x80, then `keccak(0,0x84)` at 0x2942. The two constants overlap consistently into the 40-character context "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340".
  - The 132 hashed bytes are 18+18+18+1+1+40+36, and the writes cover 0x00–0x9f, so the compiler's 0x80 at 0x5f is gone before the hash.
  - Optimizer foldings re-derived arithmetically: `tail = shl(64,P) & ff×10<<176`; tree<<104 = `shl(32,d0) & 0x7fffff<<104`; leaf0<<64 = `d0 & 0x1f<<64`; layer 1 uses `shl(27,d0) & 0x3ffff<<104` and `shr(8,d0) & 0x1f<<64`; layer 2 uses `shr(13,d0) & 0x3ffff<<64` with tree = 0; path leaves are `shr(64)&0x1f`, `shr(72)&0x1f`, `shr(77)&0x3ffff`.
  - PUSH13/PUSH22 constants give type at bit 96 and layer at bit 168.
  - The 16 FORS calls follow shift = 246−10i (0xf6…0x60), selector 0x400·i, pointer 18+198i (0x12…0xbac), destination 0x88+18i. The first call drops `&0x3ff`, which is valid because `shr(246)` leaves 10 bits.
  - Signature offsets: 0xc72, 0xefe, 0xf58, 0x11e4, 0x123e, 0x14ca = 3186, 3838, 3928, 4580, 4670, 5322.
  - The message passed to each `wots` is the previous hash (FORS-root hash, then the first and second `path5` outputs), and each `path` gets the preceding `wots` leaf.
  - Final at 0x2cea–0x2cfe: `and(eq(h & ff×18, root), iszero(shl(144,P) | shl(32,m1)))`, then `return(0,32)`.
- **`fors` (0xa9–0x374, IR:52–106).** Stack on entry is [ret,p,base,t]. Leaf hash length 0x3a, ten node hashes 0x4c. Per level the order is `mstore(0x08,addr)`, `byte`, `keccak`, `mstore(b)`, `calldatacopy(0x62−b, p+18k, 18)`. Level constants 1…0xa<<32 and copy offsets 0x12…0xb4 are all correct.
- **`chain` (0x375–0x19f0, IR:107–530).** All 15 comparisons and 16 leaves were traced: digit d runs steps d…14 and digit 15 returns `v`. Second route: 119 step blocks of 43 bytes, one of 11, plus 628 bytes of dispatch, equals 5,756, the exact function size, so nothing extra is in there.
- **`wots` (0x19f1–0x228c, IR:531–614).** Digest length 0x3e, counter copied to 0x3a. The sum check uses PUSH18 0x0f…, shifts 0x70/0x74, PUSH17 0xff00…ff, PUSH17 0x0100…01, `shr 128`, `&0xffff`, `== 0x154`. The 36 calls follow index i at 0x23, offset 4+18i, `shl 4i`, destination 0x88+18i, each with its own return label. Leaf hash is `keccak(0x60,0x2b0)`. The two return values come back as [h, ok] via SWAP2 at 0x228b, and the caller tests `ok`, not `h`.
- **`path5` (0x228d–0x23ea) and `path18` (0x23eb–0x28d9).** Offsets 18k, heights 1…5 and 1…0x12, final shifts 5 and 18.
- **Optimizer and memory.**
  - IR:19 is a literal `mstore(64,128)` with no `memoryguard`, so the stack-to-memory mover had nothing to act on.
  - The runtime has zero MLOAD, and every MSTORE offset is one the source names.
  - Every source `mstore`, `keccak256` and `calldatacopy` appears once, in source order; no store was eliminated and no hash was reused.
  - The helpers are not inlined; `fun_verify` is tail-jumped at 0xa4.
  - The three failure exits are merged at 0x2cff.
  - Size tally 169+716+5756+2204+350+1263+1069+1+53 = 11,581.

**3. Opcodes**

- Present: PUSH0, PUSH1/2/3/4/5/8/9/11/13/16/17/18/22/31/32, DUP1–13, SWAP1–7, POP, ADD, SUB, MUL, LT, GT, SLT, EQ, ISZERO, AND, OR, BYTE, SHL, SHR, KECCAK256, CALLVALUE, CALLDATALOAD, CALLDATASIZE, CALLDATACOPY, MSTORE, JUMP, JUMPI, JUMPDEST, RETURN, REVERT, and one unreachable INVALID.
- Absent: MLOAD, MCOPY, any storage or transient-storage opcode, any CALL variant, GAS, SELFDESTRUCT, CODECOPY, LOG, and block or address opcodes. Nothing Cancun-specific is used.
- The result is a pure function of calldata, given callvalue = 0 and enough gas.

**4. Reachability**

- Every JUMP target is a pushed constant; return addresses never derive from calldata.
- All JUMPIs go forward and there is no loop or recursion.
- The two RETURNs are 0x2cfe (the comparison) and 0x2d06 (zero).
- The label 0x2cea is pushed only at 0x2cd9, after the third `ok` test.
- The metadata at 0x2d08–0x2d3c is 53 bytes, matches IR:803, says solc 0.8.39 (0x000827), contains no 0x5b byte, and sits behind RETURN and INVALID. There is no other dead code.

**5. Known solc bugs**

My reliable knowledge ends around 0.8.30–0.8.31; I recall 0.8.32–0.8.34 with less confidence and know nothing about 0.8.35–0.8.39. The direct byte trace above does not depend on the compiler being correct.

| Bug | Pattern here? | Evidence |
|---|---|---|
| KeccakCaching (≤0.8.2) | Superficially: hashes at offset 0 with lengths 0x3a/0x3e/0x4c | Each KECCAK256 is present with its own length |
| InlineAssemblyMemorySideEffects (0.8.13–14) | Yes in shape: stores read only by callees | All stores present |
| StorageWriteRemovalBeforeConditionalTermination (0.8.13–16) | Conditional `return` exists | No storage; `mstore(0,0)` intact at 0x2cff |
| FullInliner evaluation order (≤0.8.20) | No | Default step sequence; call arguments are pure |
| VerbatimInvalidDeduplication (0.8.5–0.8.22) | No | No `verbatim` |
| ABI coder v2 calldata re-encoding / nested-array bugs | No | `bytes calldata` is only bounds-checked, never copied |
| `.selector` side effects | No | No `.selector` access |
| Storage-array and transient-storage bugs (the latter, as I recall it, via-IR 0.8.28–0.8.33) | No | No SSTORE, SLOAD, TSTORE, TLOAD |

**6. Gas (hand count, execution only; add 2,600 if the account is cold)**

- **Accept:** about 82k, ±1k with the digit mix. It is flat because each valid WOTS runs exactly 540−340 = 200 chain steps at 62 gas each. Breakdown: FORS about 22.6k, three WOTS about 18.2k each, paths about 3.6k.
- **Reject:**
  - ABI revert: under 0.3k.
  - Wrong length: about 0.33k.
  - Corrupt R, FORS, message or key: about 46k (29–63k), at the first sum check.
  - Corruption in the first WOTS or first path: about 65k.
  - Corruption in the second WOTS or second path: about 84k.
  - Corruption in the last WOTS or path18, or dirty low bytes of P/root/m1: about 82k.
- **Ceiling for any input:** about 102k.
- **Memory:** peaks at 0x320 bytes (76 gas) and does not depend on input.
- **Calldata:** by my reading of EIP-7623, a bare L1 transaction with this roughly 5.8 kB of calldata pays the calldata floor (about 250k total) unless the transaction executes more than about 138k gas. I did not measure this.

## Not covered
- Nothing was executed. To settle it: run the deployed bytes differentially against the reference verifier on valid signatures, single-bit flips in each signature region, and the I-1 vectors.
- That 0xf2fd7e98 is the selector of `verify(bytes32,bytes32,bytes32,bytes32,bytes)`; check with `cast sig`. The IPFS hash in the metadata is also unchecked.
- That the listing equals the on-chain code (taken from your rebuild), and the creation code and deployment transaction.
- Cryptographic soundness of the scheme and parameters, including the "143 bits" label on LeanSphincs.sol:2; `gen.py`; the signer.
- Any solc bug disclosed for 0.8.35–0.8.39.