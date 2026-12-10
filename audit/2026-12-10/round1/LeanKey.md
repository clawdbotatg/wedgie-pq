## Summary
- I found no exploitable bug in LeanKey.sol or its call into the verifier. A yes needs a real signature by this key over `hash ‖ 00000000`; no code, out of gas, a bad return or a wrong chain all give a revert or a no.
- This is from reading only; nothing was run. Compiler-level claims rest on solc's documented code generation, and a test is given below to settle them.
- What is left is Low/Info and concerns how the key is used: no tag in what the key signs (F-1), look-alike key contracts (F-2), the few-time limit lives only in the device (F-3), nothing proves a key works before funds arrive (F-4).
- Verdict: LeanKey can be relied on as written. For one-key (`makePlain`) Safes, the device must never sign a 36-byte message ending `00000000` for anything else, and you should send one test transaction per chain before funding.
- Prefer `make` (two keys) for large sums.

## Findings

### F-1 · Low · What the key signs has no tag of its own — CONFIRMED as a property; the exploit needs a second use of the key that is not in these files
**Cites:** LeanKey.sol:34; LeanSphincs.sol:602-610; Safe.sol:315.

**What is wrong.** LeanKey passes `hash` unchanged and `m1 = 0`. The verifier's digest binds only the parameter string (`leanSPHINCS:n18:…T340`), so the four tail bytes are the only place an application can separate itself, and LeanKey sets them to the default zero.
- A signature made elsewhere with a non-zero tail can never pass here: the tail is hashed (LeanSphincs.sol:609-610; Sphincs.t.sol:112-113).
- A signature made elsewhere with a zero tail passes here whenever its first 32 bytes equal the hash asked about.

**Attack (plain Safe).**
1. The same wedgie key is also used by anything that returns its signature over caller-chosen 32 bytes plus `00000000` (a login challenge, a second product, a raw "sign hash" command).
2. The attacker computes `h = safe.getTransactionHash(attacker, balance, "", 0,0,0,0,0,0, nonce)` and submits `h` as the challenge.
3. The attacker calls `execTransaction(…, packed(leanKey, sig))`. Safe.sol:315 calls LeanKey, which calls `verify(P, root, h, 0, sig)` and gets true.

For a `make` Safe the same oracle yields the leanSPHINCS half over `slhHash(h)`; the P-256 half is still needed. Uses that sign hashes of their own structured data cannot be steered onto a Safe hash.

**Fix (new deployments).** This changes LeanKey's creation code, so `keyOf` addresses and the pin at Sphincs.t.sol:97 change, and the firmware and Sphincs.t.sol:60 must append the tag instead of `00000000`.
```solidity
bytes4 internal constant TAG = 0x77656467; // "wedg": the last four bytes of what the key signs
function verify(bytes32 hash, bytes calldata sig) public view returns (bool) {
    return ILeanSphincs(verifier).verify(bytes32(P), bytes32(root), hash, bytes32(TAG), sig); // low 28 bytes stay zero
}
```
**Without redeploying:** a firmware rule that this key signs a 36-byte message ending `00000000` only for a Safe hash or a BothSigner `slhHash`, and that the key is never enrolled anywhere else.

### F-2 · Info · A LeanKey is identified only by its address; `P()` and `root()` prove nothing — CONFIRMED (other verifier); SUSPECTED (trailing bytes)
**Cites:** LeanKey.sol:12-20; SphincsSafeFactory.sol:56-58.

**What is wrong.** The address binds the verifier, because `keyInit` includes `verifier()`. On chain, nothing mistakes a LeanKey with another verifier for the real one. But anyone can deploy `LeanKey(P_victim, root_victim, yesVerifier)`: same source, same getters, the victim's key shown, and it accepts anything.

**Scenario.** A phishing "new key contract", or a BothSigner built over one, is checked by a UI that reads `P()`/`root()`. Once the victim swaps to it, the attacker signs alone. A BothSigner look-alike reduces to P-256 only. This still needs the victim's own signature on the swap, hence Info.

**Trailing bytes.** The constructor decoder ignores bytes after its three words, so one key can also sit at other addresses through the same deployer and salt. That is harmless (same key, same verifier). The reverse, one address for two keys, would need a keccak collision.

**Fix.**
```solidity
// A (new deployments): no LeanKey with another verifier can exist
address public constant verifier = 0x141120F50842B1334d7237d300cc5Dd003eA28cD;
constructor(bytes18 P_, bytes18 root_) { P = P_; root = root_; }   // keyInit drops its third word
// B (no redeploy): the only identity check tools may use
function isKey(SphincsSafeFactory f, address k) view returns (bool) {
    return k.code.length != 0 && f.keyOf(LeanKey(k).P(), LeanKey(k).root()) == k;
}
```

**Test that settles the trailing-bytes claim and the compiler-level claims in "Checked"** (no ffi needed):
```solidity
contract Ret { bytes r; constructor(bytes memory r_) { r = r_; }
    fallback() external { bytes memory x = r; assembly { return(add(x, 32), mload(x)) } } }
contract LeanKeyEdges is SphincsBase {
    function test_constructor_words() public {
        bytes memory c = type(LeanKey).creationCode;
        bytes32 p = bytes32(bytes18(keccak256("p"))); bytes32 r = bytes32(bytes18(keccak256("r")));
        uint256 v = uint256(uint160(address(0xBEEF)));
        assertEq(deploy(abi.encodePacked(c, p | bytes32(uint256(1)), r, v)), address(0)); // junk under P
        assertEq(deploy(abi.encodePacked(c, p, r | bytes32(uint256(1)), v)), address(0)); // junk under root
        assertEq(deploy(abi.encodePacked(c, p, r, v | (1 << 160))), address(0));          // junk over the address
        address a = deploy(abi.encodePacked(c, p, r, v));
        address b = deploy(abi.encodePacked(c, p, r, v, hex"00"));                        // one byte after
        assertTrue(a != address(0) && b != address(0) && a != b);
        assertEq(a.codehash, b.codehash);
    }
    function test_verifier_answers() public {
        bytes memory s = new bytes(SIG); bytes18 z;
        LeanKey k = key(z, z, address(new Ret(abi.encode(uint256(2)))));
        vm.expectRevert(); k.verify(bytes32(0), s);
        k = key(z, z, address(new Ret(hex"01")));
        vm.expectRevert(); k.verify(bytes32(0), s);
        k = key(z, z, address(new Ret("")));
        vm.expectRevert(); k.verify(bytes32(0), s);
        k = key(z, z, address(new Ret(abi.encode(uint256(1), uint256(7)))));
        assertTrue(k.verify(bytes32(0), s)); // 64 bytes, first word 1: taken as yes; the pinned verifier never returns this
    }
}
```

### F-3 · Info · The few-time limit is enforced nowhere on chain, and cannot be — CONFIRMED
**Cites:** LeanKey.sol:33-35; Safe.sol:315.

**What is wrong.** LeanKey has no storage, and Safe reaches it through a `view` interface (STATICCALL), so a counter in the EIP-1271 path would revert.

**What an attacker gains.** Nothing directly: they cannot make the key sign, and rejected signatures spend nothing. What goes unmetered is one budget shared by every Safe, BothSigner and chain using the key, including signatures that never get mined. An on-chain count would undercount, and a counting guard could brick the Safe.

**Scenario.** If the device signs without a physical confirmation, a compromised host can burn 340,000 signatures in days and keep going past the security claim.

**Fix.** No contract change. In the device: a monotonic counter written before a signature is released, a hard stop well below 340,000, and a confirmation per signature. Rotate while still under the limit with a Safe transaction:
```solidity
safe.swapOwner(address(1), oldOwner, factory.ensure(x, y, newSeed, newRoot)); // or ensureKey for a plain Safe
```

### F-4 · Info · Nothing shows a key can ever produce a yes on a chain before its Safe takes funds — CONFIRMED
**Cites:** LeanKey.sol:16-20; SphincsSafeFactory.sol:141-146; OwnerManager.sol:38-46; LeanSphincsCode.sol:13.

**What is wrong.** `makePlain` accepts any 36 bytes as a key. A Safe proxy can also be created with an owner address that has no working code.

**Failing inputs.**
- A wrong `(seed, root)`: a typo, the secret seed passed as the public "seed", or a device with other parameters. The Safe is created, funded, and can never move.
- A chain without PUSH0: the verifier deploys (its init path avoids `5f`) but every call hits an invalid opcode at runtime offset 0x11.
- A chain without the deterministic deployer but with Safe's contracts: the owner address can never get code.

Funds in these cases are stuck, not stolen. A plain Safe also has no second key and no recovery if the device is lost; that is by design.

**Fix.** Sign and execute one zero-value Safe transaction from the device on each chain before funding. Or, in a new factory (no address depends on it):
```solidity
function makePlain(bytes18 seed, bytes18 root, uint256 n, bytes calldata proof) external returns (address owner, address safe) {
    owner = ensureKey(seed, root);
    require(LeanKey(owner).verify(keccak256(abi.encode("wedgie-pq key proof", block.chainid, owner)), proof), "this key can't sign here");
    bool made; (safe, made) = safe_(owner, n);
    if (made) emit MadePlain(seed, root, owner, safe, n);
}
```

## Checked and found sound

**1. Message mapping.**
- The digest is `keccak256(0, 0x84)` over R(18) ‖ P(18) ‖ root(18) ‖ 00 ‖ 0x28 ‖ 40-byte context ‖ m0(32) ‖ m1[0..3], which is 132 bytes (LeanSphincs.sol:603-610).
- With `m1 = 0` the message is exactly `hash ‖ 00000000`.
- `shl(32, m1)` must be zero (line 652), so (m0, m1) maps one-to-one to the 36 bytes; with m1 fixed, each hash maps to one message.

**2. Key encoding.**
- `bytes32(P)` of a `bytes18` is left-aligned with 14 zero bytes, which is what `shl(144, P) == 0` and the 18-byte mask on `root` demand (line 652).
- Argument order matches end to end: factory `(seed, root, verifier)`, constructor `(P_, root_, verifier_)`, call `(P, root, hash, 0, sig)`.
- Dirty constructor words revert rather than truncate under ABI coder v2 (`test_constructor_words` settles this), so no init code with dirty bytes deploys.

**3. The external call.** It is a STATICCALL. solc ≥ 0.8.10 skips the extcodesize check when return data is decoded; the decoder does the work.

| Verifier | LeanKey | via BothSigner.says | Safe direct (Safe.sol:315) |
|---|---|---|---|
| 32 bytes = 1 | magic | yes | passes |
| 32 bytes = 0 | `0xffffffff` | no, then GS024 | GS024 |
| 2, fewer than 32 bytes, nothing, no code | revert, empty | no, then GS024 | revert bubbles, empty data |
| ≥ 64 bytes | first word decoded as above | — | — |
| revert, out of gas, invalid opcode, depth | revert | no, then GS024 | revert bubbles |

- The pinned verifier can only do rows 1 and 2, or run out of gas. It reads no gas or state, and its only yes is at line 652 after the full computation. LeanKey's encoder never produces the malformed ABI that makes it revert.
- No gas amount yields a yes: every layer needs a successful, well-formed positive answer from the layer below.
- Starved gas gives a revert at LeanKey, a "no" at BothSigner, and a full revert at Safe, including the `nonce++` at Safe.sol:170.
- Safe's magic values match: `0x20c13b0b` (LeanKey.sol:29) and `0x1626ba7e` (LeanKey.sol:24).

**4. Verifier address.**
- A LeanKey deployed before the verifier reverts until anyone deploys the verifier. Only that code can sit at that address: fixed init code, no arguments, and it reverts on value.
- The source has no SELFDESTRUCT or DELEGATECALL.
- The verifier needs PUSH0 (visible in the hex). No memory-to-memory copy appears in the source, so MCOPY is unlikely, but the hex is cut and I cannot confirm.
- On chains missing these opcodes everything fails closed.

**5. Notes (c) and (d).**
- LeanKey re-encodes the call: offset `0xa0`, exact length, zeroed padding. An attacker controls only `hash`/`data` and the signature bytes and length.
- Odd offsets, overlaps or trailing bytes in LeanKey's own calldata change nothing.
- The verifier never reads past byte 5,646 of the signature.
- A second valid signature for the same hash buys nothing: Safe replay protection is the nonce inside the hash, and nothing stores or hashes signatures.

**6. Gas (estimates, not measured).**
- LeanKey adds about 1.5k plus 2.6k for the cold verifier access, so roughly 87k for a good signature.
- A wrong-length signature costs about 4–5k. A random bad one costs about half a good one, because it stops after the first layer.
- A crafted bad one costs up to about 100k plus LeanKey's overhead. Only whoever pays for a reverting transaction bears that.
- Size gas from a real signature, never a placeholder.
- The 5,646 bytes are copied about five or six times across proxy, Safe, BothSigner and LeanKey; memory and copy cost is a few thousand gas in total.
- The 63/64 rule can turn a yes into a revert or a no, never the reverse, and nothing persists.

**7. Note (e).** LeanKey calls the verifier externally, so the memory it overwrites is its own frame.

**8. Cross-context replay.**
- A plain Safe hash is keccak of 66 bytes with chain and Safe in the domain. `slhHash` is keccak of 128 bytes with chain and BothSigner (BothSigner.sol:26-28).
- Neither can stand in for the other, nor for another Safe number or chain.

**9. `makePlain` without a forged signature.**
- The Safe address binds the initializer (SafeProxyFactory.sol:54), so a front-runner can only create the same Safe.
- Setup is atomic, with no module and no guard.
- The approved-hash path (Safe.sol:321) is unusable: LeanKey cannot send a call.
- The ECDSA paths (Safe.sol:325-329) need a secp256k1 key whose address equals LeanKey's, a 160-bit preimage, which is not weaker than the scheme's 144-bit hashes.
- LeanKey has no fallback, cannot take ETH, and has no state.
- On another chain the same address can only be the same Safe with the same owner key.

## Not covered
- Nothing was executed. Gas figures and all solc 0.8.28 via-IR behaviour (decoder strictness, the skipped extcodesize check, absence of an applicable compiler bug) are from reading and memory.
- The verifier hex is cut. I could not check that the bytecode matches the source, that it has no MCOPY or SELFDESTRUCT, that `at(CODE)` is `0x1411…28cD`, or the pins at Sphincs.t.sol:96-97.
- The device firmware: what it agrees to sign (F-1), its signature counter (F-3), deterministic counters and randomizer, and whether it checks its own signature before release. A faulted signature that leaves the device can reuse a one-time key.
- `LeanSafeFactory.sol` (imported at Sphincs.t.sol:8) and any upstream consumer of the same key. I do not know what their 36-byte messages look like.
- BothSigner, the WebAuthn/P-256 signer, and the Safe singleton, handler and factory code actually at the pinned addresses, beyond the paths traced above.
- The cryptographic strength of leanSPHINCS itself.