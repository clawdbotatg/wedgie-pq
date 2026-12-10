## Summary
- No exploitable bug found in BothSigner.sol. I found no input where one key, no key, low gas, or a signature made for another chain, BothSigner, Safe or plain-LeanKey use gets a yes.
- One conditional Low: the line-37 comment says Safe 1.3.0 is supported, but from memory 1.3.0's signed-message path would not tie an approval to the Safe. Use Safe ≥ 1.4.1 only (the factory already does).
- Three Info notes: curve approvals are portable between owner arrangements of the same Safe; a gas-starved check answers a clean "no"; one test gap.
- The brief says 52 lines; the file given has 54. I audited the 54.
- Nothing was run. Hash constants (`DOMAIN`), CREATE2 addresses and selector `0xf2fd7e98` were not recomputed by hand.

## Findings

Nothing below is exploitable in the shipped configuration (factory-made Safe 1.4.1, BothSigner as sole owner).

### B-1 · Low · SUSPECTED · On Safe 1.3.0 a signed message is not tied to the Safe; the line-37 comment says otherwise
**Cites:** BothSigner.sol:37-40, SphincsSafeFactory.sol:116 ("for a Safe that exists already"), LeanKey.sol:27 (same comment).

**What is wrong.** For 1.4.1 the comment is true on both paths: Safe.sol:287 forces `keccak256(data) == dataHash`, and CompatibilityFallbackHandler.sol:36 passes `messageData`. The 1.3.0 sources are not in the text supplied. From memory, the 1.3.0 handler calls `safe.checkSignatures(messageHash, _data, _signature)` with the raw `_data`, and 1.3.0 has no GS027 check. If so, BothSigner on a 1.3.0 Safe is asked about `keccak256(rawMessage)`, which names no Safe. Transactions on 1.3.0 are unaffected.

**Attack (if my memory of 1.3.0 is right).**
1. Alice swaps the owner of two existing 1.3.0 Safes, S1 and S2, to the same BothSigner, as `ensure` invites.
2. She signs an off-chain order or permit for S1. The keys sign `keccak256(abi.encode(appHash))` and `slhHash` of it.
3. Anyone presents the same bytes to `S2.isValidSignature(appHash, sig)` and gets `0x1626ba7e`. The PQ half binds chain and BothSigner, not the Safe; the curve half binds nothing.
4. Alternatively, if the tooling signs the proper Safe message hash, message signing on 1.3.0 never validates.

**Test that settles it** (in `SphincsSafeTest`, fork; the three 1.3.0 addresses are from memory, check them):
```solidity
interface I1271 { function isValidSignature(bytes32, bytes calldata) external view returns (bytes4); }

function test_safe_130_message_not_tied_to_the_safe() public {
    if (!on()) return;
    address L2_130 = 0x3E5c63644E683549055b9Be8653de26E0B4CD36E;
    address FACTORY_130 = 0xa6B71E26C5e0845f74c812102Ca7114b6a896AB2;
    address HANDLER_130 = 0xf48f2B2d2a534e402487b3ee7C18c33Aec0Fe5e4;
    (uint256 x, uint256 y) = vm.publicKeyP256(KEY);
    bytes32 seed = seedOf("130");
    (bytes18 p, bytes18 root,) = lsp(seed, bytes32(0));
    address o = new SphincsSafeFactory().ensure(x, y, p, root);
    address[] memory owners = new address[](1);
    owners[0] = o;
    bytes memory init = abi.encodeCall(ISafe4.setup, (owners, 1, address(0), "", HANDLER_130, address(0), 0, payable(0)));
    address s1 = IProxyFactory4(FACTORY_130).createProxyWithNonce(L2_130, init, 1);
    address s2 = IProxyFactory4(FACTORY_130).createProxyWithNonce(L2_130, init, 2);
    bytes32 app = keccak256("an order");
    bytes32 asked = keccak256(abi.encode(app));               // what 1.3.0 hands the owner, if I am right
    bytes memory a = curve(KEY, asked);
    (,, bytes memory b) = lsp(seed, BothSigner(o).slhHash(asked));
    bytes memory sig = packed(o, abi.encode(a, b));
    assertEq(I1271(s1).isValidSignature(app, sig), bytes4(0x1626ba7e));
    assertEq(I1271(s2).isValidSignature(app, sig), bytes4(0x1626ba7e));   // same bytes, another Safe
}
```
Both asserts pass: confirmed. First assert fails: 1.3.0 hands over something else and this finding is void.

**Fix.** No bytecode change is needed; with `bytecode_hash = "none"` and no CBOR, comments do not move addresses.
```solidity
/// The older form. Safe 1.4.1 calls this one with the bytes whose keccak256 is the hash it checked (GS027).
/// NOT for Safe 1.3.0: its fallback handler hands the raw message here, so a signed message is not tied to the Safe.
```
In whatever builds the `swapOwner` for an existing Safe, refuse older versions:
```solidity
require(keccak256(bytes(ISafeVersion(safe).VERSION())) == keccak256("1.4.1"), "Safe 1.4.1 only");
```

### B-2 · Info · CONFIRMED · A curve approval is valid for every owner arrangement of the same Safe that contains that passkey
**Cites:** BothSigner.sol:12, :45; SignatureValidator.sol:18-22 and :30-34.

**What is wrong.** The passkey signer is asked about the raw hash. That is exactly what it would be asked as a direct Safe owner, and what any other BothSigner sharing the passkey would ask. So `a` is replayable across `curve()` alone, `Both(P,K1)` and `Both(P,K2)`.

**Why it does not matter today.** The hash already names Safe, chain and nonce (Safe.sol:365-367, 395-410). BothSigner never answers on `a` alone (:45). `b` is bound to this BothSigner (:29), so two BothSigners sharing a passkey still each need their own PQ signature.

**When it would matter.**
1. A curve half exists for a not-yet-executed nonce, or for a Safe message (which has no nonce), and the PQ device never co-signed it.
2. The Safe later makes `curve()` itself an owner, by swap or add.
3. `packed(curve, a)` now passes alone.

The PQ half does not have this property: a plain-LeanKey signature is over `h`, not `slhHash(h)`.

**Fix.** Operational rule: never make `BothSigner.curve()` a direct owner of a Safe that has used this BothSigner. Only if you ever redeploy (it changes every address and departs from stock Safe passkey tooling):
```solidity
bytes32 public constant CURVE_DOMAIN = keccak256("wedgie-pq BothSigner v1 curve");
function curveHash(bytes32 hash) public view returns (bytes32) {
    return keccak256(abi.encode(CURVE_DOMAIN, block.chainid, address(this), hash));
}
// verify(): return says(curve, curveHash(hash), a) && says(slh, slhHash(hash), b);
```

### B-3 · Info · CONFIRMED by reading (gas window not measured) · A gas-starved inner check is reported as a clean "no"
**Cites:** BothSigner.sol:51-52.

**What is wrong.** If the call to `slh` (roughly 85-90k) runs out of gas, `ok` is false. BothSigner keeps 1/64 of its gas, which is enough to return `0xffffffff`. So for a window of forwarded gas, a valid signature gets a well-formed "no" instead of an out-of-gas failure. It can never become a yes: a yes needs both inner calls to finish and return the magic.

**Effect.** For the Safe, none: Safe.sol:315 reverts GS024 and the `nonce++` at :170 is undone. Only a third-party contract that does something irreversible on a "no" would be exposed, as with any contract wallet.

**Test** (in `SphincsTest`; this is also the BothSigner-level low-gas test the repo lacks, since Sphincs.t.sol:169-188 sweeps only the verifier and LeanKey):
```solidity
function test_both_low_gas() public {
    if (!ffiOn()) return;
    address v = deploy(LeanSphincsCode.CODE);
    (bytes18 p, bytes18 root,) = lsp(seedOf("one"), H);
    bytes memory a = hex"aa01";
    BothSigner b = new BothSigner(address(new YesSigner4(H, a)), address(key(p, root, v)));
    (,, bytes memory tied) = lsp(seedOf("one"), b.slhHash(H));
    bytes memory ask_ = abi.encodeWithSelector(0x1626ba7e, H, abi.encode(a, tied));
    uint256 need; uint256 cleanNo;
    for (uint256 g = 5000; g < 200000; g += 97) {
        (bool ok, bytes memory out) = address(b).staticcall{gas: g}(ask_);
        bool yes = ok && out.length == 32 && bytes32(out) == bytes32(bytes4(0x1626ba7e));
        if (yes && need == 0) need = g;
        assertTrue(yes || need == 0, "a no on more gas than a yes took");
        if (ok && !yes) cleanNo++;
    }
    assertTrue(need > 60000, "a yes on less gas than a check costs");
    console.log("least gas for a yes", need, "gas values answering a clean no", cleanNo);
}
```
**Fix.** None needed. Only on a redeploy:
```solidity
uint256 g = gasleft();
(bool ok, bytes memory r) = signer.staticcall(abi.encodeWithSelector(MAGIC, hash, sig));
if (!ok && gasleft() < g / 63) revert();   // the inner call may have run out: no answer, rather than a no
```

## Checked and found sound

**1. What each signer is asked.**
- **Transaction path.** `execTransaction` builds `txHashData = 0x19 ‖ 0x01 ‖ domainSeparator ‖ safeTxHash` (66 bytes, Safe.sol:154-168, :410). It hashes it (:171), requires `keccak256(data) == dataHash` (:287), and calls the owner's `(bytes,bytes)` form (:315). BothSigner.sol:39 hashes the same bytes, so `hash` is the Safe transaction hash.
- **Curve.** It receives `0x1626ba7e ‖ hash ‖ 0x40 ‖ len ‖ a`. The proxy appends `x ‖ y ‖ verifiers` (SafeWebAuthnSignerProxy.sol:70-76). The key must have signed `sha256(authData ‖ sha256('{"type":"webauthn.get","challenge":"'‖b64url(hash)‖'",'‖fields‖'}'))` with the UV flag set (WebAuthn.sol:275, :325-327).
- **Post-quantum.** LeanKey receives `slhHash(hash)` and passes `(P, root, slhHash(hash), 0, b)` to the verifier (LeanKey.sol:34). The signed message is 36 bytes: `slhHash(hash) ‖ 00000000`.
- **Message path.** Caller → Safe → handler:77-80 → Safe → handler:28-38 → `checkSignatures(messageHash, messageData, sig)` → BothSigner with `data = messageData`. The curve is asked about the Safe message hash, the PQ key about `slhHash` of it.
- **Other routes to a Safe-level yes.**
  - Approved-hash branch (Safe.sol:316-321): needs BothSigner as `msg.sender` or a prior `approveHash`. BothSigner only makes staticcalls to `curve` and `slh`, so neither can happen.
  - ecrecover branches: need a private key for a CREATE2 address.
  - `signedMessages` (handler:33-34): set only by an earlier Safe transaction, which needs both keys.
  - Modules: none installed by the factory setup (`to = 0`, SphincsSafeFactory.sol:82); enabling one needs both keys.

**2. One key or neither.**
- **Decode shapes (:44).** Offsets may alias, so `a` and `b` can be the same bytes. Each signer still verifies its own cryptography, so this gains nothing. From my recollection of solc's Yul decoder (bytecode not inspected), a huge declared length reverts before any copy, so memory use is linear in real calldata and paid by the caller.
- **Loose decode.** A WebAuthn signature alone decodes as two byte strings (its first two words are offsets). The result is a "no", not a revert (Sphincs.t.sol:450-451 accepts either).
- **Empty strings.** Empty `a`: the passkey signer reads its own appended config as the struct and reverts or returns 0, so no. Empty `b`: the verifier's length check (LeanSphincs.sol:600) says no.
- **Short `a` reading into the appended config.** This can fix `r` and `s` to public constants. Passing would still need a discrete log. Same exposure as a passkey signer used directly as a Safe owner.
- **Return check (:52).** Length is tested before the conversion. `bytes32(MAGIC)` is the magic followed by 28 zero bytes, exactly the ABI encoding of `bytes4`. A right-aligned value, dirty padding, 64 bytes or empty all fail.
- **Passkey proxy return.** It relays the singleton's 32 bytes through its fallback (proxy:77-79); failure is `bytes4(0)`.
- **No code (:50).** A signer with no code is a "no". Code can appear at `curve` only through `createSigner` with the same init code (SafeWebAuthnSignerFactory.sol:35-58). Code can appear at `slh` only through CREATE2 of the same LeanKey init code (SphincsSafeFactory.sol:46-48). Neither constructor reads external state, so nobody can put different code there.
- **Self-destruct.** None of the sources has SELFDESTRUCT or a variable delegatecall target. If code vanished, line 50 says no.
- **Order (:45).** Curve first; `slhHash` and the roughly 90k PQ check run only after a valid curve signature for the same hash. So note (b)'s costly rejection is reachable only by someone holding a valid curve half.
- **63/64.** Every inner failure maps to false: P256.sol:121-130, the revert in `_sha256` (WebAuthn.sol:350-352), LeanKey's bubbled revert, and :52. No path turns a failure into a yes.

**3. Domain separation (:29).**
- The preimage is four static words, exactly 128 bytes, so it is unambiguous.
- Safe transaction and message preimages are 66 bytes. A plain-LeanKey signature (over the raw Safe hash) can serve here, or the reverse, only with a keccak collision.
- `block.chainid` is read at call time. `address(this)` also separates clones and EIP-7702 delegates of this code.
- Sphincs.t.sol:239, :243-244 and :248-249 assert the same three cases.
- In both uses the key signs `hash ‖ 00000000`; the separation lives entirely inside the 32-byte value.
- Curve replay across two BothSigners sharing a passkey: see B-2.

**4. Legacy entry (:38-40).**
- Its selector equals its return value by construction. Safe 1.4.1 compares for equality (Safe.sol:315; the constant's file is not in the text, but the fork tests exercise it at lines 238 and 467).
- The compiler rejects selector collisions. There is no fallback or receive, so unknown selectors and plain ETH sends revert.
- Hashing caller-supplied `data` gives no oracle: everything checked is public and deterministic.
- The failure value `0xffffffff` is nonzero. No caller in the text tests `!= 0`.

**5. Malleability and replay.**
- A third party can change the bytes of an approval but not what it approves. The freedoms are: non-canonical outer ABI, `s → n−s` (WebAuthn.sol:327 allows it), and layout of Safe's own signature blob.
- A third party cannot change `authenticatorData` or `clientDataFields` (both are hashed into the signed message), nor any of the 5,646 PQ bytes.
- The key holder can produce other valid signatures (note (d), or a fresh assertion).
- The Safe nonce kills all of these after execution (Safe.sol:167-170).
- Safe messages have no nonce, by EIP-1271 design. Nothing should use signature bytes as an identifier.

**6. Code generation.**
- No assembly, storage or transient storage. Immutables are read from code.
- `abi.decode` to two memory `bytes` and `bytes32(bytes memory)` behind a length check are plain paths.
- I recall no published 0.8.28 or via-IR bug that touches this source (from memory of the bug list).

**7. Gas (estimates, not measured).**
- A yes costs roughly 105-115k inside BothSigner: about 11-15k curve plus about 90k PQ.
- A curve "no" costs under about 15k. A PQ "no" after a valid curve half costs up to about 125k.
- There is no hardcoded gas and no shared state, so nothing can be griefed except by the caller's own spend.
- Too little gas reverts the whole `execTransaction` and restores the nonce.
- "Executes but inner call fails" depends only on the signed `safeTxGas` and `gasPrice` (Safe.sol:197, :207). That is unchanged Safe behaviour.

**Prior-review notes.** Note (c) is unreachable through this path: the verifier only sees calldata re-encoded at BothSigner.sol:51 and LeanKey.sol:34. Note (e) holds: LeanKey calls it externally.

## Not covered
- Nothing was executed. Deployed bytecode was not compared with these sources.
- Not in the supplied text, taken from memory: Safe 1.3.0, `FallbackManager`, `ISignatureValidator`, `ERC1271.sol`, the deterministic deployer's code, and `LeanSafeFactory.sol` (imported by the test).
- The device and host: whether the wedgie computes the Safe hash and `slhHash` itself or signs a 32-byte value handed to it. If it blind-signs, on-chain domain separation does not help.
- The WebAuthn library checks neither rpId nor origin, so whoever controls the passkey's rpId can request an assertion with a Safe hash as challenge.
- leanSPHINCS cryptanalysis, the 340,000-signature budget, and the verifier beyond notes (a)-(f).
- Other chains. The curve half depends on a P-256 precompile at `0x100` with no fallback (SphincsSafeFactory.sol:38); where it is absent, the same-address Safe can never sign. Cancun opcodes are also required.
- Liveness. BothSigner is a 2-of-2 inside a single 1-of-1 owner; losing either key freezes the Safe, with no recovery path in these contracts.
- ERC-4337 validation rules. The factory was read only for the address derivations.