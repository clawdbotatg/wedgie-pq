## Summary
Nothing exploitable found in BothSigner.sol: I found no way for one key alone, neither key, or a third party to get a yes, on either entry point.
There are five Info notes and no Critical, High, Medium or Low; none needs a redeploy.
A yes needs the passkey signer to accept the Safe's own hash and LeanKey to accept `slhHash` of that hash; lack of gas, odd encodings and missing code can only turn a yes into a no.
Before relying on it: confirm the device hashes the transaction itself (I-3), estimate gas with real signatures (I-4), and accept that losing either key freezes the Safe (I-5).
Limits: I read the text and ran nothing; gas figures are estimates, and the Safe and passkey constants not in the files given are from memory.

## Findings

**I-1 · Info · A starved inner call comes back as a clean "no", not a revert** · CONFIRMED (logic traced; thresholds not measured)
- **Where:** BothSigner.sol:43, 49–50, 32, 37.
- **What:** If an inner call runs out of gas, `ok` is false, `says` returns false, and the 1/64 of gas kept back is enough to return `0xffffffff`. A valid signature pair is then answered "no". In the curve leg the same happens with `ok == true`: a starved P-256 precompile call makes the singleton return zero (P256.sol:120–130).
- **Failing input:** call `isValidSignature(H, abi.encode(a, b))` with a valid pair and a gas limit somewhere in the tens of thousands, below what the leanSPHINCS check needs. It returns `0xffffffff`.
- **Impact:** none through the Safe. Safe.sol:315 reverts with GS024 on a no exactly as on a revert, and the `nonce++` at Safe.sol:170 is undone. It only matters to a caller that treats a returned "no" as more final than a revert.
- **Fix (optional, changes the address):**
```solidity
function verify(bytes32 hash, bytes calldata sig) public view returns (bool yes) {
    (bytes memory a, bytes memory b) = abi.decode(sig, (bytes, bytes));
    yes = says(curve, hash, a) && says(slh, slhHash(hash), b);
    if (!yes && gasleft() < 10_000) revert();   // a no on fumes is not an answer
}
```
- The 10,000 is my estimate (a starved frame hands back about 1/64 per nesting level, so under ~6k here); set it from a gas sweep.
- **Test worth adding** (the repo's `test_low_gas` covers the verifier and LeanKey, not BothSigner): sweep `address(b).staticcall{gas: g}` from 20k to 200k with a valid pair. Assert there is never a yes below the cost of a full check, and count the `0xffffffff` answers.

**I-2 · Info · The curve half is not tied to this BothSigner; the binding comes from the caller's hash** · CONFIRMED
- **Where:** BothSigner.sol:43 (curve gets raw `hash`; only the second key gets `slhHash`), and no use of `msg.sender` anywhere.
- **What:** One passkey assertion over `H` is accepted as `a` by every BothSigner built on that passkey signer. BothSigner also answers any caller the same way.
- **Concrete case:** a Safe with owners B1 = (passkey C, key K1) and B2 = (C, K2), threshold 2. Sign `H` once with the passkey and reuse the same `a` under both owners; only the two post-quantum signatures differ. The passkey counts once.
- **Why it does not bite today:** the Safe puts its own address and chain id into `H` (Safe.sol:366, 410), so `H` means something to one Safe only. After swapping to a BothSigner with a new post-quantum key, old curve signatures are useless without the new key.
- **Rule for other integrations:** any non-Safe contract that asks this BothSigner must put its own address and chain in the hash.
- **Fix (optional; changes the address and makes the WebAuthn challenge differ from the Safe hash, so I would leave it):**
```solidity
function curveHash(bytes32 hash) public view returns (bytes32) {
    return keccak256(abi.encode(keccak256("wedgie-pq BothSigner v1 curve"), block.chainid, address(this), hash));
}
// verify: says(curve, curveHash(hash), a) && says(slh, slhHash(hash), b)
```

**I-3 · Info · The post-quantum key's two uses look identical to the verifier** · CONFIRMED on chain; the firmware side is not visible to me
- **Where:** LeanKey.sol:34 (always `m1 = 0`), BothSigner.sol:27, Sphincs.t.sol:513–536 (one key used for a plain Safe and then a BothSigner).
- **What:** As a plain owner the key signs `safeTxHash ‖ 00000000`; under BothSigner it signs `slhHash(H) ‖ 00000000`. On chain these cannot collide (see point 3 below). But the device cannot tell the two apart by format.
- **Concrete case:**
  1. The same (P, root) is used in `makePlain` and in `make`.
  2. The device, in plain mode, signs a 32-byte value `V` handed over by the host.
  3. The host passes `V = B.slhHash(H)` for an `H` of its choosing. The result is BothSigner's second half for `H`.
- This only works if the device signs a host-supplied hash instead of hashing the transaction itself.
- **Fix without a redeploy:** the device computes `slhHash` itself from (chain id, BothSigner address, transaction) and never raw-signs with a key that sits in a BothSigner. Do not use one (P, root) in both `make` and `makePlain`.
- **Fix with a redeploy:** a BothSigner-only key contract that tags the four spare bytes:
```solidity
return ILeanSphincs(verifier).verify(bytes32(P), bytes32(root), hash, bytes32(bytes4(0x00000001)), sig);
```

**I-4 · Info · Gas estimates made with placeholder signatures are far too low** · CONFIRMED (logic); numbers are estimates
- **Where:** BothSigner.sol:43 (short-circuit), verifier note (b).
- **What:** I could not measure, but by my estimate:
  - a no at the curve step costs about 15–20k;
  - a yes costs about 105–125k inside `isValidSignature` (roughly 83k verifier, 13k cold accounts, 3.5–7k P-256 precompile, plus copying about 6 KB three times);
  - a good curve half with a bad second half can cost more than a yes, up to about 100k in the verifier.
- **Failing input:** `eth_estimateGas` or a bundler run with a dummy signature undercounts by about 100k. Any integrator that caps EIP-1271 gas below about 150k will always see "invalid".
- **Fix:** no contract change. Estimate with the real pair, or add a fixed 130k for the check. Either way the submitter of a bad signature pays, not the owner.

**I-5 · Info · Either key lost freezes the Safe for good** · CONFIRMED
- **Where:** BothSigner.sol:17–18, 43; SphincsSafeFactory.sol:82 (one owner, threshold 1, no module).
- **What:** There is no storage and no recovery. A dead chip, a deleted passkey, a lost device or a used-up key (note f) each leave no path to a yes, ever.
- **Fix:** while both keys still work, add a second owner that is itself a BothSigner over other devices, so the both-keys property holds:
```solidity
safe.addOwnerWithThreshold(secondBothSigner, 1);
```

## Checked and found sound

**1. What each signer is asked**
- **Transaction path.** `data` is `0x19 01 ‖ domainSeparator ‖ safeTxHash`, 66 bytes, with the nonce inside (Safe.sol:154–172, 395–410). Safe.sol:287 re-checks `keccak256(data) == dataHash`. Safe.sol:315 calls the owner (a static call, since `checkNSignatures` is `view`, :274) and demands the legacy magic.
- **Inside BothSigner.** Line 37 hashes `data`, giving the Safe tx hash.
  - The curve signer gets `0x1626ba7e ‖ txHash ‖ 0x40 ‖ len ‖ a`. The proxy appends x, y and verifiers (Proxy:70–76). The singleton uses `txHash` as the WebAuthn challenge and requires the user-verification flag (Singleton:21, WebAuthn:275, 313–329).
  - LeanKey gets `slhHash(txHash)` and passes the verifier the 36-byte message `slhHash(txHash) ‖ 00000000` (LeanKey:34, LeanSphincs:608–610).
- **No other route to a yes.**
  - Only lines 32 and 37 return a magic value, both through line 43. There is no fallback and no storage.
  - The Safe's approved-hash branch (Safe.sol:321, 342–346) needs the owner to make a call. BothSigner only ever makes static calls (line 49), so it cannot.
  - The ecrecover branches need an ECDSA key whose address equals the contract's.
- **Message path.** Handler:77–81 leads to :28–39, which builds `0x19 01 ‖ Safe domain ‖ keccak256(abi.encode(SAFE_MSG_TYPEHASH, keccak256(abi.encode(dataHash))))` and calls `Safe.checkSignatures`. That reaches the same branch and BothSigner's legacy entry. The curve key signs the message hash and the second key signs its `slhHash`.
  - Transaction and message hashes differ by type hash, and both carry Safe and chain.
  - The empty-signature branch (:33–34) never asks the owner.

**2. One key alone, or neither**
- **Decoding.** Offsets and lengths are bounded by `sig`'s end, and a length past the end reverts before any copy. Aliased or overlapping offsets are accepted, but `a` and `b` are separate memory copies judged by separate static calls. One blob accepted by both still means both keys signed.
- **Empty inputs** (from my reading of solc's decoder, not run). 64 zero bytes decode to two empty strings.
  - An empty or short curve signature cannot pass: `authenticatorData[32]` panics (WebAuthn:275), and a yes needs the P-256 check to return 1 (P256:121–130).
  - A second signature of the wrong length is a no (LeanSphincs:600).
- **Return check** (line 50). Exactly 32 bytes, equal to the magic followed by 28 zero bytes. The passkey singleton returns 32 zero bytes on failure and LeanKey returns `0xffffffff`.
  - An address with no code is a no (line 48), and would be anyway, since empty return data fails the length check.
  - The same holds for a proxy whose singleton is empty (Proxy:76–81).
  - A LeanKey with no verifier reverts, which is a no (Sphincs.t.sol:246–247).
- **Counterfactual addresses.** `curve` is a CREATE2 address of Safe's factory over fixed init code (SignerFactory:35–46, 55). `slh` is a CREATE2 address of the deterministic deployer (SphincsSafeFactory:46–48, 56–58). Both constructors only store arguments, so each address can hold exactly one runtime code. Nothing in the sources shown can self-destruct. Until deployed the answer is no; afterwards it is the right code.
- **Gas.** Every step fails closed, so the 63/64 rule can only turn a yes into a no:
  - P256:120–130 ANDs the call result with the returned value.
  - `_sha256` reverts on failure (WebAuthn:350–352).
  - The proxy reverts on a failed delegatecall.
  - LeanKey's call reverts on verifier failure.
  - The verifier returns only after computing (:600, 638, 644, 650, 653).
- **Order.** The cheap curve check runs first; the second is skipped on a no.

**3. Domain separation**
- `abi.encode` of four static words is a fixed 128-byte layout with no ambiguity.
- Another BothSigner or another chain changes `slhHash` (Sphincs.t.sol:243–244, 248–249).
- A plain LeanKey Safe signs the hash of a 66-byte `0x1901…` preimage; this contract's key signs the hash of a 128-byte preimage starting with `DOMAIN`. Replay in either direction needs a Keccak-256 collision between the two forms (exercised at Sphincs.t.sol:239, 444–445, 532–533).
- The curve side is covered in I-2.

**4. Legacy entry point**
- `0x20c13b0b` is the selector of `isValidSignature(bytes,bytes)` and is what Safe 1.4.1 compares against. `0xffffffff` is neither magic value. Safe.sol:315 and Handler:80 both use strict equality.
- The compiler rejects selector clashes among the seven external functions.
- Hashing caller-supplied `data` adds no oracle: the bytes32 entry already accepts any hash, and verification uses public inputs only.

**5. Malleability and replay**
- **What a third party can change:** flip the P-256 `s` (WebAuthn:327 uses the allow-malleability path) and re-encode offsets or trailing bytes, within the bound at WebAuthn:121 for the curve half.
- **What it cannot change:** `authenticatorData`, `clientDataFields` (both signed) or any of the 5,646 post-quantum bytes.
- Verifier note (c) is not reachable here: BothSigner and LeanKey re-encode canonically.
- Verifier note (d) has no effect: nothing depends on a signature being unique.
- None of this changes the hash. The hash carries the Safe nonce, so an approval executes once (Sphincs.t.sol:375–376).

**6. Code generation**
- `abi.decode` to two memory `bytes` and `bytes32(r)` are standard paths. With the length-32 guard, `bytes32(r)` is the full returned word.
- The only via-IR bug I recall in the 0.8.28 range concerns clearing transient storage, and this contract has no storage. This is from memory; I could not check solc's bug list or the emitted Yul.

**7. Gas and the owner**
- A no from BothSigner reverts the whole Safe transaction, so forwarded gas cannot produce a state-changing wrong outcome or burn a nonce through the signature check.
- Oversized `sig` costs only the caller.
- The usual Safe caveats around `safeTxGas = 0` are unchanged by this owner.

## Not covered
- The device firmware and host software: what the device shows, and whether it hashes or blind-signs (this decides I-3).
- The verifier's cryptography; I relied on the prior review's points (a) to (f).
- On-chain bytecode of the Safe, handler and passkey contracts versus the sources shown. `ISignatureValidator`, `FallbackManager`, `SafeL2` and the ERC1271 constants were not in the text.
- The hard-coded addresses in the factory, and the factory itself beyond the address derivations BothSigner depends on.
- The P-256 precompile at `0x100` per chain. `VERIFIERS` has no fallback (SphincsSafeFactory.sol:38): where `0x100` is empty the Safe cannot sign at all, and a chain where `0x100` answered 1 to anything would void the curve half there.
- Measured gas and compiled bytecode.