## Summary
- I found no way for a third party to take funds, change an owner, or leave a different Safe at a predicted address.
- All address formulas match the sources given, every piece is skip-if-present, and the Safe address commits to every setup parameter.
- What remains is Low/Info: ways to freeze your own funds (an owner never proven to sign, a chain with no P-256 at 0x100) and ways the app can be misled by logs.
- Verdict: fine to rely on for Ethereum and Base if the app recomputes addresses from its own keys, proves a new owner signs before removing the old one, and shows no deposit address where 0x100 fails a P-256 check.
- I only read the code: nothing was run and no hash was recomputed.

## Findings

### F-1 · Low · The swap flow removes the old owner before the new one has ever signed — CONFIRMED <!-- gitleaks:allow (plain English, not a seed phrase) -->
`SphincsSafeFactory.sol:116-121`, `OwnerManager.sol:99-112`, `Sphincs.t.sol:513-536`

**What is wrong.** `swapOwner` accepts any non-zero address. `ensure()` deploys whatever `(x, y, seed, root)` it is given and proves nothing about them.

**Failing inputs.** Any of these leaves a funded Safe with an owner that can never say yes:
- a wrong `y` or `root`;
- a P-256 key whose authenticator data lacks the UV bit (`SafeWebAuthnSignerSingleton.sol:21`, `WebAuthn.sol:275`);
- a chain where 0x100 is not P-256 (F-2).

There is no way back once the old owner is gone. A stranger cannot cause this, and cannot put other code at the BothSigner, curve or key address, because all are CREATE2-committed. If the contracts are merely not deployed yet, anyone can deploy them and the Safe recovers.

**Fix.** Add, then let the new owner remove the old one:
```solidity
// tx 1, signed by the old owner
safe.addOwnerWithThreshold(both, 1);          // list becomes: sentinel -> both -> old
// tx 2, signed by BOTH keys through `both`: proves the whole path works
safe.removeOwner(both, old, 1);
```
For a fresh `make()` Safe, run one zero-value transaction before funding it beyond dust.

The swap also leaves modules, the guard, `signedMessages` and token allowances from the old owner in place.

### F-2 · Low · The factory builds a Safe that can never sign where 0x100 is not a P-256 check — CONFIRMED
`SphincsSafeFactory.sol:37-38, 117-121`, `P256.sol:120-130, 153-166`, `Sphincs.t.sol:335-344`

**What is wrong.** `VERIFIERS` splits as precompile = 0x100, fallback = 0 (`P256.sol:153-154`). A staticcall to an empty 0x100 succeeds with no return data, so `eq(returndatasize(), 32)` is false and the result is "invalid". With no fallback, `BothSigner.says(curve, …)` is false forever. `make()` and `ensure()` succeed anyway.

**Consequences.**
- Funds are frozen (not stolen) until the chain adds the precompile.
- If 0x100 on some chain answered 1 to everything, the P-256 half would be void and only the leanSPHINCS key would guard the Safe.
- The repo's fork test etches Daimo's verifier at 0x100 when the precompile is missing, so it passes on a chain where real Safes would be frozen.

**Fix.** Add a known-answer check with a negative control. A new factory moves no Safe, owner or key address, since none depends on `address(this)`.
```solidity
// first vector of go-ethereum's p256Verify.json, quoted from memory: confirm on a fork before hard-coding
bytes internal constant KAT = hex"4cee90eb86eaa050036147a12d49004b" hex"6b9c72bd725d39d4785011fe190f0b4d"
    hex"a73bd4903f0ce3b639bbbf6e8e80d169" hex"31ff4bcf5993d58468e8fb19086e8cac"
    hex"36dbcd03009df8c59286b162af3bd7fc" hex"c0450c9aa81be5d10d312af6c66b1d60"
    hex"4aebd3099c618202fcfe16ae7770b0c4" hex"9ab5eadf74b754204a3bb6060e44eff3"
    hex"7618b065f9832de4ca6ca971a7a1adc8" hex"26d0f7c00181a5fb2ddf79ae00b4e10e";
function yes(bytes memory m) private view returns (bool) {
    (bool ok, bytes memory out) = address(0x100).staticcall(m);
    return ok && out.length == 32 && uint256(bytes32(out)) == 1;
}
function curveWorks() public view returns (bool) {
    bytes memory m = KAT;
    if (!yes(m)) return false;
    m[0] ^= 0x01;                 // same signature, another hash: must be a no
    return !yes(m);
}
// first line of ensure():  require(curveWorks(), "no P-256 here");
```
The app should run the same check before showing an address on a chain, because anyone can bypass the factory.

**Test.** Run on a mainnet fork and a Base fork without calling `p256()`: assert `curveWorks()` is true. Then, where 0x100 does not answer, `make()` followed by a correctly signed `exec` should revert with `GS024`.

### F-3 · Low · `Made` cannot be trusted as a Safe list: topics carry half of each key, and it can be suppressed — CONFIRMED
`SphincsSafeFactory.sol:43-44, 123-129, 133-138`

**Hostage or frozen Safe.**
1. The victim's app finds "my Safes" by the topics `(x, seed)`.
2. The attacker makes their own leanSPHINCS key with the same public seed P, giving `root'`, and calls `make(x, y, P, root', 0)` on the real factory.
3. The topics are identical to the victim's. The owner is BothSigner(victim's P-256, attacker's key).
4. The victim deposits. Neither side can move the funds alone, which invites ransom.

With `y' = p − y` in place of step 2, the topics are again the same and the Safe is frozen for everyone.

**Suppression.** The attacker sees a pending `make` and first calls `createProxyWithNonce(SAFE_L2, initializer(owner), n)` directly. The owner needs no code (`OwnerManager.sol:41-43`). The victim's `make` succeeds with the right return values and emits nothing (line 137).

**Also.** Anyone can make victim-owned Safes at any `n`, which is harmless spam. Any contract can emit `Made`. The parameter named `seed` is the public P: the app must never pass the secret seed there.

**Fix.** The app never takes a Safe from logs. It probes `safeOf(x, y, seed, root, n).code.length` for n = 0..k with its own four values, or checks `safe == safeOf(...)`. Optionally change the event:
```solidity
event Made(bytes32 indexed keys, address indexed owner, address indexed safe, uint256 x, uint256 y, bytes18 seed, bytes18 root, uint256 n);
// keys = keccak256(abi.encode(x, y, seed, root))
```

### F-4 · Low · After a swap, the same address on other chains still belongs to the old owner — CONFIRMED
`SphincsSafeFactory.sol:85-90, 116-121`, `SafeProxyFactory.sol:52-57`

**What is wrong.** The address commits to the creation-time initializer for good. For a Safe moved to BothSigner by `swapOwner`, anyone can create that address on another chain with the original owner: the LeanKey alone, or an old ECDSA key. Funds arriving there are guarded only by that old owner.

**Fix.** Before treating an address as receivable on a chain, check:
```solidity
address[] memory o = ISafe4(safe).getOwners();
bool ours = o.length == 1 && o[0] == f.ownerOf(x, y, seed, root) && ISafe4(safe).getThreshold() == 1;
```
If the Safe is not made there, require `safe == f.safeOf(x, y, seed, root, n)`. A swapped Safe never passes that test, which is the signal to warn. For multi-chain use, prefer a fresh `make()` Safe.

### F-5 · Info · `HANDLER` is not checked for code — SUSPECTED
`SphincsSafeFactory.sol:41, 82, 123-129`

**What is wrong.** From memory, `internalSetFallbackHandler` only rejects `address(this)`; FallbackManager is not in the files. On a chain without the handler, the Safe would be made with a dead handler. Unknown calls would return success with empty data, and ERC-721/1155 safe transfers to the Safe would revert. This heals itself once the canonical handler is deployed at that address.

**Fix.** `require(HANDLER.code.length != 0, "no handler");` in `safe_`.

**Test that settles it.**
```solidity
vm.etch(HANDLER, "");
(, address s) = new SphincsSafeFactory().makePlain(p, root, 0);   // expect: no revert
(bool ok, bytes memory out) = s.call(abi.encodeWithSignature("nothing()"));
assertTrue(ok); assertEq(out.length, 0);
```

### F-6 · Info · One of the three address-defining byte strings is not pinned — CONFIRMED
`Sphincs.t.sol:95-99`

`CODE` and LeanKey's creation code are pinned. BothSigner's is not, yet every `ownerOf` and `safeOf` depends on it.

**Fix.** Add `assertEq(keccak256(type(BothSigner).creationCode), <hash>)`, and assert the deployed factory's `codehash` on both chains.

## Checked and found sound

**Address arithmetic**
- **`at()` (46-48):** `0xff ‖ DEPLOYER ‖ bytes32(0) ‖ keccak(init)` is 85 bytes, the CREATE2 formula. `put` sends `bytes32(0) ‖ init` (106), which is the deployer's calldata layout.
- **`keyInit` and `bothInit` (56-62):** `abi.encode` puts `bytes18` left-aligned with 14 zero bytes and the address right-aligned, exactly what the constructors decode. `LeanKey.sol:34` hands the verifier clean words.
- **`safeAt()` (86-90):** the salt equals `SafeProxyFactory.sol:54` (64 bytes), the code hash equals line 29, and the creator is the factory.
- **`initializer` (79-83):** the same function feeds both prediction and creation, and the signature matches `Safe.setup`.
- **`curveOf()` (70-72):** it calls the factory's own `getSigner`, and `uint176` is the ABI type of `P256.Verifiers`.
- **Self-check:** a wrong formula would revert at lines 107, 119 or 126 rather than mispredict silently.

**What the Safe address commits to**
- All eight setup arguments, `n`, the singleton, the proxy code and the factory are committed.
- The other two factory paths use a 96-byte salt, or a nonce that is a keccak output. The callback path runs after setup and cannot touch the Safe.
- Creation and the initializer call are atomic (`SafeProxyFactory.sol:32-42`). The initializer is non-empty, so no proxy can exist at `safeAt` uninitialised or set up by someone else.
- Setup's outcome does not depend on the caller, because payment is 0.

**Front-running**
- `put`, `ensureKey`, `ensure`, `safe_`, `make` and `makePlain` each skip what exists. `createSigner` is idempotent.
- Return values are computed locally, so they cannot be changed. The only observable effect is the missing event (F-3).

**`put()` (103-108)**
- **Deployer behaviour (from memory of its bytecode):** it reverts when CREATE2 returns 0 and otherwise returns 20 bytes.
- **Failure modes:** a reverting init, a collision, or out-of-gas at either 63/64 level gives `ok == false`. A chain with no deployer gives `ok == true` with no code. Both hit `"not made"`.
- **Ignored return value:** harmless, because `a` is computed locally and its code length is checked.
- **Wrong code under CREATE2:** not possible. The three init codes read nothing from the environment except a zero call value, and the sources contain no selfdestruct or delegatecall.
- **Size limits:** 11,607 bytes is under the 49,152 initcode limit and 11,581 is under the 24,576 code limit. The factory's own size was not measured; it is deployed, so it fits.

**Constants**
- **`VERIFIERS`:** `0x100 << 160` gives precompile 0x100 and fallback 0 (`P256.sol:153-154`); the proxy and singleton pack and unpack 22 bytes consistently.
- **Safe addresses:** the four Safe addresses and the passkey factory match the canonical 1.4.1 and v0.2.1 deployments as I remember them.
- **Missing constants:** a missing `CURVE_FACTORY`, `SAFE_FACTORY` or `SAFE_L2` makes the calls revert, which fails closed.
- **EIP-7951 vs RIP-7212 (from memory):** same address and same input/output. EIP-7951 costs 6,900 gas against 3,450 and has stricter infinity and mod-n checks. All gas is forwarded (`P256.sol:129`), so the price does not matter.
- **Malleability:** neither precompile enforces low-s, and `WebAuthn.sol:327` allows `(r, n−s)`. That is harmless to a Safe because of its nonce.

**Safe setup**
- `setupOwners` (`OwnerManager.sol:28-50`) has no code check, so a codeless owner is accepted.
- While the owner is codeless, no path in `checkNSignatures` passes: the contract call fails, and approved-hash and ecrecover need a key for that address.
- Every later change is `authorized`.
- With `to = 0`, `setupModules` only sets the sentinel. ModuleManager is not in the files; the test's zero-modules assertion agrees.

**Cross-chain**
- No init code contains a chain id.
- A different owner at the same Safe address on another chain is not possible for a `make()` Safe.
- The address scheme breaks on a chain with a different CREATE2 rule or non-canonical code at any constant.
- A chain without PUSH0 makes the verifier revert, so signatures fail closed.

**Reentrancy**
- The factory has no storage.
- The only code run in flight is the deployer, three argument-only constructors, the passkey factory and proxy constructor, and `Safe.setup`.
- `Safe.setup` never calls the handler, the owner, or `tx.origin`.

## Not covered
- Nothing was executed. I did not recompute the verifier address 0x1411…, the factory address 0x5851…, or the pinned hashes.
- The `CODE` hex is cut, so I could not compare it with upstream or scan its opcodes.
- The deployed factory bytecode was not compared with the source.
- ModuleManager, FallbackManager, SafeL2 and the deployer's bytecode are from memory.
- I did not check which chains have each constant deployed, or whether mainnet currently answers at 0x100.
- BothSigner, LeanKey and the verifier were reviewed only as far as the factory depends on them.
- The device, the app and the indexer were not reviewed.