## Summary
- I found no exploitable bug in `SphincsSafeFactory.sol`: no way for a stranger to take, redirect, pre-empt or block a Safe made by `make()` / `makePlain()`.
- Every address formula matches the deployer, Safe's proxy factory and the passkey factory byte for byte; a front-runner can only make the identical contracts earlier.
- What remains is Low/Info at the edges: the owner-swap procedure, no check that the chain can verify P-256, events that don't identify the key, and "same address" meaning "same initial owner" on other chains.
- Verdict: fine to rely on for Ethereum and Base. Fix L-1 and L-4 in procedure, L-3 in the app, L-2 optionally in a redeployed factory (no Safe address moves if LeanKey, BothSigner, LeanSphincsCode and the constants stay byte-identical, L29).
- Read-only review: nothing was run and no keccak value, selector or deployed address was recomputed.

## Findings

### L-1 (Low, CONFIRMED) A one-step owner swap to `ensure()`'s address can lock a funded Safe for good
`SphincsSafeFactory.sol:116-121`, `OwnerManager.sol:99-112`, `Sphincs.t.sol:519-526`

`ensure()` returns an owner for any `(x, y, seed, root)`. It does not check the point is on the curve or that either key can sign. `swapOwner` takes any non-zero address (L101-103), and afterwards only the new owner can undo it.

Inputs that lock the Safe with no error at swap time:
- a wrong `y` (typo or flipped parity) or a `root` from another key;
- a device that signs the raw hash instead of `slhHash` (`BothSigner.sol:45`);
- an assertion without the UV flag (`SafeWebAuthnSignerSingleton.sol:21`);
- a chain with nothing at `0x100` (L-2).

Signer contracts that are merely not deployed yet are recoverable: anyone can call `ensure()`, and CREATE2 fixes what can be there.

A swapped Safe also keeps its old modules, guard, other owners, threshold and singleton. An enabled module bypasses BothSigner entirely. Only factory-made Safes are known to have none.

Fix: make the new owner prove it can sign before the old one goes. For a one-owner Safe:
```solidity
// tx 1, signed by the old owner
safe.addOwnerWithThreshold(both, 1);        // list becomes: sentinel -> both -> old
// tx 2, signed by `both` (WebAuthn + leanSPHINCS over slhHash) on this chain
safe.removeOwner(both, old, 1);
```
Before tx 1, check `getModulesPaginated`, the guard slot, `getOwners`, `getThreshold` and storage slot 0.

### L-2 (Low, CONFIRMED) `make()` / `ensure()` succeed on a chain where the owner can never say yes
`SphincsSafeFactory.sol:38, 117-121, 133-138`, `P256.sol:120-130, 153-166`

`VERIFIERS` has no fallback verifier. A staticcall to an empty `0x100` returns no data, so `eq(returndatasize(), 32)` is false and the signature is rejected. The result is fail-closed: no theft, but the Safe is frozen until the chain adds the precompile. `make()` checks none of this.

Fix (optional, in `ensure()`):
```solidity
/// hash|r|s|x|y of one good signature: print it once from a test with vm.signP256 and pin it in a test.
bytes internal constant P256_GOOD = hex"...";   // 160 bytes

function curveWorks() public view returns (bool) {
    bytes memory v = P256_GOOD;
    (bool ok, bytes memory r) = address(0x100).staticcall(v);
    if (!(ok && r.length == 32 && uint256(bytes32(r)) == 1)) return false;
    v[0] ^= 0x01;                               // another hash must be a no
    (ok, r) = address(0x100).staticcall(v);
    return !(ok && r.length == 32 && uint256(bytes32(r)) == 1);
}
// ensure(): require(curveWorks(), "no P-256 here");
```
The app should also get one `BothSigner.verify` yes by `eth_call` on the target chain before showing a deposit address.

### L-3 (Low; on-chain part CONFIRMED, impact depends on the app, which I did not see) `Made` can be suppressed, and its topics do not identify the keys
`SphincsSafeFactory.sol:43-44, 137, 145`

- **Suppression.** Anyone can call `SAFE_FACTORY.createProxyWithNonce(SAFE_L2, initializer(owner), n)` first (`Sphincs.t.sol:419-421`). `make()` then returns the same Safe but `made` is false, so `Made` is never emitted for that Safe by anyone.
- **Look-alike.** Only `x` and `seed` are indexed. `seed` is the public half P, so anyone can build their own key with the victim's P and another root. `make(xV, yV, seedV, rootAttacker, n)` emits a genuine `Made` with the victim's two topics. That Safe needs the victim's P-256 key and the attacker's leanSPHINCS key: deposits are stuck or hostage. With a wrong `y`, nobody can ever sign.
- **Downgrade.** Anyone can call `makePlain(seedV, rootV, n)`. `MadePlain` is genuine, but that Safe needs the leanSPHINCS key alone, so a copied PQ key drains it.

An app that lists "your Safes" by `(x, seed)` topics is exposed to all three.

Fix: derive, don't index. Loop `safeOf(x, y, seed, root, n)` for n = 0..k with the user's own `y` and `root`, and check for code. If events stay, index what commits to the whole key:
```solidity
event Made(address indexed owner, address indexed safe, uint256 x, uint256 y, bytes18 seed, bytes18 root, uint256 n);
event MadePlain(address indexed owner, address indexed safe, bytes18 seed, bytes18 root, uint256 n);
```
Test for the on-chain part (add `import {Vm} from "forge-std/Vm.sol";`):
```solidity
function test_made_says_little() public {
    if (!on()) return;
    (uint256 x, uint256 y) = vm.publicKeyP256(KEY);
    (bytes18 p, bytes18 root,) = lsp(seedOf("victim"), bytes32(0));
    SphincsSafeFactory f = new SphincsSafeFactory();
    IProxyFactory4(FACTORY).createProxyWithNonce(SAFE_L2, f.initializer(f.ownerOf(x, y, p, root)), 0);
    vm.recordLogs();
    f.make(x, y, p, root, 0);
    Vm.Log[] memory l = vm.getRecordedLogs();
    for (uint256 i; i < l.length; i++) assertTrue(l[i].emitter != address(f));   // no Made
    vm.recordLogs();
    (, address notTheirs) = f.make(x, y, p, bytes18(keccak256("stranger")), 0);
    l = vm.getRecordedLogs();
    Vm.Log memory m = l[l.length - 1];
    assertEq(m.emitter, address(f));
    assertEq(m.topics[1], bytes32(x));
    assertEq(m.topics[2], bytes32(p));                                           // the victim's topics
    assertTrue(notTheirs != f.safeOf(x, y, p, root, 0));
}
```

### L-4 (Low, CONFIRMED) On other chains the address belongs to the initial owner, not the current one
`SafeProxyFactory.sol:52-57` (no chain id in the salt), `Safe.sol:365-367` (owner changes are signed per chain), `SphincsSafeFactory.sol:141-146`

Take the `makePlain` → `swapOwner(both)` path (`Sphincs.t.sol:513-536`) on Ethereum. On Base the same address is still `plainSafeOf(seed, root, n)`. Someone who copied the leanSPHINCS key (the case BothSigner exists for) calls `makePlain` there and spends whatever arrives with that key alone.

The same holds for any later key rotation, and for an ECDSA-owned Safe that swaps in: its old ECDSA key still owns the address on every other chain.

No factory fix exists without giving up same-address. Where cross-chain matters, make a fresh Safe with `make()` and move the assets instead of swapping. After any owner change, repeat it on every chain before giving the address out there.

### I-1 (Info, SUSPECTED: FallbackManager.sol is not in the files) A missing `HANDLER` is not noticed
`SphincsSafeFactory.sol:41, 82, 123-129`, `Safe.sol:107`

From memory, `internalSetFallbackHandler` has no code check. On a chain with the proxy factory and singleton but no handler, the Safe is made with a dead handler: ERC-721/1155 safe transfers in revert and the Safe's own ERC-1271 answers nothing. No funds are at risk, and it heals once the canonical handler is deployed.

Fix: `require(HANDLER.code.length != 0, "no handler");` in `safe_()`.
```solidity
function test_no_handler() public {
    if (FACTORY.code.length == 0) { vm.skip(true); return; }
    vm.etch(HANDLER, "");
    (, address s) = new SphincsSafeFactory().makePlain(bytes18(keccak256("P")), bytes18(keccak256("root")), 0);
    assertGt(s.code.length, 0);
    (bool ok, bytes memory out) = s.call(abi.encodeWithSelector(0x150b7a02, address(0), address(0), uint256(0), ""));
    assertTrue(ok && out.length == 0);
}
```

### I-2 (Info, CONFIRMED) Smaller points
- **`put()` L106-107** ignores the returned address. This is sound (see below). Optional hardening: `(bool ok, bytes memory r) = ...; require(ok && r.length == 20 && address(bytes20(r)) == a && a.code.length != 0, "not made");`
- **`Sphincs.t.sol:96-97`** pins LeanSphincsCode and LeanKey but not `type(BothSigner).creationCode`, which every `ownerOf` depends on. Add the same pin unless another test has it.
- **The parameter `seed`** is the public half P, while the tests call the secret `seed` too (L382-383). Passing `bytes18(secret)` would compile and publish 18 secret bytes. Renaming to `P` in the factory changes no address.
- **Notes vs code:** the background says the only owner is BothSigner. The code also has `makePlain` (LeanKey alone, signing the raw Safe hash, no P-256). No other note was contradicted.

## Checked and found sound

**1. Address arithmetic**
- `at()` L47: the preimage is `ff | DEPLOYER(20) | 0(32) | keccak(init)(32)`, 85 bytes, low 20 bytes taken. The deployer (bytecode from memory, not in the files) copies calldata from byte 32, runs `create2(callvalue, 0, size-32, calldataload(0))`, reverts on 0 and returns 20 bytes. L106 sends `bytes32(0) ++ init` with no value.
- `keyInit` / `bothInit` L57, L61: `creationCode ++ abi.encode(args)` in constructor order (`P, root, verifier` and `curve, slh`). `bytes18` is left-aligned, as the constructor decoder expects. `ownerOf` and `ensure` use the same order.
- `safeAt` L87-89: the salt equals `SafeProxyFactory.sol:54`, the code hash equals L29, and CREATE2 runs in the proxy factory (L32). `proxyCreationCode()` is read from that same factory.
- `curveOf`: the ABI is `(uint256,uint256,uint176)`. `getSigner` and `createSigner` use the same four-word constructor encoding, and `createSigner` asserts equality (L56) before our `require` (L119).
- `initializer` L82: same order and types as `Safe.setup` (L95-104), canonical encoding.
- Verifier init header: copies 0x2d3d = 11581 bytes from offset 0x1a = 26, giving 11607; it reads no state.

**2. Front-running**
- `put`, `ensureKey`, `ensure`: every target is CREATE2 of fixed, state-independent init code with no selfdestruct, so code at the address is the expected code. Each is skipped if present. Pre-funding an address does not block CREATE2.
- `safe_`, `make`, `makePlain`: the address commits to all eight `setup` arguments (whole calldata hashed), `n`, the singleton and the proxy factory. Nothing is left free.
- A proxy cannot exist there uninitialised: the initializer is non-empty, a failed call reverts the creation (`SafeProxyFactory.sol:36-43`), and a codeless singleton is refused (L27).
- `createChainSpecificProxyWithNonce` hashes 96 bytes and `createProxyWithCallback` hashes the nonce (L92), so neither can land on the address.
- `setup` cannot be called twice (`OwnerManager.sol:31`).
- The only front-run effect is the missing event (L-3).

**3. `put()`**
- No deployer on the chain: `ok` is true, there is no code, and it reverts "not made".
- Out of gas or a reverting init inside the deployer: CREATE2 returns 0, the deployer reverts, `ok` is false. With the real deployer, `ok == true` with no code cannot happen.
- Ignoring the returned address loses nothing, because the address is a function of (deployer, salt, init hash).
- EIP-3860: 11,607 < 49,152. EIP-170 for the verifier: 11,581 < 24,576.

**4. Constants**
- `VERIFIERS` is 2^168. `P256.sol:153-154` reads the precompile from the top 16 bits (`0x0100`) and the fallback from the low 160 (zero). The proxy and singleton pack and unpack 22 bytes consistently (Proxy L71-76, Singleton L35-37).
- Empty `0x100` is treated as invalid (L-2).
- RIP-7212 and EIP-7951 share the address and the input/output format. Gas differs (3450 vs 6900), but the signer forwards all gas. EIP-7951's stricter input checks only remove corner-case acceptances.
- A wrong or lax `0x100` on some chain voids only the P-256 half there; the chain-bound leanSPHINCS half is still required (`BothSigner.sol:29, 45`).
- High-s P-256 signatures are accepted (`WebAuthn.sol:327`); this is harmless under the Safe nonce.
- From memory, the four Safe addresses are the canonical proxy factory 1.4.1, SafeL2 1.4.1, CompatibilityFallbackHandler 1.4.1 and passkey factory v0.2.1; `0x4e59…` is the Arachnid deployer.
- If one is missing: no deployer means "not made"; no curve factory or proxy factory means the views revert; no SafeL2 means "Singleton contract not deployed"; no handler is I-1.

**5. Setup**
- `setupOwners` accepts a codeless owner (L41) and nothing else writes owners without a Safe transaction.
- With `to = 0`, `setupModules` only writes the sentinel (ModuleManager from memory; `plain()` L302-303 asserts no modules on a fork).
- `payment = 0`, so a pre-funded address pays nobody.
- A codeless owner cannot approve: the high-level 1271 call reverts.

**6. Cross-chain**
- No chain id is in any init code; `slhHash` and Safe's domain read it at run time.
- The whole address tree is hash-bound, with no key-held authority anywhere, so the same address means the same code on any EVM-equivalent chain.
- SafeL2 is used everywhere, mainnet included, so there is no L1/L2 split.
- A stranger can deploy "your" Safe on another chain only with your owner (but see L-4).
- Chains with another CREATE2 rule, or pre-Shanghai/Cancun: everything fails closed.

**7. Events:** see L-3. `owner` and `safe` in a genuine event are always right for the given arguments.

**8. Reentrancy:** no storage. No external call in `make()` reaches untrusted code: the constructors only set immutables, and `setup` with `to = 0` and `payment = 0` calls nothing.

**9. Swap flow:** nobody can put other code at the BothSigner, key, curve or verifier addresses. Missing pieces only mean "no" until anyone deploys them. Hazards are L-1 and L-4.

## Not covered
- Nothing was executed. The pinned hashes, the two deployed addresses, selector `0xf2fd7e98` and the cut hex were not recomputed.
- The factory's own runtime size against EIP-170 was not measured (it is deployed, so it fit).
- Read from memory, not from the files: the deployer bytecode, ModuleManager, FallbackManager, SafeL2, and whether each canonical contract exists on a given chain.
- Out of scope here: BothSigner, LeanKey and the verifier beyond what the factory relies on; the app, indexer and device firmware; each chain's `0x100` implementation.