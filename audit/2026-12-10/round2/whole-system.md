## Summary
- I found no way to move funds with fewer than both keys, and no replay path; every route into the Safe ends at `BothSigner.sol:45`. This is traced from the text only: nothing was run, and the verifier hex is cut.
- The real exposure is losing access, not theft. The Safe is 1-of-1, its owner needs both keys and precompile 0x100, and there is no fallback or recovery (F2).
- One thing must be confirmed in the device signer before trusting the post-quantum half (F1): a one-time key must never appear with two different counters or values. The chain accepts any counter, and every signature is public forever.
- Before relying on it: fix the fork test that hides a missing precompile (F3), have the app derive addresses itself and prove a signature before showing a deposit address (F4), and add the five tests in F5.
- A send costs about 325k gas (about 370k for the first send to a new address); no gas cap is near.

## Findings

**F1 — High if present, SUSPECTED (cannot be decided from these files): the signer must be deterministic per one-time key**
- **Where:** `LeanSphincs.sol:271-279` (the 4-byte counter is read from the signature; the only condition is digit sum = 340), `:637-651`; `Sphincs.t.sol:54` ("the wedgie's way") shows the signer is custom.
- **What is wrong:** Note (d) is harmless only if the device always uses the same counter for the same one-time key. Upper-layer WOTS keys are reused constantly (2^18 top leaves, up to 340,000 signatures). If two published signatures show one WOTS key with two different digit vectors, anyone learns each chain at the lower of the two positions.
- **Attack:** The attacker grinds their own subtree root and counter until its digits dominate that minimum, grafts their own subtree, and forges the post-quantum half for any message (grinding R to route there takes at most 2^23 tries). The Safe is then P-256-only, which is nothing against a quantum attacker. <!-- gitleaks:allow (plain English, not a seed phrase) -->
- **Triggers:** a random counter start, a racing or parallel counter search, or a faulted subtree root that still leaves the device. A failed transaction's calldata is as public as a successful one.
- **Fix (device and app):** take the counter as the smallest value from 0, verify every signature on the device before output, and never broadcast one that fails `eth_call`.
- **Test that settles it** (cheaper as a C test in `lsp.c`; 1,500 signatures give about 4 pairs sharing a top leaf):
```solidity
function test_one_time_keys_never_sign_two_things() public {
    if (!ffiOn()) return;
    uint256 N = 1500; uint256[] memory top = new uint256[](N); bytes32[] memory upper = new bytes32[](N);
    for (uint256 i; i < N; i++) {
        bytes32 m = keccak256(abi.encode("m", i));
        (bytes18 p, bytes18 root, bytes memory sig) = lsp(seedOf("one"), m);
        bytes32 d0 = keccak256(abi.encodePacked(bytes18(sig), p, root, bytes2(0x0028),
            "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340", m, bytes4(0)));   // LeanSphincs.sol:603-610
        top[i] = (uint256(d0) >> 77) & 0x3ffff;                           // top-tree leaf (:612,:641,:646)
        upper[i] = keccak256(slice(sig, 4670, 976));                      // top WOTS (counter + 36 values) + path
        for (uint256 j; j < i; j++) if (top[j] == top[i]) assertEq(upper[j], upper[i]);
    }
    // same idea one layer down: equal (d0>>72)&0x7fffff  =>  bytes [3928,4670) equal
}
```

**F2 — Low, CONFIRMED (by design; permanent when it happens): three single points of permanent freeze**
- **Where:** `SphincsSafeFactory.sol:38` (no fallback verifier), `:82` (one owner, threshold 1, no module); `P256.sol:155-166`; `BothSigner.sol:45`.
- **What is wrong:** Any one of these makes every future signature fail, and the only exit (`swapOwner`, `OwnerManager.sol:99`) itself needs a valid signature:
  - the P-256 key is lost (chip dies, passkey deleted);
  - the post-quantum seed is lost;
  - 0x100 stops answering as P-256 verify, or never did on that chain. The Safe address is the same on every chain, so a deposit on a chain without the precompile is frozen there.
- **Failing input:** any signature after `0x100` returns empty: `P256.sol:124` is false, `BothSigner.sol:52` is false, the Safe reverts GS024, forever.
- **Fix:** nothing on chain (immutable). In the app, show a deposit address only on chains 1 and 8453, and only after a live probe (F4). When rotating owner, make the swap prove the new owner can sign, in one MultiSendCallOnly batch signed by the current keys:
```solidity
// 1. safe.swapOwner(address(1), oldOwner, newOwner)
// 2. safe.checkNSignatures(keccak256(probe), probe, packed(newOwner, abi.encode(aNew, bNew)), 1)  // reverts the swap if newOwner can't sign
```
- If you want survivable loss, add a second owner or a time-locked recovery module while both keys work. Either weakens the AND, so it is your call.

**F3 — Low, CONFIRMED: the fork test passes where real Safes cannot sign**
- **Where:** `Sphincs.t.sol:335-344` against `SphincsSafeFactory.sol:38`.
- **What is wrong:** When 0x100 does not answer, `p256()` etches Daimo's contract there and carries on. Production has no fallback, so a green run does not show a real Safe can sign on that chain or block.
- **Fix:**
```solidity
if (ok && out.length == 32 && uint256(bytes32(out)) == 1) return;
require(block.chainid != 1 && block.chainid != 8453, "0x100 is not P-256 here: real Safes are frozen");
vm.etch(P256, DAIMO.code);
```

**F4 — Low, CONFIRMED on chain (impact depends on the app, not seen): `Made` logs can be forged for a victim's topics; the factory accepts keys that can never sign**
- **Where:** `SphincsSafeFactory.sol:43`, `:133-138`; `SafeWebAuthnSignerFactory.sol:51-59` (no curve check).
- **What is wrong:**
  - Only `x` and `seed` (P, which is public) are indexed. Anyone can call `make(x_victim, y', P_victim, root', n)` and emit a log matching both victim topics that points at a different Safe. With `y'` wrong, nobody can ever spend from it. If an app filters on `seed` alone, the attacker uses their own P-256 key and their own root under the victim's P and fully controls the listed Safe.
  - `Made` is not emitted when someone created the Safe first (`:137`, shown at `Sphincs.t.sol:419`), so a log indexer misses real Safes.
  - A mistyped `y` or `root`, or a passkey that does not set the user-verification flag (`SafeWebAuthnSignerSingleton.sol:21`), gives a Safe that takes deposits and never signs.
- **Fix (app):** compute `safeOf` locally from the device's own four values and ignore logs and returned addresses. Before showing an address, require `BothSigner(owner).verify(probe, abi.encode(a, b)) == true` by `eth_call` with real signatures; this costs one post-quantum signature.
- **Test:** `vm.prank(0xBAD); (, address dead) = f.make(x, y ^ 1, p, bytes18(uint144(root) ^ 1), 0);` then assert the recorded `Made` has `topics[1] == bytes32(x)`, `topics[2] == bytes32(p)` and `dead != f.safeOf(x, y, p, root, 0)`.

**F5 — Low, CONFIRMED: test gaps**
- No negative test of the whole path under low gas, of the message path, or of an attacker who has fully broken one half.
- `BothSigner`'s creation code and the two published addresses are not pinned (`:96-98` pin only the verifier and LeanKey).
- `:450-453` use a bare `expectRevert`.
- The comments at `:114` ("any bit") and `:130` ("anywhere") overstate: 16 bit positions per half, and 283 of 45,168 bits.

The five most valuable missing tests:
```solidity
// 1. One half fully broken: the other is still needed, on every Safe route.
function test_one_half_broken() public { /* make safe s, owner o, h, a, b as in test_both_keys */
    bytes memory YES = hex"631626ba7e60e01b5f5260205ff3";               // returns 0x1626ba7e to anything
    uint256 snap = vm.snapshotState();
    vm.etch(owner.curve(), YES);                                         // a P-256 forger
    vm.expectRevert("GS024"); exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(hex"", hex"")));
    vm.expectRevert("GS024"); exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(hex"", raw)));
    vm.expectRevert("GS025"); exec(safe, TO, 0.25 ether, "", abi.encodePacked(uint256(uint160(o)), uint256(0), uint8(1)));
    vm.expectRevert("GS030"); ISafeX(s).approveHash(h);
    vm.expectRevert("GS200"); safe.setup(owners, 1, address(0), "", address(0), address(0), 0, payable(0));
    vm.expectRevert("GS104"); ISafeX(s).execTransactionFromModule(TO, 1, "", 0);
    vm.expectRevert();        I1271(s).isValidSignature(h, packed(o, abi.encode(hex"", hex"")));
    assertTrue(exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(hex"", b))));   // documents: PQ alone then decides
    vm.revertToState(snap); vm.etch(owner.slh(), YES);                   // the PQ check broken
    vm.expectRevert("GS024"); exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(curve(0xB0B, h), hex"")));
}
// 2. Whole send under every gas amount: all or nothing.
function test_low_gas_whole_send() public { /* call = execTransaction(TO, .25 ether, "", 0,0,0,0,0,0, sigs) */
    uint256 snap = vm.snapshotState();
    for (uint256 g = 60_000; g < 600_000; g += 1_877) {
        vm.revertToState(snap); uint256 had = TO.balance;
        (bool ok,) = address(safe).call{gas: g}(call);
        if (ok) { assertEq(TO.balance - had, 0.25 ether); assertEq(safe.nonce(), 1); }
        else    { assertEq(TO.balance, had);              assertEq(safe.nonce(), 0); }
    }   // repeat with safeTxGas = 50_000 to a gas-burning target: nonce moves only if the target got >= 50_000
}
// 3. Signed messages (EIP-1271 through the fallback handler) need both keys too.
function test_message_needs_both() public {
    bytes32 d = keccak256("a dapp's digest");
    bytes32 mh = IHandler(HANDLER).getMessageHashForSafe(s, abi.encode(d));
    bytes memory ok_ = packed(o, abi.encode(curve(KEY, mh), sigOf(seed, owner.slhHash(mh))));
    assertEq(I1271(s).isValidSignature(d, ok_), bytes4(0x1626ba7e));
    vm.expectRevert("GS024"); I1271(s).isValidSignature(d, packed(o, abi.encode(curve(KEY, mh), hex"")));
    vm.expectRevert("GS024"); I1271(s).isValidSignature(d, packed(o, abi.encode(aTx, bTx)));    // a transaction's signatures
    vm.expectRevert("GS024"); I1271(s1).isValidSignature(d, ok_);                               // sibling Safe, same owner
    vm.expectRevert("Hash not approved"); I1271(s).isValidSignature(d, "");
}
// 4. Replay matrix for the two-key owner on the fork.
function test_replay() public { /* (a,b) for Safe 0 at nonce 0 */
    vm.expectRevert("GS024"); exec(ISafe4(s1), TO, 0.25 ether, "", packed(o, abi.encode(a, b)));   // Safe n=1, same owner
    vm.chainId(block.chainid + 1); bytes32 h2 = hashOf(safe, 0.25 ether, "", TO);
    vm.expectRevert("GS024"); exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(curve(KEY, h2), b)));  // old PQ half, new chain
    vm.chainId(block.chainid - 1);
    // rotate to both2 = f.ensure(x, y, p2, root2) with both keys; then at the new nonce:
    vm.expectRevert("GS026"); exec(safe, TO, 0.25 ether, "", packed(o, abi.encode(a3, b3)));       // the old owner, freshly signed
    vm.expectRevert("GS024"); exec(safe, TO, 0.25 ether, "", packed(both2, abi.encode(a3, b3)));   // the old PQ key under the new owner
}
// 5. What is deployed is this source, and the precompile is native.
function test_deployed_is_this() public {
    require(block.chainid == 1 || block.chainid == 8453);
    /* the P256 probe from p256(), with no etch: must pass */
    SphincsSafeFactory f = new SphincsSafeFactory();
    assertEq(f.verifier(), 0x141120F50842B1334d7237d300cc5Dd003eA28cD);
    assertEq(0x5851516b5f65f1fDE632568F0dc6e35F81A8cc44.codehash, address(f).codehash);
    assertEq(f.verifier().codehash, keccak256(deploy(LeanSphincsCode.CODE).code));
    assertEq(keccak256(type(BothSigner).creationCode), /* pin, in two halves */);
    /* pin codehash of SAFE_L2, SAFE_FACTORY, HANDLER, CURVE_FACTORY and its SINGLETON() */
}
```

**F6 — Info, CONFIRMED: signature bytes are not unique**
- P-256 high-s is accepted (`WebAuthn.sol:327` uses the allow-malleability call), `abi.decode` at `BothSigner.sol:44` and the Safe's offset `s` are not canonical, and notes (c) and (d) apply.
- The Safe is unaffected because it is nonce-based. Never key anything on these signature bytes.

**F7 — Info: the comment at `BothSigner.sol:5` is wrong for phones**
- A phone passkey is normally cloud-synced, so it can be copied out. That is also the only recovery path for the P-256 half.
- On chain, the P-256 half checks only the challenge and the UV flag (`WebAuthn.sol:325-327`), not origin or rpId.
- If the post-quantum check ever fails open, the floor is "a blind passkey on a web origin".

**F8 — Info: the route that needs neither key**
- The Safe's ecrecover branch (`Safe.sol:322-331`) accepts any secp256k1 key whose address equals the owner's. That is about 2^160 work classically and about 2^80 Grover steps; it is generic to Ethereum and not specific to this code.

## Checked and found sound

**1. Call graph** (STATICCALL from hop 2 down)
1. **Proxy → SafeL2 (delegatecall).** The singleton is in slot 0, set once (`SafeProxy.sol:28`) and committed in the Safe address (`SafeProxyFactory.sol:29,54`). It changes only by a Safe transaction.
2. **Safe → `r.isValidSignature(bytes,bytes)`.** The callee is the `r` word, chosen by the submitter and checked against owners only afterwards (`Safe.sol:290,315,331`). It receives the 66-byte preimage and the dynamic part, and must return `0x20c13b0b`. Revert, out of gas, short return or no code reverts the whole transaction and undoes `nonce++`.
3. **BothSigner → `curve`, `slh`.** Both are immutables (`BothSigner.sol:19-25`), committed in its CREATE2 address (factory `:60-62`), which is committed in the Safe address through the initializer (`:79-90`). The call is `0x1626ba7e(hash, a)` and `0x1626ba7e(slhHash(hash), b)`. It needs success and exactly 32 bytes equal to the magic value; anything else, including no code, is false and ends in GS024 (`:50-52`).
4. **Curve proxy → singleton (delegatecall).** The singleton is an immutable made in the passkey factory's constructor (`SafeWebAuthnSignerFactory.sol:29`). The proxy appends 32+32+22 = 86 bytes, and the singleton reads −86, −54, −22: these agree. No code gives an empty return, which is false.
5. **Singleton → 0x02 and 0x100.** 0x02 is hard-coded and a failure reverts (`WebAuthn.sol:350`). 0x100 comes from `VERIFIERS`; it takes 160 bytes and must return exactly 32 bytes equal to 1 (`P256.sol:120-130`). Empty is false, and there is no fallback.
6. **LeanKey → verifier.** The verifier is an immutable, at the CREATE2 address of the pinned init code (factory `:51-58`). The call is `verify(P‖0, root‖0, hash, 0, sig)`. No code or a short return reverts, which BothSigner sees as false.

No hop has a fixed gas amount, and no hop turns a failure into a yes.

**2. Attack goals**
- **a. P-256 only:** stopped at `BothSigner.sol:45`, second term, then `LeanKey.sol:34`.
- **b. Post-quantum only, including a P-256 forger:** the forger still needs a post-quantum signature of `slhHash(h)`.
  - `v=1` needs `msg.sender == BothSigner` or `approveHash` by it (`Safe.sol:321,343`). BothSigner's only outgoing calls are two STATICCALLs to fixed addresses, so it can never be the sender of a state change.
  - Re-running setup hits GS200 (`OwnerManager.sol:31`).
  - Owner, module and handler changes are self-calls, so they need `execTransaction`.
  - The handler path ends in `checkSignatures` (`CompatibilityFallbackHandler.sol:36`) or in `signedMessages`, which only a Safe transaction sets.
  - No module or guard is installed (`to = 0`, factory `:82`).
- **c. Neither key:** only F8.
- **d. Replay:**

| Target | What stops it |
|---|---|
| Same Safe | nonce in the hash (`Safe.sol:167`) |
| Sibling Safe of the same owner | Safe address in the domain separator (`:366`) |
| Other chain | chain id in the Safe hash and again in `slhHash` (`BothSigner.sol:29`) |
| Other BothSigner sharing the post-quantum key | `address(this)` in `slhHash` |
| Other BothSigner sharing the P-256 key | the hash names one Safe, and that Safe's owner needs its own post-quantum key |
| Plain LeanKey Safe, same key | it signs a 66-byte-preimage hash, BothSigner a 128-byte one; crossing needs a keccak collision |

  Signed messages have no nonce and stay valid while the owner is unchanged (standard Safe).
- **e. Lock:** see F2. Counterfactual addresses cannot be griefed, because every address commits to its init code and arguments, each piece is created only if absent, and a failed CREATE2 can be retried. There is no on-chain state to exhaust and no selfdestruct on the path.
- **f. Creation:** a Safe at `safeOf()` is exactly this setup, because the salt is the initializer hash plus `n` and the initializer runs at creation (`SafeProxyFactory.sol:36-43,54`). A Safe made before its owner has code is unusable, not takeable. This holds on chains with canonical Safe contracts; logs are covered in F4.
- **g. What each key signs:**
  - P-256 signs a WebAuthn assertion whose challenge is the Safe hash. It is bound to chain, Safe and nonce, but not to BothSigner or origin.
  - The post-quantum key signs `keccak256(abi.encode(DOMAIN, chainid, BothSigner, safeHash)) ‖ 00000000`. It is bound to chain (twice), BothSigner, Safe and nonce.
  - The device must build both hashes from the transaction itself. A device that signs a host-supplied 32 bytes can be handed `slhHash` of anything.

**3. The AND**
- It holds for every Safe action; I found none that needs fewer than both.
- Only public keys are on chain. `x, y` are public from deployment, so the P-256 half is worth nothing against a quantum attacker from day one, as intended.
- `Made` publicly links the two keys.

**4. Gas** (estimate, not run; the SafeL2 log figure is from memory, since that file is not included)
- Calldata is 6,596 bytes, about 5,820 non-zero. Intrinsic cost is about 117k.
- Execution is about 205–215k: verifier 83k, SafeL2's log of the 6.2 kB signatures about 55k, the P-256 path about 16k, the rest cold accesses and copies.
- Total is about 325k; add 17k for the first nonce and 25k for a new recipient.
- The EIP-7623 floor is 21,000 + 10 × (776 + 4 × 5,820) ≈ 261.6k. It does not bind on success, but every failed attempt pays at least that.
- The 16.7M cap leaves about 50× headroom; `make` first on a chain is about 3.3M.
- On Base, execution is the same and the fee is mostly L1 data for about 5.9 kB that does not compress.
- **Nonce burn:** with `safeTxGas = 0` and `gasPrice = 0`, an inner failure reverts (GS013, `Safe.sol:207`) and nothing is burned. Otherwise the inner call is guaranteed `safeTxGas` (`:197`) and a failure burns the nonce. This is the same mechanics as any Safe; here it also costs one of the key's signatures.

**5. Exit**
- The owner can `swapOwner` to a new owner contract with both current keys (recipe in F2).
- What stops it: either key lost, 0x100 gone, a wrong new owner (the Safe checks nothing), or an attacker who can forge both halves getting there first (there is no delay).
- Unrecoverable by design: loss of the P-256 key, loss of the post-quantum seed, or loss of the device when the P-256 key is its chip key.

**6. The 340,000 limit**
- The budget is per key, shared across every Safe, both chains, plain and two-key use, and every signed message.
- Nobody but the host can make the device sign. Reverted or re-priced outer transactions do not invalidate a signature, and third parties cannot advance the nonce.
- Whether an attacker benefits from several signatures of one message is F1.

**Formulas re-derived**
- `at()` and `safeAt()` match the deployer and `SafeProxyFactory.sol:29,54`.
- The signature layout sums to 5,646 bytes (18 + 3,168 + 3 × 652 + 90 + 90 + 324).
- The digest preimage is 132 bytes.
- The init code prefix is 26 bytes and the runtime is 0x2d3d = 11,581 bytes.

**Where the notes and the code disagree**
- `BothSigner.sol:5` (F7).
- The test's P-256 path against production (F3).
- The two test comments in F5.
- The deployed singleton is SafeL2, whose own `execTransaction` wrapper is not in the files.

## Not covered
- `LeanSphincsCode` hex is cut: I could not check its bytes, its hash, or the two deployed addresses.
- `mp/lsp/lsp.c` and the app were not seen. That leaves open:
  - F1;
  - whether "the 1,024 kept leaves" (`Sphincs.t.sol:54`) restricts which leaves are used, which would void the 340,000 figure;
  - whether the post-quantum seed is derived from anything a P-256 break reveals;
  - what the device displays.
- SafeL2, ModuleManager, FallbackManager, SelfAuthorized and ISignatureValidator are not in the files; I relied on Safe 1.4.1 as I know it.
- That 0x100 is P-256 verify on Ethereum (Fusaka) and Base, and its price, are from memory.
- `Sphincs.t.sol:8` imports `LeanSafeFactory.sol`, which was not provided.
- The verifier's internals were left to the prior review.