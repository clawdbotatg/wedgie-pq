## Summary
- I found no on-chain way to take or freeze funds on Ethereum or Base: every Safe action that moves value or changes control needs both keys, and replay across nonce, Safe, chain and owner is closed. Nothing Critical or High.
- The remaining risks sit at the edges: decoy Safes via the factory's `Made` log (W-1), a signer-firmware property the verifier cannot enforce (W-2), a permanent dependency on the P-256 precompile at 0x100 (W-3), and per-chain owner rotation (W-4).
- By design, losing either key, or the device if both live in it, loses the funds forever; there is no recovery path.
- A plain ETH send costs about 330–380k gas by my estimate; no gas-cap or calldata-floor problem.
- Verdict: the contracts are fit to rely on for these two chains once W-1 and W-2 are settled and the five tests in W-5 pass. I ran nothing; the verifier bytecode, `lsp.c`, the app and SafeL2 were not in view.

## Findings

**W-1 · Medium if any client finds Safes from logs, otherwise Info · `Made` is not a registry: anyone can emit it with a victim's topics**
`SphincsSafeFactory.sol:43`, `:133-138`; `SafeWebAuthnSignerFactory.sol:51-59`. On-chain behaviour CONFIRMED; impact SUSPECTED (app not shown).

`make` is permissionless and takes no proof of key possession. Only `x` and `seed` (P) are indexed; `y` and `root` are not, and no point validation happens anywhere.

Attack, once the victim's public keys are on chain:
1. `make(x', y', P, root', n)` with the attacker's own P-256 key and a leanSPHINCS key that reuses the victim's public seed P. The `seed` topic matches; the Safe is fully the attacker's. (The factory accepts any 18 bytes; I assume, without `lsp.c`, that a keygen can choose P.)
2. `make(x, y, P', root', n)`: the `x` topic matches; spending needs the victim's P-256 and the attacker's PQ key, so deposits are hostage.
3. `make(x, p − y, P, root', n)`, p the P-256 field prime: both topics match. Nobody can sign for −Q classically, so deposits are frozen; a P-256 forger takes them.

A client that lists "my Safes" by filtering `Made` on either or both topics shows the decoy as a deposit address.

Fix (client side; the contracts cannot authenticate this):
```ts
// never: getLogs({topics:[MADE, x, P]}) and trust log.safe
for (let n = 0; n < MAX_N; n++) {
  const safe = safeOf(x, y, P, root, n);          // derived locally from the device's own four values
  if ((await provider.getCode(safe)) !== "0x") mine.push(safe);
}
// if logs are used at all: require(log.y === y && log.root === root && log.safe === safeOf(x, y, P, root, log.n))
```
Settling test:
```solidity
function test_a_decoy_shares_both_topics() public {
    if (!on()) return;
    (uint256 x, uint256 y) = vm.publicKeyP256(KEY);
    (bytes18 p, bytes18 root,) = lsp(seedOf("victim"), bytes32(0));
    SphincsSafeFactory f = new SphincsSafeFactory();
    (, address real) = f.make(x, y, p, root, 0);
    uint256 FP = (0xffffffff00000001 << 192) + (1 << 96) - 1;
    vm.recordLogs();
    (, address decoy) = f.make(x, FP - y, p, bytes18(keccak256("attacker root")), 0);
    Vm.Log[] memory l = vm.getRecordedLogs();
    Vm.Log memory m = l[l.length - 1];
    assertEq(m.topics[1], bytes32(x)); assertEq(m.topics[2], bytes32(p));   // same topics as the real one
    assertTrue(decoy != real && decoy.code.length != 0);
}
```

**W-2 · Low as SUSPECTED; High for the PQ half if the test fails · two different WOTS+C signatures under one address give a third party a forgery**
`LeanSphincs.sol:269-279` (digits depend on the 4-byte counter; only the sum is checked), `:637,:643,:649`; `Sphincs.t.sol:30-31,54-62,142`. SUSPECTED: the signer `mp/lsp/lsp.c` is not shown.

Each hypertree one-time key must sign one value, with one counter, ever. Prior-review note (d) is harmless only while that holds. It breaks if the device picks the counter non-deterministically, or if a signature computed over a glitched subtree root becomes public (calldata of a reverted transaction is public).

With two digit vectors d, d′ under one key, an attacker holds each chain at min(dᵢ, d′ᵢ). He can then sign the root of a tree of his own by grinding the counter and his tree. My rough estimate is about 2³² hash trials per forged node; I did not compute it exactly. The result is a PQ-half forgery for any message, leaving the Safe on P-256 alone.

Fix:
```c
/* signer: counter = smallest c with digit sum 340, a pure function of (key, address, M);
   and before any byte leaves the device (function name hypothetical): */
if (!lsp_verify(pk, msg36, sig)) { memset(sig, 0, LSP_SIG_LEN); return LSP_ERR_FAULT; }
```
```ts
// app: never broadcast a signature that fails locally
if ((await both.isValidSignature(hash, encode(a, b))) !== "0x1626ba7e") throw new Error("do not publish");
```
Test T5 below settles it.

**W-3 · Low · the P-256 half depends forever on a precompile at 0x100, and the fork test hides its absence**
`SphincsSafeFactory.sol:37-38`; `P256.sol:120-130,153-166`; `Sphincs.t.sol:335-344`; `foundry.toml:6`. The dependency is CONFIRMED; the test claim is SUSPECTED.

- `VERIFIERS` sets no fallback verifier. An empty account at 0x100 returns success with no data, which reads as false (`P256.sol:124`). On any chain without P256VERIFY at 0x100, the same-address Safe can be created but can never sign.
- If a chain ever changes that precompile, the Safe is frozen there with no exit, because the exit itself needs the P-256 half.
- A chain where 0x100 returns a 32-byte 1 for anything would void the P-256 half. I did not check other chains.
- With `evm_version = "cancun"` I expect the local EVM to have no precompile at 0x100. `p256()` then etches Daimo's contract, so the deployed precompile-only configuration is never exercised and the logged gas includes Daimo's cost.

Fix (test only): never etch on the two target chains.
```solidity
if (block.chainid == 1 || block.chainid == 8453) {
    require(P256.code.length == 0 && realP256(), "run with the chain's own rules (e.g. --evm-version osaka): no P256VERIFY at 0x100");
} else p256();
```
Test T4 settles it.

**W-4 · Low · owner rotation is per chain; the address stays bound to the original keys everywhere else**
`SphincsSafeFactory.sol:79-90,133-138`; `OwnerManager.sol:99-112`. CONFIRMED (design).

The Safe address commits to the first owner. Suppose the PQ key is rotated on Ethereum because it leaked or neared its limit. On every chain where the Safe is not yet deployed, or not yet rotated, anyone can deploy it with the old owner. Whoever holds the old keys then spends whatever arrives there. `slhHash`'s chain id does not help, because the old keys sign fresh for that chain.

Fix (procedure plus client check): on rotation, deploy and rotate on every supported chain, or retire the address.
```ts
const owners = await safe.getOwners();                      // per chain, before showing a receive address
if (owners.length !== 1 || owners[0] !== currentOwner) warn("this address is still on old keys on this chain");
```

**W-5 · Info · the five most valuable missing tests**
Helper assumed: `both(o, seed, h)` returns `packed(o, abi.encode(curve(KEY, h), lspSig(seed, BothSigner(o).slhHash(h))))`.

T1. Gas sweep on the full path (`test_low_gas` stops at LeanKey):
```solidity
function test_gas_sweep_full_path() public {
    if (!on()) return;  /* make Safe s with owner o, fund it, h = hashOf(...), sigs = both(o, seed, h) */
    bytes memory call = abi.encodeCall(ISafe4.execTransaction, (TO, 0.25 ether, "", 0, 0, 0, 0, address(0), payable(0), sigs));
    uint256 need;
    for (uint256 g = 100_000; g < 700_000; g += 997) {
        uint256 snap = vm.snapshotState(); uint256 had = TO.balance;
        (bool ok,) = s.call{gas: g}(call);
        if (ok) { assertEq(TO.balance - had, 0.25 ether); assertEq(ISafe4(s).nonce(), 1); if (need == 0) need = g; }
        else    { assertEq(TO.balance, had);              assertEq(ISafe4(s).nonce(), 0); }   // never a burned nonce
        vm.revertToState(snap);
    }
    console.log("least gas for a send", need);
    // second half: safeTxGas = 1 to a reverting target: returns false, nonce is 1, nothing moved (the documented burn)
}
```
T2. Messages through the fallback handler, and the Safe's other signature branches (no test touches them):
```solidity
function test_message_needs_both_keys() public {
    if (!on()) return;  /* make s, o */
    bytes32 d = keccak256("an order");
    bytes32 mh = IHandler(HANDLER).getMessageHashForSafe(s, abi.encode(d));
    assertEq(I1271(s).isValidSignature(d, both(o, seed, mh)), bytes4(0x1626ba7e));
    vm.expectRevert(); I1271(s).isValidSignature(d, packed(o, abi.encode(curve(KEY, mh), hex"")));           // P-256 alone
    vm.expectRevert(); I1271(s).isValidSignature(d, packed(o, abi.encode(curve(KEY, mh), lspSig(seed, mh)))); // PQ not tied
    vm.expectRevert(); I1271(s).isValidSignature(d, "");                                                      // not pre-approved
    bytes memory pre = abi.encodePacked(uint256(uint160(o)), uint256(0), uint8(1));                           // v = 1
    vm.expectRevert(bytes("GS025")); exec(ISafe4(s), TO, 0.25 ether, "", pre);
    vm.prank(BothSigner(o).curve()); vm.expectRevert(bytes("GS030")); ISafeX(s).approveHash(mh);
    // a transaction signature is not a message signature, and the reverse
}
```
T3. The exit, and replay to Safe number 1 for both keys (only the plain key is tested today):
```solidity
function test_exit_to_a_new_owner() public {
    if (!on()) return;  /* make (x,y,p,root,0) -> o, s; o2 = f.ensure(x, y, p2, root2) */
    bytes memory add = abi.encodeWithSignature("addOwnerWithThreshold(address,uint256)", o2, 1);
    assertTrue(exec(safe, s, 0, add, both(o, seed, hashOf(safe, 0, add, s))));
    bytes memory rm = abi.encodeWithSignature("removeOwner(address,address,uint256)", o2, o, 1);
    assertTrue(exec(safe, s, 0, rm, both(o2, seed2, hashOf(safe, 0, rm, s))));     // the NEW owner proves it can sign
    bytes32 h = hashOf(safe, 0.25 ether, "", TO);
    vm.expectRevert(bytes("GS026")); exec(safe, TO, 0.25 ether, "", both(o, seed, h));
    vm.expectRevert(bytes("GS024")); exec(safe, TO, 0.25 ether, "",
        packed(o2, abi.encode(curve(KEY, h), lspSig(seed, BothSigner(o).slhHash(h)))));  // old PQ half, new owner
    // Safe number 1 of (x,y,p2,root2), same to/value/nonce: the signature made for s reverts GS024 there
}
```
T4. The real precompile, with no etch:
```solidity
function test_the_chain_has_the_precompile() public {
    if (FACTORY.code.length == 0) { vm.skip(true); return; }
    (uint256 x, uint256 y) = vm.publicKeyP256(KEY); bytes32 h = sha256("p256");
    (bytes32 r, bytes32 s_) = vm.signP256(KEY, h);
    assertEq(P256.code.length, 0);
    (bool ok, bytes memory out) = P256.staticcall(abi.encode(h, r, s_, x, y));
    assertTrue(ok && out.length == 32 && uint256(bytes32(out)) == 1, "no P256VERIFY: every Safe from this factory is frozen here");
    (ok, out) = P256.staticcall(abi.encode(bytes32(uint256(h) ^ 1), r, s_, x, y));
    assertTrue(ok && out.length == 0);
    // then the send from test_both_keys without p256(); and with s replaced by n - s: still accepted (WebAuthn.sol:327)
}
```
T5. The signer never signs two things with one WOTS+C key, and draws from the whole top tree:
```solidity
mapping(uint256 => bytes32) top; uint256 distinct;
function test_one_wots_key_one_signature() public {
    if (!ffiOn()) return;
    bytes32 seed = seedOf("reuse");
    for (uint256 i = 0; i < 2000; i++) {                                  // about 7 same-top-leaf pairs expected
        bytes32 m = keccak256(abi.encode("reuse", i));
        (bytes18 p, bytes18 root, bytes memory sig) = lsp(seed, m);
        bytes32 d0 = keccak256(abi.encodePacked(bytes18(sig), p, root, bytes2(0x0028),
            "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340", m, bytes4(0)));    // LeanSphincs.sol:603-610
        uint256 leaf2 = ((uint256(d0) >> 72) & 0x7fffff) >> 5;            // :612, :641, :646
        bytes32 w2 = keccak256(slice(sig, 4670, 652));                    // counter + 36 chain values, top layer
        if (top[leaf2] == 0) { top[leaf2] = w2; distinct++; } else assertEq(top[leaf2], w2, "one key, two signatures");
    }
    assertGt(distinct, 1900, "few top leaves in use: the 340,000 bound must be recomputed");
    // same for layer 1 keyed by the 23-bit tree (bytes 3928..4580); and sign H twice: log whether identical
}
```

**W-6 · Info · smaller points**
- `SphincsSafeFactory.sol:55,133`: the parameter `seed` is the public P, while the test's `seedOf` (`Sphincs.t.sol:50`) is the secret. An integrator who passes secret-seed bytes publishes them. Renaming it `pkSeed` changes no bytecode (no metadata, names are not in selectors).
- SafeL2 logs the full `signatures` bytes in `SafeMultiSigTransaction`, about 6.75 kB or 54k gas per send. This is from memory of SafeL2 1.4.1; the file was not provided.
- `Sphincs.t.sol:8` imports `LeanSafeFactory`, which was not provided.

## Checked and found sound

**1. Call graph for one transaction**

| Hop | Callee chosen by / when / can it change | Passed | Required | Revert, out of gas, empty, no code |
|---|---|---|---|---|
| Proxy → SafeL2 (delegatecall) | Slot 0, fixed in the CREATE2 code (`SafeProxyFactory.sol:29`). Only a both-key delegatecall transaction can rewrite it. | All calldata | — | Bubbles |
| Safe → owner (`Safe.sol:315`) | The submitter picks `r`. It is static-called before the owner check (`:331`), which is harmless. The owner set changes only by self-call. | 66-byte preimage and the bytes at offset `s` | `0x20c13b0b` | Any failure reverts the whole transaction, nonce included |
| BothSigner → `curve` (`BothSigner.sol:49`) | Immutable; the BothSigner address commits to it | `0x1626ba7e`, H, `a` | ok, 32 bytes, exact magic | All false |
| Signer proxy → singleton (`Proxy.sol:76`) | Immutable from Safe's factory constructor | Calldata ‖ x ‖ y ‖ verifiers | — | Empty return reads as false upstream |
| Singleton → 0x02, then 0x100 (`WebAuthn.sol:350`, `P256.sol:129`) | `VERIFIERS` constant, baked into the proxy address | sha256(authData ‖ sha256(clientDataJSON)), r, s, x, y | success, 32 bytes, value 1 | All false; UV flag required (`Singleton.sol:21`) |
| BothSigner → `slh` (LeanKey) | Immutable | `0x1626ba7e`, `slhHash(H)`, `b` | Same as `curve` | All false |
| LeanKey → verifier (`LeanKey.sol:34`) | Immutable; CREATE2 address of the pinned bytes | P, root, hash, 0, sig | ABI bool true | Reverts, which BothSigner reads as false |

No call in the path carries a fixed gas amount.

**2. Attack goals**
- **a. P-256 only.** Stopped at `BothSigner.sol:43`. No other Safe entry exists: there are no modules (`initializer`, factory `:82`, has `to = 0`), no guard, and `setup` cannot re-run (`OwnerManager.sol:31`).
- **b. PQ only, or a P-256 forger.** Same `&&`. The forger's other routes all fail:
  - Owner swap, module enable, handler and guard changes are self-authorized, so they go through `execTransaction`.
  - Messages through the handler reach the same `checkSignatures` (`CompatibilityFallbackHandler.sol:36`), or need `signedMessages`, which only a Safe transaction can set.
  - `approveHash` and the v=1 branch (`Safe.sol:321,343`) need BothSigner as `msg.sender`. BothSigner's only calls are two static calls to its immutables, so nobody can make it call the Safe.
- **c. Neither key.** Only the ecrecover branch (`Safe.sol:325-331`) remains. It needs a signature recovering to the BothSigner address: a 160-bit preimage, about 2⁸⁰ Grover steps. That is no weaker than 18-byte hashes.
- **d. Replay.**
  - Same Safe: nonce (`Safe.sol:167-170`).
  - Another Safe or chain: the domain separator (`:366`) changes H for both halves; `slhHash` adds chain id again.
  - Another BothSigner sharing a key: `address(this)` in `slhHash`. The P-256 half is not bound to the BothSigner, only to the Safe through H; that is enough.
  - A LeanKey-only Safe: would need `slhHash(H)` to equal a Safe transaction hash, a keccak collision across different preimage shapes.
- **e. Lock.**
  - Counterfactual griefing fails: every address commits to its configuration, the factory skips what exists (`:105,119,125`), and the other Safe-factory entry points land on other salts (`SafeProxyFactory.sol:73,92`).
  - Nothing on chain is exhaustible.
  - Gas repricing cannot brick the path because no gas is hard-coded.
  - What can lock: W-3, the owner's own guard or delegatecall transactions, and key loss.
- **f. Creation.** A Safe at the expected address necessarily ran exactly `initializer(owner)` atomically (`SafeProxyFactory.sol:36-43,54`). Sound if the client derives the address itself (see W-1).
- **g. What is signed.**
  - P-256 signs sha256(authData ‖ sha256(`{"type":"webauthn.get","challenge":"b64url(H)",…}`)). It is bound to chain, Safe and nonce through H only.
  - Origin and rpId are not checked on chain. With a phone passkey the prompt does not show H, so any page on the passkey's RP can obtain this half.
  - PQ signs `keccak256(abi.encode(DOMAIN, chainid, BothSigner, H)) ‖ 00000000`, bound to all four.
  - The device must rebuild H from all ten SafeTx fields. `operation = 1` and the refund fields (`Safe.sol:242-246`) drain a Safe as surely as `to` and `value`.

**3. Is the AND an AND everywhere?** Yes for every Safe-level action, while the Safe has one owner, threshold 1, no module, no guard and the stock handler. A Safe adopted through `ensure` must be checked for all five. On chain the two keys are linked only as public keys. Two things to check off chain:
- Neither key may be derived from the other, or a quantum attacker who recovers the P-256 key recovers both.
- If both keys live in one device, the AND is of algorithms, not of devices.

**4. Gas** (estimated from the sources, not measured)

| Item | Gas |
|---|---|
| Intrinsic: 21,000 plus about 6,596 calldata bytes (about 5,820 non-zero) | ≈117k |
| Proxy and SafeL2 wrapper, including the log | ≈73k |
| Safe hashing, nonce, storage reads, encoding the owner call | ≈19k (+17k at nonce 0) |
| BothSigner, passkey signer, P256VERIFY at 6,900 | ≈19k |
| LeanKey and verifier | ≈88k |
| ETH transfer, event, memory | ≈16k (+25k to a new account) |
| **Total** | **≈332k; range 330–380k** |

- The EIP-7623 floor is about 262k, so it does not bind.
- EIP-7825's 16.7M cap is far away. The first `make` on a chain is about 3.3M, later ones under 1M.
- Base: similar execution gas (about 3.5k less if P256VERIFY is still 3,450), plus an L1 data fee on about 6 kB of incompressible bytes.
- A rejected signature reverts the whole transaction; the sender pays.
- **Relayer and nonce.** With `safeTxGas = 0` and `gasPrice = 0`, as the tests sign, a failed inner call reverts everything (`Safe.sol:207`). No nonce can be burned, but the signature stays executable until that nonce is used. With either field non-zero, the inner call still gets at least the signed `safeTxGas` (`:197,203`), so only an under-signed value burns a nonce. This is no easier than on a normal Safe. It costs more here only in that each burn spends one PQ signature, and there is no `approveHash` path to cancel cheaply.

**5. Exit.** The owner can swap from inside the Safe with both keys. `swapOwner` does not check that the new owner can sign (`OwnerManager.sol:99-112`), so use add-then-remove as in T3. What can stop the exit:
- Either key unavailable.
- W-3 (the precompile).
- A guard, module or delegatecall the owner installed.
- A race against an attacker who holds both halves.

Unrecoverable by design:
- A lost or dead P-256 key. This includes a phone passkey whose RP domain is gone; `Sphincs.t.sol:286,324` ties it to wedgie.dev.
- A lost PQ seed.
- A lost device, if both keys live in it.
- Funds sent to the address on a chain without 0x100.

**6. Few-time limit.** One budget of 340,000 covers every chain, every Safe (plain ones too), messages and failed attempts. Nothing on chain counts it.
- A third party cannot make the device sign and cannot advance the nonce. At most he makes an inner call fail, costing one signature per grief, and none with zero gas fields. <!-- gitleaks:allow (plain English, not a seed phrase) -->
- Extra signatures per message by the key holder are harmless on chain. They only count against the budget, except in the W-2 case.
- A third party can re-encode an approval (P-256 s ↦ n−s at `WebAuthn.sol:327`; loose ABI at `BothSigner.sol:42`). It still executes once; do not key anything on signature bytes.

## Not covered
- The 11,607 bytes of `LeanSphincsCode.CODE` (hex cut): I could not check they are a build of the shown source. Rebuild upstream at 1758c48 and compare with the pin at `Sphincs.t.sol:96`.
- `mp/lsp/lsp.c` and the firmware: counter determinism, self-verify, signature counting, what is displayed, and how the two keys are generated. The "1,024 kept leaves" comment (`Sphincs.t.sol:54`) raises the question of whether the signer uses all 2¹⁸ top leaves; T5 measures it.
- The app: discovery, RPC trust, WebAuthn options.
- SafeL2, ModuleManager, FallbackManager, GuardManager and Executor sources, the on-chain code at the six constant addresses, and `LeanSafeFactory.sol`.
- The verifier's internal soundness (taken from the prior review), the precompile implementations, Base's data-availability rules, and any chain other than Ethereum and Base.