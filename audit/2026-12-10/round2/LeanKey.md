## Summary
- I found no way to get a yes out of LeanKey without a real signature by that key over exactly that hash. Encoding, key bytes, gas, return data, a missing verifier and a look-alike verifier all fail closed. Nothing Critical, High or Medium.
- Two Low items concern how it is used, not the 36 lines: only the address proves a LeanKey is real, and `makePlain` is one key with no second factor and no recovery on an unaudited verifier.
- Before funding: derive every address yourself, run one no-op Safe transaction first, and use one seed for one purpose. Prefer `make` over `makePlain` for large sums.
- I could not run anything. Compiler-behaviour claims, the pinned hashes and the two deployed addresses are reasoned from the text only; the tests to settle them are given.
- Where your notes differ from the code: solc 0.8.28 emits no `extcodesize` check for this call (LK-4), and Safe forwards 63/64 of its gas, not all of it. Neither changes an outcome.

## Findings

**LK-1 · Low · CONFIRMED · Getters do not prove a LeanKey is real; only its address or runtime code does**
`LeanKey.sol:12-20`, `SphincsSafeFactory.sol:56-58`, `BothSigner.sol:20-25`
- What is wrong: the constructor accepts any `verifier_`. Any contract can also answer `P()`, `root()` and `verifier()` with whatever it likes. On chain this is harmless, because `keyInit` puts the verifier address into the init code, so a LeanKey with another verifier is at another address.
- Attack:
  1. Attacker deploys `LeanKey(P_victim, root_victim, yesVerifier)`.
  2. Attacker gets it installed as owner, either through the "swap its owner for this one" flow (`SphincsSafeFactory.sol:116`) or by handing over a ready-made Safe.
  3. Victim checks `owner.P()` and `owner.root()` against the device; they match.
  4. Attacker spends with any 5,646 bytes.
  The same applies to a BothSigner whose `slh()` is such a contract.
- Fix: no contract change; making `verifier` a constant would not close this either. Tooling must check by derivation, never by getters:
```solidity
require(owner == factory.keyOf(P, root), "not this key's contract");            // plain
require(owner == factory.ownerOf(x, y, P, root), "not these keys' contract");   // both
```
Comparing `owner.codehash` with a locally built `new LeanKey(P, root, factory.verifier())` (as `Sphincs.t.sol:406` does) is equally sound, because immutables are in the runtime code.

**LK-2 · Low · CONFIRMED (design) · `makePlain`: no second factor, no recovery, no possession check**
`SphincsSafeFactory.sol:55, 79-83, 111-114, 141-146`, `LeanKey.sol:33-35`
- What is wrong: a plain Safe has one owner, threshold 1, no module. Three consequences:
  - A flaw in the verifier (its own README says not audited yet) is a total loss with nothing to pause. In `make` the attacker still needs the P-256 key.
  - Nothing proves the device can sign for `(seed, root)` at creation.
  - The factory names the public half P `seed` (lines 55, 111, 141), while the tests use `seed` for the 32-byte secret (`Sphincs.t.sol:49-56`).
- Failing input: `makePlain(root, P, 0)` (halves swapped), one wrong hex digit, or the first 18 bytes of the secret seed passed as `seed`. All succeed, and the Safe can never be spent. The last also publishes 144 bits of the secret.
- Fix: no contract change needed. Before any deposit, execute a no-op from the new Safe (costs one signature, proves Safe → LeanKey → verifier end to end):
```solidity
bytes32 h = safe.getTransactionHash(address(safe), 0, "", 0, 0, 0, 0, address(0), address(0), 0);
// device signs h || 00000000
require(safe.execTransaction(address(safe), 0, "", 0, 0, 0, 0, address(0), payable(0), packed(owner, sig)));
```
Keep large sums behind `make`.

**LK-3 · Info · CONFIRMED · Zero tail: LeanKey is a bare key with no domain of its own**
`LeanKey.sol:34`, `LeanSphincs.sol:602-610, 652`
- What is wrong: the signed digest binds R, P, root, the parameter string and the 36-byte message. It does not bind chain, LeanKey address or purpose. LeanKey has the same address on every chain and says yes to the same `(hash, sig)` everywhere, forever.
- What saves it: every caller here binds the hash. The Safe hash contains chain id and Safe address; `slhHash` contains DOMAIN, chain id and the BothSigner address (`BothSigner.sol:28-30`).
- What a zero tail does not give: separation from another use of the same seed that also signs `X || 00000000`.
- Failing scenario: the seed is also used for a login that signs a 32-byte server challenge with a zero tail. The server sends a Safe transaction hash as the challenge and holds a spend signature for a plain Safe.
- A non-zero tail elsewhere is safe: `m1` is hashed (`LeanSphincs.sol:609-610`), so such signatures never verify here.
- Fix: operational rule: one seed, one purpose; never register a LeanKey as signer where the digest lacks chain and contract binding. I would not redeploy for this. If LeanKey is ever redeployed anyway (every address changes, and the device must sign the same tail):
```solidity
bytes32 constant TAIL = bytes32(bytes4(keccak256("wedgie-pq LeanKey v1")));   // low 28 bytes zero, as LeanSphincs.sol:652 needs
return ILeanSphincs(verifier).verify(bytes32(P), bytes32(root), hash, TAIL, sig);
```

**LK-4 · Info · SUSPECTED (compiler behaviour, not visible in source) · Why a bad or missing verifier is never a yes**
`LeanKey.sol:32-35`
- What I expect from solc ≥ 0.8.10: no `extcodesize` check when return data is decoded. The `STATICCALL` output is capped at 32 bytes, a failed call bubbles its revert data, and the decoder reverts on fewer than 32 bytes or a word that is not 0 or 1.
- The comment on line 32 is therefore true, but for the decoder's reason. A different verifier returning 64 bytes with first word 1 would be a yes. The pinned one always returns 32 bytes holding 0 or 1 (`LeanSphincs.sol:600, 638, 644, 650, 652-653`).
- Constructor arguments get the same validation: dirty low bytes in a `bytes18` or dirty high bytes in the address revert. Trailing bytes after the three words are ignored.
- Test that settles it:
```solidity
contract Ret4 {
    bytes out; bool bad;
    constructor(bytes memory o, bool b) { out = o; bad = b; }
    fallback() external { bytes memory o = out; bool b = bad;
        assembly { if b { revert(add(o, 32), mload(o)) } return(add(o, 32), mload(o)) } }
}
function test_what_a_wrong_verifier_can_do() public {
    bytes memory s = new bytes(SIG); bytes18 p = bytes18(uint144(1));
    LeanKey one  = key(p, p, address(new Ret4(abi.encode(uint256(1)), false)));
    LeanKey zero = key(p, p, address(new Ret4(abi.encode(uint256(0)), false)));
    LeanKey two  = key(p, p, address(new Ret4(abi.encode(uint256(2)), false)));
    LeanKey few  = key(p, p, address(new Ret4(new bytes(31), false)));
    LeanKey more = key(p, p, address(new Ret4(abi.encode(uint256(1), uint256(9)), false)));
    LeanKey rev  = key(p, p, address(new Ret4(abi.encode(uint256(1)), true)));
    LeanKey echo = key(p, p, address(4));                       // identity precompile
    assertTrue(one.verify(H, s)); assertFalse(zero.verify(H, s)); assertTrue(more.verify(H, s));
    vm.expectRevert(); two.verify(H, s);
    vm.expectRevert(); few.verify(H, s);
    vm.expectRevert(); rev.verify(H, s);
    vm.expectRevert(); echo.verify(H, s);
}
function test_constructor_bytes() public {
    bytes memory c = type(LeanKey).creationCode; address a;
    bytes memory dirty = abi.encodePacked(c, bytes32(uint256(1)), bytes32(0), uint256(0xBEEF));           // junk under P
    assembly { a := create(0, add(dirty, 32), mload(dirty)) } assertEq(a, address(0));
    dirty = abi.encodePacked(c, bytes32(0), bytes32(0), (uint256(1) << 160) | 0xBEEF);                    // junk over the address
    assembly { a := create(0, add(dirty, 32), mload(dirty)) } assertEq(a, address(0));
    bytes memory tail = abi.encodePacked(c, abi.encode(bytes18(0), bytes18(0), address(0xBEEF)), hex"00");
    assembly { a := create(0, add(tail, 32), mload(tail)) }
    assertEq(a.codehash, address(new LeanKey(bytes18(0), bytes18(0), address(0xBEEF))).codehash);        // same key, another address
}
```

**LK-5 · Info · SUSPECTED (numbers are hash counts, not measured gas) · A dummy signature costs about half of a real one; some rejections cost more**
`LeanSphincs.sol:268-280, 426, 636-651`
- A yes is exactly 811 keccaks: 176 FORS + 1 + 3×(1+200+1) + 28 path hashes.
- An all-zero signature stops after layer 0 at about 450 keccaks.
- A real signature with only the top-layer counter changed (bytes 4670–4673) runs up to 540 chain steps before rejecting. That is at most 1,133 keccaks, about 1,040 after grinding the counter. This matches note (b).
- Impact: none on correctness, since the caller pays and a Safe reverts. Any estimate made with a placeholder signature (bundlers, `eth_estimateGas` wrappers) will under-provision and the real call will run out of gas.
- Fix: use a fixed verification allowance taken from the worst case below, not from simulation.
```solidity
function test_gas_yes_dummy_worst() public {
    if (!ffiOn()) return;
    address v = deploy(LeanSphincsCode.CODE);
    (bytes18 p, bytes18 root, bytes memory sig) = lsp(seedOf("one"), H);
    LeanKey k = key(p, root, v); bytes memory z = new bytes(SIG); k.verify(H, sig);
    uint256 g = gasleft(); k.verify(H, sig); uint256 yes = g - gasleft();
    g = gasleft(); k.verify(H, z); uint256 dummy = g - gasleft();
    uint256 worst;
    for (uint256 c = 0; c < 3000; c++) {
        sig[4672] = bytes1(uint8(c >> 8)); sig[4673] = bytes1(uint8(c));
        g = gasleft(); bool ok = k.verify(H, sig); uint256 u = g - gasleft();
        if (!ok && u > worst) worst = u;
    }
    console.log(yes, dummy, worst); assertLt(dummy, yes); assertGt(worst, yes);
}
```

**LK-6 · Info · CONFIRMED · The 340,000-signature budget is per seed, across everything, and cannot be counted on chain**
`LeanKey.sol:23-35`
- What is wrong: LeanKey is reached by `STATICCALL` and cannot write. A counter in a guard would count executed transactions, not signatures released.
- What counts toward the budget: every signature the device emits, on every chain, for every Safe and BothSigner of that seed. This includes signatures that reverted, were never sent, or were made for LK-2's test.
- What an attacker gains from the missing counter: nothing by itself. They would need the device to release far more than the budget.
- Fix: count on the device and rotate early. Rotation works today: `ensureKey(newP, newRoot)`, then a Safe `swapOwner` to the new address (the path of `Sphincs.t.sol:523-526`).

**LK-7 · Info · SUSPECTED · The two deployed addresses are pinned nowhere in the tests**
`Sphincs.t.sol:95-99`
- What is wrong: the test pins code hashes only. I cannot compute keccak by hand, so I have not confirmed that `0x1411…28cD` is `at(LeanSphincsCode.CODE)`, or what sits at `0x5851…cc44`.
- Fix:
```solidity
function test_the_addresses_are_pinned() public {
    address V = 0x141120F50842B1334d7237d300cc5Dd003eA28cD;
    address F = 0x5851516b5f65f1fDE632568F0dc6e35F81A8cc44;
    assertEq(new SphincsSafeFactory().verifier(), V);
    if (V.code.length == 0) return;                                  // no fork
    assertEq(V.codehash, deploy(LeanSphincsCode.CODE).codehash);
    assertEq(F.codehash, address(new SphincsSafeFactory()).codehash);
}
```

## Checked and found sound

**1. Message mapping** (`LeanSphincs.sol:603-610`)
- Derived by offsets: R at 0x00, P at 0x12, root at 0x24, `00` at 0x36, `0x28` at 0x37, the 40-byte context `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340` at 0x38–0x5f, `m0` at 0x60, `m1[0:4]` at 0x80. The hash covers 0x84 bytes.
- Derived by sum: 18×3 + 2 + 40 + 36 = 132 = 0x84.
- The low 14 bytes of P and root are overwritten before hashing. Line 652 rejects them non-zero, and rejects the low 28 bytes of `m1` non-zero.
- LeanKey always passes `m1 = 0` and a full word for `hash`, so hash → message is one-to-one. No second `(hash, m1)` pair is reachable through LeanKey.

**2. Key encoding**
- `bytes32(P)` pads on the right, which is exactly what `shl(144, P) == 0` and the masked root compare need.
- One address cannot hold two keys: the init-code hash binds P, root and verifier.
- One key can sit at several addresses (trailing init bytes, another salt or deployer). They have identical runtime code and the same key holder, so this is harmless.

**3. The call and what callers see**
- The interface is `pure`, so it is a `STATICCALL`.
- LeanKey's encoder writes a canonical call: offset 0xa0, length at 0xa4, data at 0xc4, zero padding, 5,860 bytes. The verifier reads the offset from 0x84 (visible in the hex prefix), which matches.
- Both sides derive the selector from the same type list. The hex shows `f2fd7e98`; I did not recompute it.

| Verifier does | LeanKey | `BothSigner.says` | Safe 1.4.1 direct |
|---|---|---|---|
| returns 1 | magic | true | passes |
| returns 0 | `0xffffffff` | false | `GS024` |
| reverts, runs out of gas, invalid opcode, no code, short or non-bool return | reverts | false | reverts (bubbled) |

- A LeanKey "no" therefore only ever means the verifier returned an explicit 0. Gas cannot produce it.
- Safe path (`Safe.sol:286-315`): `GS027` ties `data` to the hash, then a high-level `STATICCALL` with 63/64 of gas, and the result must equal `0x20c13b0b`. LeanKey's `(bytes,bytes)` form returns that (`LeanKey.sol:28-30`).
- A revert undoes `nonce++` (`Safe.sol:170`), so nothing is consumed.
- The other Safe signature types cannot stand in for the owner. `v == 1` needs the LeanKey to send or approve; `ecrecover` needs a secp256k1 key for a CREATE2 address.

**4. Verifier address**
- Bound into `keyOf` (`SphincsSafeFactory.sol:57`).
- The verifier's init code has no arguments and reads no environment, so only this runtime can ever sit at that address.
- The source has no `selfdestruct`, `delegatecall` or calls.
- If the verifier is not deployed yet, LeanKey reverts until anyone deploys it. `ensureKey` deploys it first (`SphincsSafeFactory.sol:112`).
- The verifier needs PUSH0 (seen in the prefix); its source has no memory-to-memory copy, so no MCOPY. On a chain without PUSH0 every call fails: unusable there, never a yes.

**5. Notes (c) and (d)**
- The verifier's loose calldata is unreachable through LeanKey.
- LeanKey's own calldata, Safe's `signatures` blob and BothSigner's `abi.decode` are loose, and the key holder can make several signatures. Nothing on chain is keyed by signature bytes and the Safe nonce stops replay, so there is no effect.
- A third party cannot re-counter: a different digit vector with the same sum of 340 needs at least one chain walked backwards.

**6. Gas**
- Memory is about 6 KB in LeanKey and 12–13 KB in Safe and BothSigner. That is under 2k gas per layer; the quadratic term is negligible.
- 63/64 across two or three layers adds about 3–5% headroom. Too little gas gives a revert in LeanKey and Safe and a false in BothSigner, never a yes.

**7. Few-time limit.** See LK-6.

**8. `makePlain`**
- The initializer has no module, no delegatecall and no payment. The Safe address binds the owner through the initializer hash.
- `put` and `safe_` are idempotent, so being front-run changes nothing.
- A Safe created before its LeanKey exists reverts until anyone deploys the key. I found no steal or brick by a third party beyond LK-1 and LK-2.

## Not covered
- The verifier's FORS, WOTS and tree logic beyond what is cited. I relied on your prior review and spot-checked the digit sum, the chain direction and the leaf layout.
- The cut hex: whether the vendored bytes equal upstream's build, and whether they contain opcodes the source would not produce.
- The signer (`lsp.c`). Most important there: it must always use the same counter and R derivation for a given one-time key, because two counters on one WOTS key break it. Also what the device shows before signing a bare hash.
- BothSigner, the factory, the passkey signer and the P-256 precompile choice beyond their touch points with LeanKey. Also ERC-4337 use and non-EVM-equivalent chains.
- The code actually deployed on Ethereum and Base, and any solc 0.8.28 or 0.8.39 code-generation bug. I recall none that applies to these constructs.