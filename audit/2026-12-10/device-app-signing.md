## Summary
- I found no path where the host gets either key to sign something the device did not compute and show itself, and none where a faulted, partial or uncounted signature leaves.
- The weak point is ownership: the wedgie cannot tell whether a Safe, or a new owner, is its own, and the host picks which keys sign without the screen saying so (F1–F3).
- Most dangerous single normal press: an owner-change page that names the host's address, during "Make it need both keys".
- Verdict: fix F1–F3 before real funds depend on it; the rest is hardening.
- I read only and ran nothing; the firmware, the chip driver, the hash internals and the verifier were not in the text.

## Findings

### F1. High. A new owner that is not this wedgie's is shown as an ordinary address
**Cites:** pqsafe_book.py:56-62; pqsafe.py:137-147, 926-947; pqsafe_7730.py:368-384; README:62-65.

**What is wrong.** The copied reader marks the device's own signer as "THIS wedgie" by reading `pqsafe.signer` (`getattr(A, "signer", None)`). pqsafe.py has no `signer`; its variable is `owner`. So the label can never appear. Nothing in pqsafe.py compares a new owner in the calldata with `owner` either. Owner calls are not in `RISKY`, so they are not red.

**Attack.**
1. The user has a plain Safe (owner LeanKey) and clicks "Make it need both keys".
2. The host sends `swapOwner(prev, LeanKey, X)` with X its own address, plus the normal bundle.
3. The device shows the owner-change page with X in plain colour. The user expects exactly this page and has nothing on that screen to compare X with.
4. One press and the Safe is the host's.

A quieter variant: X = BothSigner(this chip key's signer, the host's LeanKey). Nothing ever looks wrong afterwards (see F2).

**Why not Critical.** X is shown in full; a user who noted the home-screen address first and compares all of it is safe.

**Status.** CONFIRMED: the label is dead and there is no own-owner check. SUSPECTED: that the page has no red, because the Safe-own-call descriptor and its root are not in the text. Test: run the upgrade on a real wedgie with a new owner that differs from the home-screen address and look at the page and the button.

**Fix** (pqsafe.py; selectors are from memory, check them):
```python
signer = None                 # what pqsafe_book.name() reads: set wherever owner is set
# in find_owner(), at every exit:   global signer; signer = owner or None

NEW_OWNER = {b"\x0d\x58\x2f\x13": 0, b"\xe3\x18\xb5\x2b": 2}  # addOwnerWithThreshold(owner,_), swapOwner(prev,old,new)

def _foreign_owner(to, data, safe):
    i = NEW_OWNER.get(bytes(data[:4])) if to == safe and len(data) >= 4 else None
    if i is None or len(data) < 36 + 32 * i:
        return None
    a = hx(data[16 + 32 * i:36 + 32 * i])
    return None if owner and a == owner.lower() else a

# in risks(tx), and for each action of a MultiSend batch:
a = _foreign_owner(tx["to"], tx["data"], tx["safe"])
if a:
    lv = 2
    g.append(["The new owner is NOT", "this wedgie's keys:"] + _rows(a))
```

### F2. Medium. The host chooses which keys sign, the screen never says, and the P-256 half is a complete approval on its own
**Cites:** pqsafe.py:1004-1007, 1047-1058, 1102, 962-996, 398-405; BothSigner.sol:43-46.

**What is wrong.** `two = t.get("both") is True` comes from the host. No page shows it. With `both` false the post-quantum key signs the raw Safe hash and the chip key is not used. With `both` true the chip key signs a WebAuthn assertion whose challenge is the bare Safe hash. BothSigner hands the curve signer that same bare hash, so the assertion is good wherever that passkey signer is asked about this Safe: as sole owner, or inside a BothSigner paired with any other post-quantum key.

**Answers to (a) and (e).**
- (a) Yes, in both directions, by flipping `both`. It is not a forgery path: the two modes sign different 36 bytes, and a plain-mode signature is useless against a BothSigner owner (and the reverse). It is a silent choice of the weaker arrangement.
- (e) The P-256 half is only sent together with a finished post-quantum signature (1134-1138). The host can simply drop the post-quantum half.

**Attack.**
1. At setup or at the swap, the host makes the Safe's owner the passkey signer alone, or BothSigner(curve, the host's LeanKey), or leaves it LeanKey alone.
2. From then on it sends `both` to match. The device shows honest pages and signs; the host forwards the half it needs and supplies its own post-quantum half if required.
3. Everything works for the user. The Safe never had the protection the README promises: a later P-256 break (or a post-quantum key leak) takes it.

**Status.** CONFIRMED.

**Fix, device:**
```python
# on_sign, after parse():
tx["both"] = two
# risks():
if curve and not tx.get("both"):
    lv = lv or 1
    g.append(["Signs with the post-quantum", "key only. A two-key Safe", "does not take this."])
```
Also show "both keys sign" on the last page when `two`.

**Fix, contract (new BothSigner, new addresses):**
```solidity
bytes32 bound = slhHash(hash);
return says(curve, bound, a) && says(slh, bound, b);
```
The device then uses the bound hash as the WebAuthn challenge. A Safe whose owner is not this exact BothSigner stops accepting the device's half, and the user notices.

### F3. Medium. The device never shows a Safe address of its own
**Cites:** pqsafe_addr.py:136-154; pqsafe.py:455-464, 812-822; SphincsSafeFactory.sol:79-90.

**What is wrong.** The home screen shows only the owner contract. The Safe address is never derived on the device. In the card it is whatever the host sent.

**Attack.** The page shows the correct "this wedgie" owner, so the comparison passes, and a deposit address of a Safe the host owns. No press is needed; the funds go to the host.

**Status.** CONFIRMED.

**Fix.** Work out `safeAt(owner, n)` on the device and show "Safe 0" with its blockie. In `_card`, mark a Safe that is none of this wedgie's first few as "not made for this wedgie". Do it for both the two-key owner and the LeanKey owner, since a swapped Safe keeps its plain address.
```python
def safe_at(owner20, n):     # SAFE_FACTORY, HANDLER, PROXY_HASH = keccak(proxyCreationCode + word(SAFE_L2)): pinned, tested against factory.safeAt
    init = SETUP_SEL + word(0x100) + word(1) + word(0) + word(0x140) + bytes(12) + HANDLER + word(0) * 3 \
        + word(1) + bytes(12) + owner20 + word(0)
    return k(b"\xff" + SAFE_FACTORY + k(k(init) + word(n)) + PROXY_HASH)[12:]
```

### F4. Low. safeTxGas is signed and never shown
**Cites:** pqsafe.py:720-724, 926-937.

**What is wrong.** With `gasPrice` 0, the fields `safeTxGas`, `baseGas`, `gasToken` and `refundReceiver` are hashed but appear on no page. Only `safeTxGas` matters: when it is non-zero, Safe 1.4.1 lets a transaction whose inner call fails still use up the nonce.

**Attack.** The host adds `safeTxGas: "1"` to an approved transaction, then executes it with too little gas. The action does not happen, the nonce is spent, and the user must sign again.

**Status.** CONFIRMED that the field is unshown. The Safe behaviour is from memory (the GS013 rule); the Safe contract is not in the text. Test: execute such a transaction with a starved gas limit and look for ExecutionFailure with nonce + 1.

**Fix.**
```python
if tx["safeTxGas"] and not tx["gasPrice"]:
    lv = lv or 1
    g.append(["Can be run to fail on", "purpose: its nonce is", "then used up."])
```

### F5. Low. "All free memory is zeroed" probably stops early
**Cites:** pqsafe.py:246-254; README:54-55.

**What is wrong.** `held` is a list that grows by doubling. Its 512-entry array needs 2,048 bytes in one piece. The first pass has just consumed every piece that large. So the append at entry 257 raises MemoryError, and each later pass ends after one allocation. Small free blocks stay unswept. Those are exactly where the chip's 32-byte answer and the driver's copies were.

**Status.** SUSPECTED; it rests on MicroPython's list growth, which is not in the text. Test: after a real signing, print `len(held), gc.mem_free()` just before `held = None`. A length stuck at 128 or 256 with free memory left settles it.

**Fix** (no growing list):
```python
keep = None
for n in (2048, 256, 64, 16):
    try:
        while True:
            keep = (keep, bytearray(n))
    except MemoryError:
        pass
keep = None
```

### F6. Low. The secret is made outside the chip, and some paths skip or delay the wipe
**Cites:** pqsafe.py:172-175, 1157-1160, 356-363, 1107-1131; README:19.

**What is wrong.**
- `c.write(slot, c.random(64), erase=True)`: the 64 bytes come out of the chip, sit in MCU memory as plain bytes, and go back in. "The seed never leaves the chip" is not true at creation.
- If `lock_seed()` raises after `make_seed()`, no sweep runs.
- In `make_key`'s `finally`, `f.close()` runs before `done(p)` and `done(q)`. A close error on a full or failing flash skips both wipes.
- In `on_sign`, `p` stays alive while all 23 signature lines are printed; a host that reads slowly keeps it there longer.

**Status.** CONFIRMED.

**Fix.**
```python
def make_seed():
    c, slot = _chip()
    try:
        c.write(slot, c.random(64), erase=True)
        c.set_metadata(slot, {0xE8: b"\x21", 0xD1: b"\xff", 0xD3: b"\x00"})
    finally:
        done(None, None)
# make_key finally: done(p, None); done(q, None) first, then close inside try/except
# on_sign: zero p right after the second _sign_once, before the first print
```

### F7. Low. The host can make the chip work with the secret without a press
**Cites:** pqsafe.py:1211-1214, 257-267, 1177-1179, 378-385; pqsafe_key.py:32-36, 73-78.

**What is wrong.**
- `pq_lock` calls `same_key()` before any question. Every such message derives the seed into memory.
- `pq_make` on a wedgie with a key and no saved curve makes the chip sign a digest of its own random bytes (not sent to the host, not host-chosen) and may lock KEY2 and its copy for good, with no question.

Nothing reaches the host. It gives a physical attacker a trigger, and it multiplies the residues of F5.

**Status.** CONFIRMED.

**Fix.** In `on_lock`, read the metadata first (`is_locked()`); derive only after the hold question. Ask before `find_curve()` finishes a lock.

### F8. Low. The owner address that goes into slhHash is a cached file, matched on pk and x only
**Cites:** pqsafe.py:436-440, 1058, 1372.

**What is wrong.** `owner` is taken from `/saves/pqsafe/owner` when `pk` and `x` match. It is not matched on `y` or on the contract code version, and its length is not checked. A stale or damaged file changes what the home screen shows and what the post-quantum key binds to. It fails closed on chain. A file that is not a dict stops the app at start, because line 1372 is outside the `try`. <!-- gitleaks:allow (plain English, not a seed phrase) -->

**Status.** CONFIRMED.

**Fix.** Store and match `y` and a tag of the code constants; check `len(address) == 42`; wrap the start-up call.

### F9. Info. Smaller notes
- **Counter** (pqsafe.py:413, 478-481, 1166-1167). The count goes back to 0 when the same key is made again from the same chip after the saves are lost. Whether a damaged `signed` file loads as 0 depends on `save`. The home screen shows `note` instead of the count for the rest of the session after any signing.
- **"It never refuses".** This gains a host nothing without presses: each signature costs a real press and about 40 seconds, and the count is taken before signing.
- **Faults.** A fault is not recorded anywhere lasting. A persistent corruption of the signer's code in memory gives the same wrong bytes twice and passes the comparison; a known-answer check of the stored test signature before signing would catch most of it.
- **Chip-key lock check** (pqsafe_key.py:39-49). `_locked` trusts the lifecycle byte alone, which pqsafe.py:181-186 itself says protects nothing.
- **"Add the chip key?"** (pqsafe.py:1181-1183). One plain press replaces an unlocked older Safe Signer key for good. The text says so; a hold would be fairer.

## Checked and found sound
- **Safe hash.** Both type hashes match Safe's. The domain is 96 bytes (typehash, chain id, Safe). The struct is 11 words in Safe's order, with `keccak(data)`, addresses left-padded and numbers bounded to 256 bits. The final hash is `0x1901 ‖ domain ‖ struct` (pqsafe.py:72-73, 682-739).
- **keccak.** Round constants, rotations, pi, chi and padding were checked against the standard by index.
- **slhHash.** Computed on the device as 4 × 32 bytes. The layout matches the BothSigner bytecode (DOMAIN, CHAINID, ADDRESS, hash, length 0x80). `BOTH_DOMAIN` equals the constant embedded twice in `BOTH_CODE`. The owner is never taken from the wire.
- **WebAuthn digest.** 37-byte authenticator data, unpadded base64url challenge, Safe's JSON shape, sha256 of data plus sha256 of JSON.
- **No blind signing.** The only host-reachable sign sites are pqsafe.py:1054 and 1102/1104, both after `confirm()` returned true on a hash computed at 1018. The key test signs zeros plus "test" and stays inside.
- **(b), (c), (d).**
  - (b) The device signs for any Safe the host names, but the hash binds that address, which is the one on the card.
  - (c) The chain id in both hashes is the one shown; an unknown chain gets its number on a warning page.
  - (d) No Safe-message hash can be produced: the struct type is fixed. `approveHash` and a delegatecall to a message library come up red.
- **Domain separation.** Plain mode hashes a 66-byte preimage and two-key mode a 128-byte one. Every message ends in four zero bytes.
- **Addresses.** The CREATE2 formula, salt 0, deployer and curve factory match the factory. Constructor arguments have the right order and padding for LeanKey (bytes18 right-padded), the proxy (singleton, x, y, verifiers) and BothSigner (curve, key). Blob lengths 1765, 437 and 2040 match their own headers. The immutables land where the getters and `verify` read them.
- **Check and use.** `tx` is parsed once, hashed before the pages and not mutated by the readers. Nothing reads USB during `on_sign` as far as the text shows. Pieces and bundle are consumed in `parse`.
- **Signing twice.** Both runs complete and pass `lsp_finish`'s own check before the sha256 comparison at 1105. The only output of signature bytes is 1111-1112, after it. A differing pair, a failed check or a bad t.bin sends nothing and wipes the state. The signature is deterministic, so a retry gives the same bytes.
- **t.bin.** A corrupted, swapped or edited t.bin fails either the own-leaf check (lsp.c:438) or the final check; it stops signing and never yields a bad signature.
- **Counter.** Saved at 1088, before the seed is derived, on every path that outputs.
- **Wire.** `on_data` and `on_clear` bounds, `_num` and `_adr` types, and `operation` ≤ 1 hold. CBOR heads are bounds-checked, shortest-form and depth-limited; `item_end` is iterative. Reader failures end in a red page or an error, never a signature.
- **Seed.** 64 bytes of chip randomness, unrelated to the P-256 key; knowing the P-256 private key gives nothing. `_sealed` checks lifecycle, change rule, type, read-never and no update rule.
- **The P-256 half** is never sent without a finished post-quantum signature.

## Not covered
- **Firmware and driver** (`wedgie`, `ui`, `lcd`, `save`, `slot`, `hatch`, `loader`, `optiga`). Open questions:
  - whether `ui.wait` and `Keys(physical=True)` can be satisfied or pumped from USB;
  - whether any slot message reaches the chip (derive is open, so that would hand over the seed);
  - how `derive` encodes label and seed, and whether the I²C link is protected;
  - whether `save.store` is atomic;
  - Ctrl-C behaviour while signing;
  - how apps are installed.
- **Device trust.** Any code on the RP2040, or anyone holding the device, can derive the seed and use the chip key; the chip enforces no presence.
- **Derive labels.** Versions 12 and 13 are not in the text, so I could not check that their labels differ from this one. Test: diff `LABEL` at commit 7f4055d and at version 12.
- **Hash-based scheme.** lsp.c lines 1-285 and the on-chain verifier are not in the text. Open questions:
  - whether the device's check equals the contract's;
  - whether the stand-in nodes (published in every signature, lsp.c:451-456) are separate from one-time secrets;
  - whether the 340,000 figure is for a signer confined to the first 1,024 top leaves (lsp.c:361).
- **Constants I could not recompute:** `VERIFIER`, `CURVE_SINGLETON`, keccak of "wedgie-pq BothSigner v1", the three code blobs against real builds, and chain ids 4663 and 5042. Test: compare `factory.ownerOf(x, y, P, root)` on chain with the home screen.
- **Reader and descriptors.** Not read: what the descriptors and roots contain, `pqsafe_icons`, the web page, and Safe Signer itself. `pqsafe_read`, `pqsafe_7730` and `pqsafe_8362` were read only for whether they mutate the transaction, fail closed and reach F1, not for display correctness. A robot-reviewed ("c") page carries no red and can be listed ahead of an audited one.