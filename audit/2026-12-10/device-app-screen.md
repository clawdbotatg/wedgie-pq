## Summary
- I found no path where the screen shows one transaction and a different hash is signed: the hash is built on the wedgie from the same parsed fields the pages are drawn from.
- The weak point is the warning levels. Replacing the Safe's owner, and giving another key spending rights through the "Daily limit" pages, show with no red or only the 3-second line.
- The chip-key half of a "both" signature is an ordinary Safe passkey signature, so this app can sign for any Safe that key owns, under its never-refuse rules.
- Verdict: acceptable for the stated "test, small money only"; fix F-01 to F-04 before real funds depend on it.
- Static read only, nothing was run. Firmware (buttons, `ui.wait`, slot, hatch) and the registry descriptors were not in the text; conclusions that depend on them are marked.

## Findings

**F-01 · High · An owner change gets no red, and the wedgie never recognises its own owner address** — CONFIRMED in code; exact page wording SUSPECTED (the ThisSafe descriptor is not in the text)
- Where: `pqsafe_book.py:59-62`, `pqsafe.py:137-147`, `pqsafe_7730.py:597-598, 617, 638-639`.
- What is wrong:
  - `name()` reads `A.signer`, which `pqsafe.py` never defines, so the "THIS wedgie" line can never appear.
  - `RISKY` has no owner selectors: swapOwner `e318b52b`, addOwnerWithThreshold `0d582f13`, removeOwner `f8dc5dd9`, changeThreshold `694e80c3`.
  - A new owner is therefore a white address line: level 0, or 3 s if the descriptor is "not audited".
- Attack: the user clicks "Make it need both keys". The host sends the same swapOwner with its own address as the new owner. The page is identical to the honest one except for 40 hex characters the user cannot compare with the home screen while the prompt is up. Bytes are in "Best phishing transaction" below.
- Test: sign an honest swapOwner and one to a random address on a device; compare the pages and the button label.
- Fix, in `pqsafe.py`:
```python
signer = None    # the reader's hook: this wedgie's owner contract reads as "THIS wedgie"
# at the end of find_owner():  global signer; signer = owner or None
OWN = {b"\xe3\x18\xb5\x2b": 2, b"\x0d\x58\x2f\x13": 0}      # where the new owner is
CTRL = (b"\xf8\xdc\x5d\xd9", b"\x69\x4e\x80\xc3")
def _self_calls(tx):
    d, me = tx["data"], unhex(tx["safe"])
    if tx["operation"] == 1 and d[:4] == b"\x8d\x80\xff\x0a":
        b, i = d[68:68 + int.from_bytes(d[36:68], "big")], 0
        while i + 85 <= len(b):
            n = int.from_bytes(b[i + 53:i + 85], "big")
            if b[i + 1:i + 21] == me or not any(b[i + 1:i + 21]):    # see F-07
                yield b[i + 85:i + 85 + n]
            i += 85 + n
    elif not tx["operation"] and tx["to"] == tx["safe"]:
        yield d
# in risks():
    mine = unhex(owner) if owner else None
    for c in _self_calls(tx):
        s = bytes(c[:4]); k = OWN.get(s)
        if s in CTRL or k is not None and c[16 + 32 * k:36 + 32 * k] != mine:
            lv = 2
            g.append(["Changes who owns this", "Safe. The new owner is", "NOT this wedgie."])
            break
```

**F-02 · Medium · "Daily limit" (Zodiac Roles) pages give another key spending or delegatecall rights with no red or 3 s** — CONFIRMED in `pqsafe_read.py`; the Safe's own `enableModule` step depends on the unseen descriptor
- Where: `pqsafe_read.py:77-86, 93-95, 98-103, 143-145, 248-259`.
- What is wrong:
  - `assignRoles(key,[ROLE],[true])` and Roles `enableModule(key)` show "this key may spend" / "turn it on" in white.
  - An unreadable `scopeFunction` is a small red line only (`("can't read it", RED)`, line 103), so 3 s. That includes `options` 2 or 3 (delegatecall), where `_rule` returns None at 143-145.
  - `scopeTarget(ROLE, MULTICALL3)` is white and folded out of sight.
- Attack: a MultiSendCallOnly batch of six actions:
  1. `deployModule` of the Roles copy.
  2. Safe `enableModule(roles_of(safe))`; the address is named "Daily limit" (`pqsafe_book.py:66-67`), so it is not red under `RISKY`.
  3. Roles `scopeTarget(ROLE, 0xca11…ca11)`.
  4. Roles `scopeFunction(ROLE, 0xca11…ca11, 0x82ad56cb, conds, 2)`.
  5. Roles `enableModule(attacker)`.
  6. Roles `assignRoles(attacker,[ROLE],[true])`.
- Screen: "Daily limit: set it up", the enable page, "rule for ETH sends / can't read it" (small red), "this key may spend 0xattacker". Hold 3 seconds.
- Result: the attacker makes the Safe delegatecall Multicall3 and takes everything.
- No-red variant: use the recognised USDC rule plus `setAllowance(K_USDC, B, B, B, 86400, 0)`. It shows "B USDC a day with just Face ID" and lets the attacker take B USDC at once.
- Fix: upstream, line 103 → `("can't read it", RED, BIG)`; `options > 1` → the "Danger / can take all" page; `assignRoles` on → red unless the key is known. Stop-gap in `confirm()`: `if h in ("Daily limit", "Fee limit"): lv = 2`.

**F-03 · Medium · The chip-key half is not tied to BothSigner, so this app signs for passkey-only Safes** — contract side CONFIRMED (`BothSigner.sol:45`, `pqsafe.py:398-405, 1004, 1053-1055`); Safe Signer side SUSPECTED
- What is wrong: with `"both": true` the chip signs the raw Safe hash as a WebAuthn assertion. That is exactly what a Safe owned directly by the passkey signer accepts. `both` and `safe` are host-chosen, and no page says which keys sign.
- Attack: the host sends `pq_sign` with `safe` set to the user's Safe Signer Safe, keeps the `curve` part of the answer and discards the post-quantum part. Whatever Safe Signer would refuse (its comment says it refuses delegatecalls) this app only warns about. The Safe card does show that Safe's address.
- Test: take `curve` from such a `pq_sig` and call `checkSignatures` on a Safe Signer Safe.
- Fix: in a new BothSigner, `says(curve, keccak256(abi.encode(CURVE_DOMAIN, block.chainid, address(this), hash)), a)`, with the same hash on the device before `webauthn_digest`. This changes addresses. Alternatively use a separate chip key slot.

**F-04 · Medium · Cases the README puts at 6 s get 3 s** — CONFIRMED (`pqsafe.py:971-972`: a red line without a kind is level 1)
- A DELEGATECALL or CALLCODE inside a call read by a descriptor: `pqsafe_7730.py:486-493`, kind "warn".
- approveHash, "a hash it can't read": `pqsafe_7730.py:569-570`.
- "N bytes it didn't read": `pqsafe_8362.py:15-16`.
- "N (unknown token)": `pqsafe_7730.py:337`.
- The unreadable Roles rule in F-02.
- The first four need a registry descriptor of that shape, which I could not see.
- Fix in `confirm()`:
```python
HARD = ("DELEGATECALL: can do anything", "CALLCODE: can do anything", "creates a contract",
        "an unknown operation", "a hash it can't read", "can't read it")
lv = max(lv, 2 if len(l) > 2 or l[0] in HARD or l[0].endswith("it didn't read") else 1)
```

**F-05 · Low · ETH sent with a call can vanish from the page** — logic CONFIRMED (`pqsafe_7730.py:280-281, 441, 453-456, 567-568, 608`); reach SUSPECTED
- What is wrong: `value_shown` is set when the value is read, not when it is drawn. A descriptor field on the call's value that is "optional" (always dropped, because `read` passes `small=True`) or hidden by "if not in" suppresses the red "+ x ETH" line.
- Test: search the registry for a field whose source is `[1, 2]` with visibility 3, or with visibility 2 and a nonzero constant.
- Fix: in `_field`, `was = ctx.value_shown` before `_values`, and `ctx.value_shown = was` before each `continue` that hides the field.

**F-06 · Low · `safeTxGas` is signed but never shown or checked** — CONFIRMED (`pqsafe.py:722, 737`; absent from `risks`, 926-947)
- With `safeTxGas` nonzero and `gasPrice` 0, Safe 1.4.1 does not revert when the inner call fails. Whoever submits it can starve the call of gas and burn the nonce and one signature. No theft.
- Fix in `risks()`: `if tx["safeTxGas"]: lv = lv or 1; g.append(["Sets a gas limit: it can", "fail and still use up", "this nonce."])`.

**F-07 · Low · MultiSend 1.5.0 treats `to` = 0 as the Safe itself; the page says "on 0x0000…0000"** — SUSPECTED
- I recall `to := or(to, mul(iszero(to), address()))` in the 1.5.0 MultiSend, but could not check it here. The two 1.5.0 addresses are in `MULTISEND` (`pqsafe_read.py:33`).
- A self-call hidden this way is still the red "Unknown" page (6 s), but it reads as a call to nobody. An empty-data send to 0 reads as a burn.
- Test: read the v1.5.0 `MultiSend.sol`.
- Fix in `batch()` and `reads()`: for those two addresses, replace a zero `to` with `tx["safe"]`.

**F-08 · Low · The hold is on the last page, not on the red one** — CONFIRMED (`pqsafe.py:990, 994`)
- A batch ordered [Danger delegatecall, "Send 0 ETH to this Safe"] takes one short press on the red page and the 6-second hold on a harmless page.
- Fix: also pass `hold=ms` on every page that carries a red line with a kind.

**F-09 · Low · Merkle leaves carry no type, and `token()` does not check types** — CONFIRMED gap (`pqsafe_7730.py:114-117, 137-165`); impact SUSPECTED
- A proven transaction descriptor for contract X, placed in the bundle's token list, is taken as X's token: ticker = its selector bytes, decimals = its intent string.
- Amount fields then fail to the red page. A ticker-only field (kinds 8 and 10) would print four bytes in white instead of the red "a token it doesn't know".
- Fix: `if type(tk) is not str or type(dc) is not int or not 0 <= dc <= 77: return None`.

**F-10 · Low · A press made while a page is being drawn may answer it** — SUSPECTED (`pqsafe.py:841, 492` against `526-529`)
- `k.pressed()` runs before the draw (keccak checksum, blockie), not after `d.show()`.
- Test: double-tap green on page 1 of 2.
- Fix: call `k.pressed()` in `_answer` right after `d.show()`, and wait for release.

**F-11 · Info**
- README says a Safe self-call it can't read is "Danger: can take all". In the normal path it is "Unknown / can't read this" (`pqsafe_read.py:193`), still 6 s. `_bare` is only the no-memory path.
- "Robot-checked" descriptors (root c) are grey with no hold (`pqsafe_7730.py:672-673`). The round's `registry` field is signed but compared to nothing (37-45).
- Built-in names are never red and not chain-scoped (`pqsafe_book.py:8-26`): an approval of any finite amount to a named router, lender or "the Instant relay" has no red.
- Calldata strings are drawn unsanitised (`pqsafe_7730.py:314-318`).
- Calldata trailers of whole 32-byte words are invisible; odd ones get a grey note (`pqsafe_wire.py:286-291`).
- Reader amounts are cut to 6 decimals (`pqsafe.py:120-130`); `_send` shows all of them.
- `fold()` drops an approval page when the swap page has a line equal to the approval's first line (`pqsafe_read.py:240-244`). If that line were a label rather than the amount, the amount would be hidden. Test with the real ANY-approve descriptor.
- `pqsafe_key.py` says it was copied from `edf7186`, the other reader files from `de2611d`. One `sync.py` run writes one hash, so the copies are not from one run.

**Best phishing transaction**
- No red at all; total loss. Depends on the ThisSafe descriptor reading swapOwner, as the comment at `pqsafe.py:159` implies it does for owner calls.
  - Fields: `to` = the Safe, `value` 0, `operation` 0, all gas fields 0, current nonce.
  - `data` = `0xe318b52b ‖ 00…01 ‖ 000000000000000000000000<current owner> ‖ 000000000000000000000000<attacker>`.
  - Send it when the user clicks "Make it need both keys".
  - Quieter variant: `0x0d582f13 ‖ <attacker> ‖ 00…01` (addOwnerWithThreshold). The wedgie keeps working and the attacker drains later.
- Runner-up: the F-02 batch. Every page is titled "Daily limit", hold 3 s, total loss.

## Checked and found sound

**Hash and fields**
- Both type hashes, the field order and the `19 01` prefix match Safe 1.4.1 (`pqsafe.py:732-739`).
- `h` is computed from the same dict the pages read, before the pages. `read()` only adds `pre`, `why`, `plain`, `clear`.
- Each field, the chain and the Safe:

| Field | Where shown or enforced |
|---|---|
| safe | Card with full address on every page (`:812-822`) |
| chainId, nonce | Foot of every page, never cut (`:979-985`); an unknown chain adds a 3 s page with the number |
| to | Send page; red address on Unknown/Danger; otherwise bound by the descriptor key (chain, to, selector) |
| value | Whole on a send; red "+ …" line on a call (caveat F-05); unused by a delegatecall |
| data | The reader; unreadable is red, 6 s |
| operation | >1 refused (`:725`); 1 is "Danger" 6 s, or a MultiSend batch unpacked action by action, inner delegatecalls "Danger" |
| gasPrice | Nonzero gives a full red page, 6 s, naming token and receiver |
| baseGas, gasToken, refundReceiver | No effect on chain when `gasPrice` is 0 |
| safeTxGas | Not shown: F-06 |

**Batches**
- The batch walk equals the contract's: the offset must be 32, the actions must tile exactly, op ≤ 1. A bad batch falls to the red "Danger" page.

**Descriptors**
- The leaf is `sha256(00 ‖ raw structure bytes ‖ envelope[:3])` and nodes use `01` with sorted pairs. The hashed bytes are the bytes parsed, and they hold chain, address and selector.
- The host cannot rebind a descriptor or craft one; it can only pick among proven ones, or omit them, which is redder.
- Token tickers and decimals come only from proven structures or built-in tables. Names are built in.
- Addresses with dirty upper bytes and offsets not a multiple of 32 are refused.

**Levels**
- Levels come only from page colours. The host cannot set them.
- Memory fallbacks only get redder.
- `IndexError`, overflow and "too much to show" all end with no signature.

**Pages and host traffic**
- Pages are sequential, with no skip and no auto-advance.
- Nothing in the app reads USB during the pages.

**Messages**
- No message or typed-data signing exists.
- The key-making test message cannot pass LeanKey.

**The `both` flag**
- A wrong `both` flag yields a post-quantum signature no Safe accepts.

**Host-drawn screens**
- No host-chosen free-text screen exists in the app code.

## Not covered
- Firmware: `ui.wait`, `L.Keys`, the hold, `slot.handle` (all other message types), `hatch.ctrl_c` (a host-triggered red question that can open the device), `save`, `p256` and `chip_verify`.
- The registry and the ThisSafe and ANY descriptors, `pqsafe_icons` (`TOKENS`), Safe Signer's `safe.py`, and the web page.
- Constants I could not check against deployments: the eight MultiSend addresses, RELAY, UNWRAPPER, ROLES_COPY, the Roles selectors and key hashes, the roots, the embedded creation code.
- Whether the `.mpy` files match the `.py` shown.
- The cut part of `lsp.c`, fault behaviour, and the chip driver; this job was display versus signature.