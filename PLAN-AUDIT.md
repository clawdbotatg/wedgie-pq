# Plan: make the post-quantum Safe safe to use

2026-11-30. What it is: [AUDIT.md](AUDIT.md). Use it at wedgie.dev/pqsafe (a test, small money only).

## Where we are

- Built and live: the owner contract, the factory (Ethereum, Base), the wedgie app (PQ Safe Signer), the page.
- Works end to end on a virtual wedgie against an Ethereum fork.
- One audit pass done: Claude Mythos 5.2, 2026-11-30, by reading only. It ran nothing.
- Fixed so far: F1, F2, F3, F11 (app version 2, 2026-11-30); F5, F10, F14 (version 3, 2026-12-01); F12 (the tests, 2026-12-01). The rest is open.
- NIST's vectors, fuzzing against OpenSSL and gas fuzzing are done: no bug in the contract, the C signer or the
  browser verifier.

## What the first audit said

**The crypto held up.** The auditor believes `SlhSigner.verify` is a correct FIPS 205 verify for both
parameter sets and found no input that passes without a valid signature. It also checked as correct: the
factory's addresses and Safe setup, the C signer against FIPS 205 sign, the Safe transaction hash on the
wedgie, both Keccak codes, the browser verifier, and the contract-signature packing.

**The app is the weak part.** It shows too little and refuses too little.

### Findings

| # | Severity | Where | What is wrong | Fix | Status |
| --- | --- | --- | --- | --- | --- |
| F1 | High | `pqsafe.py` `tx_lines`, `on_sign` | The gas refund fields are signed but shown as one line, "! pays a gas refund". A bad page can set `baseGas`, `gasPrice`, `gasToken`, `refundReceiver` so the refund pays the whole balance, or any token, to an attacker. | Its own red screen: what it pays, in which token, to whom, and that it can be all of it. Hold green 6 s. | fixed, v2 |
| F2 | High | `pqsafe.py` `on_sign` | Delegatecall and call data are warned, not refused. "Send 0 ETH?" plus one red line can hand over the Safe, or add an ECDSA owner or a module. | Delegatecall and a call to the Safe itself: a red screen that says it can take everything, hold green 6 s. Other call data: "Careful", hold 3 s. | fixed, v2 |
| F3 | Medium, unsure | `pqsafe.py` `ask` | The amount in the title is up to 78 digits. The red lines are drawn last with no limit, so a long title may push them under the buttons. | It was real: three warnings went under the buttons. Warnings now get their own pages. Nothing is drawn past the buttons: too much is an error. The whole amount is shown, however long. `tools/pqchip.mjs` reads the screen. | fixed, v2 |
| F4 | Medium | the key | The key is only as safe as the firmware. The seed passes through RP2040 RAM when made. The slot is not locked. Anything that reaches the chip can run the two derives. The RP2040 has no secure boot. | Lock the slot (permanent: ask first). Say the physical-access limit plainly. Look at binding the derive to a shielded connection. | partly: app 6 locks the seed in the chip for good when the key is made, and locks an older key when asked (hold 3 s). Tried on the software Trust M; on a real one the lock is the one Safe Signer uses. The firmware can still ask the chip to derive: that is how it signs |
| F5 | Medium | `pqsafe.py` `on_sign`, `slh.c` | Secrets are dropped, not erased: `bytes` copies in Python, stack buffers in C (`blk`, `pad`, `x`, `sk`). No `try/finally`. | The key is a bytearray, zeroed in `finally`. `wipe()` zeros the C state and the stack it used. The PRF and the HMAC zero their buffers. The chip driver's answers are plain bytes, so the app then takes all free memory once (it comes zeroed) and lets it go. `tools/pqchip.mjs` signs, then searches the virtual chip's RAM: nothing found. It finds the key with version 2. | fixed, v3 |
| F6 | Medium/low | `slh.c`, streaming in `on_sign` | One glitched signature makes an upper one-time key sign a wrong root. That plus one good signature is two messages under a one-time key. Each part is sent before anything is checked. | Compute each layer twice and compare before sending. Costs time: measure it. | fixed, see N1 |
| F7 | Low | `pqsafe.py` `find_key`, `on_make` | A seed already in the slot is adopted with no clear question. A wedgie pre-seeded with a known secret gives away the key. | The question now says the secret is already there and to press no if you didn't put it there. Still open: a way to write a fresh one from that screen (it must not be the default: a wiped wedgie's Safe key lives there). | partly, v3 |
| F8 | Low | `SlhSafeFactory.make` | Not idempotent. Someone who makes Safe `n` first through Safe's own factory makes `make(..., n)` revert. One wasted transaction; another `n` works. | Skip the proxy call when `safeOf` has code. Needs a new factory address. | fixed, deployed 12-01 (new factory) |
| F9 | Low | `pq.ts` `ownerOf`, `safeOf` | The deposit address comes from an RPC answer. Nothing recomputes it. | Recompute both CREATE2 addresses in the page. Show the Safe address on the wedgie. Sign and `eth_call` a zero-value transaction before money goes in. | open |
| F10 | Low | `slh.c` `py_fors`, `py_layer`, `slh_begin` | No stage guard. Calling them out of order can reuse a one-time key. The app calls them in order. | The state counts FORS trees and layers. A step out of order raises "out of order". `root()` alone leaves it unable to sign. | fixed, v3 |
| F11 | Low | `pqsafe.py` field checks | `_num` takes floats and booleans. Unknown chains are signed as "chain N" with "ETH" in the title. Amounts under 1 gwei are not shown. The Safe address shows 14 of 40 digits. | Only ints and digit strings. An unknown chain is a warning page (hold 3 s) and says "coins", not ETH. The whole amount and both whole addresses are shown. | fixed, v2 |
| F12 | Low | tests | The fork test passes silently with no fork. The low-gas test asserts less than AUDIT.md says. No wrong-length test. The replay check is a bare `expectRevert`. | Done: the fork test skips loudly, `Gas.t.sol`, a wrong-length test, exact reverts (`GS024`). | fixed |
| F13 | Low | `SlhSigner.verify` | `returndatasize()` is not checked after precompile calls. Still fails closed as far as the auditor could see. | `eq(returndatasize(), 32)` in each `ok`. Needs a new factory address. | fixed, deployed 12-01 (new factory) |
| F14 | Info | keys | One seed must not be used for both parameter sets. The app only makes 128f. | Said in the code (`parts`). | fixed, v3 |
| F15 | Info | the queue | A posted 1-of-1 signature can be run by whoever holds it while the nonce is current. | Say so on the page. A reject is a real transaction. | open |

### The second review (12-01, the same model, two requests: contracts and `slh.c`; the app and the page)

No way found to make the contract take a signature the key did not make. No attack on the factory.
No way found for a host to get a signature over bytes other than the ones the pages were built from.

| # | Severity | What | Status |
| --- | --- | --- | --- |
| N1 | Medium | F6 again, and worse than written above: a faulted signature still verifies, so nothing after the wedgie can catch it. The check must sit before the next one-time signature, with a second copy of the state. About twice the signing time. | fixed in `slh.c` (app 6): every tree root twice, every one-time signature re-read, the state kept twice. `tools/fault_slh.py`: 6,000 flipped bits, nothing wrong left it. Signing is 19 s (was 11) |
| N2 | Low/medium | The addresses also depend on the factory's address and `SlhSigner`'s exact bytecode. | fixed: compiler pinned, no metadata, hash pinned in a test, deterministic deployer |
| N3 | Low | The stack wipe can miss the deepest frames, and runs only at the end. | fixed: the stack is wiped at the depth of the work, as each step ends |
| N4 | Low | The C module signs any bytes and reads set 2 as 0. | fixed: the app calls `begin_hash` (128f, 00 00 and a 32-byte hash, set in C); a set that isn't 0 or 1 is an error |
| N5 | Low | SK.seed stays in the state after the last layer until `wipe`. | fixed: the last layer wipes the state; `root` leaves no secret in it |
| A1 | Medium | The chain was a grey footer; the Safe address is the same on each chain. | app 5: the chain and the nonce in white on every page |
| A2 | Medium/low | The nonce was never shown. | app 5 |
| A3 | Medium/low | With no reader (no memory), the Safe's call to itself read "Unknown", not "can take all". | app 5: "Danger: can take all, changes this Safe" |
| A4 | Low | "ETH" on an unknown chain inside the reader's pages. | app 5 |
| A7 | Low | A page did not drop presses from the page before. | app 5 |
| A8 | Low | Free memory was swept before the chip driver was unloaded. | app 5 |
| A9 | Info | A junk bundle made a transaction unsignable. | app 5: its red "can't read" page |
| F7 | Low | Not fixed in app 3: start-up took up a secret already in the chip with no question. | app 5: only "Make the key" does, after its question |
| B1 | Medium | F9: the deposit address came from an RPC answer. | the page works both addresses out itself |
| B2 | Medium | One factory constant: a redeploy would hide Safes of the old one. | the page finds and signs for both |
| B3 | Low | F15: a signature is good until its nonce is used. | the wedgie shows the nonce; the page says nothing yet |
| B4 | Low | A bundle the wedgie won't take stopped the signing. | fixed |
| A5, A6 | Low, to verify | The descriptor path runs before the built-in reader; USB while a question is up. | checked: `ui.wait` and `ui.progress` handle no USB; the descriptor reader raises its own red marks and a Safe's own call is proven under its own entry |
| B5 | Low, to verify | The `rig` install flag. | checked: localhost only, and it still needs the real press |

### The third review (12-02: only what changed after the second)

"The WOTS protection holds. I found no single fault that makes a one-time key sign a wrong root, or lets out a
lower chain value, with the step succeeding." No way found for a host to lock the wrong thing or lose a key.

| # | Severity | What | Status |
| --- | --- | --- | --- |
| C1 | Medium (low in practice) | The FORS step could send a second FORS secret of the same key pair after one flipped index, and say all was well. | fixed: the part is read back as a verifier reads it, from the second copies alone |
| C2 | Low | The message digest was worked out once and copied to both copies. | fixed: worked out twice |
| C3 | Low | A fault could make a step write past the caller's buffer. | fixed: the steps take the buffer's size; the app's is 704 bytes |
| C4 | Low | After a fault the buffer kept what was made. | fixed: zeroed by the step, and by the app when signing ends |
| C5 | test | The fault test didn't check the parts that had left, the plain hashes, or a flip in the middle of a step. | fixed: `tools/fault_slh.py` does all three. Still not covered: a flipped local variable, a skipped instruction, two faults at once |
| - | found by the new test | A flipped bit in the hash's start or the secret made every later part come from other keys, found only at the top. No real key signed anything. | the state keeps second copies of both: found at the next step |
| P1 | Medium | "Locked" was read from the lifecycle alone. A slot at 07 with an open change rule would have been called locked. | fixed: lifecycle 07 and a closing change rule and read never and derive always and no outside update rule |
| P2 | Medium | The derive rule wasn't checked before the lock: one that closes at 07 would have locked a dead key for good. | fixed: checked (and opened) before the lock; the key is derived again after |
| P3 | Low/medium | A slot with an update rule from outside (D8) could be reset after the lock. | fixed: never locked, never called locked |
| P4 | Low | `on_lock` answered "locked" before checking the key; `on_make` kept a key that derived two ways. | fixed. Left as it was: the secret is written before read-never is set (a cut between leaves random bytes that are never used as a key) |
| A1/A2 | Low | Warning pages had no chain or nonce; a long one was cut short. | fixed: on every page; too long is an error, never a cut |
| T1 | Medium | The first factory's addresses still came from a chain's answer. | fixed: worked out in the page from that factory's own code |
| T2 | Low/medium | Nothing checked the page's address math. | `tools/test_pqaddr.mjs` (in wedgie-dev's release gate): both factories' real answers for one key |

### What AUDIT.md says too strongly

- "No elliptic-curve key can move the Safe's money": true only when made. The wedgie will sign an owner or
  module change. The P-256 firmware key can sign anything.
- "What you see is what is signed": not shown are the nonce, the refund's amount, token and receiver, the
  call data, most of the Safe address, and amounts under 1 gwei.
- "The seed can't be read out of the secure chip": it was in RP2040 RAM when made, and the slot is unlocked.
- "Signing needs a physical press": a rule of this app, not of the chip.
- "The secret bytes are dropped after": not erased.
- The low-gas test claim: the code holds, the test doesn't prove it.
- "Rests only on SHA-256": the system also needs Keccak-256 (the signed hash, the CREATE2 addresses).
- "About 2.75M gas": an average.

AUDIT.md gets these fixed with the first round of work.

## The decision: warn, never refuse

Austin, 2026-11-30: the person can do what they want. The app warns. So, in app version 2:

| What it is | What the wedgie does |
| --- | --- |
| A plain ETH send | One black screen: amount, to, chain, Safe. Press green. |
| Call data to another contract, or an unknown chain | That screen (next), then "Careful" and why. Hold green 3 seconds. |
| Delegatecall, a call to the Safe itself, a gas refund | That screen (next), then a red "! WARNING !" screen that says what it can take and who gets it. Hold green 6 seconds. |

- A tap never answers a warning. A shorter hold doesn't either.
- Red says no on every page.
- Every warning is on a page of its own lines. None can be pushed under the buttons.
- Still open: the app can't say what call data does. It needs a reader (ERC-7730 descriptors, as Safe Signer has).
  Then a token send shows as "Send 100 USDC to ...".

## Attack it from different angles

One model reading the code once is not an audit. Each angle below finds what the others miss.

1. **Standard test vectors.** Done (`contracts/test/Acvp.t.sol`, `tools/acvp_*.py|mjs`). NIST ACVP, 128s and
   128f: 42 sigVer cases each through the contract, all as NIST says; 52 sigGen signatures each accepted;
   the C signer's 26 deterministic signatures each are byte-identical to NIST's; the browser verifier gets
   all right. Limit: NIST's messages aren't 32-byte hashes, so the test answers the contract's first hash
   call with the hash of NIST's message. Angle 2 covers that first call with real hashes.
2. **Differential fuzzing of the verifier.** Done (`Fuzz.t.sol`, `forge test --ffi`). 40 random keys a set,
   signed by OpenSSL and by our C signer (same bytes on all 80). The contract accepted all 240 good
   signatures and refused about 45,000 changed ones: a bit flipped, cut, padded, parts swapped or zeroed,
   wrong key, wrong message.
3. **Gas and failure fuzzing.** Done (`Gas.t.sol`). A good signature never passes with less gas than the
   honest cost (hundreds of levels a vector, every level near the edge). A bad one never passes at any gas.
   A precompile that fails, is empty or returns junk: never a yes. Limit: Foundry can't put code at the
   precompile's address, so "a different hash function" was not tried.
4. **A second verifier.** Write the verify again in plain Solidity, no Yul, slow. Fuzz the two against each
   other. A bug has to be in both to hide.
5. **The app on a virtual wedgie.** Done: `wedgie-dev/tools/pqchip.mjs`. It sends every bad transaction
   (refund, delegatecall, self call, the longest amount, an unknown chain, odd numbers), reads the real
   screen, and checks a tap or a short hold never signs and a USB message can't press.
6. **The C signer under faults.** Flip a bit in each step on the host build and see what leaves the device.
   After F6: nothing wrong may be sent.
7. **Memory.** Done: `wedgie-dev/tools/pqchip.mjs` signs on a virtual RP2040, checks the signature in
   OpenSSL, then searches all its RAM for the secret key, whole and in halves.
8. **The real chip.** On a real Trust M: can the slot's metadata be set back to readable? Can a second app
   derive the same key? What does locking change? Then lock one spare chip and try again.
9. **More readers.** A second model pass with the fixes in, given the device code the first could not see
   (`ui`, `lcd`, `slot`, `hatch`, `optiga`, the install path). Then people: post the contract for review,
   and ask Safe and post-quantum researchers.
10. **The page.** The same hostile-page tests through the real page code. Recompute addresses (F9).
11. **The deployed code.** Check the bytecode on Ethereum and Base against this source and compiler
    settings. Verify it on Etherscan and Basescan.
12. **A bounty.** Once the above is done: a Safe with real money in it and the code public.

## The order

1. Done (app version 2): F1, F2, F3, F11. The app warns and makes you hold. Angle 5 written with it.
2. Done (app version 3): F5, F10, F14, and F7's wording. Angle 7.
3. Done: F12 and angles 1, 2, 3. No bug found.
4. F8, F13 and angle 4: the contract fixes. A new factory address, so do them once, after the fuzzing.
5. Angle 11. Fix AUDIT.md's claims. Second model pass (angle 9) with the device code.
6. F6: double-compute. Measure the time first.
7. F4, angle 8: the chip. Lock a spare first. Ask before locking a real one.
8. F9, F15, angle 10: the page.
9. People and a bounty (angles 9, 12).

Still: small money only, and read the wedgie's screen.
