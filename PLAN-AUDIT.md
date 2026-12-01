# Plan: make the post-quantum Safe safe to use

2026-11-30. What it is: [AUDIT.md](AUDIT.md). Use it at wedgie.dev/pqsafe (a test, small money only).

## Where we are

- Built and live: the owner contract, the factory (Ethereum, Base), the wedgie app (PQ Safe Signer), the page.
- Works end to end on a virtual wedgie against an Ethereum fork.
- One audit pass done: Claude Mythos 5.2, 2026-11-30, by reading only. It ran nothing.
- Nothing below is fixed yet.

## What the first audit said

**The crypto held up.** The auditor believes `SlhSigner.verify` is a correct FIPS 205 verify for both
parameter sets and found no input that passes without a valid signature. It also checked as correct: the
factory's addresses and Safe setup, the C signer against FIPS 205 sign, the Safe transaction hash on the
wedgie, both Keccak codes, the browser verifier, and the contract-signature packing.

**The app is the weak part.** It shows too little and refuses too little.

### Findings

| # | Severity | Where | What is wrong | Fix | Status |
| --- | --- | --- | --- | --- | --- |
| F1 | High | `pqsafe.py` `tx_lines`, `on_sign` | The gas refund fields are signed but shown as one line, "! pays a gas refund". A bad page can set `baseGas`, `gasPrice`, `gasToken`, `refundReceiver` so the refund pays the whole balance, or any token, to an attacker. | Refuse unless all four are zero. | open |
| F2 | High | `pqsafe.py` `on_sign` | Delegatecall and call data are warned, not refused. "Send 0 ETH?" plus one red line can hand over the Safe, or add an ECDSA owner or a module. | Refuse delegatecall. Refuse a call to the Safe itself. See "The decision" for other call data. | open |
| F3 | Medium, unsure | `pqsafe.py` `ask` | The amount in the title is up to 78 digits. The red lines are drawn last with no limit, so a long title may push them under the buttons. | Draw warnings first. Refuse if the lines don't fit. Cap the amount's length. Test it on the screen. | open |
| F4 | Medium | the key | The key is only as safe as the firmware. The seed passes through RP2040 RAM when made. The slot is not locked. Anything that reaches the chip can run the two derives. The RP2040 has no secure boot. | Lock the slot (permanent: ask first). Say the physical-access limit plainly. Look at binding the derive to a shielded connection. | open |
| F5 | Medium | `pqsafe.py` `on_sign`, `slh.c` | Secrets are dropped, not erased: `bytes` copies in Python, stack buffers in C (`blk`, `pad`, `x`, `sk`). No `try/finally`. | Bytearrays, zeroed in `finally`. A wipe call for the C state. Zero the C buffers. | open |
| F6 | Medium/low | `slh.c`, streaming in `on_sign` | One glitched signature makes an upper one-time key sign a wrong root. That plus one good signature is two messages under a one-time key. Each part is sent before anything is checked. | Compute each layer twice and compare before sending. Costs time: measure it. | open |
| F7 | Low | `pqsafe.py` `find_key`, `on_make` | A seed already in the slot is adopted with no clear question. A wedgie pre-seeded with a known secret gives away the key. | Always write a fresh seed when no public key is saved, or ask "reuse?" plainly. | open |
| F8 | Low | `SlhSafeFactory.make` | Not idempotent. Someone who makes Safe `n` first through Safe's own factory makes `make(..., n)` revert. One wasted transaction; another `n` works. | Skip the proxy call when `safeOf` has code. Needs a new factory address. | open |
| F9 | Low | `pq.ts` `ownerOf`, `safeOf` | The deposit address comes from an RPC answer. Nothing recomputes it. | Recompute both CREATE2 addresses in the page. Show the Safe address on the wedgie. Sign and `eth_call` a zero-value transaction before money goes in. | open |
| F10 | Low | `slh.c` `py_fors`, `py_layer`, `slh_begin` | No stage guard. Calling them out of order can reuse a one-time key. The app calls them in order. | A stage counter in the state. | open |
| F11 | Low | `pqsafe.py` field checks | `_num` takes floats and booleans. Unknown chains are signed as "chain N" with "ETH" in the title. Amounts under 1 gwei are not shown. The Safe address shows 14 of 40 digits. | Only ints and decimal strings. Refuse unknown chains. Show the whole amount and the whole Safe address. | open |
| F12 | Low | tests | The fork test passes silently with no fork. The low-gas test asserts less than AUDIT.md says. No wrong-length test. The replay check is a bare `expectRevert`. | `vm.skip`. Assert "never true" at many gas levels on every vector. A length test. Expect the exact revert. | open |
| F13 | Low | `SlhSigner.verify` | `returndatasize()` is not checked after precompile calls. Still fails closed as far as the auditor could see. | `eq(returndatasize(), 32)` in each `ok`. Needs a new factory address. | open |
| F14 | Info | keys | One seed must not be used for both parameter sets. The app only makes 128f. | Keep it that way. Say so in the code. | open |
| F15 | Info | the queue | A posted 1-of-1 signature can be run by whoever holds it while the nonce is current. | Say so on the page. A reject is a real transaction. | open |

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

## The decision: refuse or warn

Safe Signer's rule is "warn, don't block": a call it can't read is a big red page, and green still signs.
That works there because it reads most calls. PQ Safe Signer reads none, so its warning says nothing.

Plan: **PQ Safe Signer refuses what it can't show.**
- Refuse: any gas refund, delegatecall, a call to the Safe itself, an unknown chain.
- Call data to another contract: refuse too, until the app reads it. Then token sends work again, shown as
  "Send 100 USDC to ...". Until then the page offers ETH sends only.

Open: Austin has not said yes to this yet.

## Attack it from different angles

One model reading the code once is not an audit. Each angle below finds what the others miss.

1. **Standard test vectors.** Run NIST ACVP SLH-DSA vectors (128s, 128f, sigVer and sigGen) through the
   contract, the C signer and the browser verifier. Today: six of our own vectors.
2. **Differential fuzzing of the verifier.** Random keys and messages, signed by a reference (OpenSSL or
   the `slh-dsa` crate). The contract must say yes. Then flip a bit, cut it, pad it, swap two parts: it
   must say no. Thousands of runs in Foundry with `--ffi`.
3. **Gas and failure fuzzing.** Call `verify` at every gas level from 0 to enough, on every vector. It must
   never return true without enough gas. Also with the precompile replaced by an empty account.
4. **A second verifier.** Write the verify again in plain Solidity, no Yul, slow. Fuzz the two against each
   other. A bug has to be in both to hide.
5. **The app on a virtual wedgie.** A test that sends every bad transaction (refund, delegatecall, self
   call, long amount, unknown chain, odd numbers) and reads the real screen: refused, or every warning
   visible. Also: no USB message signs without a real press, and none is handled while a question is up.
6. **The C signer under faults.** Flip a bit in each step on the host build and see what leaves the device.
   After F6: nothing wrong may be sent.
7. **Memory.** After a signature, dump the virtual RP2040's RAM and search it for the secret key (F5).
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

1. F1, F2, F3, F11: the app refuses what it can't show. Angle 5 written with it. New app release.
2. F5, F7, F10, F14: the app and signer clean up after themselves. Angle 7.
3. F12 and angles 1, 2, 3: the tests the brief claimed, and the standard vectors.
4. F8, F13 and angle 4: the contract fixes. A new factory address, so do them once, after the fuzzing.
5. Angle 11. Fix AUDIT.md's claims. Second model pass (angle 9) with the device code.
6. F6: double-compute. Measure the time first.
7. F4, angle 8: the chip. Lock a spare first. Ask before locking a real one.
8. F9, F15, angle 10: the page.
9. People and a bounty (angles 9, 12).

Until step 1 ships: small money only, and read the wedgie's screen.
