# What Claude Mythos found, 2026-12-10

A model (Claude Mythos 5.2) read the leanSPHINCS Safe from end to end: the contracts, the verifier's bytes, the
wedgie's signer and the wedgie's app. Fourteen passes, about $58. **It only reads. It runs nothing.** What was
run afterwards, by us, is marked "checked". No person has audited any of this.

The reports themselves, word for word: [audit/2026-12-10/](audit/2026-12-10/). This page is the list to fix from.

## Short version

- **Contracts and verifier: nothing wrong in their logic.** No way to spend with one key, with no key, or by replay.
- **The wedgie's app has the real bugs.** One is High: a change of owner to someone else's address shows with no
  red. Fix it before real money.
- **The signer (`lsp.c`) is right when nothing glitches.** Two changes are still worth making.
- **Not read yet:** the version 14 web page, the wedgie's firmware (buttons, chip driver), Safe Signer, the
  ERC-7730 descriptors.

## What was read

| What | Commit | Passes |
| --- | --- | --- |
| Their verifier, source (`ethereum/lean-sphincs` `evm/src/LeanSphincs.sol`) | `1758c48` | 1 |
| `BothSigner.sol`, `LeanKey.sol`, `SphincsSafeFactory.sol`, and all of it together | `d064015`, then `1210eac` | 4 + 4 |
| Their verifier, the 11,581 bytes on chain | built from `1758c48` | 1 |
| `mp/lsp/lsp.c` | `d064015` | 2 |
| The app, `wedgie-pqsafe` (version 14) | `cd2add9` | 2 |

## To fix: the wedgie's app (`wedgie-pqsafe`)

Line numbers are at `cd2add9`.

| # | How bad | What is wrong | Fix | Status |
| --- | --- | --- | --- | --- |
| A1 | **High** | **A new owner that isn't this wedgie's looks ordinary.** `pqsafe_book.py:59-62` reads `pqsafe.signer` to call an address "THIS wedgie". `pqsafe.py` has no `signer`: its name is `owner`. So the label never shows. No owner call (`swapOwner`, `addOwnerWithThreshold`, `removeOwner`, `changeThreshold`) is red. A bad page sends "add owner" with its own address when the user clicks "Make it need both keys": the same page but for 40 hex digits, one press, the Safe is gone. | Set `signer` where `owner` is set. Any owner change whose new owner is not this wedgie's: a red page, hold 6 s. Inside batches too. | open. Seen in the code. Not tried on a wedgie: sign an honest one and one to a random address, compare the pages |
| A2 | Medium | **"Daily limit" pages can give another key the Safe.** A batch of Zodiac Roles calls (`assignRoles`, `enableModule`, `scopeFunction` with delegatecall) shows as "Daily limit" pages, white or 3 s. A rule it can't read is a small red line only (`pqsafe_read.py:103`). | A rule it can't read, or one that allows delegatecall: red page, 6 s. `assignRoles` to a key it doesn't know: red. | open |
| A3 | Medium | **The page picks which keys sign and the screen never says.** `both` comes from the page (`pqsafe.py:1004`). And the chip key signs the Safe's bare hash, which a Safe owned by the passkey signer alone also takes: this app can sign for Safe Signer's Safes, under its warn-only rules. | Say on the last page which keys sign. "Post-quantum key only" when a chip key exists: a warning. The real fix is in the contract (C1 below). | open |
| A4 | Medium | **The wedgie never shows a Safe's address.** Only the owner contract's. A bad page shows a deposit address of a Safe it owns. | Work out `safeAt(owner, n)` on the wedgie and show it. Mark a Safe that is none of this wedgie's. | open |
| A5 | Medium | **Some 6-second cases get 3 seconds** (`pqsafe.py:971-972`): a delegatecall inside a call a descriptor reads, `approveHash`, "N bytes it didn't read", an unknown token. | Those lines: level 2. | open |
| A6 | Low | `safeTxGas` is signed and never shown. Not zero: whoever sends it can make it fail and still use the nonce (and one signature). | A warning line when it isn't 0. | open |
| A7 | Low | The hold is on the last page, not on the red one. | Hold on every page with a red line. | open |
| A8 | Low | ETH sent with a call can go unshown when a descriptor hides the value field (`pqsafe_7730.py`, `value_shown`). | Mark it shown only when drawn. | open, needs a descriptor of that shape |
| A9 | Low | MultiSend 1.5.0 takes `to` = 0 as the Safe itself. The page says "on 0x0000…". | For those two addresses, read 0 as the Safe. | open, unsure: read MultiSend 1.5.0 |
| A10 | Low | "All free memory is zeroed" may stop early: the list that holds the blocks can't grow (`pqsafe.py:246-254`). | A linked chain of blocks, no list. | open, unsure: print `len(held)` after a signing |
| A11 | Low | The secret is random bytes that pass through the RP2040 once when made. Some error paths skip the wipe (`make_seed`, `make_key`'s `finally`). | Wipe in `finally` first, close files after. Say it in the README. | open |
| A12 | Low | The page can make the chip derive the seed with no press (`pq_lock`), and lock the second key with no question (`pq_make`). Nothing reaches the page. | Read the lock state first; derive only after the hold. | open |
| A13 | Low | The saved owner address is matched on `pk` and `x` only. A file that isn't a dict stops the app at start. | Match `y` and the code version too. Check its length. | open |
| A14 | Low | A press made while a page is drawn may answer it. Merkle leaves carry no type (a descriptor can stand in as a token). | Clear presses after the draw. Check types in `token()`. | open, unsure |

What held up in the app: it builds the Safe hash and `slhHash` itself; the owner address in `slhHash` is never
the page's; no byte of a signature leaves before both runs are compared; the count is saved before signing.

## To fix: the signer (`mp/lsp/lsp.c`)

| # | How bad | What is wrong | Fix | Status |
| --- | --- | --- | --- | --- |
| S1 | High alone, covered by the app | **The last check can't see most glitches.** A fault off the opened path (most of the signing time) gives a signature that passes `lsp_verify` and the contract, with a one-time key having signed a wrong value. Sign the same message again cleanly and that key has signed two: the key is broken. | The app signs twice. It sends only when the two results are byte-for-byte equal (`pqsafe.py:1097-1112`): that catches it. Keep it. For a caller without it: compute each tree twice in `lsp.c`. | covered by the app. Add a host test that flips a bit and must not get a signature out |
| S2 | High alone, covered by the app | A glitch in the counter search gives a second good signature from one key (the check takes any counter that sums to 340). | The same. Or check in `lsp_finish` that the counter is the least one. | covered by the app |
| S3 | Medium | **The root isn't tied to the seed.** `lsp_begin` checks P only. With write access to the wedgie's saved tree and root, an attacker picks which FORS secrets get opened. About 6 to 16 signings of one message give a forgery. | A tag of (seed, P, root) made with the key, checked in `lsp_begin`. | open |
| S4 | Medium | **In-place `finish` can hand out the seed.** It copies the signature over the state's start. If one glitch cuts the loop short, the "signature" begins with the seed (state bytes 4 to 35). | Zero the state's head before the copy. One line. | open |
| S5 | Low | Step errors leave the seed in the state (only a leaf mismatch and `finish` wipe). `py_root` can raise before `scrub()`. | Wipe on every error. Take every buffer before working. | open |
| S6 | Low | `scrub()` clears 1,280 bytes of stack. The deepest frame may be deeper. | Build with `-fstack-usage` and measure. Zero the hash state at the end of `th()`. | open, unsure |
| S7 | Low | Lengths are checked as a least length. A state that isn't 4-byte aligned faults. An input that is a view of the state is zeroed before it is read. `finish` checks against the state's copy of the message. | Exact lengths. Check alignment. Copy inputs before the wipe. Pass the message to `finish` again. | open |
| S8 | Low | Key making folds any leaves in any order. A wrong order or one bad leaf: a key that can never sign, or one dead leaf. | One call that takes each leaf from the seed, twice, in order. Sign a test message before the key is shown. | open |

What held up: it matches their spec and their Python signer line by line; no order of calls makes a one-time key
sign two things; 4,000 signatures grouped by one-time key, none differ (checked); the same message twice gives
the same bytes (checked).

## The contracts: nothing to fix now

Nothing Critical, High or Medium. What it asked for is in the README ("A review of the contracts") and in the
contracts' comments. Still true and worth knowing:

| # | What | Status |
| --- | --- | --- |
| C1 | The chip key signs the Safe's bare hash. Only the post-quantum half is tied to this `BothSigner`. A tie for both needs a new `BothSigner` (new addresses) and the app signing the tied hash. | open, a choice: see A3 |
| C2 | What a `LeanKey` signs has no tag: the hash and four zero bytes. Safe as long as the signer builds every hash itself and the key is used for nothing else. | by design; the app does |
| C3 | `Made` logs are no proof a Safe is yours (checked on a fork: a stranger's `make` gives your two topics). | said in the factory; the page must work addresses out itself |
| C4 | Safe 1.3.0: two Safes with this owner take each other's signed messages (checked on Ethereum and Base forks). 1.4.1 doesn't. | said in the contracts; the page must refuse older Safes |
| C5 | No fallback for the P-256 precompile at `0x100`. Ethereum and Base have it (checked: a good signature yes, a wrong hash no). | said in the factory |
| C6 | A Safe that changed owner is still its first owner's on a chain where it isn't made yet. | said in the factory |
| C7 | Lose either key: frozen for good. | by design |
| C8 | `BothSigner` on too little gas gives a clean no, not a revert. Never a yes (checked: least gas for a yes is about 92,000). A whole send is all or nothing on every gas amount (checked). | fine for a Safe |

## Their verifier: for `ethereum/lean-sphincs`, not for us

- **The bytes on chain do what the source says.** Traced instruction by instruction. One way out with a yes, after
  every check. No storage, no calls. On Ethereum and Base the code at `0x1411…28cD` and at the factory `0x5851…cc44`
  is the same as our builds (checked).
- A refused signature can cost more gas than a good one: about 100,000 against 83,000. All chains run before the
  sum is looked at. Their README's "at most 82,988" is for good ones.
- Calldata isn't canonical: another offset, bytes after the end, dirty padding all still check. Not a forgery.
- Their tests have no revert cases and one oracle (their Python).

## Checked by running

- The verifier's bytes in `LeanSphincsCode.sol` are a fresh build of `1758c48`, all 11,607.
- The code on Ethereum and Base is ours (verifier, factory).
- P-256 at `0x100` on both chains.
- `test/AuditCheck.t.sol`: `BothSigner` on little gas, one blob as both signatures, two empty signatures, a
  verifier that answers oddly, dirty constructor bytes, the signer gives the same bytes twice.
- `test/AuditFork.t.sol`: the Safe 1.3.0 case, a 1.4.1 signed message needs both keys and is tied to its Safe, a
  whole send on every gas amount, the look-alike `Made` log.
- 4,000 signatures from `lsp.c`: 933 top keys, 225 middle keys and 7 bottom keys used more than once, none with
  two different signatures.

## Not read

- The version 14 web page (how it finds Safes, how it changes an owner, its own check of signatures).
- The wedgie's firmware: `ui.wait`, the buttons, the chip driver, how apps are put on.
- Safe Signer, and the ERC-7730 descriptors and roots. A2, A5 and A8 lean on them.
- The compiled `.mpy` files against their sources.
- Power and EM side channels.
- The Lean proof and the 143-bit claim.
- The older contracts here (`SlhSigner`, `SlhSafeFactory`, `BothSafeFactory`, `LeanSafeFactory`).
