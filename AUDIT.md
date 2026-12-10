# Audit brief: a post-quantum Safe owned by a wedgie

Written 2026-11-30 for an auditor, brought up to date 2026-12-02. No person has audited any of it. A model
(Claude Mythos 5.2) reviewed it three times: what it found and what was done is in `PLAN-AUDIT.md`. It holds
small test money only.

## What it is

A Safe (Ethereum, Base) whose only owner is a hash-signature key (SLH-DSA, NIST FIPS 205). The key is made
on a wedgie (an RP2040 hardware signer with an Infineon OPTIGA Trust M secure chip). No elliptic-curve key
can move the Safe's money. A normal browser wallet pays the gas, and can do nothing else.

Use it at https://wedgie.dev/pqsafe.

## Why

A quantum computer breaks ECDSA and P-256. It does not break hash functions. SLH-DSA's security rests only
on SHA-256 (second-preimage resistance and friends). Cost: big signatures and a lot of gas.

## The parts

| Part | Where | Commit |
| --- | --- | --- |
| Owner contract | `wedgie-pq` `contracts/src/SlhSigner.sol` | `4b430c5` (deployed 12-01) |
| Factory | `wedgie-pq` `contracts/src/SlhSafeFactory.sol` | `4b430c5` (deployed 12-01) |
| Signer, C | `wedgie-pq` `mp/slh/slh.c`, built to `pqsafe_slh.mpy` | newest `master` |
| Wedgie app | `wedgie-pqsafe` `pqsafe.py`; its reader `pqsafe_read.py`, `pqsafe_7730.py` and friends are copies of Safe Signer's | version 6 |
| Web page | `wedgie-dev` `src/safe/pq.ts`, `src/safe/pqaddr.ts`, the PQ branches in `src/pages/safe.ts` | newest `main` |
| Browser verifier | `wedgie-dev` `src/pq/slh.ts` | newest `main` |

All repos: github.com/clawdbotatg. All MIT.

Deployed:
- `SlhSafeFactory` at `0xe664b6eAD25E3BfC8b054D27b99dcF475dA74947`, Ethereum and Base (12-01, commit `4b430c5`).
  Deployed with the deterministic deployer `0x4e59b44847b379578588920cA78FbF26c0B4956C`, salt 0. No owner, no
  upgrade. The source is verified on Sourcify for both chains. Every address depends on `SlhSigner`'s exact
  code: the compiler and settings are pinned and `contracts/test/Pin.t.sol` checks its hash.
- `BothSafeFactory` at `0xAFC14d51bf3aCf40c3c33409eB29e6265E24729b`, Ethereum and Base (12-05, branch `both`,
  commit `0ad8604`; the same deployer, salt 0). Verified on Etherscan, Basescan and Sourcify. It makes a Safe whose
  owner is `BothSigner`: the SLH-DSA key and a P-256 key (Safe's passkey signer), both needed. No address depends
  on this factory: the `SlhSigner` and the `BothSigner` go out through the deterministic deployer, so a key's
  `SlhSigner` here is at another address than `SlhSafeFactory`'s. `BothSigner` and this factory are **not
  reviewed yet**: `SlhSigner` is unchanged. Tests: `contracts/test/Both.t.sol`.
  Checked 12-10 against the leanSPHINCS audit rounds (they read `BothSigner` and a factory of the same shape):
  no finding needs new bytes. The code on Ethereum and Base is this source's, byte for byte
  (`test/Pin.t.sol`, `test/SlhFork.t.sol`). The warnings are in the contracts' comments. What the audits ask
  of the app: both keys only, addresses from the wedgie's own keys (never the `Made` logs), a one-key Safe
  adds the both-keys owner and that owner signs the old one off (never `swapOwner`), Safe 1.4.1 and later,
  Ethereum and Base only (the P-256 check at 0x100). A both-keys send: 2.85M gas on Ethereum, 2.98M on Base.
- The first factory (11-30), `0xc7bdA0EF354ff3F547c0DFa15Cd56cfdD6746f62`, is still there and its Safes still
  work. It has F8 and F13. The same key has a different owner contract and different Safes under each factory.
- It uses Safe 1.4.1: SafeL2 `0x29fcB43b46531BcA003ddC8FCB67FFE91900C762`, proxy factory
  `0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67`, fallback handler `0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99`.

## The parameters

SLH-DSA-SHA2-128f: n = 16, h' = 3, d = 22, a = 6, k = 33, w = 16. Signature 17,088 bytes. Public key 32
bytes (PK.seed, PK.root). NIST level 1. The contract also checks SHA2-128s (7,856 bytes); the app never
makes one.

Signing is the "pure" form with an empty context: the signed message is `0x00 0x00 || safeTxHash` (34
bytes). The randomizer is deterministic: `R = HMAC-SHA-256(SK.prf, PK.seed || message)[:16]`.

## How a send works

1. **Key.** The app writes 64 random bytes (the chip's own RNG) into Trust M data slot 9 (0xF1D9), typed as
   a pre-shared secret: derive only, read never. It asks the chip for two 32-byte derives (TLS PRF SHA-256,
   labels `slh-dsa safe owner 0 a` and `... b`). The first 48 bytes are SK.seed, SK.prf, PK.seed. The app
   works out PK.root, checks the chip gives the same key twice, saves the public key in flash, then **locks
   the slot for good**: the change rule "while the lifecycle is below 07", then the lifecycle to 07. Nothing
   can write, erase or read the secret after. A key from before version 6 is locked when its owner asks
   (the wedgie asks, hold green 3 seconds).
2. **Safe.** Anyone calls `factory.make(PK.seed, PK.root, true, n)`. It deploys `SlhSigner` (CREATE2, salt 0,
   the key as constructor immutables) if it isn't there, then a Safe proxy with that contract as the one
   owner, threshold 1, no modules, no guard, if that isn't there either. The addresses depend on the key,
   `n`, the factory's address and `SlhSigner`'s exact code. The page works both out itself and never takes
   them from a chain's answer.
3. **Ask.** The page sends the Safe transaction's fields over USB (`pq_sign`), and before it the clear-signing
   bundle for the call (ERC-7730 descriptors with Merkle proofs, `pq_clear`). It never sends a hash.
4. **Show.** The app checks the fields, works out the EIP-712 Safe transaction hash itself (its own
   Keccak), and says what the transaction does with Safe Signer's reader: each descriptor is proven against
   roots built into the app. A token send, a new owner, a swap, a batch: in words, a page per action. Every
   page shows the whole Safe address, the chain and the nonce. Black screens, so it can't be taken for the
   normal Safe Signer.
5. **Press.** Nothing red on the pages: one real press of green on the last one signs. A small red line
   (not audited, ETH sent with a call, an unknown chain): hold green 3 seconds. A red page (a call it can't
   read, a delegatecall, an unlimited approval, a gas refund): hold green 6 seconds. It warns; it never
   refuses. Red, or two minutes, says no.
6. **Sign.** The app derives the key from the chip again, checks it matches the saved public key, signs
   (about 19 seconds) and streams the signature out part by part. The signer works every tree's root out
   twice and reads every one-time signature back before the next key signs: a part leaves only after its
   checks pass, and a difference stops the signature. Then the app zeros the key, the signer's state and
   stack, and all free memory.
7. **Check.** The page checks the wedgie's hash equals its own, then verifies the signature in the browser.
8. **Execute.** A browser wallet calls `Safe.execTransaction` with a contract signature:
   `owner (32) | offset 65 (32) | 0x00 | length (32) | signature`.
9. **On chain.** Safe 1.4.1 calls the owner's `isValidSignature(bytes data, bytes sig)` (magic `0x20c13b0b`).
   The contract takes `keccak256(data)`, which is the Safe transaction hash, and runs the full SLH-DSA
   verify in Yul through the SHA-256 precompile. About 2.75M gas for the whole send.

## Why we think it is secure

- **The scheme.** Standard FIPS 205, standard parameter set, no changes. The C signer gives NIST's ACVP
  answers byte for byte and its output verifies in OpenSSL. The Solidity verifier passes NIST's vectors,
  accepts the C signer's signatures and rejects tampered ones.
- **A fault can't make it sign something wrong.** `tools/fault_slh.py` flips one bit of one hash, or of the
  state between or inside steps, thousands of times: each time the signer stops with every part that had
  left still right, or the bit didn't matter.
- **Replay.** The signed message is the Safe transaction hash, which binds chain id, Safe address and nonce.
  The Safe raises its nonce on every run. A fork test shows a replay is refused.
- **Low gas can't pass a bad signature.** Every precompile call's success is ANDed into `ok`. A test runs
  verify with too little gas and expects false or a revert, never true.
- **Length.** A signature of the wrong length is refused before any hashing.
- **No admin.** The owner contract has no setters: its key is immutable. The factory has no owner. A
  front-run of `make` only makes the same contracts at the same addresses.
- **What you see is what is signed.** The hash is worked out on the wedgie from the fields it is sent. It
  says what the call does from descriptors it proves, shows the Safe, the chain and the nonce on every page,
  and a red page for anything it can't read. Not shown: gas fields that pay nothing.
- **The key.** The seed is locked in the secure chip: it can't be read out, rewritten or erased. Signing
  needs a physical press (a rule of this app, not of the chip).
- **Firmware and app installs** are checked against a P-256 release signature on the wedgie.

## What we trust

- SHA-256.
- Safe 1.4.1 and its proxy factory.
- The SHA-256 precompile (address 2).
- The wedgie's firmware and this app. They hold the derived secret key in RAM while signing.
- The Trust M: its RNG, its derive, its "read never" rule.
- The person reading the wedgie's screen.

Still elliptic-curve, so not post-quantum: the P-256 release signature on firmware and apps, the TLS to
wedgie.dev, and the wallet that pays gas. The gas wallet can't move the Safe's money. A forged firmware
release could.

## Known weak spots

1. **The firmware is trusted with the key.** The chip derives for whatever asks. Bad firmware can repeat
   the app's 2 derives and export SK.seed and SK.prf. The chip does not show or approve what it derives. The
   lock stops the seed being replaced or read; it does not stop this.
2. **The key is in RP2040 RAM while signing.** No secure memory. Not constant time. One fault is handled
   (above); two at once, a skipped instruction and side channels (power, timing) are not.
3. **The lock on a real Trust M.** It is the lock Safe Signer puts on its key (tried on a real chip,
   10-15). For this app's secret it has run on the software Trust M and a stand-in that keeps the chip's
   rules, not yet on a real one with a key that mattered.
4. **A call with no descriptor can't be read.** It shows a red "Unknown: can't read this" and signs after a
   6 second hold. It warns; it does not refuse.
5. **`to`, value and nonce are not checked against anything.** The app signs whatever fields it is sent,
   after showing them. A signature for a later nonce stays good until that nonce is used.
6. **One key, no rotation.** SLH-DSA is stateless and safe for many signatures (2^64 at this level). There
   is no way to change the key except moving the money to a new Safe.
7. **Safe owners can be changed by the Safe.** A signed transaction can add an ECDSA owner or a module. The
   wedgie says "Add owner" and the address, and signs on a press.
8. **Gas.** 2.75M per send. If gas limits or precompile prices change, sends could get stuck. The verify is
   `view` and has no state.
9. **Review.** NIST's vectors, fuzzing against OpenSSL, gas fuzzing and the fault test all pass. The code was
   written by a model and reviewed three times by another. No person has reviewed it.
10. **Real hardware.** One real wedgie has made a key, made Safes on both factories, sent ETH and added an
    owner on Ethereum. Everything else ran on virtual wedgies and forks of Ethereum and Base.
11. **The reader is a copy.** The app reads transactions with a copy of Safe Signer's reader and trusts the
    clear-signing data of one tag. A fix in Safe Signer reaches it only when the copy is made again.

## What we want checked

**SlhSigner.sol (the most important)**
- Is the Yul exactly FIPS 205 verify for both sets? The digest split (FORS indices, tree, leaf), every
  ADRS layout (22-byte compressed form), the WOTS checksum, the FORS and Merkle left/right order.
- Memory: `buf`, `big`, `tmp` offsets and sizes. Does any write land outside what was reserved? Is
  `memory-safe` true? The code hashes into scratch space at 0.
- 16-byte values sit in the top half of a word. Is the low half ever hashed or compared?
- The final check compares only the top 128 bits. Anything else that should be compared?
- Can any input make `ok` true without a valid signature? Short calldata, dirty high bytes, a precompile
  that fails, gas tricks (the 63/64 rule).
- The two `isValidSignature` forms. Can the legacy `bytes` form be fed data whose keccak is useful to an
  attacker, through a path other than the Safe? (Any caller can ask; it is `view`.)
- A signature for Safe A used on Safe B with the same owner contract: the hash binds the Safe address. Is
  there any path where it doesn't?

**SlhSafeFactory.sol**
- Does `ownerOf` / `safeOf` always match what `make` deploys?
- Front-running `make`, or deploying the owner first by another path.
- The `setup` call: no module, no delegatecall, the right fallback handler.

**slh.c**
- Matches FIPS 205 sign. The randomizer. Any secret left in the state buffer or on the stack.
- It builds one piece at a time to fit in RAM. Any piece ordering or reuse bug.

**pqsafe.py**
- The Safe transaction hash (domain and type hashes, field order, padding).
- Field checks: sizes, negative numbers, `operation`, odd hex, the 4096-byte data cap.
- Can anything sign without a real press? Can a USB message skip the question?
- The check that the chip's key equals the saved key.
- Does the secret outlive the signing?

**The page (`pq.ts`, `safe.ts`)**
- The contract signature packing, alone and beside other owners' signatures (`packSignatures`).
- Signed transactions are kept in the browser and posted to Safe's service and Instant Wallet's queue. Is
  anything sensitive in them? (We think no: a signature is public once it runs.)
- A localhost-only test hook (`?fork=`) points reads and the wallet at a local node. Can it be reached off
  localhost?

## How to run the tests

```
cd contracts && forge test                         # the verifier against the C signer's vectors
cc -O2 -DSLH_HOST -o /tmp/slhhost mp/slh/slh.c
python3 tools/check_slh.py /tmp/slhhost            # C signer, verified by OpenSSL
python3 tools/acvp_c.py                            # C signer against NIST's vectors
cc -O2 -DSLH_HOST -DSLH_FAULT -o /tmp/slhfault mp/slh/slh.c && python3 tools/fault_slh.py /tmp/slhfault   # faults
forge test --ffi --fork-url <Base RPC>             # a real Safe 1.4.1: make, send, replay refused
```

In `wedgie-dev`: `node tools/test_slh.mjs` (the browser verifier), `node tools/test_pqaddr.mjs` (the page's
addresses), `node tools/pqchip.mjs` (the app on a virtual RP2040: 61 checks, a whole signature, the lock),
`node tools/emu.mjs --local` (a virtual wedgie; open `/pqsafe?fork=<anvil port>` on it).

## Numbers

| | 128f | 128s |
| --- | --- | --- |
| Signature | 17,088 B | 7,856 B |
| Sign on an RP2040 (checking itself) | 19 s | not timed (170 s before the checks) |
| Gas for a Safe send | about 2.75M | about 1.1M |

Owner contract deploy: 652k gas. Safe proxy: 259k.
