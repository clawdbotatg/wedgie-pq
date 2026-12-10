# wedgie-pq

Quantum-safe signatures for a Safe, made on a [wedgie](https://wedgie.dev).

P-256 and ECDSA fall to a quantum computer. Hashes don't. So the wedgie signs with **WOTS one-time
hash signatures** built on **Poseidon2** (KoalaBear, the hash Plonky3 STARKs use). Later, a computer
turns the owners' signatures into one STARK proof, and a contract on the Safe checks it.

Idea credit: [Nick Dodson's bunker wallet](https://x.com/iamnickdodson/status/2107988457297514883)
(rotate the key every transaction) and
[Roman Storm](https://x.com/rstormsf/status/2108218447998124488) (a private, post-quantum multisig
needs hash signatures inside a hash-based proof). Background:
[wedgie-dev/docs/RESEARCH-ROTATING-KEY.md](https://github.com/clawdbotatg/wedgie-dev/blob/main/docs/RESEARCH-ROTATING-KEY.md).

Prototype. Not audited. Don't put money on it.

## leanSPHINCS (the Ethereum Foundation's): what a wedgie signs with now (12-09)

[ethereum/lean-sphincs](https://github.com/ethereum/lean-sphincs): a hash-based signature for Ethereum with a
Lean 4 proof that the scheme is secure. Under audit there, it may change. Used here at commit 1758c48.

- `mp/lsp/lsp.c`: the signer, for a wedgie and for this computer. Their scheme, unchanged: it gives their four
  test vectors byte for byte, and key making costs exactly the 565,258 permutations their proof states. A wedgie
  keeps 1,024 leaves of the top tree (18 KB, nothing secret). 5,646-byte signatures, 340,000 per key (proven).
  On a virtual RP2040: 2 minutes for a key, about 19 seconds a signature. The whole signature is checked the way
  the contract checks it before any byte is given out. Not reviewed.
- `contracts/src/LeanSphincsCode.sol`: their verifier's creation code, built there with their settings, kept as
  bytes. Nothing in it is ours.
- `contracts/src/LeanKey.sol`: ours, 38 lines. It holds one public key and hands each signature to their verifier.
  The key signs 36 bytes: the hash and four zero bytes. NOT AUDITED.
- `contracts/src/BothSigner.sol`: ours, unchanged. A Safe owner that needs a P-256 key and the LeanKey. NOT AUDITED.
- `contracts/src/SphincsSafeFactory.sol`: makes the contracts and the Safe in one transaction. No address depends
  on it and no Safe ever asks it anything. NOT AUDITED.

On Ethereum and Base (deterministic deployer, salt 0), both verified on Etherscan and Basescan:
the verifier `0x141120F50842B1334d7237d300cc5Dd003eA28cD`, the factory `0x5851516b5f65f1fDE632568F0dc6e35F81A8cc44`.

```
python3 tools/check_lsp.py path/to/lean-sphincs [--python]   # their 4 vectors; --python: their Python signer, a random key
node tools/chip_lsp.mjs                                      # on a virtual RP2040: the times, and the host's bytes
cd contracts && forge test --ffi --match-contract SphincsTest
forge test --ffi --match-contract SphincsSafeTest --fork-url <an Alchemy URL, Ethereum or Base> -vv
cd mp/lsp && uv run --with pyelftools --with ar make MPY_DIR=/path/to/micropython-v1.29.0 CFLAGS_EXTRA="-I../p2/stubs -ffreestanding -O2"
```

What is below is from before: SLH-DSA (PQ Safe Signer up to 12) and leanSphincs-f from nconsigny/SPHINCS- (13).

Faults (a review, 12-09): the check in `finish` is not enough by itself. A flipped bit in a tree off the signed
path changes a root and its proof together: the signature still checks, and the one-time key above has signed
a wrong value. 353 of 400 one-bit faults got through. Two values under one such key: about 2^53 hashes to
forge; three: 2^33. So the caller must sign twice and give the signature out only if both are the same bytes
(the same message always gives the same bytes). PQ Safe Signer 14 does. `begin` now refuses a P that is not
the seed's, `low` refuses a state out of range, and each step zeroes the stack it used.

**Everything Claude Mythos found on 12-10 (contracts, verifier, signer, the wedgie's app) and what is still
open: [MYTHOS-12-10.md](MYTHOS-12-10.md).** The app has one High finding, not fixed yet.

A review of the contracts (Claude Mythos, 12-10): nothing wrong in their logic. What it asked for, and what was done:
- An app finds its Safes from its own keys, never from the factory's logs (anyone can emit them). wedgie.dev does.
- The signer builds every hash it signs from the transaction it shows. PQ Safe Signer does; it has no way to sign
  a hash handed to it.
- Both-keys Safes need the P-256 precompile at 0x100. Ethereum and Base have it (asked 12-10, a good and a bad
  signature). On a chain without it such a Safe can never sign.
- A Safe moves to a new owner by adding it, then having it sign the old one off. Never swapOwner. wedgie.dev does.
- A Safe's address is tied to its first owner on every chain where it isn't made yet.
- Lose either key and the Safe is frozen for good. No way back, by design.

A second round (12-10):
- Safe 1.4.1 and later only. Safe 1.3.0 hands an owner a signed message's own bytes, not tied to the Safe (read
  in its handler's code on Etherscan), so two 1.3.0 Safes with one owner would take each other's signed messages.
  The factory only makes 1.4.1; wedgie.dev won't move an older Safe to this owner.
- Never make the passkey signer a Safe owner by itself: its old signatures would count alone.
- A phone's passkey syncs to its maker's cloud. A wedgie's chip key can't be copied out.
- One one-time key never signs two things: 4,000 signatures from `lsp.c`, grouped by one-time key, none differ.
- The fork tests now fail on Ethereum and Base if 0x100 doesn't answer (they used a stand-in). Run them with
  `--evm-version osaka`: `forge test --ffi --evm-version osaka --match-contract SphincsSafeTest --fork-url <Alchemy>`.

## What's here

| Path | What |
|---|---|
| `tools/vectors` | Rust. Prints Plonky3's Poseidon2 constants and test outputs to `vectors.json`. |
| `ref/poseidon2.py` | Poseidon2 in plain Python. Matches Plonky3. |
| `ref/wots.py` | The hash signature scheme in plain Python. |
| `mp/p2` | Poseidon2 in C, as a MicroPython native module for the RP2040 (2 KB). |
| `app/` | The wedgie side: `pq_wots.py` (the scheme) and `bench.py` (timing test). |

## The scheme

- A hash is 8 field elements (about 248 bits).
- Chains of 15 hashes (w = 16). 60 message digits + 3 checksum digits = 63 chains.
- A signature is 63 x 8 elements = 2016 bytes.
- Each key signs once. Key number `n` is mixed into every hash.
- The key's 32 bytes come from the Trust M. For now: its random generator. Later: `derive` from a
  seed the chip never reveals.

## Check it

```sh
python3 ref/poseidon2.py         # Python matches Plonky3
python3 ref/wots.py              # sign, verify, forgeries fail
cc -O2 -DP2_HOST -o /tmp/p2host mp/p2/host_test.c && python3 tools/check_c.py /tmp/p2host   # C matches Plonky3
```

Build the wedgie module (MicroPython v1.29.0 source, `brew install arm-none-eabi-gcc`):

```sh
cd mp/p2 && uv run --with pyelftools --with ar make MPY_DIR=/path/to/micropython CFLAGS_EXTRA="-Istubs -ffreestanding"
```

`stubs/` stands in for the C library headers brew's bare compiler doesn't have.

## On a real wedgie

RP2040 Pico, firmware 0.3.26, Trust M V1, key from the chip's random generator (2026-10-08).
The signature matched `ref/wots.py` exactly.

| What | Time |
|---|---|
| One Poseidon2 permutation | 0.92 ms |
| Public key (63 chains x 15 hashes) | 1.07 s |
| Sign | 0.55 s |
| Verify | 0.59 s |
| Trust M `derive` from the stored seed (`app/pq_seed.py`) | 1.8 s |
| Trust M counter step | 25 ms |
| Sign with the stored seed, next public key included (`app/sign_seed.py`) | 6.4 s |

## SLH-DSA (the standard, one key for good)

In use again from 12-10: [SLH-DSA Safe Signer](https://github.com/clawdbotatg/wedgie-slhdsasafe), at
wedgie.dev/slhdsasafe, beside the default (leanSPHINCS, above). The NIST standard and no signature limit, for a
signature three times bigger and several times the gas (a send with both keys: 2.85M on Ethereum).

`mp/slh/slh.c`: SLH-DSA signing (NIST FIPS 205), the SHA2-128s and SHA2-128f sets, as a native module
(7.1 KB, built `-Os`). One key signs any number of times: no counter, no next key. Made in pieces of at most 704
bytes, so it fits a wedgie's RAM. OpenSSL verifies its signatures.

Since 12-10, after the reviews of `lsp.c`: `begin` works the root out and refuses a public key that is not the
seeds' ("not this key"). `check_hash` and `check` read a whole signature back the way a verifier does: the app
keeps the signature on the wedgie, checks it, and only then sends it. `begin_hash` and `check_hash` take a test
flag (the context "test", which no contract takes): a new key signs once and is checked before it is saved.
The steps still check every part twice as they make it; `tools/fault_slh.py` counts a fault that only the last
check found (3,000 runs: none).

```sh
cc -O2 -DSLH_HOST -o /tmp/slhhost mp/slh/slh.c && python3 tools/check_slh.py /tmp/slhhost   # sign in C, verify with OpenSSL
cc -O2 -DSLH_HOST -DSLH_FAULT -o /tmp/slhfault mp/slh/slh.c && python3 tools/fault_slh.py /tmp/slhfault   # flip bits while it signs: nothing wrong may come out
python3 tools/acvp_c.py                                         # NIST's vectors: the same bytes
node tools/chip_slh.mjs 128f                                   # on a virtual RP2040 (wedgie-dev beside this repo)
uv run --with pyserial python3 tools/bench_slh.py 128f 128s    # on a real wedgie (press its green button)
```

RP2040 Pico, firmware 0.3.87 (2026-11-25). Plain C SHA-256, not tuned. The virtual RP2040 gives the
same times to the millisecond.

| | 128f (fast) | 128s (small) |
|---|---|---|
| Signature | 17,088 bytes | 7,856 bytes |
| Make the key (once) | 0.35 s | 22.4 s |
| Sign | 8.2 s | 170 s |
| Sign, since 12-01 (it checks itself: every part twice) | about twice that: 19 s in PQ Safe Signer | not timed |

Try it with a wedgie plugged in: [wedgie.dev/pq](https://wedgie.dev/pq).

## leanSphincs-f (SPHINCS-'s scheme, one key for about 20,000 signatures)

`mp/lsf/lsf.c`: a signer for leanSphincs-f over keccak256, the scheme of
[nconsigny/SPHINCS-](https://github.com/nconsigny/SPHINCS-) (`docs/leanSphincs-f-keccak.md` there). The scheme, the
bytes and the on-chain verifier are theirs, unchanged. This is only a signer that fits a wedgie. 4,660-byte
signatures (SLH-DSA 128f: 17,088). Not the NIST standard. Their repo says: research, not audited. So is this.

The wedgie keeps their "Light" key: 8,192 one-time keys, rated for 20,000 signatures, and 1,024 tree nodes in a
16 KB file. A signature is held whole and checked the way the contract checks it before it is given out.

```sh
python3 tools/check_lsf.py path/to/SPHINCS-     # their 6 vectors, the wedgie's way against the plain way, their Python signer: the same bytes
node tools/chip_lsf.mjs                          # on a virtual RP2040: the times, and the host's bytes
python3 tools/gen_round.py > mp/lsf/lsf_round.h  # the unrolled Keccak rounds
```

Virtual RP2040 at 125 MHz, firmware 0.3.87 (2026-12-07). Not on a real wedgie yet.

| | |
|---|---|
| Keccak-f, plain C | 1,218 a second |
| Keccak-f, unrolled (what is used) | 4,338 a second |
| Make the key (once) | about 7 minutes (1,024 nodes, 0.42 s each) |
| Sign | about 7 to 9 s: the 20 FORS trees 5.7 s, finding the randomizer 0.8 s on average 1.9 s, the rest 0.8 s |
| Module | 11 KB. State 5.7 KB |

Faults: this scheme has one tree layer, so no upper one-time key signs a root (what `slh.c` guards). A fault
gives a signature that fails the check and is never given out, or one more signature of the same leaf's key,
which the scheme already counts on. This reasoning is not reviewed yet.

## Next

Done: the seed in the Trust M (`app/pq_seed.py`, not locked yet), a counter so no key number is
used twice, checked with `tools/check_seed.py`.

1. A Plonky3 circuit: k of n WOTS signatures over a Merkle root of owners.
2. A contract that checks the STARK and acts as the Safe owner.

MIT

## A Safe owned by an SLH-DSA key

`contracts/`: `SlhSigner` (a Safe owner that checks an SLH-DSA signature, EIP-1271) and `SlhSafeFactory`
(makes the owner and a Safe 1.4.1 in one transaction). Not audited. The factory is at
`0xc7bdA0EF354ff3F547c0DFa15Cd56cfdD6746f62` on Ethereum and Base. A send costs 2.75M gas with the 17 KB
signature, 1.1M with the 7.9 KB one. Try it: wedgie.dev/pqsafe, or `tools/safe_slh.py`.

```
cd contracts && forge install foundry-rs/forge-std --no-git && forge test
cc -O2 -DSLH_HOST -o /tmp/slhhost ../mp/slh/slh.c && forge test --ffi --match-contract SafeTest --fork-url <an Alchemy URL>
```

## A Safe owned by a leanSphincs-f key

`contracts/src/LeanSafeFactory.sol`: the same Safe, checked by [SPHINCS-](https://github.com/nconsigny/SPHINCS-)'s
verifier and key contract, their code byte for byte. The signature is 4,660 bytes. A send costs about 250,000
gas with the key alone and about 610,000 in the test with a P-256 key beside it (less on Base: see
[contracts/README.md](contracts/README.md)). The wedgie's signer is `mp/lsf/lsf.c`. Tested on a Base fork.
Not audited.

On Ethereum and Base since 2026-12-07, where the deterministic deployer puts it (salt 0):
`0x96dB92D272935825DD7a529Cb46Cd816F2189D99`. The shared verifier will be at
`0x51cc646bd36A19A519e20AffF7E98c9e19a03cd4` (the first key made on a chain puts it there). PQ Safe Signer 13
([wedgie-pqsafe](https://github.com/clawdbotatg/wedgie-pqsafe)) and wedgie.dev/pqsafe use it.
