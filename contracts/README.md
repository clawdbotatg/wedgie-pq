# Tests for the SLH-DSA owner contract

What it is and what was found: [../AUDIT.md](../AUDIT.md), [../PLAN-AUDIT.md](../PLAN-AUDIT.md).

```sh
cd contracts
forge test                # all but the signed fuzzing and the Safe fork test (they skip, and say so)
forge test --ffi          # adds Fuzz.t.sol: needs python3, cc and OpenSSL 3.5 or newer. About 2 minutes.
forge test --ffi --match-contract SafeTest --fork-url <an Alchemy URL, Ethereum or Base> -vv
forge test --ffi --evm-version osaka --match-contract SlhForkTest --fork-url <an Alchemy URL, Ethereum or Base> -vv
                          # the SLH-DSA both-keys Safe on the real BothSafeFactory and the chain's own P-256 check.
                          # It fails (never skips, never a stand-in) where 0x100 doesn't answer
forge test --ffi --match-contract Lean --fork-url <an Alchemy Base URL> -vv        # the leanSphincs-f Safe
SEPOLIA_RPC_URL=<an Alchemy Sepolia URL> forge test --match-test byte_for_byte      # no --fork-url with this one
python3 ../tools/acvp_c.py                 # the C signer against NIST's vectors
node ../tools/acvp_ts.mjs <path to wedgie-dev>/src/pq/slh.ts      # the browser's checker against NIST's vectors
```

| File | What it checks |
| --- | --- |
| `test/SlhSigner.t.sol` | Our six vectors: accepted. A changed hash, key, set, bit or length: refused. |
| `test/Acvp.t.sol` | NIST's ACVP vectors for SHA2-128s and SHA2-128f: 84 sigVer cases, 104 sigGen signatures. |
| `test/Fuzz.t.sol` | Random keys, signed by OpenSSL and by `mp/slh/slh.c` (they must agree byte for byte). The contract accepts them and refuses every changed copy: about 300 changes a run for 128f, 840 for 128s, 40 runs each. |
| `test/Gas.t.sol` | Too little gas never gives a yes. Nor does a SHA-256 precompile that fails, is empty, or gives junk. |
| `test/Safe.t.sol` | A real Safe 1.4.1 on a fork: make, send, replay refused (GS024). |
| `test/Both.t.sol` | `BothSigner`, the owner that needs a P-256 key and an SLH-DSA key. With stand-in signers: yes only when both say yes, the SLH-DSA key asked about the hash tied to the chain and the contract, a signer that reverts, has no code or answers oddly is a no. On a fork (`--match-contract BothSafeTest`, as `SafeTest`): a real Safe 1.4.1 and Safe's own passkey signer: make, send, each key alone refused, and an SLH-DSA-only Safe swapping its owner for this one. Build `cache/slhhost` once first (run `SafeTest`): three tests building it at once collide. |
| `test/Lean.t.sol` | The leanSphincs-f Safe, below. Signatures come from the wedgie's signer, `mp/lsf/lsf.c`. |

## The leanSphincs-f Safe

The verifier and the key's contract are [SPHINCS-](https://github.com/nconsigny/SPHINCS-)'s own (commit
`61b63f1`), kept as bytes, not source:

| File | What it is |
| --- | --- |
| `src/LeanSphincsFCode.sol` | Their `LeanSphincsFAsm` verifier. On a chain its code is the same, every byte, as their Sepolia copy `0xd75974064757B7C3C7988AbD38B3D722E0d8011B` (`test_the_verifier_is_byte_for_byte_theirs`). Our build of their source differed only in the 32-byte metadata hash at the end; the file holds Sepolia's. |
| `src/SphincsOwnerAccountCode.sol` | Their `SphincsOwnerAccount`, as our build of their source gave it: one key, EIP-1271, never sends. Not compared with a copy on a chain. |
| `src/LeanSafeFactory.sol` | Ours. `make(x, y, seed, root, n)`: a Safe 1.4.1 whose only owner is `BothSigner` (unchanged) over Safe's passkey signer and the key's contract. `makePlain(seed, root, n)`: the key's contract alone owns the Safe. `ensure`, `ensureKey`: the signers only, for a Safe that swaps its owner. |

Every key shares one verifier. It is at `0x51cc646bd36A19A519e20AffF7E98c9e19a03cd4` on every chain
(deterministic deployer, salt 0). No address depends on the factory. Nothing is on a chain yet. Not audited.

What a key signs: with both keys, `BothSigner.slhHash(the Safe's transaction hash)`; alone, the Safe's
transaction hash. The signature is 4,660 bytes.

Gas, measured on a Base fork (`-vv` prints it):

| What | Gas |
| --- | --- |
| The verifier, one check | 46,516 |
| A send, the key alone, whole transaction | 251,187 |
| A send, both keys, whole transaction | 609,951. About 340,000 of it is the P-256 check: forge's fork has no P-256 precompile, so the test puts Daimo's contract there. Base has the precompile. |
| `make`, the first on a chain (puts the verifier out) | 1,880,703 |
| `make`, a new key after that | 1,000,931 |
| `make`, one more Safe of the same keys | 260,888 |

`test/Lean.t.sol` checks: the bytes are pinned; the wedgie's signature is accepted; another hash, key, bit
(238 places) or length is refused; too little gas never gives a yes; the key's contract, both EIP-1271 forms;
`BothSigner` over it. On a fork: every address said before it is made and the same from a second factory,
making twice is fine, the Safe is checked on its own (singleton, one owner, 1 of 1, no module, handler), a
send, each key alone refused, another key refused, a signature not tied to the owner refused, replay refused
(GS024), and two moves: today's SLH-DSA Safe and a key-alone Safe each swap their owner for the both-keys one.

Broken on purpose, 17 ways (swapped key halves, a second owner, another singleton, a P-256 fallback checker,
one byte of either vendored code and so on): 16 caught. Not caught: `put` no longer checking that the
deployer made the contract (nothing in the tests makes the deployer fail).

Deploy (nothing else needs deploying; the first `make` puts the verifier out):

```sh
forge create src/LeanSafeFactory.sol:LeanSafeFactory --broadcast --rpc-url <an Alchemy Base URL> --private-key $DEPLOY_KEY
```

About 3.1M gas (13.9 KB of code).

## NIST's vectors and what they can't reach

`test/acvp/*.json` is cut from [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) by
`python3 ../tools/acvp_trim.py` (the commit is pinned in that file).

The contract takes one kind of message: `0x00 0x00 | a 32-byte hash` (the plain form, no context). NIST has
no case of that shape: its messages are 1 to 8,192 bytes, most with a context string or a pre-hash. So no
NIST case goes through `verify` untouched. The message enters the contract's work in one SHA-256 call, the
first. `Acvp.t.sol` answers that one call with the real SHA-256 over NIST's message. Everything after it is
the contract's own code and the real precompile. That the first call is built right is checked by
`Fuzz.t.sol` instead, against OpenSSL, with real 32-byte hashes.

Foundry can't put code at a precompile's address (`vm.etch` refuses), so the broken-precompile tests answer
its calls with `vm.mockCall`.

More fuzz runs: change `fuzz.runs` above `testFuzz_128f` and `testFuzz_128s` in `test/Fuzz.t.sol`.
