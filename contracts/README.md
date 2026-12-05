# Tests for the SLH-DSA owner contract

What it is and what was found: [../AUDIT.md](../AUDIT.md), [../PLAN-AUDIT.md](../PLAN-AUDIT.md).

```sh
cd contracts
forge test                # all but the signed fuzzing and the Safe fork test (they skip, and say so)
forge test --ffi          # adds Fuzz.t.sol: needs python3, cc and OpenSSL 3.5 or newer. About 2 minutes.
forge test --ffi --match-contract SafeTest --fork-url <an Alchemy URL, Ethereum or Base> -vv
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
