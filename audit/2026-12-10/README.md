# The reports, word for word (2026-12-10)

Claude Mythos 5.2 wrote these. It read the code and ran nothing. Some of what it says is a guess: each finding
says CONFIRMED or SUSPECTED. The list to fix from, with what we then checked by running:
[../../MYTHOS-12-10.md](../../MYTHOS-12-10.md).

| File | What it read |
| --- | --- |
| `verifier-source.md` | `ethereum/lean-sphincs` at `1758c48`: the verifier's source, the spec, their Python signer |
| `round1/` | `BothSigner`, `LeanKey`, `SphincsSafeFactory`, and all of it together, at `d064015` |
| `round2/` | The same four again at `1210eac`, told to trust nothing |
| `verifier-bytecode.md` | The verifier's bytes on chain against its source |
| `lsp-signer-correctness.md` | `mp/lsp/lsp.c` against their spec |
| `lsp-signer-C-code.md` | `mp/lsp/lsp.c` as C on a microcontroller |
| `device-app-signing.md` | `wedgie-pqsafe` at `cd2add9`: the keys and what gets signed |
| `device-app-screen.md` | `wedgie-pqsafe` at `cd2add9`: what the screen shows against what is signed |

Two changes to the words: a P-256 test vector and the P-256 field prime are written in halves or as a sum, because
the commit hook takes 64 hex digits in a row for a key. Nothing else is changed.
Six lines end in a `gitleaks:allow` note: the hook took a run of plain English words for a seed phrase.
