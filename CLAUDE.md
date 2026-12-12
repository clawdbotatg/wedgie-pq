# wedgie-pq

the post-quantum wedgie's contracts, signer and test vectors. Overview: `README.md`.

## Staging (Austin, 12-12)

Big changes go out through staging first: stage.wedgie.dev, not wedgie.dev. How it all works:
`docs/STAGE.md` in clawdbotatg/wedgie-dev.

- **The `stage` branch** is where a change that isn't live yet lives. **It is never merged to `master` without
  Austin's word.** `master` is merged into `stage`.
- `master` is what wedgie.dev runs. wedgie-dev's `main` pins this repo at a `master` commit; wedgie-dev's `stage`
  branch pins it at a `stage` commit (`node tools/community.mjs add clawdbotatg/wedgie-pq@stage`, then
  `node tools/sign.mjs --stage`).
- A shared contract is put out on every network the site lists, from our wallet, and verified on Etherscan and
  Sourcify, before the staging site offers it. No user pays for it. wedgie-dev's `tools/pq-out-check.mjs` checks.
- Each new build is rolled out on staging as a real update, even a small one, and checked on a real wedgie
  (memory), not only the virtual one.
