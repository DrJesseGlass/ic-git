# Security

## Reporting a vulnerability

Report it privately, not in a public issue or pull request:

    https://github.com/attested-labs/ic-git/security/advisories/new

That form opens a draft advisory only the maintainer and you can see. Say
what you found, how to reproduce it, and which piece it is in (below).
Expect an acknowledgement within a week.

A bug that is not a security problem is an ordinary issue:
https://github.com/attested-labs/ic-git/issues/new/choose

## What counts

ic-git's promise is that what a user runs is what was recorded, and that
nobody but the recorded owners can change what is recorded. Anything that
breaks that promise is in scope, in particular:

- the canister on `umobs-yiaaa-aaaab-agyrq-cai`: push authentication
  (tokens, signed pushes, `set_require_signed_push`), repo membership and
  votes, tenant balances and charging, the deploy queue and its provenance
  log, the admin and `/api/...` surfaces;
- the governor (`canisters/governor`, docs/GOVERNOR.md): any way to change
  the canister's code without a K-of-N vote;
- the verification core (`core/verifier.js`) and everything built on it:
  the loader (`loader/index.html`), the Chrome and Firefox extensions
  (`extension/`, `extension-firefox/`), `tools/verify.mjs`. A served page
  that passes the check without matching its record is the worst case;
- the reproducible build (REPRODUCIBLE_BUILD.md): a way to make a module
  whose hash matches the attested source but whose behaviour differs.

## What does not

- The `.raw.icp0.io` domain carries no response certification. That is the
  documented trust model (ARCHITECTURE.md, "Trust model"): the verifiers
  check the bytes, not the transport.
- The registry is on Sepolia. Testnet reorganisations and testnet ether
  are not vulnerabilities.
- A dependency advisory with no reachable path in this code. Dependabot
  files those (`.github/dependabot.yml`); if you believe a path exists,
  that is a report.
- Resource exhaustion of a canister by paid, metered calls: the tenant
  pays for them (docs/TENANCY.md).

## Known residuals

Two whole-repository reviews (2026-11-23 on 3ca2980, 2026-12-05 on
859dd7e) were worked through in #202-#264. What they found that is still
true of main, checked against the code on 2026-12-18, is listed here by
what it takes to use it. "Fix" means a change is planned; "accept" means
it stays, for the reason given. Anything not listed was fixed.

### With nobody misbehaving

| Residual | Where | Plan |
|---|---|---|
| The loader writes a checked page with no policy: it derives the pinned policy (`derivePolicy`) and never applies it, so the page's subresources are not held to it as the extensions hold them | loader/index.html, `run` | fix: write the policy as a meta element ahead of the page |
| An approval withdrawn during a deploy's awaits does not stop the install: `approved()` is checked before them, not again in the install step | crates/authority/src/deploy.rs | fix: check again before installing |
| The git canister hashes objects with plain SHA-1, without collision detection (crates/types already uses `sha1-checked`) | crates/git, store.rs, pack.rs | fix: use `sha1-checked` |
| Ref names are checked only for the `refs/` prefix | crates/git/src/receive.rs | fix: git's check-ref-format rules |
| A tag's target is read whole by `has_commit`, unmetered | crates/git/src/graph.rs | fix: meter it |
| Rebuilds after a ballot or a config change are built and sent uncharged, and one large job delays every repo's outbox items behind it | crates/git/src/jobs.rs, outbox.rs | accept for now: bounded by the job cap (#242); charge them with the next deploy change |
| Each push walks every commit its refs reach; past the 30 billion instruction cap a very long history refuses every push | crates/git/src/pack.rs | accept: refused, not trapped; docs/LARGE_SITES.md gives the ceiling |
| A push's certification is updated after its awaits, so the verifying gateway refuses the new pages until it catches up | canisters/git/src/lib.rs | accept: availability only, seconds |
| Any repo's URL serves any stored object | canisters/git/src/lib.rs, pack.rs | accept: every repo is public; attribution, not confidentiality |
| The hourly refill tick scans every gas account | crates/authority/src/gas.rs | accept until accounts number in the thousands |
| After an upgrade in the middle of a send, the next send can sign over a pending transaction until an operator resets the nonce | crates/evm-signer/src/signer.rs | accept: stated in the code; the operator path exists |
| A git canister that never imported may still freeze and import | crates/git/src/transfer.rs | accept: controller-only, and a successor needs it |
| `tools/reproducible-build.sh --check` compares the combined module, which no mainnet canister runs; REPRODUCIBLE_BUILD.md is stale there | tools/, REPRODUCIBLE_BUILD.md | fix |
| The build image fetches dfx with `curl \| sh`, unhashed | Dockerfile.build | fix: pin the release archive by sha256 |

### With a compromised git canister

The authority is meant to hold even then (docs/CANISTER_SPLIT.md).

| Residual | Where | Plan |
|---|---|---|
| `refuse_submitted` writes a status for any repo name, and post_upgrade scans them all: enough invented names could wedge authority upgrades | crates/authority/src/for_git.rs, deploy.rs | fix: only for repos that exist |
| A staged reply's `more` is trusted: the authority asks for as many chunks as it says | crates/authority/src/peer.rs, `fetch` | fix: cap the chunks of a reply |
| The `notify` branch name is unbounded and lands in stable feed entries | crates/authority/src/for_git.rs, feed.rs | fix: bound it |
| The git side names the file a site record attests (the proof binds its bytes, not the choice) | crates/authority/src/provenance.rs | fix: the authority takes the path from the repo's site root |

### With a lying replica, boundary node or RPC provider

| Residual | Where | Plan |
|---|---|---|
| `tools/verify.mjs` check E trusts the served file name, so another path of the commit with the same bytes passes it | tools/verify.mjs | fix: take the path from the record |
| The core's `rpc()` fallback does not check `eth_chainId` (the wallet path does) | core/verifier.js | fix |
| `tools/governor.sh vote` reads nothing certified first; `review` does, but an approver must run it | tools/governor.sh | fix: `vote` runs `review` first |
| The fee cap is `3 * base + tip` with no overflow check (a majority of RPC providers must lie, and a wrap needs an absurd base fee) | crates/evm-signer/src/signer.rs | fix: saturating arithmetic |
| A custom domain's list of names is certified response-only | crates/git/src/certify.rs | accept (#264) |

Documented elsewhere and accepted: deploy ordering and the ingress
filter margin (docs/TENANCY.md), the console's trust in `localStorage`
(docs/EXTENSION.md), the signed-push nonce window (docs/TENANCY.md),
revoked tokens coming back on a rollback (docs/CANISTER_SPLIT.md), the
governor's inter-canister calls (docs/GOVERNOR.md), and the build image
not pinned by digest (REPRODUCIBLE_BUILD.md).

## Supported versions

Only what is running: the module on `umobs-yiaaa-aaaab-agyrq-cai`
(`tools/check-module-hash.sh` says which release that is) and the current
store versions of the extensions (docs/EXTENSION.md). Older releases are
not patched.

## How a fix ships

A fix is a release like any other: built reproducibly, its module hash
attested, and installed by a governor vote (docs/GOVERNOR.md). That path
takes days, not hours. The advisory is published, with credit to the
reporter if wanted, once the fixed module is live.
