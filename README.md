<p>
  <img src="branding/mark-256.png" alt="SociACL grant rings" width="64" />
</p>

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/wordmark.png" />
    <img src="branding/wordmark-on-light.png" alt="SociACL" width="220" />
  </picture>
</p>

# SociACL

Social-graph authority plane for a self-healing mesh of devices and data.

Four verbs on one graph: **Check**, **Remint**, **Discover** / **Elect**, **Destroy**. People, agents, devices, groups, circles, and **networks** are first-class nodes. Grants come from jointly stated edges and named predicates. A network proves ownership and membership; it does not run BFT, elect a leader, or discover peers. Light, radio, and proximity can attest a statement; they do not grant.

This repository is the public core (MIT). It is not Hypermesh or Panopticon acl-service. Social Light is a named attestation channel here. [FyberLabs/socialight](https://github.com/FyberLabs/socialight) owns badge and hop delivery. `crates/social-light` is a local lab for the hop frame. A flash is a channel, not a grant. [FyberLabs/s3r.ch](https://github.com/FyberLabs/s3r.ch) builds on SociACL; today it depends on the `sociacl-ids` package and implements Check in TypeScript against [docs/s3rch-check.d.ts](docs/s3rch-check.d.ts).

## Verbs

| Verb | When | What it does |
| --- | --- | --- |
| `CHECK(action, object, accessor)` | Hot path | Object-named predicate on a snapshot of jointly stated edges (plus privilege-up delay). Hopcap 1. Reason is the predicate id. Fail closed if the predicate is unknown, mismatched, or does not hold. `delegate` is a keep-operating grant with an action mask (`read` / `write` / `execute`) and optional `until`. Owner stays owner. |
| `REMINT` | Authn holds, authz stale | Fresh capability from ACLs that already name this principal, including a live delegate grant. Not an election. |
| `DISCOVER` / `ELECT` | Authn gone | Object finds or elects an owner from a will written while alive. Elect uses the slow clock. Live principals can cancel. No public vacancy ads. |
| `DESTROY` | No heir, or the will says stay secret | Cryptographic erasure of the object's key material. |

Two clocks: **keep-operating** (fast; no new owner, no rekey) and **Elect** (slow). There is no dead-hand timer. Inactivity is not treated as death.

After a cut, `export_bundle` freezes what a remaining principal already held. The durable file wraps share keys with XChaCha20-Poly1305 and holder-signs the frame. `Client::from_bytes` / `from_path` keep Check, Remint, Discover, and Destroy on that snapshot. Elect refuses. Rejoin continues the same pre-cut snapshot and refuses a union of post-cut Elects. A captured file without the holder secret is not the object.

## Features

- **Check, Remint, Discover, Elect, Destroy** on one graph (`crates/sociacl-core`). Hopcap is 1. The object names the predicate (`owner`, `same-group`, `named-circle`, `posix-mode`, `trustee`, `delegate`, `same-network`). Privilege-up waits after the second statement. Privilege-down is immediate. The Check reason is the predicate id.
- **Attestations.** Ed25519 statements from a pre-enrolled issuer. Check may use `identity-live` or `device-live` as a factor on a predicate the object already names. Remint may use enrolled-station liveness for a principal the ACL already names. The plane stores the verify key. Social Light channels here are `convention-badge` and `enrolled-station`. A hop frame can factor Check. `crates/social-light` is the local hop-frame lab.
- **Will templates.** Named macro bodies in `examples/wills/` (`device-will.will`, `named-succession.will`, `posix-poor.will`). Discover and Elect read a will written while the owner was alive. `heir-template` is not a Check predicate.
- **Case C offline bundle.** `export_bundle` returns an in-memory `CutBundle` for a remaining principal. `export_bundle_bytes` and `export_bundle_path` seal that snapshot as an `SACL` v4 file. Share keys are wrapped with XChaCha20-Poly1305. The holder signs the frame. `Client::from_bytes` and `from_path` run Check, Remint, Discover, and Destroy on that snapshot. Elect refuses.
- **Gun adapter and group predicates.** `crates/sociacl-gun` evaluates plaintext `MeshSeeGrant` rows, plaintext `MeshPostGrant` rows (`checkPost`; allow-post only when see also passes), and direct `same-group` / `named-circle` edges (`checkGroupSee`). Both group edges are jointly stated. Hopcap stays 1. A hop, a hint, a wrap, a request, or an inbox delivery never grants. C (`crates/sociacl-c`) and Python (`python/sociacl`) wrap the live plane, will write/load, the Case C client, Social Light hop frames, and Gun hint/URL transport helpers. Signed Gun mesh ownership and grants are available in Rust and TypeScript; C/Python do not yet bind that signed API.
- **Encrypted discovery** (`crates/sociacl-encdisc`, spec in [docs/encrypted-discovery.md](docs/encrypted-discovery.md)):
  - **Account key.** One SEA keypair per account. `DeviceEnrollment` copies that keypair onto a device. `priv` and `epriv` stay off the Gun public view (`gun_public_json` is `account`, `pub`, `epub`). Wraps use that one `epub`. The inbox lane is one per account.
  - **Wraps.** A per-item DEK wrapped to each reader's SEA `epub` (`wrap_item_dek_to_readers`). One group epoch key per epoch, wrapped to each member's `epub` (`wrap_group_key_to_members`). The item DEK is wrapped once to that group epoch key (`wrap_item_dek_to_group_epoch`). A wrap does not grant and does not add a member.
  - **Hidden authorship.** `BlindedGrantRow` stores grant ciphertext and a `GrantCommitment` (SHA-256 of a fresh blinding plus the canonical grant). The owner SEA pub is not on the row. The holder opens it in a `GrantPresentation`. Author fast unwrap uses a local DEK bound to `revisionId`. Item content authenticity is an owner signature over the item id, epoch, version, plaintext digest, and `revisionId`, inside the encrypted item.
  - **Presenter binding.** At destination re-check the verifier holds a nonce. The presenter signs the length-prefixed domain, nonce, commitment hash, and verifier audience with the reader's SEA key (`PresenterBinding`). `AuthenticatedPresenterChannel` is the same check when the channel already proves that key. `check_presented_grant` then runs Check. A `GrantPresentation` alone does not grant. Hopcap stays 1.
  - **Inbox lanes.** One `RecipientInbox` per reader. `filter_inbox_append` admits appends under `public-filtered` (default) or `named-writers`. `entryId` is the hash of the canonical entry. The scan rescans each daily shard and dedups by `entryId`. An append does not grant.
  - **Revocation, rotation, and freshness.** The caller supplies the cancellation records, the next-epoch manifest, and the replacement wraps. `rotate_on_revoke` checks that `EpochRotation` (privilege-down records, wraps only for remaining readers, `forward-only` or `re-encrypt`) and returns a `RotationOutcome`. The caller persists the cancellation, the manifest, and the wraps. Destination re-check requires an owner-signed `EpochStatusProof` beside the Check zookie, bounded by `maxAgeMs` and the verifier's skew allowance. A missing proof, a proof outside that age, a proof for a superseded revision, or a zookie that does not match the graph fails closed. The proof does not grant.
  - **Epochs.** An owner device publishes an `EpochManifest`. `revisionId` is the SHA-256 of the length-prefixed manifest body (object, epoch, previous epoch, device id, key commitment, `settleWindowMs`, ACL snapshot). Devices publish `EpochFinalization` records. Replicas keep the lexicographically smallest `finalizationId` on the current chain. Readers stay on the last settled key until that winner's signed settle window elapses (`epoch_step_current`, `settled_key_open`; minimum 1 hour, maximum 72 hours, default 24 hours). A presentation names the read key from `epoch_read_key`. `check_presented_grant` fails closed when the status proof names another revision, including when the epoch number matches. `write_disposition` keeps a new write buffered while that key is closed. `open_reader_wrap` and `open_group_epoch_wrap` open a wrap whose authenticated label matches. The caller compares the opened `revisionId` with `epoch_read_key`. The device id is a local enrollment id. A manifest does not grant.
  - **In-place migration.** `prepare_protocol_migration` encrypts the existing body and returns each current reader's wrap and blinded row. `accept_migration` verifies that reader's wrap receipt, then admits the record. `apply_protocol_migration` checks an already prepared record and returns which readers drop plaintext. A public-plain item is skipped. These functions return the decision. The caller writes the soul.
- **TypeScript contract and vectors.** `typescript/src` implements the portable light plane (named predicates and the same verbs). `typescript/contract` checks shared canonical bytes, the presenter-channel brand, the writer-channel brand, epoch admission (`epochStepCurrent`, `settledKeyOpen`), structural `rotateOnRevoke`, and structural `applyProtocolMigration`. SEA wrap, unwrap, and signature checks for those paths run in `sociacl-encdisc`. Shared fixtures are `vectors/encrypted-discovery/` (`canonical.json`, `presentation.json`, `inbox.json`, `wrap.json`, `migration.json`, `forbidden-names.json`, `sea-fixture.json`) and `vectors/mesh/v2/post.json` for the post-grant row. Rust and the TypeScript contract both load the id fixtures. The reader wrap in `wrap.json` is checked by the Rust crate.

## Not implemented

- Group membership changes require a new epoch; explicitly public plaintext content remains supported; group search tokens are deferred in favor of client-side Check filtering. See [group policy decisions](docs/encrypted-discovery.md#group-policy-decisions). These are publisher/consumer requirements, not evidence of application rollout.
- `crates/sociacl-gun` evaluates plaintext grants and direct `same-group` / `named-circle` edges. It does not evaluate a wrap.
- AImmune / Brewnix IR copies [docs/aimmune-ir-check.d.ts](docs/aimmune-ir-check.d.ts) and runs Check against that contract in the browser.
- A shard-close watermark is not implemented. Private information retrieval, a zero-knowledge presentation, and a SociACL index are not implemented.

## Tests and coverage

[![ci](https://github.com/FyberLabs/SociACL/actions/workflows/ci.yml/badge.svg)](https://github.com/FyberLabs/SociACL/actions/workflows/ci.yml)

PR CI (`.github/workflows/ci.yml`) runs unit/contract tests and builds on GitHub-hosted runners. SociACL's own fixture-based nightly suite is defined in [docs/nightly-integration.md](docs/nightly-integration.md) and is intended to run from this repository; it does not run today. The coverage snapshot below predates PR CI owning unit and contract coverage separately from that suite.

Every push to protected `master` publishes immutable `ids-test-<full SHA>` and `sociacl-test-<full SHA>` prereleases after unit/contract and minimum-Rust checks. These contain the two npm tarballs, SHA-256 files, bundled signed build provenance, and exact source/run manifests. Stable `ids-vX.Y.Z` and `sociacl-vX.Y.Z` tags promote that revision's already tested tarball **without repacking**; package versions must match their stable tag. A failed or unrelated CI run cannot promote. Existing release bytes cannot be replaced on retry. No reviewer or manual deployment step is added.

The workspace crates remain named by the package-family versions but are not packed by these jobs; `python/sociacl` still has no versioned distribution. Those distribution boundaries are unchanged. Both test and production packages remain downloadable GitHub Release assets. The write-token publisher never checks out or executes package source. The original signed proof ships with both channels and is verified directly, so an older revision remains promotable after more than 30 identical-digest attestations accumulate.

For a failed or cancelled authorized publication, re-run its original workflow run. Do not move tags or replace release assets. Production tag/release actions still require explicit owner approval.

CI checks full-SHA action pins and rejects workflow-level or pack-job concurrency, including `cancel-in-progress: false` (GitHub can still replace a pending job). Per-tag release-job serialization remains allowed. Run these checks locally with a temporary Python environment:

```sh
python3 -m venv /tmp/sociacl-workflow-check
/tmp/sociacl-workflow-check/bin/pip install -r scripts/requirements-ci.txt
/tmp/sociacl-workflow-check/bin/python scripts/check-release-workflow.py
/tmp/sociacl-workflow-check/bin/python scripts/check-release-workflow.test.py
```

<!-- coverage:start -->
Measured **2026-10-27** by `scripts/coverage.sh`. CI publishes the same table on the job summary.

| Surface | Result | Line coverage |
| --- | --- | ---: |
| Rust workspace | 413 tests + 6 examples | 91.01% |
| C FFI (`sociacl-c`) | 12 unit + 6 examples | 83.80% |
| Python `python/sociacl` | 28 tests | 88.2% |
| TypeScript `typescript/src` and `typescript/contract` | 158 tests | 95.9% |

C example hits land in `libsociacl`, not in the `.c` files. Full crate table: [docs/coverage.md](docs/coverage.md).
<!-- coverage:end -->

## Build and test

Requires Rust 1.88+ for the workspace (edition 2021) and **Node.js 24+** (20 and 22 are not supported). One script is the full suite; the other refreshes the coverage table above.

```bash
./scripts/test-all.sh
./scripts/coverage.sh
```

The full script installs the pinned TypeScript development dependencies before
running the source audit. To run only that audit, use `npm ci --prefix typescript`
then `node scripts/audit-forbidden-names.mjs`. The audit uses the TypeScript
parser for JavaScript/TypeScript syntax and fails on parse errors. The parser is
build tooling and is not shipped in the browser runtime.

The same steps, expanded:

```bash
cargo build --workspace --locked
cargo test --workspace --locked
cargo run --locked -p sociacl-core --example check
cargo run --locked -p sociacl-core --example wills
cargo run --locked -p sociacl-core --example network
cargo run --locked -p sociacl-core --example elect
cargo run --locked -p social-light --example lab
cargo run --locked -p sociacl-gun --example gun
```

The Check example is a 3-node `posix-mode` Check (mode 0640). The wills example parses and writes the templates in `examples/wills/`. The Social Light lab is three devices, one enrolled station, a voluntary badge share, and a quiet node that does not become owner. The Rust Gun example admits a signed object record before owner Check can allow. The C/Python Gun examples exercise hint transport and URL normalization.

The C and Python commands below exercise the live plane, wills, the Case C client, Social Light hop frames, and Gun hint/URL transport helpers. Signed Gun mesh ownership and grants are available in Rust and TypeScript; C/Python do not yet bind that signed API. The TypeScript tests exercise `typescript/src` and `typescript/contract`. AImmune / Brewnix IR copy [docs/aimmune-ir-check.d.ts](docs/aimmune-ir-check.d.ts) and reimplement Check in the browser.

```bash
cargo build --workspace --locked
cc -I crates/sociacl-c/include examples/check.c -L target/debug -lsociacl -o target/sociacl-check-c
LD_LIBRARY_PATH=target/debug target/sociacl-check-c
cc -I crates/sociacl-c/include examples/client.c -L target/debug -lsociacl -o target/sociacl-client-c
LD_LIBRARY_PATH=target/debug target/sociacl-client-c
cc -I crates/sociacl-c/include examples/social_light.c -L target/debug -lsociacl -o target/sociacl-social-light-c
LD_LIBRARY_PATH=target/debug target/sociacl-social-light-c
PYTHONPATH=python python3 python/tests/test_check.py
PYTHONPATH=python python3 python/tests/test_client.py
PYTHONPATH=python python3 python/tests/test_social_light.py
cc -I crates/sociacl-c/include examples/gun.c -L target/debug -lsociacl -o target/sociacl-gun-c
LD_LIBRARY_PATH=target/debug target/sociacl-gun-c
PYTHONPATH=python python3 python/tests/test_gun.py
cc -I crates/sociacl-c/include examples/verbs.c -L target/debug -lsociacl -o target/sociacl-verbs-c
LD_LIBRARY_PATH=target/debug target/sociacl-verbs-c
PYTHONPATH=python python3 python/tests/test_verbs.py
PYTHONPATH=python python3 python/tests/test_network.py
cc -I crates/sociacl-c/include examples/elect.c -L target/debug -lsociacl -o target/sociacl-elect-c
LD_LIBRARY_PATH=target/debug target/sociacl-elect-c
node --test typescript/tests/*.js
npm ci --prefix typescript
npx --prefix typescript tsc --strict --noEmit -p typescript/contract
node --experimental-strip-types --test \
  typescript/tests/test_encdisc_vectors.ts \
  typescript/tests/test_presentation.ts \
  typescript/tests/test_inbox.ts \
  typescript/tests/test_epoch.ts \
  typescript/tests/test_migration.ts
```

Marks: [branding/](branding/).

See [ARCHITECTURE.md](ARCHITECTURE.md), [docs/verbs.md](docs/verbs.md), [docs/networks.md](docs/networks.md), [docs/wills.md](docs/wills.md), [docs/attestations.md](docs/attestations.md), [docs/clocks.md](docs/clocks.md), [docs/social-light.md](docs/social-light.md), [docs/gun.md](docs/gun.md), [docs/s3rch-check.md](docs/s3rch-check.md), [docs/encrypted-discovery.md](docs/encrypted-discovery.md), [docs/design/secret-store.md](docs/design/secret-store.md), [docs/design/secret-store-vault-design.md](docs/design/secret-store-vault-design.md), [docs/aimmune-ir-check.md](docs/aimmune-ir-check.md), and [docs/coverage.md](docs/coverage.md).

## License

MIT. See [LICENSE](LICENSE).


The TypeScript `sociacl/group` export `groupSnapshot(graph, object)` copies the
admitted membership and object-set ordering state for epoch preparation. It
retains removals and separate HAM values, sorts members by accessor, and never
adds membership through the owner shortcut. Callers must first admit/reverify
rows against current authenticated histories. A snapshot is not a grant, epoch
signature, settlement result or delivery permission. Returned values are detached
from the admitted graph; changing them cannot change its authorization decisions.

Update Playwright to 1.66.1 and keep TypeScript 7.0.2 for Noble declaration compatibility.

The TypeScript IDs property tests use the named exports from fast-check 5.
