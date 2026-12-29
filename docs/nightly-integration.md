# Nightly integration and browser E2E

This repository is the intended home for SociACL's own scheduled nightly suite:
fixture-based runtime and browser checks beyond PR CI. **That suite does not run
today.** `scripts/nightly-context.mjs` only accepts execution when
`GITHUB_WORKFLOW_REF` is
`FyberLabs/infra/.github/workflows/nightly-integration.yml@refs/heads/main`, with
`NIGHTLY_SUITE` set to `sociacl-browser` and the repository set to
`FyberLabs/SociACL`. That workflow path no longer exists in `FyberLabs/infra`, so
the checked-in adapter cannot be triggered until a workflow in this repository
replaces it.

Integration and end-to-end jobs against a real deployed consumer belong in
[Spanopticon](https://github.com/hyperme-sh/spanopticon). Consumer and library
repositories can run their own nightlies that set up fixtures and run checks.
Cryptographic and internal fixtures for those paths stay in
[FyberLabs/infra](https://github.com/FyberLabs/infra).

PR CI (`.github/workflows/ci.yml`) on this repository runs unit and contract
tests, type checks, builds, and package export checks. Automatic TEST package
publication continues after PR-style CI. Scheduled nightly results are advisory
and are not release or merge prerequisites.

## Adapter harness (`scripts/nightly-integration.mjs`)

When a parent workflow invokes the adapter with a matching context, it emits one
native JUnit case per executed harness:

- Rust runtime examples, six C FFI examples and six Python binding suites;
- native passphrase vault-head custody with independent durable state, restart,
  exact retry, competing writers and fail-closed authority/state checks;
- a packed identity package installed and executed in a clean consumer, including
  delegated credentials, revocation, audience and scope boundaries;
- real Chromium policy store conflict, restart and rollback checks;
- browser witness fetch/policy validation;
- checkpoint persistence and checkpoint client validation in Chromium.

Browser harnesses use loopback servers, temporary profiles, synthetic signed
vectors, and `finally` teardown. The installed consumer owns its temporary
package/cache directory. No shared TEST tenant, host, or database is used.
Setup failures, missing results, and failed teardown cannot establish success.

The adapter rejects local runs, PR workflows, and manual dispatch that do not
match `scripts/nightly-context.mjs`. Do not run the full batch by hand outside
the authorized workflow. The checked-in adapter defines coverage; a passing
scheduled run still needs its own JUnit and revision.

The historical README coverage snapshot is historical; the removed PR coverage
invocation included Python FFI runtime integration. Coverage scripts remain
available for future CI-owned measurement, not a local acceptance step.

## Live TEST vault case (integration)

`scripts/nightly-integration.mjs` can add a `native-vault-live-spanopticon` case
when `NIGHTLY_NATIVE_VAULT_ENABLED=true`. That case hits the live s3r.ch TEST
vault at `https://test.s3r.ch`. It is integration against a deployed consumer,
not part of SociACL's fixture-based harness above. Spanopticon owns scheduling
integration and e2e against deployed consumers. It requires cryptographic
fixture material from Infra (for example an enrolled signing key for fresh SEA
challenge and exchange, and two prepared synthetic SAVFILE1 envelopes). The
fixture JSON has fields `origin`, `dedicated` (true), `owner`, `sessionKey`,
`vaultId`, `scalar` (unpadded base64url), and `heads` (two padded base64
ciphertexts). The harness acquires its session at runtime. A missing or
unadmitted fixture fails the enabled case. Use a binding reserved for this
harness, never a shared user vault. The case alternates the two prepared heads
and reuses two digest-addressed objects. A repeat run therefore requires neither
remote deletion nor a reset. The run verifies signed CLI reads, object and head
readback, exact retry, conflict refusal, and session refusal, and leaves the
last verified ciphertext in the dedicated TEST binding. Cryptographic and internal
fixtures stay in `FyberLabs/infra`.

## Last infra-scheduled run (November 2026)

The [November 11, 2026 SociACL job](https://github.com/FyberLabs/infra/actions/runs/43039946456/job/130588798374)
passed at owner revision `219f4c76479ff841ffbb50383b763736fa3f943c`.
Its [artifact](https://github.com/FyberLabs/infra/actions/runs/43039946456/artifacts/13865624144)
records six passing native harness cases, successful setup, and successful
cleanup. The overall infra batch failed in other suites; this is SociACL-specific
history from when Infra still hosted the workflow. This baseline predates the
added installed-delegation assertions. Check a later scheduled run before
assuming those cases executed.