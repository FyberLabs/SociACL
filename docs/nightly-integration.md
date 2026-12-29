# Nightly integration and browser E2E

SociACL runtime integration and browser E2E run from the nightly integration
suite in [hyperme-sh/spanopticon](https://github.com/hyperme-sh/spanopticon).
The VPN scheduler is the main trigger for integration runs. SociACL has no
independent cron or manual integration dispatch on this repository. PRs here
run unit/contract tests, type checks, builds and package export checks.
Automatic TEST package publication continues after PR-style CI; nightly results
are advisory and are not release or merge prerequisites.

`scripts/nightly-integration.mjs` in this repository is the adapter Spanopticon
invokes. It emits one native JUnit case per executed harness:

- Rust runtime examples, six C FFI examples and six Python binding suites;
- native passphrase vault-head custody with independent durable state, restart,
  exact retry, competing writers and fail-closed authority/state checks;
- a packed identity package installed and executed in a clean consumer, including
  delegated credentials, revocation, audience and scope boundaries;
- real Chromium policy store conflict, restart and rollback checks;
- browser witness fetch/policy validation;
- checkpoint persistence and checkpoint client validation in Chromium.

The Spanopticon harness installs locked npm dependencies, Rust and Chromium
before running the adapter. It owns the disposable fixture lifecycle and process
cleanup. Existing browser harnesses use loopback servers, temporary profiles,
synthetic signed vectors and `finally` teardown. The installed consumer owns its
temporary package/cache directory. No shared TEST tenant, host or database is
used. `NIGHTLY_OUTPUT`/`TEST_EVIDENCE_DIR` are run-specific directories owned by
the harness; raw JUnit is normalized there before upload. Setup failures, missing
results and failed teardown cannot establish success.

The adapter rejects local, PR and manual-dispatch execution. Do not run it by
hand or manually start or rerun the full batch outside Spanopticon. Inspect the
next scheduled run's JUnit, revision and redacted diagnostics. The checked-in
workflow and adapter are coverage definitions, not evidence that a scheduled run
has passed.

The historical README coverage snapshot remains historical; the removed PR
coverage invocation included Python FFI runtime integration. Coverage scripts
remain available for future CI-owned measurement, not a local acceptance step.

## Recorded scheduled baseline

The [November 11, 2026 SociACL job](https://github.com/FyberLabs/infra/actions/runs/43039946456/job/130588798374)
passed at owner revision `219f4c76479ff841ffbb50383b763736fa3f943c`.
Its [artifact](https://github.com/FyberLabs/infra/actions/runs/43039946456/artifacts/13865624144)
records six passing native harness cases, successful setup, and successful cleanup.
The overall infra batch failed in other suites; this is SociACL-specific evidence
from before nightly ownership moved to Spanopticon. This baseline predates the
added installed-delegation assertions. Their execution must be checked in a
subsequent scheduled run, not inferred from this result.

The scheduled native CLI live case is enabled by the nightly suite with
`NIGHTLY_NATIVE_VAULT_ENABLED=true`. It requires a dedicated vault binding at
`https://test.s3r.ch`, an enrolled signing key for fresh SEA challenge and exchange,
and two prepared synthetic SAVFILE1 envelopes. The fixture JSON has fields
`origin`, `dedicated` (true), `owner`, `sessionKey`, `vaultId`,
`scalar` (unpadded base64url), and `heads` (two padded base64 ciphertexts).
The harness acquires its session at runtime. A missing or unadmitted fixture fails the enabled case. Use a binding reserved
for this harness, never a shared user vault. The case alternates the two
prepared heads and reuses two digest-addressed objects. A repeat run therefore
requires neither remote deletion nor a reset. CI verifies signed CLI reads,
object and head readback, exact retry, conflict refusal and session refusal.
It leaves the last verified ciphertext in the dedicated TEST binding.