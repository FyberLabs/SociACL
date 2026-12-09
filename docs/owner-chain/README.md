# Owner-chain rotation and sign-off

Rust and TypeScript expose owner-chain APIs from `sociacl-ids`. Both CI suites
read the same wire fixtures. [Owner-chain vectors](../../vectors/ids/owner-chain.json)

## `owner-rotate` records

Each rotation signs `sociacl-owner-rotate-v1` bytes with both the prior key
(`prevSig`) and the successor key (`nextSig`). Both signatures must be low-S.
The genesis predecessor ID is 64 hex zeros. Every later `prevId` is the
SHA-256 of the previous rotation's signing bytes.

Resolution requires every sequence from 1 through the head. Gaps, forks,
malformed rows, and failed signatures reject the entire list. Verified
copies with the same ID count as one rotation. Distinct IDs at one sequence
return `rotation-fork`. A witnessed `rotate` row returns `mixed-mode` in
owner-chain resolution.

## Owner signing history without deployment JWKS

Use `resolveOwnerHistory(principal, rotations, { now, floor, genesisEpubBindings })`
in TypeScript or `resolve_owner_history` with `OwnerHistoryContext` in Rust.
Pass the full owner rotation history. The result contains the current signing
key, verified ordered rotations, and a head suitable for storing as the next
floor for this principal. The floor anchors a rotation within the supplied
chain, so a verified extension passes.

The optional genesis EPUB evidence is checked against the current signing key
at genesis. `bindingEpub` is populated when that evidence names a unique EPUB.
After rotation it is null since a genesis signature cannot prove that a binding
predates the rotation. Binding evidence carries no deployment witness or
signing authority and leaves signing-key resolution unchanged.

Use `historyState` (TypeScript) or `owner_history_state` (Rust) on the
verified rotations. The historical key was active strictly before `at`. When a
window spans an owner rotation, its retained-link set is empty.

Pass `{ mode: 'owner-chain', now, floor, genesisEpubBindings }` to
`verifyAgentDelegation` in TypeScript for accounts using owner-chain history,
including at genesis. Delegation requires the resolved current signing key.
The existing witnessed context continues to use the witnessed resolver.

## Floors and anchors

Callers can supply `minSeq` and an anchor pair `headSeq` / `headId` on
`OwnerChainContext`. The verified chain must contain at least `minSeq` admitted
steps when `minSeq > 0`, and must contain the rotation whose id is `headId` at
sequence `headSeq` (use `headSeq: 0` with the all-zero genesis id for an empty
chain). A chain that extends past the anchor still passes; a shorter chain,
a fork that does not include the anchor, or an empty list when the floors
require history fails with `bad-sequence`.

Persist the anchor (`headId` with `headSeq`) in durable state, not only
`minSeq`. A floor that records `minSeq` without the anchor can still accept a
same-length fork that omits the stored head rotation.

After verification, `advanceOwnerChainFloor` (TypeScript) /
`advance_owner_chain_floor` (Rust) resolves the supplied rotations, then returns
TypeScript `{ ok: true, value }` / `{ ok: false, reason }` (`value` is
`OwnerChainFloor | null`) or Rust `Result<Option<OwnerChainFloor>, Reason>` when
the verified chain extends the stored head; resolution or anchor failures return
`reason`. Empty verified history with a non-genesis stored floor fails closed.
Stored floor wire objects reject unknown keys.

## `sociacl-owner-signoff-v1`

Sign-off bytes bind the stable principal, purpose, and SHA-256 of the
canonical payload. Verification accepts the resolved current key, and a
valid signature from an earlier key returns `retired-key`. The generic
verifiers reserve `sociacl-*` purposes, including case variants. The typed row
verifiers use the canonical bytes and domain for each row.

`verifyOwnerCurrentKeyRowSignOff` resolves rotations with floors, verifies
against the current key only, and optionally requires `claimedWriterKey` to
match that key (so edge admission cannot verify against an empty chain).

## Historical acceptance receipts (TypeScript)

`verifyOwnerSignOffAt` verifies an application sign-off as of the time an
independent service accepted it. The typed owner row verifiers accept the
same evidence as an optional fifth argument. Calls without evidence retain
the current-key policy.

The observing service first verifies the row under current authority. It
signs `ownerAcceptanceReceiptBytes(audience, principal, purpose, payload, sig,
acceptedAt)` after accepting the exact row, using its own clock. The receipt
contains `acceptedAt` in Unix seconds and a low-S P-256 `sig` in base64url.
Readers supply the trusted observer public key and the expected audience
from application policy. A receipt from one deployment or admission scope
cannot be used in a scope with a different audience.

Supply the complete current rotation history and any trusted floor. The
verifier resolves that history before checking the receipt, then checks the
sign-off against the key active at the authenticated acceptance time.
Future receipts, receipts on a rotation boundary, and observer keys in
the account's own chain are rejected. Typed rows also reject acceptance
before their stated issuance time. A row's timestamp alone grants no
historical authority.

Services should retain the receipts with both grants and cancellations and
evaluate them together under the existing cancellation rules. A receipt
proves historical acceptance. Live sessions and writes use current-key
verification.

## Forum rows (membership, object-set, cancel)

TypeScript exports sign/verify helpers and canonical bytes for
`sociacl-membership-assent-v2`, `sociacl-object-set-v2`, and `sociacl-cancel-v2`.
Signers emit low-S signatures via `signWithKeyring` / the `signOwner*` helpers.

Rust does not yet ship typed parsers or verifiers for these three row kinds;
use TypeScript for forum authority until a future release adds Rust parity.

## Rust

Use `parse_json_input` for raw wire JSON. Pass the genesis principal and
an `OwnerChainContext` to `resolve_owner_chain`. The context exposes `now`,
`clock_skew_seconds`, `min_seq`, `head_seq`, and `head_id`. Use
`check_owner_chain_floor` with an already verified, ordered history.

Use `owner_rotate_bytes`, `owner_rotate_id`, and `owner_sign_off_bytes`
to construct the wire values. Verify with `verify_owner_sign_off`,
`verify_owner_object_record`, `verify_owner_see_grant`, and
`verify_owner_post_grant`. A successful verification returns
`OwnerSignedAtMode::OwnerChain`. `sign_with_keyring` emits low-S signatures.

## TypeScript

`resolveOwnerChain` takes an `OwnerChainContext` with `now`, optional
`policy.clockSkewSeconds`, `minSeq`, `headSeq`, and `headId`. Use
`verifyOwnerSignOff` for application payloads (not reserved `sociacl-*`
purposes). Row verifiers cover object, see, post, membership, object-set, and
cancel rows. Use `signOwnerObjectRecord`, `signOwnerSeeGrant`, and
`signOwnerPostGrant` with the unsigned row, keyring scalar, and resolved
current key. Each emits the row with its low-S owner sign-off signature.
`signWithKeyring` emits low-S signatures. Callers signing with
WebCrypto can use `normalizeLowS`.

Subpath `sociacl-ids/owner-chain` re-exports the owner-chain surface without
witnessed internals.

## Mode selection

Choose one mode per account. Witnessed APIs return `mixed-mode` for an
`owner-rotate` kind with any ASCII case or surrounding spaces. They also
reject string kinds containing bytes outside printable ASCII with the same
reason. A caller that strips the owner rows presents what looks like genesis
to a witnessed resolver. Select the owner-chain resolver and supply trusted
floors when verifying an owner-chain account.

## Device-key records and live authorization

The stable principal remains unchanged. An approved device is a signing key,
not an account or an owner-rotation successor. The `owner-device-approve` and
`owner-device-revoke` rows sign the same length-prefixed wire format: the
`sociacl-owner-device-v1` domain, row kind, principal, verified owner-rotation
head ID, device sequence, predecessor device record ID, target device key,
signing key and issuance time. The ID is SHA-256 of those bytes. The current
owner or an active device can authorize a row; revocation ends authority at
its position in the active epoch. A revoked key cannot be approved again in
that epoch. Pending keys confer no authority.

### Trusted current device-head checkpoint

Both resolvers require the latest accepted `owner-device-checkpoint`. It uses
the distinct length-prefixed `sociacl-owner-device-checkpoint-v1` domain
followed by the principal, verified owner-rotation head ID, decimal device
sequence and exact device head ID. The sequence and ID are zero for an empty
device history. Only the current **owner signing key**, not a device key, can
sign the checkpoint. Both record types use the existing low-S P-256 helpers
and compact base64url signatures. No secret, enrollment credential or browser
identifier belongs in these rows.

Checkpoint signature verification proves integrity and authority, **not
freshness**. Callers must obtain the latest accepted checkpoint separately
from an authoritative current-state read in the same principal's existing
owner-history storage. Do not take the checkpoint from an untrusted device
request or the response that supplies its untrusted history. Do not fall back
to a cached checkpoint or a rollback floor when the authoritative read is
unavailable. The authorizing service must coordinate the admitted records and
checkpoint with a serialized commit or compare-and-set and bind authorization
to that state. Do not publish a partial update as a current head.

Use `resolveOwnerDevices` with `trustedCheckpoint` in TypeScript or
`resolve_owner_devices` with `trusted_checkpoint` in Rust. Both independently
validate every record and insist that the checkpoint covers the full exact
head. Use `isApproved` or `is_approved` for live device authority.
`isApprovedAt` or `is_approved_at` is a historical query, not an acceptance
receipt. Persist the verified device floor alongside the existing owner floor,
scoped to the principal, to reject rollback in that epoch. The floor does not
replace the trusted checkpoint.

Owner rotation starts a new device epoch. The rotated owner signs a new
checkpoint and devices must be reapproved under that head. Earlier approvals
never grant authority under the new head. Existing rotation bytes, keyrings,
recoveries and callers that do not use device rows remain unchanged.

The TypeScript APIs are available at `sociacl-ids/owner-chain` and the Rust
APIs are exported by `sociacl-ids`. Both use the same
[public wire fixtures](../../vectors/owner-device.json).

## Network genesis and recovery

For a network identified by its stable network ID, use `networkRecordBytes` or
`network_record_bytes` to sign an unsigned record. Verify the complete journal
with `resolveNetworkHistory(genesis, entries, context)` or the Rust
`resolve_network_history` and `NetworkContext`. Decode raw input with
`parseJsonInput` or `parse_json_input` to reject duplicate JSON members.
The context supplies the expected network principal, independently trusted
founder public key, current UTC time in seconds, and optional durable head anchor.

Each network record declares `alg` in its signing bytes, immediately after
the network principal and before any sequence fields. Genesis and break-glass
recovery require ES384, canonical unpadded P-384 `x.y` public coordinates
(48 bytes per coordinate), and a low-S 96-byte compact ECDSA signature. This
does not change SHA-256 record IDs. Existing P-256 SEA admin cancellation
uses explicit ES256, not an inferred default. Ordinary rotations require
both signatures to use the declared algorithm and validate against their
respective keys. Ordinary network public roots may be P-256 or P-384.
Unknown algorithms and signature/key curve mismatches are rejected; no
post-quantum co-signature is implemented or accepted by this version.

Each entry contains its signed record and the authoritative public admission
time in `recordedAt`. For a cancel the admitting service checks the signed
subject against the authenticated current network admin and supplies the
authorized `adminSigner`. Store those admission facts in the replicated
journal. Discard caller-supplied admission facts. Always read authoritative
current history before acting on a recovery or accepting a cancel.

Root rotation requires the current and next keys. A break-glass proposal can
replace the root and policy at the end of the 72-hour public interval. A
surviving admin can cancel up to, and excluding, that deadline. The same wait
applies to a policy-only amendment. Format-only policies confer no recovery
authority. [Shared public vectors](../../vectors/network-history.json)
