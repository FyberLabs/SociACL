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

## Device-key records (proposed owner-epoch contract)

The stable principal remains unchanged. An approved device is a signing key,
not an account or an owner-rotation successor. The `owner-device-approve` and
`owner-device-revoke` rows sign the same length-prefixed wire format: the
`sociacl-owner-device-v1` domain, row kind, principal, verified owner-rotation
head ID, device sequence, predecessor device record ID, target device key,
signing key and issuance time. The ID is SHA-256 of those bytes; sign the bytes
with the existing low-S P-256 helper and include the compact base64url
signature. No secret, enrollment credential or browser identifier belongs in
the row.

An owner device resolver consumes the complete device rows at the verified
owner head. Pending keys are not in that authority history and cannot sign
approvals. The owner-chain current key or an active device can approve or
revoke; a revoked device is no longer authorized at its revocation position.
In the current epoch a revoked key is not reusable. Store the returned device
floor alongside the existing trusted owner floor, scope both to the principal,
and update the state using a serialized append or compare-and-set. Use the
verified head for live requests and sessions; a historical position alone is
not an acceptance receipt.

This proposal scopes authorization to an owner-rotation epoch. A legacy
rotation does not commit to a device-history checkpoint, so the verifier does
not treat an older epoch's device approvals as live after a rotation; the new
owner must approve a device under the new head. This avoids assuming that a
row signed by a retired owner and carrying an earlier timestamp was actually
admitted then. Carry-over, if wanted, needs a separately authenticated
checkpoint; this patch does not define one. Legacy rotation bytes, keys,
recoveries and callers that do not use device rows remain unchanged.

The TypeScript APIs are available at `sociacl-ids/owner-chain` and the Rust
APIs are exported by `sociacl-ids`. Both use the same
[public wire fixtures](../../vectors/ids/owner-device.json).
