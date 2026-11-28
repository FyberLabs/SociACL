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

Callers can supply a trusted minimum sequence and expected head ID to detect
withheld history. An empty list has sequence zero and the all-zero head ID.
Both supplied floors apply to it.

## `sociacl-owner-signoff-v1`

Sign-off bytes bind the stable principal, purpose, and SHA-256 of the
canonical payload. Verification accepts the resolved current key, and a
valid signature from an earlier key returns `retired-key`. The generic
verifiers reserve `sociacl-*` purposes, including case variants. The typed row
verifiers use the canonical bytes and domain for each row.

## Rust

Use `parse_json_input` for raw wire JSON. Pass the genesis principal and
an `OwnerChainContext` to `resolve_owner_chain`. The context exposes `now`,
`clock_skew_seconds`, `min_seq`, and `head_id`. Use
`check_owner_chain_floor` with an already verified, ordered history.

Use `owner_rotate_bytes`, `owner_rotate_id`, and `owner_sign_off_bytes`
to construct the wire values. Verify with `verify_owner_sign_off`,
`verify_owner_object_record`, `verify_owner_see_grant`, and
`verify_owner_post_grant`. A successful verification returns
`OwnerSignedAtMode::OwnerChain`. `sign_with_keyring` emits low-S signatures.

## TypeScript

`resolveOwnerChain` takes an `OwnerChainContext` with `now`, optional
`policy.clockSkewSeconds`, `minSeq`, and `headId`. Use `verifyOwnerSignOff`
for application payloads and `verifyOwnerObjectRecord`, `verifyOwnerSeeGrant`,
or `verifyOwnerPostGrant` for rows. `signWithKeyring` emits low-S signatures.
Callers signing with WebCrypto can use `normalizeLowS`.

## Mode selection

Choose one mode per account. Witnessed APIs return `mixed-mode` for an
`owner-rotate` kind with any ASCII case or surrounding spaces. They also
reject string kinds containing bytes outside printable ASCII with the same
reason. A caller that strips the owner rows presents what looks like genesis
to a witnessed resolver. Select the owner-chain resolver and supply trusted
floors when verifying an owner-chain account.
