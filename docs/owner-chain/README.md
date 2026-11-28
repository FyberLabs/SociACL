# Owner-chain rotation and sign-off

Rust and TypeScript expose owner-chain APIs from `sociacl-ids`. Both run
the [shared owner-chain vectors](../../vectors/ids/owner-chain.json) in CI.

## `owner-rotate` records (`sociacl-owner-rotate-v1`)

Owner-chain mode uses kind `owner-rotate`, not witnessed `rotate`. Each record
includes `prevId` (genesis uses 64 hex zeros; later steps hash the previous
record's signing bytes), `prevSig` (prior key authority), and `nextSig` (proof
that the successor key is held). Low-S signatures only. Records that still look
like witnessed `rotate`, or any list mixing `rotate` with `owner-rotate` for one
principal, fail closed with `mixed-mode`.

Resolution walks complete `seq` 1…N. Gaps, forks, junk, or any parsed row that
fails verification fail the whole list (no silent drop beside a valid copy).
Identical verified copies at one sequence collapse; distinct ids at one sequence
fork. Optional `ctx.minSeq` / `ctx.headId` pin completeness against withheld
suffixes. A trusted floor must come from the caller. An empty list has sequence zero
and the all-zero head ID, so it succeeds only if it meets both supplied floors.

## Owner sign-off (`sociacl-owner-signoff-v1`)

`verifyOwnerSignOff` builds structured bytes: domain, principal, purpose (row
domain such as `sociacl-see-grant-v2`), and `sha256(payload)` over the row's
canonical signing bytes. The caller passes purpose and payload bytes, not an ad
hoc message. Only the **resolved current** owner key verifies; a valid signature
under an earlier key in the chain returns `retired-key`.

Typed verifiers reuse the canonical row parsers: `verifyOwnerObjectRecord`, `verifyOwnerSeeGrant`,
`verifyOwnerPostGrant`.

## Rust

Use `parse_json_input` for raw wire JSON and `resolve_owner_chain` with the
stable genesis principal and an `OwnerChainContext`. The context exposes
`now`, `clock_skew_seconds`, `min_seq`, and `head_id`.
`check_owner_chain_floor` takes an already verified, ordered history.

`owner_rotate_bytes`, `owner_rotate_id`, and `owner_sign_off_bytes` construct
the same wire values as their TypeScript counterparts. Verify with
`verify_owner_sign_off`, `verify_owner_object_record`, `verify_owner_see_grant`,
and `verify_owner_post_grant`. These return `OwnerSignedAtMode::OwnerChain`
when the signature matches the resolved current key. Sign with
`sign_with_keyring` to emit low-S signatures.

## TypeScript context

`OwnerChainContext` is `{ now, policy?, minSeq?, headId? }`. No site witness,
`history`, JWKS, or link maps are consulted.

Low-S only: `signWithKeyring` emits low-S; WebCrypto callers use `normalizeLowS`.

One mode per account: witnessed APIs fail **`mixed-mode`** on any `owner-rotate`
row (including case/whitespace kind variants). A stripped owner-only list looks
like genesis to witnessed consumers.

Generic `verifyOwnerSignOff` rejects `sociacl-*` purposes (case-folded); row
domains go through `verifyOwnerObjectRecord`, `verifyOwnerSeeGrant`, or
`verifyOwnerPostGrant`.

Witnessed identity and store-write paths are otherwise unchanged.
