# Owner-chain rotation and sign-off

The implementation lives in `typescript/ids/src/owner-chain-core.js` and is
re-exported from `sociacl-ids`.

## `owner-rotate` records (`sociacl-owner-rotate-v1`)

Owner-chain mode uses kind `owner-rotate`, not witnessed `rotate`. Each record
includes `prevId` (genesis uses 64 hex zeros; later steps hash the previous
record's signing bytes), `prevSig` (prior key authority), and `nextSig` (proof
that the successor key is held). Low-S signatures only. Records that still look
like witnessed `rotate`, or any list mixing `rotate` with `owner-rotate` for one
principal, fail closed with `mixed-mode`.

Resolution walks complete `seq` 1…N. Gaps, forks, duplicate seq winners (even
identical duplicates), junk alongside valid rows, or non-canonical records fail
closed. With no witness, consumers only see the published list: a withheld prefix
or an old key that keeps publishing forks cannot be detected on-chain.

## Owner sign-off (`sociacl-owner-signoff-v1`)

`verifyOwnerSignOff` builds structured bytes: domain, principal, purpose (row
domain such as `sociacl-see-grant-v2`), and `sha256(payload)` over the row's
canonical signing bytes. The caller passes purpose and payload bytes, not an ad
hoc message. Only the **resolved current** owner key verifies; a valid signature
under an earlier key in the chain returns `retired-key`.

Thin helpers wrap row parsers: `verifyOwnerObjectRecord`, `verifyOwnerSeeGrant`,
`verifyOwnerPostGrant`.

## Context

`OwnerChainContext` is `{ now, policy?: { clockSkewSeconds? } }`. No site
witness, `history`, JWKS, or link maps are consulted.

Witnessed `resolveCurrentKey`, `checkRotationPublish`, `checkRotationDraft`, and
store adapters that call `resolveStoreAccount` fail **`mixed-mode`** when the
rotation list contains any `owner-rotate` record.

Identical verified `owner-rotate` copies at the same sequence collapse to one
transition; distinct ids at the same seq remain a fork.

Generic `verifyOwnerSignOff` rejects `sociacl-*` purposes; use
`verifyOwnerObjectRecord`, `verifyOwnerSeeGrant`, or `verifyOwnerPostGrant`.

Witnessed identity and store-write paths are otherwise unchanged.