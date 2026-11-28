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

Resolution walks complete `seq` 1…N. Gaps, forks, junk, or any parsed row that
fails verification fail the whole list (no silent drop beside a valid copy).
Identical verified copies at one sequence collapse; distinct ids at one sequence
fork. Optional `ctx.minSeq` / `ctx.headId` pin completeness against withheld
suffixes. With no witness, withheld prefixes cannot be detected on-chain.

## Owner sign-off (`sociacl-owner-signoff-v1`)

`verifyOwnerSignOff` builds structured bytes: domain, principal, purpose (row
domain such as `sociacl-see-grant-v2`), and `sha256(payload)` over the row's
canonical signing bytes. The caller passes purpose and payload bytes, not an ad
hoc message. Only the **resolved current** owner key verifies; a valid signature
under an earlier key in the chain returns `retired-key`.

Thin helpers wrap row parsers: `verifyOwnerObjectRecord`, `verifyOwnerSeeGrant`,
`verifyOwnerPostGrant`.

## Context

`OwnerChainContext` is `{ now, policy?, minSeq?, headId? }`. No site witness,
`history`, JWKS, or link maps are consulted.

Low-S only: `signWithKeyring` emits low-S; WebCrypto callers use `normalizeLowS`.

Witnessed history returns **`mixed-mode`** for an `owner-rotate` kind
(ignoring ASCII case and surrounding spaces) or any string kind outside
printable ASCII. A stripped owner-only list looks like genesis to witnessed
consumers.

Generic `verifyOwnerSignOff` rejects `sociacl-*` purposes (case-folded); row
domains go through `verifyOwnerObjectRecord`, `verifyOwnerSeeGrant`, or
`verifyOwnerPostGrant`.

Witnessed identity and store-write paths are otherwise unchanged.