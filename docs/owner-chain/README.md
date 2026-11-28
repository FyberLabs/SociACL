# Owner-chain rotation and sign-off

This consume contract adds no session issuer, persistence, or Gun integration.
The implementation is in `typescript/ids/src/records.js` (`resolveOwnerChain`,
`verifyOwnerSignOff`).

## Owner-chain mode

`resolveOwnerChain` authenticates a principal's published signing chain using
only each rotation's `nextSig`, verified under **`prevKey`** (the handing-off key).
The successor is named in `nextKey`; the prior key signs the transition. That
signature is the only authority in this mode. Panopticon rotation attestations,
wallet and OIDC authorizers, retained-link proofs, and genesis-epub witnesses are
not consulted.

`verifyOwnerSignOff` verifies an arbitrary payload signed with compact P-256
(base64url) at `issuedAt`. It uses `historyState` over the owner-chain
resolution: the key active strictly before `issuedAt`. No `sociacl-acl-attest-v1`
or other site witness is accepted. A record issued after a key's rotation must
verify under the later key, not the retired one.

Recovery and wrap stores still use witnessed `resolveStoreAccount` and
`typescript/contract/store-write.ts`; they are unchanged by owner-chain mode.

CI rebuilds consume declarations with `scripts/identity-consume-contract.py`.