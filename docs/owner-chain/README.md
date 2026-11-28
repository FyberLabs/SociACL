# Owner-chain rotation and sign-off

This consume contract adds no session issuer, persistence, or Gun integration.
The implementation is in `typescript/ids/src/records.js` (`resolveOwnerChain`,
`verifyOwnerSignOff`) and `typescript/ids/src/store-write.js` for
`sociacl-store-write-v1`.

## Owner-chain mode

`resolveOwnerChain` authenticates a principal's published signing chain using
only each rotation's `nextSig` under `nextKey`. The prior key's successor signs
the transition; that signature is the only authority in this mode. Panopticon
rotation attestations, wallet and OIDC authorizers, retained-link proofs, and
genesis-epub witnesses are not consulted.

`verifyOwnerSignOff` verifies an arbitrary payload signed with compact P-256
(base64url) at `issuedAt`. It uses `historyState` over the owner-chain
resolution: the key active strictly before `issuedAt`. No `sociacl-acl-attest-v1`
or other site witness is accepted. A record issued after a key's rotation must
verify under the later key, not the retired one.

## Store-write sign-off

Recovery and wrap stores use hex P-256 signatures over
`sociacl-store-write-v1`. `resolveStoreAccount` still runs the full witnessed
identity resolver for the published head; `verifyStoreWrite` checks the
chain-head key the store already resolved. See
`docs/recovery-store-operations.md`.

Vectors: `vectors/store-write/v1.json`. CI rebuilds consume declarations with
`scripts/identity-consume-contract.py`.