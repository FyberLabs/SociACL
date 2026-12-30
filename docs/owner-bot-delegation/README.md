# Owner and bot pair delegation

Part of the Squad agent collaboration roadmap ([hyperme-sh/docs#33](https://github.com/hyperme-sh/docs/issues/33),
[hyperme-sh/docs#40](https://github.com/hyperme-sh/docs/issues/40)). The implementation lives in
`typescript/ids/src/owner-bot-delegation.js`. Declarations are mirrored under
`docs/identity-consume/owner-bot-delegation.d.ts` and pinned by the identity consume manifest.

This adds a library-only owner-signed delegation form for the pair `(owner, bot)`. Unlike
[sociacl-agent-delegation-v1](../agent-delegation/README.md), it names the bot directly, so it works
whether or not the bot holds its own SEA key. It does not store records, issue tokens, or define OAuth
bindings.

## Record

The owner's current SEA signing key signs a v1 delegation with:

- `principal`: the owner's SEA principal
- `bot`: bot identifier within that owner (lowercase canonical UUID or a sorted-scope-style slug)
- `agent`: optional distinct bot SEA principal when the bot holds one; omitted for OAuth-only bots
- `audience`: canonical HTTPS origin
- `scopes`: sorted unique exact scopes (same rules as agent delegation)
- `assurance`: `bound` for a verified pair, or `owner-fallback` for a harness acting as the signed-in owner with a self-declared bot name (no `agent` field)
- `nonce`, `issuedAt`, `expiresAt`: same rules as agent delegation, including the 24-hour maximum

`ownerBotDelegationBytes` length-prefixes: domain, version, principal, bot, agent (empty when absent),
assurance, audience, scope count, each scope, nonce, issuedAt, expiresAt. The delegation ID is lowercase
hex SHA-256 of those bytes. Revocation uses domain `sociacl-owner-bot-revocation-v1` with version,
principal, delegation ID and issuedAt.

## Verification

`verifyOwnerBotDelegation` resolves the owner's current key (including owner-chain mode), rejects retired
signing keys, checks the requested principal, bot, audience and exact scope subset, enforces expiry, and
denies on a matching revocation from a complete fresh snapshot. Missing or unreadable revocation storage
denies. Signature verification accepts the same algorithms as the owner chain (including P-384). On success
it returns the parsed record, ID, and `assurance` (`owner-fallback` is never reported as `bound`).

The existing agent delegation form and vectors are unchanged.