# HM-044 Spanopticon network genesis (Slice 1)

Canonical signed genesis and root-signed delegates for `GenesisNetworkId = net:<sha256(canonical_genesis_json)>`.
This module is separate from Spanopticon v1 `network_history` records and from the legacy `NetworkId` parser.

- Rust: `crates/sociacl-ids/src/hm044_network.rs`
- TypeScript: `typescript/ids/src/hm044-network.js`
- Schemas: `schemas/hm044-network/`
- Vectors: `vectors/hm044-network/v1.json` (regenerate with `node typescript/ids/scripts/generate-hm044-network.mjs`)

Design authority: [FyberLabs/infra#5693](https://github.com/FyberLabs/infra/issues/5693) and [HM-044](https://github.com/hyperme-sh/docs/blob/main/design/network-genesis-and-peering.md).
## Service delegate mapping

Use `verify_service_delegate` (Rust) or `verifyServiceDelegate` (TypeScript)
with deployment pins obtained independently of the records being verified.
The verifier checks the genesis signature, network ID, delegate signature,
purpose, sequence and time window before matching the signed mapping.

* For a new network, sign `spanopticonPrincipal` with the exact case of the
  [Spanopticon v1 principal](https://github.com/hyperme-sh/spanopticon/blob/main/docs/network-genesis.md).
  Omit `originalGenesisHash`.
* For an existing network, also sign `originalGenesisHash`, the 64 lowercase
  hex digits of the original Spanopticon genesis record ID. Keep this pin
  across rotations. The current history head may point at another record.

Both fields are optional in generic HM-044 parsing for compatibility.
Peering delegates accept neither field. Legacy delegates without a mapping
remain verifiable but cannot establish a service mapping. Send extended
delegates only to service-trust consumers. Spanopticon v1 history stays unchanged.

See [shared signed examples](../../vectors/hm044-network/service-mapping.json).

## Service certificates and revocations

[Service records](../../schemas/hm044-network/service-record.schema.json) use
the HM-044 ES384 signing input with a distinct signed `kind` for each operation.
`delegateKid` is the lowercase SHA-256 hex digest of the canonical public
delegate JWK, including its fixed algorithm and usage fields. Use that same ID
in replacement delegates. A certificate binds a public service key and
half-open validity window to a network, issuer, client and service `kid`.
A revocation binds that identity to a revocation time. Never recycle a service
`kid` within a client.

Call `verify_service_record` or `verifyServiceRecord` using independently pinned
network and client settings, the sequence floors preceding the candidate
delegate, and the current time in Unix seconds. The result distinguishes
a verified public key from a revocation. Only certificates supply keys.
Retain admitted revoked delegate IDs across replacements and revoked service
IDs per network, issuer and client across redeploys and restores. Pass these
sets to every verification. Persist an accepted revocation before pruning
the key. A repeated revocation remains verifiable.

[Shared fixtures](../../vectors/hm044-network/service-records.json) use the
new-network delegate in the mapping examples.
