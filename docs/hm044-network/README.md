# HM-044 Spanopticon network genesis (Slice 1)

Canonical signed genesis and root-signed delegates for `GenesisNetworkId = net:<sha256(canonical_genesis_json)>`.
This module is separate from Spanopticon v1 `network_history` records and from the legacy `NetworkId` parser.

- Rust: `crates/sociacl-ids/src/hm044_network.rs`
- TypeScript: `typescript/ids/src/hm044-network.js`
- Schemas: `schemas/hm044-network/`
- Vectors: `vectors/hm044-network/v1.json` (regenerate with `node typescript/ids/scripts/generate-hm044-network.mjs`)

Design authority: [FyberLabs/infra#5693](https://github.com/FyberLabs/infra/issues/5693) and [HM-044](https://github.com/hyperme-sh/docs/blob/main/design/network-genesis-and-peering.md).