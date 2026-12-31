# Post-quantum signature agility

Status: draft proposal, priority P3. Related to #280, #281, #261 and #268.
This note changes no runtime behavior or wire format.

SociACL verifies signatures with schemes that a sufficiently powerful quantum
computer could break. This proposal separates the identity that holds authority
from the keys and signature schemes that currently act for it, so an issuer can
move to a post-quantum scheme without changing its identity or grants.

## Current signatures

SociACL uses more than one signature scheme today.

| Area | Current scheme | Where it is fixed |
| --- | --- | --- |
| Core attestations | Ed25519 through `ed25519-dalek` 2.2.0, verified with `verify_strict` | `crates/sociacl-core/src/attestation.rs` |
| Account, forum, grant and witness records; network genesis and owner rotation | ECDSA P-384 over SHA-384 (`ES384`) | `docs/sociacl-ids-package-spec.md`, `crates/sociacl-ids/src/network_history.rs` |
| Linked wallet signatures | secp256k1 through SIWE | `docs/sociacl-ids-package-spec.md` |

In `sociacl-core`:

- `VerifyKey` is a fixed `[u8; 32]`, `IssuerSecret` and `HolderSecret` are fixed
  `[u8; 32]`, and `AttestationSig` is a fixed `[u8; 64]`. All four derive
  `Copy`. None carries a scheme identifier.
- `Attestation::digest()` hashes the concatenation of `issuer`, `subject`,
  `claim`, `issued_at`, `enrollment` and `binding` with SHA-256. It includes no
  version, domain tag, signature scheme or key identifier. Ed25519 then signs
  the resulting 32-byte digest.
- `Enrollment` maps an issuer `NodeId` to one `VerifyKey`. `Plane::enroll`
  replaces any earlier enrollment for that issuer. `Plane::accept_attestation`
  in `crates/sociacl-core/src/graph.rs` verifies against the currently enrolled
  key and then applies cut bounds.
- The `SACL` version 4 bundle in `crates/sociacl-core/src/codec.rs` reads byte
  fields up to `MAX_BYTES` (256) and has a fixed-size digest and signature
  trailer. Its reader accepts only version 4. The holder signs the frame with
  Ed25519, and `wrap_aead_key` derives the share-wrapping key from the same
  holder secret. `HolderSecret::from_issuer` also allows an issuer key to be
  reused as a holder key.
- The `SLHP` hop frame in `crates/sociacl-core/src/hop.rs` limits the signature
  field to `AttestationSig::LEN` and treats an all-zero fixed-size signature as
  unsigned. `crates/sociacl-c/src/lib.rs` writes public keys, secret keys and
  signatures through fixed-size buffers based on the same constants.

The core already separates issuer identity from key material in one respect:
the graph refers to the issuer by `NodeId`, and `Enrollment` supplies the key.
`sociacl-ids` goes further. An account's `PrincipalId` is its genesis P-384
public key, which remains the identifier after rotation, while the current
signing key can change. `owner-rotate` records in
[owner-chain](../owner-chain/README.md) are signed by both the prior key and the
successor key, and resolvers keep a floor so stale history cannot roll back a
rotation. Network chain records already put `alg` inside the signed bytes
(#261), although `algorithm()` currently accepts only `ES384`. The
[vault design](secret-store-vault-design.md) separately reserves room for
post-quantum or hybrid storage slots.

An outside reference is Vitalik Buterin's
[December 2026 thread](https://x.com/VitalikButerin/status/2138304053960679587)
on the draft revision of Ethereum EIP-8141 (Frames). It separates signature
checks from the verification of an account and the actions that follow, and
lets an existing account keep its address while moving to a post-quantum key
through a transition signed by both keys. It is still a draft and is cited here
only as a related design.

## Separate verification from authority

Keep the issuer `NodeId` and the account `PrincipalId` unchanged. Leave grants,
delegation and claim rules attached to those identifiers, as they are now.

Add a versioned enrollment and signed-attestation type rather than changing the
meaning of the existing fixed-size types. The new enrollment records:

- the stable issuer `NodeId` and enrollment kind;
- one or more verification keys, each with a scheme identifier and public key;
- a key identifier derived by hashing the scheme identifier and public key;
- a monotonically increasing key epoch;
- the scheme required for new signatures by this issuer, which may be a single
  scheme or a named hybrid;
- the state of earlier keys: retired or revoked.

A verification interface takes a signed statement envelope and returns only
whether the signature is valid for a given key, together with the key and scheme
checked. The plane still decides authority separately, after looking up the key
in the trusted enrollment for `issuer`. Never trust a public key supplied by the
signed statement itself. A valid signature remains only a factor: as
[attestations](../attestations.md) describes, an attestation is not a grant.

New variable-length key and signature types should not implement `Copy`. Secret
material stays in a separate holder-side type and is never stored on `Plane` or
in a `CutBundle`.

## Bind the scheme into the signed digest

The versioned encoding from #280 is the right place to add the scheme, because
every value added later would require another signed-format version. Add these
fields to that encoding from the start, even while Ed25519 remains the only core
scheme.

Illustrative layout, where `LP(x)` is a length followed by the bytes of `x`:

```text
encoding_version
LP("sociacl:attestation")
LP(scheme)                 exact scheme and parameter set, such as "ML-DSA-65"
LP(key_id)
key_epoch
LP(issuer)
LP(subject)
LP(claim)
issued_at
LP(enrollment)
binding tag and binding fields
```

The length width and byte order should follow whatever #280 selects.
`crates/sociacl-ids` currently uses little-endian `u32` lengths in
`length_prefixed`. Each parameter set gets its own scheme identifier, so
`ML-DSA-65` and `ML-DSA-87` are different schemes. Use the existing names
`ES384` and `ML-DSA-65` where they already appear in `sociacl-ids` records.

The outer wire envelope carries the encoding version, scheme and key identifier
so the reader knows how to parse the rest. The verifier rebuilds the signed
bytes from those values and checks that:

- the scheme and encoding version are known and supported for that record type;
- the scheme and key identifier match the key in the trusted enrollment;
- that key is active for the issuer and is permitted by the issuer's current
  scheme requirement;
- the public key and signature have exactly the lengths defined for the scheme.

Any mismatch fails closed. The verifier does not try another scheme or another
encoding after a failure. The legacy digest remains readable only through an
explicit legacy format, and only for an issuer whose enrollment still permits
legacy signatures. Once an issuer has migrated, presenting a legacy signature
for that issuer fails.

If the core continues to sign a precomputed digest, keep the digest construction
and its hash function fixed for each encoding version and scheme. ML-DSA and
SLH-DSA also define their own pre-hash variants
and can sign the full canonical bytes directly. Which of these to use is listed
under open questions.

Apply the same domain separation to key transitions and holder-signed bundles,
with distinct domain tags such as `sociacl:key-transition` and
`sociacl:bundle`, so a signature for one purpose cannot be accepted for another.

## Key rotation and retirement

Extend the dual-signed pattern already used by `owner-rotate` to core
enrollments and to changes of scheme.

1. **Prepare.** The issuer generates a fresh key for the new scheme. Do not
   derive a post-quantum key from an existing classical key.
2. **Dual-sign the transition.** Create a transition record containing the
   issuer, the previous transition hash or initial enrollment reference, the
   next epoch, the previous key and scheme, the new public key and scheme, the
   future signature requirement, and whether the previous key is retired
   immediately or at a stated end of an overlap. Both the current key and the
   new key sign it. The current key authorizes the change; the new key proves
   possession.
3. **Admit.** The plane checks that the transition extends the current epoch and
   current key, verifies both signatures, and stores the new enrollment. Reject
   replayed or skipped epochs. Two different transitions from the same epoch
   are a fork and are rejected, consistent with owner-chain resolution.
   Persist the highest accepted epoch in a durable anchor.
4. **Optional overlap.** If a short overlap is planned, the transition itself
   defines it. During the overlap, both keys may sign new statements only as
   that record allows.
5. **Retire.** By default, retirement happens in the same transition: the
   previous key is removed from the set of keys that can authorize new
   statements or further rotations. An overlap ends with a final retirement
   record signed by the successor keys. A retired key cannot be re-enrolled or
   reactivated, and later transitions cannot be used to return to a weaker
   scheme unless an explicit, separately decided migration allows it.

A dual-signed transition is only as strong as the old key at the time of the
transition. If an attacker can already forge signatures of the old scheme, they
can also forge a transition to their own key. Migrate while the classical
schemes are still trusted. Lost or compromised keys continue to use recovery
rather than a normal rotation; the recovery keys and break-glass roots must be
migrated as well, or they become the remaining way around the new scheme.

Historical signatures need separate treatment. Retaining old transitions lets a
verifier follow the chain from the initial enrollment, but a classical signature
in that chain cannot remain the sole trust anchor after the classical scheme is
broken. Keep a durable anchor to a trusted post-transition head, and consider
signing new historical checkpoints with the successor key. Historical acceptance
must not give a retired key any live authority.

Rotation changes who can sign for the issuer. It does not itself change grants.
Invalidate delegation records that depend on the old key according to the
existing rotation rules; the vault design notes that account-key rotation
invalidates delegations.

## Optional hybrid signatures

A hybrid signature combines a classical signature and a post-quantum signature.
This matches the ML-DSA co-signing tracked in #268. Candidate combinations are
`Ed25519` with `ML-DSA-65` for core attestations and `ES384` with an ML-DSA
parameter set for `sociacl-ids` records.

- Give each combination its own scheme identifier, for example
  `ES384+ML-DSA-65`, with a fixed order of components.
- Record both public keys in the enrollment. Both components sign canonical
  data that includes the hybrid scheme identifier, both key identifiers, and a
  component index, so neither component can be reused as a standalone signature
  for a different scheme.
- Accept the hybrid only when every component verifies. A missing component is
  a failure, not a reason to fall back to the remaining one.
- Reject unexpected extra components.

#261 and #268 require `ES384` for network genesis and break-glass roots, and
#268 keeps `ES384` mandatory alongside ML-DSA co-signatures. This note preserves
those requirements. Adding post-quantum co-signatures to those records is a
first step; retiring their classical component would require a separate decision
and a versioned change to `sociacl-ids`.

## Candidate schemes

Sizes below are the encoded public key and signature sizes from
[NIST FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf),
Table 2, and
[NIST FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf),
Table 2. The current core sizes come from `attestation.rs`; the `ES384` sizes
come from the owner-chain and ids specifications.

| Scheme | NIST security category | Public key (bytes) | Signature (bytes) |
| --- | --- | ---: | ---: |
| Ed25519 (current core) | classical | 32 | 64 |
| ES384 (current ids) | classical | 96 (`x` and `y` raw) | 96 |
| ML-DSA-44 | 2 | 1,312 | 2,420 |
| ML-DSA-65 | 3 | 1,952 | 3,309 |
| ML-DSA-87 | 5 | 2,592 | 4,627 |
| SLH-DSA-SHA2/SHAKE-128s | 1 | 32 | 7,856 |
| SLH-DSA-SHA2/SHAKE-128f | 1 | 32 | 17,088 |
| SLH-DSA-SHA2/SHAKE-192s | 3 | 48 | 16,224 |
| SLH-DSA-SHA2/SHAKE-192f | 3 | 48 | 35,664 |
| SLH-DSA-SHA2/SHAKE-256s | 5 | 64 | 29,792 |
| SLH-DSA-SHA2/SHAKE-256f | 5 | 64 | 49,856 |

ML-DSA is based on module lattices. Its public keys are much larger than current
keys, but its signatures are smaller than those of SLH-DSA. Higher ML-DSA
parameter sets give a larger security margin at the cost of larger keys and
signatures. ML-DSA-65 is a reasonable starting point for core attestations;
ML-DSA-87 remains an option for roots under #268. ML-DSA signs with randomness
by default (hedged signing), so test vectors should compare verification results
rather than require identical signature bytes across runs.

SLH-DSA is a stateless hash-based scheme. Its security rests on hash functions,
which gives a different set of assumptions from ML-DSA. Its public keys are
small and its signatures are large. FIPS 205 describes the `s` parameter sets as
designed for relatively small signatures and the `f` sets for relatively fast
signature generation. SLH-DSA is therefore better suited to rare, long-lived
operations such as recovery or root checkpoints than to frequent liveness
attestations. Measure signing, verification and memory use on supported targets
before choosing defaults; this note does not include benchmark results.

### Encoding limits

Use a new `SACL` bundle version and a new `SLHP` hop version. Replace the
shared 256-byte limit with limits specific to each scheme for key and signature
fields, while keeping the existing limits for other fields. Check lengths before
allocating.

The `SLHP` hop frame limits an attestation to 65,536 bytes. The largest SLH-DSA
signature is 49,856 bytes, so that limit may still fit a single signature but
should be rechecked for hybrid envelopes. Other serialized formats also need an
inventory, including the compact JWS limit of 16,384 characters in the ids
specification. The C interface needs a versioned way to report and supply
variable-length buffers.

Bundle holder keys also wrap share keys. Give a new bundle version separate
signing and wrapping keys, and rewrap existing shares when a bundle is
rewritten. Changing signature schemes does not by itself migrate encryption or
key-wrapping algorithms; that is outside the scope of this note.

## Rust crates

Checked on crates.io on 2026-12-31. SociACL is MIT licensed, and all four crates
below are pure Rust and dual-licensed.

| Crate | Version | Published | License | Rust | Notes |
| --- | --- | --- | --- | --- | --- |
| [`ml-dsa`](https://crates.io/crates/ml-dsa) | 0.1.3 | 2026-12-09 | Apache-2.0 OR MIT | 1.87, edition 2024 | RustCrypto FIPS 204 |
| [`slh-dsa`](https://crates.io/crates/slh-dsa) | 0.2.0 | 2026-12-03 | Apache-2.0 OR MIT | 1.87, edition 2024 | RustCrypto FIPS 205 |
| [`fips204`](https://crates.io/crates/fips204) | 0.5.2 | 2026-12-20 | MIT OR Apache-2.0 | 1.85, edition 2021 | IntegrityChain FIPS 204 |
| [`fips205`](https://crates.io/crates/fips205) | 0.5.0 | 2026-10-23 | MIT OR Apache-2.0 | 1.85, edition 2021 | IntegrityChain FIPS 205 |

Prefer `ml-dsa`, with `slh-dsa` if hash-based signing is added. Both come from
RustCrypto, which is consistent with the existing RustCrypto dependencies in
`sociacl-core`. The IntegrityChain crates are alternatives, and could be used in
tests for cross-implementation checks. `sociacl-ids` already declares Rust 1.88,
and one CI job builds with Rust 1.88.0.

Both RustCrypto READMEs state that the implementations have never been
independently audited. Review the selected release and run published test
vectors before enabling it. Add the crates as optional dependencies during the
prototype so existing builds are unaffected. Before changing `sociacl-ids`,
also confirm compatible implementations for its TypeScript verifier, as #268
requires.

## Interaction with freshness (#281)

#281 proposes an optional freshness bound, using an injected trusted clock, for
live liveness attestations consumed by Check and Remint. Signature validity,
key status and freshness remain independent checks.

- `issued_at` stays inside the signed digest. Changing the signature scheme does
  not change the meaning of `max_age` or `max_future_skew`.
- A live statement must pass the freshness bound and must also be signed by a
  key that is currently active. A fresh timestamp does not make a retired or
  revoked key acceptable.
- After rotation, require the issuer to publish new liveness statements with the
  new key. Because `Plane::still_attesting` rechecks stored attestations through
  `accept_attestation`, retiring a key would immediately stop stored statements
  from that key from counting. Callers should expect a short gap until the
  issuer reissues them.
- Apply a similar bounded validity window to transition records in live
  admission, using the same injected clock, with the epoch and predecessor hash
  preventing replay.
- Do not rewrite or re-sign an old liveness statement during migration in a way
  that gives it a new `issued_at`. Issue a new statement instead.
- Preserve offline cut-bundle semantics. An offline bundle should carry the
  enrollment and transition history needed to determine which key was valid at
  the cut, and continue to accept only pre-cut statements and pre-cut keys. A
  post-cut transition does not create a pre-cut enrollment. Because an issuer's
  own timestamp cannot establish when a transition really happened, the cut
  rules need an authenticated record of transition order; this is left open
  below.
- Include the scheme, key identifier and key epoch in any cache key for
  verification results, and recheck key status and freshness when the cached
  result is used.

## Migration phases

1. **Agree on the encoding.** When implementing #280, include the scheme
   identifier, key identifier and key epoch in the new signed encoding. Initially,
   issuers use this encoding with the existing Ed25519 scheme.
2. **Prototype behind an optional feature.** Add the variable-length types and
   verification interface, and implement ML-DSA-65 with a non-breaking adapter
   from existing Ed25519 enrollments. Measure size and performance.
3. **Ship verifiers first.** Update Rust, TypeScript where applicable, the C
   interface, hop frames and bundle readers so they can read the new versions.
   Old readers already reject unknown `SACL` versions; plan for that rather than
   writing new versions before readers are upgraded.
4. **Opt-in hybrid signatures.** Allow issuers to transition with dual-signed
   records to a hybrid or post-quantum requirement. Coordinate `sociacl-ids`
   co-signatures with #268. New identities may start with post-quantum keys.
5. **Retire classical core signatures per issuer.** Issuers finish transitions
   and retire old keys. Retire the general legacy format only after a separate
   decision, preserving offline historical bundles.
6. **Migrate recovery and roots.** Ensure recovery, witness and root keys no
   longer depend solely on classical signatures. Any change to the `ES384`
   requirement for genesis and break-glass roots needs its own decision.

Proposed conformance tests:

- Rust and TypeScript vectors for the canonical encoding, where both languages
  verify the same payload;
- changing the scheme, parameter set, key identifier or epoch invalidates the
  signature;
- unknown schemes, mismatched schemes, wrong lengths and trailing bytes fail;
- hybrid signatures fail when either component is removed or added components
  appear;
- transitions fail without either signature, and replayed or forked transitions
  fail;
- a retired key cannot sign a live attestation, a new transition, or a legacy
  downgrade after migration;
- legacy attestations and offline cut bundles still behave as specified for
  issuers that have not migrated;
- rotation preserves the issuer identity and its grants.

## Open questions

- Should #280 include the scheme, key identifier and key epoch in its first
  versioned encoding, or defer them to a later version?
- Should post-quantum signatures cover the full canonical bytes or a digest? If
  a digest, should SHA-256 remain the only hash, or should higher-category
  schemes use SHA-384 or SHA-512?
- Which default parameter set should core attestations use, and should roots
  use ML-DSA-87, SLH-DSA, or both alongside `ES384`?
- Should migration pass through a hybrid phase for every issuer, or may issuers
  move directly to a post-quantum scheme?
- Is any overlap period needed during rotation, or should every transition
  retire the previous key immediately?
- How should offline cut bundles establish the ordering of key transitions
  relative to a cut without trusting the issuer's timestamp alone?
- How much historical data should be re-signed or checkpointed, and should
  rewritten bundles also replace holder keys and rewrap shares?
- Where should the trusted floor for core key epochs be stored, given that
  durable per-issuer state is outside the pure core?
- Can the existing TypeScript, browser and hardware-backed signers support the
  selected schemes?
