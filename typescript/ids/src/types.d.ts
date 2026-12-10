declare const brand: unique symbol;
export type Brand<T, B extends string> = T & { readonly [brand]: B };
export type EncryptionPublicKey = Brand<string, 'EncryptionPublicKey'>;
export type PrincipalId = Brand<string, 'PrincipalId'>;
export type PrincipalKey = Brand<string, 'PrincipalKey'>;
export type Eip55 = Brand<string, 'Eip55'>;
export type TenantId = Brand<string, 'TenantId'>;
export type OidcCredential = Readonly<{ iss: string; tenant: TenantId; sub: string }>;
export type ObjectId = Brand<string, 'ObjectId'>;
// A separate brand avoids intersecting two incompatible values of the same symbol.
declare const minted: unique symbol;
export type MintedObjectId = ObjectId & { readonly [minted]: true };
export type NetworkId = Brand<string, 'NetworkId'>;
export type SourceKey = Brand<string, 'SourceKey'>;
export type PathKey = Brand<string, 'PathKey'>;
export type Soul = Brand<string, 'Soul'>;
export type Reason = 'not-string' | 'empty' | 'too-long' | 'control-char' | 'invisible-char'
  | 'unpaired-surrogate' | 'whitespace' | 'bad-alphabet' | 'bad-length' | 'non-canonical'
  | 'bad-checksum' | 'not-on-curve' | 'reserved-kind' | 'unknown-network' | 'bad-host'
  | 'bad-port' | 'gun-chain' | 'bad-template' | 'bad-record' | 'bad-signature'
  | 'bad-attestation' | 'untrusted-issuer' | 'expired' | 'future-record' | 'bad-sequence'
  | 'rotation-fork' | 'rotation-conflict' | 'unknown-link' | 'revoked-link' | 'ambiguous-link' | 'unsupported-wallet'
  | 'rng-failure' | 'missing-history' | 'unretained-link' | 'wallet-required'
  | 'unwitnessed-retired-key' | 'bad-key' | 'legacy-row' | 'unknown'
  | 'withdrawn' | 'owner-mismatch' | 'not-member' | 'see-ceiling' | 'post-ceiling' | 'not-kept'
  | 'rotation-boundary' | 'retired-key' | 'mixed-mode';
export type Result<T> = { ok: true; value: T } | { ok: false; reason: Reason };
export type Collection = 'items' | 'rooms' | 'users-legacy';
export type ParsedSoul = { template: 'object' | 'user' | 'acl' | 'grant' | 'post' | 'membership' | 'objset'; ids: readonly string[] };
export type MembershipPredicate = 'same-group' | 'named-circle';
/** `witnessed` is returned only for a retired see cancel whose signed `stated` is `0`. */
export type SignedAtMode = 'present' | 'witnessed' | 'owner-chain';
export type ObjectRecord = Readonly<{
  object: ObjectId;
  owner: PrincipalId;
  issuedAt: number;
  sig: string;
}>;
export type SeeGrant = Readonly<{
  owner: PrincipalId;
  object: ObjectId;
  accessor: PrincipalId;
  stated: 0 | 1;
  from: number;
  until: number;
  hamState: number;
  issuedAt: number;
  sig: string;
  attest?: string;
}>;
export type SignedAt = Readonly<{ key: PrincipalId; mode: SignedAtMode }>;
export type AclAttestation = Readonly<{ typ: 'sociacl-acl-attest-v1'; principal: PrincipalId; recordId: string; iat: number; exp: number }>;
export type Siwe = Readonly<{ message: string; signature: `0x${string}` }>;
export type WalletLink = Readonly<{ v: 1; kind: 'wallet'; principal: PrincipalId; address: Eip55;
  issuedAt: number; nonce: string; keySig: string; siwe: Siwe; attest: string }>;
export type OidcLink = Readonly<{ v: 1; kind: 'oidc'; principal: PrincipalId; cred: OidcCredential;
  issuedAt: number; nonce: string; keySig: string; attest: string }>;
export type Rotate = Readonly<{ v: 1; kind: 'rotate'; principal: PrincipalId; seq: number;
  prevKey: PrincipalId; nextKey: PrincipalId; nextEpub?: EncryptionPublicKey; retainedLinks: readonly string[]; issuedAt: number; nextSig: string;
  authorizer: { kind: 'wallet'; link: string; siwe: Siwe } | { kind: 'oidc-fresh-login'; link: string }; attest: string }>;
export type OwnerRotate = Readonly<{ v: 1; kind: 'owner-rotate'; principal: PrincipalId; seq: number;
  prevKey: PrincipalId; nextKey: PrincipalId; prevId: string; issuedAt: number; prevSig: string; nextSig: string }>;
export type Revoke = Readonly<{ v: 1; kind: 'revoke'; principal: PrincipalId; linkId: string;
  issuedAt: number; keySig: string; attest?: string }>;
/** Genesis key signs the account's first epub. Panopticon attests it at signup. No wallet. */
export type GenesisEpub = Readonly<{ v: 1; kind: 'genesis-epub'; principal: PrincipalId; epub: EncryptionPublicKey;
  issuedAt: number; keySig: string; attest: string }>;
export type IdentityRecord = WalletLink | OidcLink | Rotate | Revoke | GenesisEpub;
export type UnsignedRecord = Omit<WalletLink, 'keySig' | 'siwe' | 'attest'> | Omit<OidcLink, 'keySig' | 'attest'>
  | (Omit<Rotate, 'nextSig' | 'authorizer' | 'attest'> & {authorizer: {kind:'wallet'|'oidc-fresh-login';link:string}})
  | Omit<Revoke, 'keySig' | 'attest'> | Omit<GenesisEpub, 'keySig' | 'attest'>;
export type Jwks = Readonly<{ keys: readonly Readonly<{ kty: 'EC'; crv: 'P-384'; kid: string;
  /** Trusted issuance window in Unix seconds: notBefore <= iat < notAfter. */
  notBefore: number; notAfter: number;
  x: string; y: string; alg?: 'ES384'; use?: 'sig'; key_ops?: readonly string[] }>[] }>;
export type SiwePolicy = Readonly<{ allowedDomains: readonly string[]; allowedUris: readonly string[]; allowedChainIds: readonly string[]; clockSkewSeconds?: number }>;
// Authenticated at `until`, key active strictly before `at`. null means no later rotation;
// otherwise retainedLinks is the intersection of every rotation's commitments from at through until.
export type KeyState = Readonly<{ key: PrincipalId; currentKey: PrincipalId; retainedLinks: readonly string[] | null }>;
export type HistoryResolver = (principal: PrincipalId, at: number, until: number) => Result<KeyState>;
export type Diagnostic = Readonly<{ source: 'rotation' | 'link' | 'revoke' | 'genesis-epub'; index: number; reason: Reason }>;
export type Resolution<T> = Result<T> & { diagnostics: readonly Diagnostic[] };
export type ResolvedAccount = Readonly<{ currentKey: PrincipalId; currentEpub: EncryptionPublicKey | null;
  /** In-force witnessed genesis epub. Null when none was attested, or the only one was issued too late. */
  bindingEpub: EncryptionPublicKey | null; rotations: readonly Rotate[] }>;
export type ResolvedOwnerAccount = Readonly<{ currentKey: PrincipalId; rotations: readonly OwnerRotate[] }>;
export type OwnerChainFloor = Readonly<{
  /** Minimum number of verified owner-rotate steps the chain must contain. */
  minSeq: number;
  /** Anchor step; the chain must contain this `headId` at this sequence. */
  headSeq: number;
  headId: string;
}>;
export type OwnerChainContext = Readonly<{
  now: number;
  policy?: Readonly<{ clockSkewSeconds?: number }>;
  /** Require at least this many admitted owner-rotate steps. */
  minSeq?: number;
  /** Anchor owner-rotate sequence (0 = genesis; 1..n indexes `rotations`). */
  headSeq?: number;
  /** Require a verified rotation with this id at `headSeq`. */
  headId?: string;
}>;
export type OwnerHistoryContext = Readonly<{
  now: number;
  /** A locally trusted rollback floor, keyed by account. */
  floor?: OwnerChainFloor | null;
  /** Optional genesis-signed EPUB evidence. No deployment witness is consulted. */
  genesisEpubBindings?: readonly unknown[];
}>;
export type ResolvedOwnerHistory = ResolvedOwnerAccount & Readonly<{
  head: OwnerChainFloor;
  /** Unique genesis-signed EPUB while the genesis signing key is current. */
  bindingEpub: EncryptionPublicKey | null;
}>;
export type OwnerAgentDelegationContext = OwnerHistoryContext & Readonly<{ mode: 'owner-chain' }>;
export type OwnerSignOffEvidence = Readonly<{
  /** Observer trust and audience come from application policy, outside the receipt. */
  observerKey: PrincipalId;
  audience: string;
  /** Untrusted wire object with exactly { acceptedAt: Unix seconds, sig: low-S P-256 base64url }. */
  receipt: unknown;
}>;
export type ResolutionContext = Readonly<{ jwks: Jwks; links: ReadonlyMap<string, unknown>;
  revocations?: readonly unknown[]; now: number; policy: SiwePolicy; pinnedIss: ReadonlySet<string>; history: HistoryResolver;
  /** Witnessed `genesis-epub` records. Gun `user.epub` is not this list and is never read. */
  genesisEpubBindings?: readonly unknown[] }>;

/** Authenticated transport document only; not installed trust or a freshness proof. */
export type WitnessPolicy = Readonly<{
  type: 'sociacl-witness-policy-v1'; audience: string; revision: number;
  issuedAt: number; expiresAt: number; jwks: Jwks;
}>;

export type WitnessPolicyHistoryEntry = Readonly<{jwk: Jwks['keys'][number]; removed: boolean}>;
/** Candidate for atomic durable commit; never accept this state from an untrusted channel. */
export type WitnessPolicyState = Readonly<{
  type: 'sociacl-witness-policy-state-v1'; root: string; audience: string; revision: number;
  jwks: Jwks; history: readonly WitnessPolicyHistoryEntry[];
}>;

/** Independently provisioned scope and fresh request challenge; never response hints. */
export type WitnessCheckpointExpectations = Readonly<{
  managementRoot: string; root: string; rootEpoch: number; audience: string;
  client: string; challenge: string; minimumRevision: number; now: number;
}>;
/** Authenticated candidate only; adapters must consume challenges and install atomically. */
export type WitnessCheckpoint = Readonly<{
  type: 'sociacl-witness-checkpoint-v1'; audience: string; client: string; challenge: string;
  rootEpoch: number; issuedAt: number; expiresAt: number; state: WitnessPolicyState;
}>;

/** Trusted resolver output, not a proof. Adapters must resolve authenticated
 * history with resolveCurrentKey; never construct this from writer assertions.
 * See docs/recovery-store-operations.md for freshness and restoration rules. */
export type StoreWriteAccount = {
  readonly currentKey: PrincipalId;
  readonly currentEpub: EncryptionPublicKey | null;
  readonly rotations: readonly { readonly seq: number }[];
};

/** Must be supplied from a current Check/epoch view, never a peer's wrap label. */
export type ItemWrapContext = Readonly<{ epoch: number; object: string; revisionId: string }>;
/** Item-DEK reader subset of the shared WrappedKey contract. Clear routing
 * metadata is visible; keep the entire wrap inside confidential grant material. */
export type ItemReaderWrap = ItemWrapContext & Readonly<{
  scope: 'item-dek'; target: 'reader-epub'; targetId: string; wrappedKey: string;
}>;
