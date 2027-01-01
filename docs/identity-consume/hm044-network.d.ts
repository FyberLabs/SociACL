import type { Result } from './types.js';

export type GenesisNetworkId = `net:${string}`;

export const HM044_GENESIS_KIND: 'hm044-network-genesis';
export const HM044_DELEGATE_KIND: 'hm044-network-delegate';

export type Es384Jwk = Readonly<{
  kty: 'EC';
  crv: 'P-384';
  x: string;
  y: string;
  alg: 'ES384';
  use: 'sig';
  key_ops: readonly ['verify'];
}>;

export type Hm044RootPin = Readonly<{
  source: 'generated' | 'operator';
  publicKey: Es384Jwk;
  certificatePem?: string;
}>;

export type Hm044Genesis = Readonly<{
  v: 1;
  kind: typeof HM044_GENESIS_KIND;
  name: string;
  networkClass: 'spanopticon' | 'browser-only';
  keycloakIssuer: string;
  realm: string;
  recoveryMethod: string;
  recoveryPublicKey?: Es384Jwk;
  root: Hm044RootPin;
  alg: 'ES384';
  sig: string;
}>;

export type WalletGenesis = Omit<Hm044Genesis, 'root' | 'alg'> & Readonly<{
  root: { readonly source: 'wallet'; readonly address: string };
  alg: 'EIP-191';
}>;
export function verifyWalletGenesis(input: unknown, now: number): Result<{ genesis: WalletGenesis; networkId: GenesisNetworkId }>;

export type Hm044Delegate = Readonly<{
  v: 1;
  kind: typeof HM044_DELEGATE_KIND;
  networkId: GenesisNetworkId;
  seq: number;
  purpose: 'service-certification' | 'peering';
  spanopticonPrincipal?: string;
  originalGenesisHash?: string;
  delegatePublicKey: Es384Jwk;
  notBefore: number;
  notAfter: number;
  revokedDelegateIds: readonly string[];
  alg: 'ES384' | 'EIP-191';
  sig: string;
}>;

export type Hm044DelegateState = Readonly<{ floors: Map<string, number> }>;

export function parseGenesisNetworkId(s: string): Result<GenesisNetworkId>;
export function parseEs384Jwk(v: unknown): Es384Jwk;
export function es384PublicKeyBytes(jwk: Es384Jwk): Uint8Array;
export function canonicalJsonWithoutSig(value: unknown): Uint8Array;
export function genesisNetworkIdFromValue(value: unknown): Result<GenesisNetworkId>;
export function parseHm044Genesis(input: unknown): Result<Hm044Genesis>;
export function verifyHm044Genesis(input: unknown, now: number): Result<{ genesis: Hm044Genesis; networkId: GenesisNetworkId }>;
export function parseHm044Delegate(input: unknown): Result<Hm044Delegate>;
export function verifyHm044Delegate(genesis: unknown, delegate: unknown, state: Hm044DelegateState, now: number): Result<Hm044Delegate>;
export type ServiceNetwork = Readonly<{
  networkId: GenesisNetworkId;
  spanopticonPrincipal: string;
  originalGenesisHash?: string;
}>;
export function verifyServiceDelegate(genesis: unknown, delegate: unknown, state: Hm044DelegateState, now: number, expected: ServiceNetwork): Result<Hm044Delegate & ServiceNetwork>;
export function admitHm044Delegate(state: Hm044DelegateState, delegate: Pick<Hm044Delegate, 'networkId' | 'purpose' | 'seq'>): void;
export function createHm044DelegateState(): Hm044DelegateState;
export function es384PublicKeyBytesFromPem(pem: string): Uint8Array;
export type ServiceContext = Readonly<{
  network: ServiceNetwork;
  issuer: string;
  clientId: string;
  kid: string;
  revokedDelegateIds: readonly string[];
  revokedKids: readonly string[];
}>;
export type ServiceRecord =
  | { kind: 'service-key-certificate'; publicKey: Es384Jwk; notBefore: number; notAfter: number }
  | { kind: 'service-key-revocation'; revokedAt: number };
export function verifyServiceRecord(genesis: unknown, delegate: unknown, record: unknown,
  state: Hm044DelegateState, now: number, expected: ServiceContext): Result<ServiceRecord>;
