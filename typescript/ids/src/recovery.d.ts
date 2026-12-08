import type {ImportedKeyring,KeyringIdentity,KeyringState,PendingKeyringRotation} from './keyring.js';
export type BrowserRecoveryEnvelope=Readonly<{principal:string;rotationSeq:number;signingPub:string;epub:string;bytes:Uint8Array}>;
/** Unicode16 NFC normalization for a newly entered textual passphrase. Byte
 * opening preserves exact bytes and never applies the new-passphrase strength gate. */
export function encodePassphrase(passphrase:string):Uint8Array;
/** Opens an existing canonical recovery copy into an opaque keyring. Current
 * identity and complete authenticated history must come from the owner. Refuses
 * stale/malformed/tampered copies; does not create, rotate, persist or sign in.
 * Cancellation refuses delivery after asynchronous work. Throws recovery-rejected.
 * Caller retains responsibility for wiping its own passphrase byte buffer. */
export function openRecoveryKeyring(passphrase:Uint8Array,envelope:BrowserRecoveryEnvelope,expected:KeyringIdentity,currentState:KeyringState,signal?:AbortSignal):Promise<ImportedKeyring>;

/** Awaitable new-passphrase gate; failure includes feedback, never the passphrase. */
export class RecoveryWeakPassphraseError extends Error {
 readonly score:number;readonly warning:string;readonly suggestions:readonly string[];
}
/** Encrypt existing complete material using fresh native salt/nonce. Requires the
 * new-passphrase gate and fresh owner history. Does not persist or rotate keys. */
export function sealRecoveryKeyring(handle:ImportedKeyring,passphrase:Uint8Array,currentState:KeyringState,signal?:AbortSignal,accountHandle?:string):Promise<BrowserRecoveryEnvelope>;

/** Authenticated API read plus owner-confirmed current head. A conflict requires
 * rereading every field and a fresh explicit signature; never replay a prior put. */
export type BrowserRecoveryCurrentView=Readonly<{generation:number;head:Readonly<{sequence:number;currentKey:string;currentEpub:string|null}>;row:BrowserRecoveryEnvelope|null}>;
export type BrowserRecoveryPut=Readonly<{action:'put';row:Readonly<{principal:string;rotationSeq:number;signingPub:string;epub:string;bytesHex:string}>;signature:string}>;
/** Signs a current-copy replacement only; no rotation, persistence or retry. */
export function signRecoveryCurrentPut(handle:ImportedKeyring,envelope:BrowserRecoveryEnvelope,view:BrowserRecoveryCurrentView,currentState:KeyringState):BrowserRecoveryPut;

/** Seal an explicitly prepared pending rotation, preserving the new-passphrase
 * gate and fresh original-key checks. Never publishes, persists or activates. */
export function sealPendingRecoveryKeyring(handle:PendingKeyringRotation,passphrase:Uint8Array,currentState:KeyringState,signal?:AbortSignal,accountHandle?:string):Promise<BrowserRecoveryEnvelope>;

/** Sign a prepared future copy with its original current key. view.row must be
 * the complete authenticated pending row. Reread after conflict; no auto retry. */
export function signRecoveryPendingPut(handle:ImportedKeyring,pending:PendingKeyringRotation,envelope:BrowserRecoveryEnvelope,view:BrowserRecoveryCurrentView,currentState:KeyringState):BrowserRecoveryPut;

/** Current and pending rows must come from the same authenticated generation/head. */
export type BrowserRecoveryCommitView=Readonly<{generation:number;head:BrowserRecoveryCurrentView['head'];current:BrowserRecoveryEnvelope|null;pending:BrowserRecoveryEnvelope}>;
export type BrowserRecoveryCommit=Readonly<{action:'commit';signature:string}>;
/** Uses the admitted new key to sign exact pending promotion. No mutation/retry. */
export function signRecoveryCommit(handle:ImportedKeyring,view:BrowserRecoveryCommitView,currentState:KeyringState):BrowserRecoveryCommit;

/** Sign only the exact prepared next-key transition after native present wallet
 * proof/history checks. input has no nextSig or attest. No publication occurs. */
export function signPendingWalletRotation(pending:PendingKeyringRotation,input:unknown,currentState:KeyringState):Readonly<Record<string,unknown>>;

/** Open a recovery-code envelope against authenticated current identity/history. */
export function openRecoveryKeyringByCode(code:string,envelope:BrowserRecoveryEnvelope,expected:KeyringIdentity,currentState:KeyringState,signal?:AbortSignal):Promise<ImportedKeyring>;
/** Draw a 256-bit recovery code and seal a copy. Share only the envelope. */
export function sealRecoveryKeyringWithCode(handle:ImportedKeyring,currentState:KeyringState,signal?:AbortSignal):Promise<{code:string;envelope:BrowserRecoveryEnvelope}>;
