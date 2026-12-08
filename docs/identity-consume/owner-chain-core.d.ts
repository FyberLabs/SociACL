/** Normalize a compact P-256 signature to low-S base64url (WebCrypto callers).
 * @param {string} sig @returns {Result<string>} */
export function normalizeLowS(sig: string): Result<string>;
/** @param {PrincipalId} p @param {string} sig @param {Uint8Array} message */
export function ownerKeyVerify(p: PrincipalId, sig: string, message: Uint8Array): boolean;
/** @param {Omit<OwnerRotate, 'prevSig' | 'nextSig'> & { prevSig?: string, nextSig?: string }} r */
export function ownerRotateBytes(r: Omit<OwnerRotate, "prevSig" | "nextSig"> & {
    prevSig?: string;
    nextSig?: string;
}): Uint8Array<ArrayBuffer>;
/** @param {OwnerRotate} r */
export function ownerRotateId(r: OwnerRotate): string;
/** @param {unknown} raw @returns {Result<OwnerRotate>} */
export function parseOwnerRotate(raw: unknown): Result<OwnerRotate>;
/** @param {unknown} stored @returns {Result<import('./types.js').OwnerChainFloor | null>} */
export function parseStoredFloor(stored: unknown): Result<import("./types.js").OwnerChainFloor | null>;
/** Advance a stored floor using only a verified owner chain. @param {unknown} stored
 * @param {unknown} genesis @param {unknown} rotations @param {unknown} ctx
 * @returns {Result<import('./types.js').OwnerChainFloor | null>} */
export function advanceOwnerChainFloor(stored: unknown, genesis: unknown, rotations: unknown, ctx: unknown): Result<import("./types.js").OwnerChainFloor | null>;
/** @param {PrincipalId} principal @param {string} purposeKind @param {Uint8Array} payload */
export function ownerSignOffBytes(principal: PrincipalId, purposeKind: string, payload: Uint8Array): Result<Uint8Array<ArrayBuffer>>;
/** @param {PrincipalId} genesis @param {readonly unknown[]} rotations @param {OwnerChainContext} ctx
 * @returns {Resolution<ResolvedOwnerAccount>} */
export function resolveOwnerChain(genesis: PrincipalId, rotations: readonly unknown[], ctx: OwnerChainContext): Resolution<ResolvedOwnerAccount>;
/** Generic owner sign-off; `sociacl-*` purposes are reserved for the row verifiers.
 * @param {PrincipalId} principal @param {readonly unknown[]} rotations @param {OwnerChainContext} ctx
 * @param {string} purposeKind @param {Uint8Array} payload @param {string} sig @returns {Result<SignedAt>} */
export function verifyOwnerSignOff(principal: PrincipalId, rotations: readonly unknown[], ctx: OwnerChainContext, purposeKind: string, payload: Uint8Array, sig: string): Result<SignedAt>;
/** Verify a row against the account's resolved current key.
 * @param {PrincipalId} principal @param {readonly unknown[]} rotations @param {OwnerChainContext} ctx
 * @param {string} purposeKind @param {Uint8Array} payload @param {string} sig
 * @param {PrincipalId} [claimedWriterKey] @returns {Result<SignedAt>} */
export function verifyOwnerCurrentKeyRowSignOff(principal: PrincipalId, rotations: readonly unknown[], ctx: OwnerChainContext, purposeKind: string, payload: Uint8Array, sig: string, claimedWriterKey?: PrincipalId): Result<SignedAt>;
/** Typed row verifiers only; reserved `sociacl-*` purposes are allowed here.
 * @param {PrincipalId} principal @param {readonly unknown[]} rotations @param {OwnerChainContext} ctx
 * @param {string} purposeKind @param {Uint8Array} payload @param {string} sig
 * @param {PrincipalId} [claimedWriterKey] @returns {Result<SignedAt>} */
export function verifyOwnerRowSignOff(principal: PrincipalId, rotations: readonly unknown[], ctx: OwnerChainContext, purposeKind: string, payload: Uint8Array, sig: string, claimedWriterKey?: PrincipalId): Result<SignedAt>;
/** @import { OwnerRotate, OwnerChainContext, PrincipalId, Reason, Resolution, ResolvedOwnerAccount, Result, SignedAt, Diagnostic } from './types.js' */
export const OWNER_ROTATE_DOMAIN: "sociacl-owner-rotate-v1";
export const OWNER_SIGNOFF_DOMAIN: "sociacl-owner-signoff-v1";
export const OWNER_CHAIN_GENESIS_PREV_ID: string;
export const MAX_OWNER_CHAIN_INPUT: 1024;
import type { Result } from './types.js';
import type { PrincipalId } from './types.js';
import type { OwnerRotate } from './types.js';
import type { OwnerChainContext } from './types.js';
import type { ResolvedOwnerAccount } from './types.js';
import type { Resolution } from './types.js';
import type { SignedAt } from './types.js';
