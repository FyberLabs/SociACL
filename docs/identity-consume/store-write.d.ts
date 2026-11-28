/** Preflight before mutating a row; never round, wrap, saturate, or reset.
 * @param {number} generation */
export function nextStoreGeneration(generation: number): number;
/** @param {string} principal @param {string} operation @param {string} target
 * @param {string} envelopeHashHex @param {string} head @param {string} replaced
 * @param {string} className @param {string} generation */
export function storeWriteMessage(principal: string, operation: string, target: string, envelopeHashHex: string, head: string, replaced: string, className: string, generation: string): Uint8Array<ArrayBuffer>;
/** @param {string} seaPriv @param {PrincipalId} principal @param {string} operation
 * @param {string} target @param {string} envelopeHashHex @param {string} head
 * @param {string} replaced @param {string} className @param {string} generation */
export function signStoreWrite(seaPriv: string, principal: PrincipalId, operation: string, target: string, envelopeHashHex: string, head: string, replaced: string, className: string, generation: string): string;
/**
 * Verify store sign-off under `account.currentKey`.
 * @param {PrincipalId} principal @param {string} operation @param {string} target
 * @param {string} envelopeHashHex @param {string} head @param {string} replaced
 * @param {string} className @param {string} generation @param {string} signature
 * @param {StoreWriteAccount} account */
export function verifyStoreWrite(principal: PrincipalId, operation: string, target: string, envelopeHashHex: string, head: string, replaced: string, className: string, generation: string, signature: string, account: StoreWriteAccount): void;
/** Resolve the published owner chain before a store observes a head.
 * @param {PrincipalId} principal @param {readonly unknown[]} rotations
 * @param {ResolutionContext} context @param {Diagnostic[]} diagnostics
 * @returns {StoreWriteAccount} */
export function resolveStoreAccount(principal: PrincipalId, rotations: readonly unknown[], context: ResolutionContext, diagnostics: Diagnostic[]): StoreWriteAccount;
/** @import {PrincipalId, StoreWriteAccount, ResolutionContext, Diagnostic} from './types.js' */
export const DOMAIN_STORE_WRITE: "sociacl-store-write-v1";
export const STORE_GENERATION_MAX: number;
export const REPLACED_NONE: "none";
export const STORE_CLASS_NONE: "none";
export const STORE_CLASS_GENESIS: "genesis";
export const STORE_CLASS_DELIVERY: "delivery";
/** Monotonic per-principal head floor shared by the recovery and wrap stores. */
export class HeadFloor {
    /** Record `head` when it is at least the floor. A smaller head is `store-rejected`.
     * @param {string} principal @param {number} head */
    observe(principal: string, head: number): void;
    /** Raise the floor to a stored current sequence.
     * @param {string} principal @param {number} seq */
    raise(principal: string, seq: number): void;
    #private;
}
import type { PrincipalId } from './types.js';
import type { StoreWriteAccount } from './types.js';
import type { ResolutionContext } from './types.js';
import type { Diagnostic } from './types.js';
