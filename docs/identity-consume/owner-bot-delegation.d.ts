/** Signing bytes for an already parsed delegation; all authority fields are bound.
 * @param {Omit<OwnerBotDelegation, 'sig'>} r */
export function ownerBotDelegationBytes(r: Omit<OwnerBotDelegation, "sig">): Uint8Array<ArrayBuffer>;
/** @param {unknown} input @returns {Result<{delegation: OwnerBotDelegation, bytes: Uint8Array, id: string}>} */
export function parseOwnerBotDelegation(input: unknown): Result<{
    delegation: OwnerBotDelegation;
    bytes: Uint8Array;
    id: string;
}>;
/** @param {Omit<OwnerBotRevocation, 'sig'>} r */
export function ownerBotRevocationBytes(r: Omit<OwnerBotRevocation, "sig">): Uint8Array<ArrayBuffer>;
/** @param {unknown} input @returns {Result<{revocation: OwnerBotRevocation, bytes: Uint8Array}>} */
export function parseOwnerBotRevocation(input: unknown): Result<{
    revocation: OwnerBotRevocation;
    bytes: Uint8Array;
}>;
/** Verify present delegation authority against a complete, fresh owner revocation
 * snapshot. Missing/unreadable snapshots must not be replaced with []. Any bad
 * row denies. Rotation invalidates old-key delegations.
 * Select owner-chain history explicitly with mode: 'owner-chain'.
 * @param {unknown} input @param {readonly unknown[]} rotations @param {ResolutionContext | OwnerAgentDelegationContext} ctx
 * @param {{principal: PrincipalId, bot: string, audience: string, scopes: readonly string[], revocations: readonly unknown[]}} request
 * @returns {Result<{delegation: OwnerBotDelegation, id: string, assurance: OwnerBotAssurance}>} */
export function verifyOwnerBotDelegation(input: unknown, rotations: readonly unknown[], ctx: ResolutionContext | OwnerAgentDelegationContext, request: {
    principal: PrincipalId;
    bot: string;
    audience: string;
    scopes: readonly string[];
    revocations: readonly unknown[];
}): Result<{
    delegation: OwnerBotDelegation;
    id: string;
    assurance: OwnerBotAssurance;
}>;
export const OWNER_BOT_DELEGATION_DOMAIN: "sociacl-owner-bot-delegation-v1";
export const OWNER_BOT_REVOCATION_DOMAIN: "sociacl-owner-bot-revocation-v1";
export const MAX_OWNER_BOT_DELEGATION_SECONDS: 86400;
export type OwnerBotAssurance = "bound" | "owner-fallback";
export type OwnerBotDelegation = Readonly<{
    v: 1;
    principal: PrincipalId;
    bot: string;
    agent?: PrincipalId | null;
    audience: string;
    scopes: readonly string[];
    assurance: OwnerBotAssurance;
    nonce: string;
    issuedAt: number;
    expiresAt: number;
    sig: string;
}>;
export type OwnerBotRevocation = Readonly<{
    v: 1;
    principal: PrincipalId;
    delegationId: string;
    issuedAt: number;
    sig: string;
}>;
import type { Result } from './types.js';
import type { ResolutionContext } from './types.js';
import type { OwnerAgentDelegationContext } from './types.js';
import type { PrincipalId } from './types.js';