import { compareStrings } from './compare-strings.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { parsePrincipalId } from './ids.js';
import { delegationAudience, delegationScopes, delegationSignatures, parseBotId, parseDelegationAssurance, parseOptionalAgent } from './delegation-common.js';
import { data, integer, text, lp, hex, ok, fail } from './util.js';
/** @import {PrincipalId, Result, ResolutionContext, OwnerAgentDelegationContext} from './types.js' */
/** @typedef {'bound' | 'owner-fallback'} OwnerBotAssurance */
/** @typedef {Readonly<{v: 1, principal: PrincipalId, bot: string, agent: PrincipalId | null, audience: string, scopes: readonly string[], assurance: OwnerBotAssurance, nonce: string, issuedAt: number, expiresAt: number, sig: string}>} OwnerBotDelegation */
/** @typedef {Readonly<{v: 1, principal: PrincipalId, delegationId: string, issuedAt: number, sig: string}>} OwnerBotRevocation */

export const OWNER_BOT_DELEGATION_DOMAIN = 'sociacl-owner-bot-delegation-v1';
export const OWNER_BOT_REVOCATION_DOMAIN = 'sociacl-owner-bot-revocation-v1';
export const MAX_OWNER_BOT_DELEGATION_SECONDS = 86400;

/** Signing bytes for an already parsed delegation; all authority fields are bound.
 * @param {Omit<OwnerBotDelegation, 'sig'>} r */
export function ownerBotDelegationBytes(r) {
  return lp([OWNER_BOT_DELEGATION_DOMAIN, String(r.v), r.principal, r.bot, r.agent ?? '', r.assurance, r.audience,
    String(r.scopes.length), ...r.scopes, r.nonce, String(r.issuedAt), String(r.expiresAt)]);
}

/** @param {unknown} input @returns {Result<{delegation: OwnerBotDelegation, bytes: Uint8Array, id: string}>} */
export function parseOwnerBotDelegation(input) {
  const d = data(input); if (!d.ok) return d;
  const r = d.value;
  const keys = Object.keys(r).sort(compareStrings).join();
  const withAgent = keys === 'agent,assurance,audience,bot,expiresAt,issuedAt,nonce,principal,scopes,sig,v';
  const withoutAgent = keys === 'assurance,audience,bot,expiresAt,issuedAt,nonce,principal,scopes,sig,v';
  if ((!withAgent && !withoutAgent) || r.v !== 1) return fail('bad-record');
  const principal = parsePrincipalId(r.principal);
  if (!principal.ok) return principal;
  const bot = parseBotId(r.bot), assurance = parseDelegationAssurance(r.assurance);
  if (!bot.ok) return bot; if (!assurance.ok) return assurance;
  if (assurance.value === 'owner-fallback' && withAgent) return fail('bad-record');
  const agent = parseOptionalAgent(withAgent ? r.agent : undefined, principal.value);
  if (!agent.ok) return agent;
  const aud = delegationAudience(r.audience), scope = delegationScopes(r.scopes), sig = text(r.sig, 128);
  if (!aud.ok) return aud; if (!scope.ok) return scope; if (!sig.ok) return sig;
  if (typeof r.nonce !== 'string' || !/^[0-9a-f]{64}$/.test(r.nonce) || !integer(r.issuedAt) || !integer(r.expiresAt)) return fail('bad-record');
  const issuedAt = /** @type {number} */ (r.issuedAt), expiresAt = /** @type {number} */ (r.expiresAt);
  if (expiresAt <= issuedAt || expiresAt - issuedAt > MAX_OWNER_BOT_DELEGATION_SECONDS) return fail('bad-record');
  const delegation = Object.freeze({ v: /** @type {const} */ (1), principal: principal.value, bot: bot.value,
    agent: agent.value, audience: aud.value, scopes: scope.value, assurance: assurance.value,
    nonce: r.nonce, issuedAt, expiresAt, sig: sig.value });
  const bytes = ownerBotDelegationBytes(delegation);
  return ok(Object.freeze({ delegation, bytes, id: hex(sha256(bytes)) }));
}

/** @param {Omit<OwnerBotRevocation, 'sig'>} r */
export function ownerBotRevocationBytes(r) {
  return lp([OWNER_BOT_REVOCATION_DOMAIN, String(r.v), r.principal, r.delegationId, String(r.issuedAt)]);
}

/** @param {unknown} input @returns {Result<{revocation: OwnerBotRevocation, bytes: Uint8Array}>} */
export function parseOwnerBotRevocation(input) {
  const d = data(input); if (!d.ok) return d;
  const r = d.value;
  if (Object.keys(r).sort(compareStrings).join() !== 'delegationId,issuedAt,principal,sig,v' || r.v !== 1 || !integer(r.issuedAt) ||
      typeof r.delegationId !== 'string' || !/^[0-9a-f]{64}$/.test(r.delegationId)) return fail('bad-record');
  const principal = parsePrincipalId(r.principal), sig = text(r.sig, 128);
  if (!principal.ok) return principal; if (!sig.ok) return sig;
  const revocation = Object.freeze({ v: /** @type {const} */ (1), principal: principal.value, delegationId: r.delegationId,
    issuedAt: /** @type {number} */ (r.issuedAt), sig: sig.value });
  return ok(Object.freeze({ revocation, bytes: ownerBotRevocationBytes(revocation) }));
}

/** Verify present delegation authority against a complete, fresh owner revocation
 * snapshot. Missing/unreadable snapshots must not be replaced with []. Any bad
 * row denies. Rotation invalidates old-key delegations. This does not prove agent
 * possession, mint a JWT, or confer object access. Select owner-chain history with
 * mode: 'owner-chain'.
 * @param {unknown} input @param {readonly unknown[]} rotations @param {ResolutionContext | OwnerAgentDelegationContext} ctx
 * @param {{principal: PrincipalId, bot: string, audience: string, scopes: readonly string[], revocations: readonly unknown[]}} request
 * @returns {Result<{delegation: OwnerBotDelegation, id: string, assurance: OwnerBotAssurance}>} */
export function verifyOwnerBotDelegation(input, rotations, ctx, request) {
  const parsed = parseOwnerBotDelegation(input); if (!parsed.ok) return parsed;
  if (!ctx || !integer(ctx.now) || !request) return fail('bad-record');
  const { delegation: r, bytes, id } = parsed.value;
  const wanted = delegationScopes(request.scopes); if (!wanted.ok) return wanted;
  if (request.principal !== r.principal || request.bot !== r.bot || request.audience !== r.audience ||
      !wanted.value.every(s => r.scopes.includes(s))) return fail('bad-record');
  if (ctx.now < r.issuedAt) return fail('future-record');
  if (ctx.now >= r.expiresAt) return fail('expired');
  const signatures = delegationSignatures(r.principal, rotations, ctx);
  if (!signatures.ok) return signatures;
  const verified = signatures.value.current(bytes, r.sig, r.issuedAt);
  if (!verified.ok) return verified;
  if (!Array.isArray(request.revocations) || request.revocations.length > 1024) return fail('missing-history');
  for (const raw of request.revocations) {
    const p = parseOwnerBotRevocation(raw); if (!p.ok) return p;
    const rev = p.value.revocation;
    if (rev.principal !== r.principal) return fail('owner-mismatch');
    if (rev.issuedAt > ctx.now) return fail('future-record');
    const proof = signatures.value.current(p.value.bytes, rev.sig, rev.issuedAt);
    if (!proof.ok) {
      if (proof.reason !== 'unwitnessed-retired-key' || rev.delegationId === id) return proof;
      const signature = signatures.value.historical(p.value.bytes, rev.sig, rev.issuedAt);
      if (!signature.ok) return signature;
    }
    if (rev.delegationId === id) return fail('revoked-link');
  }
  return ok(Object.freeze({ delegation: r, id, assurance: r.assurance }));
}