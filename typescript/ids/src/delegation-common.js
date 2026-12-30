import { parsePrincipalId } from './ids.js';
import { verifySignedAt, resolveCurrentKey, resolveOwnerHistory, historyState, verifyKeySignature } from './records.js';
import { integer, text, ok, fail } from './util.js';
/** @import {PrincipalId, Result, ResolutionContext, OwnerAgentDelegationContext} from './types.js' */

/** Exact, sorted, unique scopes. No wildcard or implicit parent scope.
 * @param {unknown} input @returns {Result<readonly string[]>} */
export function delegationScopes(input) {
  try {
    if (!Array.isArray(input)) return fail('bad-record');
    const ds = /** @type {Record<string, PropertyDescriptor>} */ (/** @type {unknown} */ (Object.getOwnPropertyDescriptors(input))), n = ds.length.value;
    if (!integer(n) || n < 1 || n > 32 || Object.keys(ds).length !== n + 1) return fail('bad-record');
    const values = Array.from({ length: n }, (_, i) => ds[String(i)]?.value);
    if (!values.every((s, i) => typeof s === 'string' && /^[a-z][a-z0-9:-]{0,63}$/.test(s) && (!i || values[i - 1] < s))) return fail('bad-record');
    return ok(Object.freeze(values));
  } catch { return fail('bad-record'); }
}

/** @param {unknown} value */
export function delegationAudience(value) {
  const t = text(value, 2048); if (!t.ok) return t;
  try { const u = new URL(t.value); return u.protocol === 'https:' && u.origin === t.value ? t : fail('bad-record'); }
  catch { return fail('bad-record'); }
}

/** @typedef {(bytes: Uint8Array, sig: string, issuedAt: number) => Result<unknown>} SignatureCheck */
/** @param {PrincipalId} principal @param {readonly unknown[]} rotations
 * @param {ResolutionContext | OwnerAgentDelegationContext} ctx
 * @returns {Result<{current: SignatureCheck, historical: SignatureCheck}>} */
export function delegationSignatures(principal, rotations, ctx) {
  if ('mode' in ctx) {
    if (ctx.mode !== 'owner-chain') return fail('bad-record');
    const account = resolveOwnerHistory(principal, rotations, ctx);
    if (!account.ok) return account;
    const { rotations: history, currentKey } = account.value;
    return ok({
      current(bytes, sig, issuedAt) {
        const { key } = historyState(principal, history, issuedAt, ctx.now);
        return key === currentKey ? verifyKeySignature(currentKey, sig, bytes) : fail('unwitnessed-retired-key');
      },
      historical(bytes, sig, issuedAt) {
        const { key } = historyState(principal, history, issuedAt, ctx.now);
        return verifyKeySignature(key, sig, bytes);
      },
    });
  }
  return ok({
    current: (bytes, sig, issuedAt) => verifySignedAt(principal, rotations, ctx, bytes, sig, issuedAt),
    historical(bytes, sig, issuedAt) {
      const account = resolveCurrentKey(principal, rotations, ctx);
      if (!account.ok) return account;
      const { key } = historyState(principal, account.value.rotations, issuedAt, ctx.now);
      return verifyKeySignature(key, sig, bytes);
    },
  });
}

/** @param {unknown} value @returns {Result<string>} */
export function parseBotId(value) {
  const t = text(value, 64); if (!t.ok) return t;
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
  const slug = /^[a-z][a-z0-9:-]{0,63}$/;
  return uuid.test(t.value) || slug.test(t.value) ? t : fail('bad-record');
}

/** @param {unknown} value @returns {Result<'bound' | 'owner-fallback'>} */
export function parseDelegationAssurance(value) {
  return value === 'bound' || value === 'owner-fallback' ? ok(value) : fail('bad-record');
}

/** @param {unknown} agent @param {PrincipalId} principal @returns {Result<PrincipalId | null>} */
export function parseOptionalAgent(agent, principal) {
  if (agent === undefined || agent === null) return ok(null);
  const parsed = parsePrincipalId(agent);
  if (!parsed.ok) return parsed;
  if (parsed.value === principal) return fail('bad-record');
  return ok(parsed.value);
}

/** @param {(raw: unknown) => Result<{revocation: {principal: PrincipalId, delegationId: string, issuedAt: number, sig: string}, bytes: Uint8Array}>} parseRevocation
 * @param {readonly unknown[]} revocations @param {number} now
 * @param {{current: SignatureCheck, historical: SignatureCheck}} signatures
 * @param {PrincipalId} principal @param {string} delegationId */
export function verifyDelegationRevocations(parseRevocation, revocations, now, signatures, principal, delegationId) {
  if (!Array.isArray(revocations) || revocations.length > 1024) return fail('missing-history');
  for (const raw of revocations) {
    const p = parseRevocation(raw); if (!p.ok) return p;
    const rev = p.value.revocation;
    if (rev.principal !== principal) return fail('owner-mismatch');
    if (rev.issuedAt > now) return fail('future-record');
    const proof = signatures.current(p.value.bytes, rev.sig, rev.issuedAt);
    if (!proof.ok) {
      if (proof.reason !== 'unwitnessed-retired-key' || rev.delegationId === delegationId) return proof;
      const signature = signatures.historical(p.value.bytes, rev.sig, rev.issuedAt);
      if (!signature.ok) return signature;
    }
    if (rev.delegationId === delegationId) return fail('revoked-link');
  }
  return ok(undefined);
}