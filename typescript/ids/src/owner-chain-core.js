import { p256 } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { parsePrincipalId } from './ids.js';
import { b64, data, fail, hex, integer, lp, ok, text, unb64, unhex } from './util.js';

/** @import { OwnerRotate, OwnerChainContext, PrincipalId, Reason, Resolution, ResolvedOwnerAccount, Result, SignedAt, Diagnostic } from './types.js' */

export const OWNER_ROTATE_DOMAIN = 'sociacl-owner-rotate-v1';
export const OWNER_SIGNOFF_DOMAIN = 'sociacl-owner-signoff-v1';
export const OWNER_CHAIN_GENESIS_PREV_ID = '0'.repeat(64);
export const MAX_OWNER_CHAIN_INPUT = 1024;

const OWNER_ROTATE_KEYS = ['v', 'kind', 'principal', 'seq', 'prevKey', 'nextKey', 'prevId', 'issuedAt', 'prevSig', 'nextSig'];
/** @param {Record<string, unknown>} r @param {readonly string[]} keys */
const only = (r, keys) => Object.keys(r).every(k => keys.includes(k));

/** @param {unknown} list @returns {Result<readonly unknown[]>} */
function boundedList(list) {
  if (!Array.isArray(list)) return fail('bad-record');
  if (list.length > MAX_OWNER_CHAIN_INPUT) return fail('too-long');
  return ok(list);
}

/** @param {OwnerChainContext|undefined} ctx @returns {Result<true>} */
function boundedOwnerContext(ctx) {
  if (!ctx || !integer(ctx.now)) return fail('bad-record');
  const skew = ctx.policy?.clockSkewSeconds;
  if (skew !== undefined && (!integer(skew) || skew > 300)) return fail('bad-record');
  if (ctx.minSeq !== undefined && (!integer(ctx.minSeq) || ctx.minSeq < 0)) return fail('bad-record');
  if (ctx.headSeq !== undefined && (!integer(ctx.headSeq) || ctx.headSeq < 0)) return fail('bad-record');
  if (ctx.headId !== undefined) {
    const h = text(ctx.headId, 64);
    if (!h.ok || !/^[0-9a-f]{64}$/.test(h.value)) return fail('bad-record');
    if (ctx.headSeq === undefined) return fail('bad-record');
  }
  if (ctx.headSeq !== undefined && ctx.headId === undefined) return fail('bad-record');
  return ok(true);
}

const P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551n;

/** Normalize a compact P-256 signature to low-S base64url (WebCrypto callers).
 * @param {string} sig @returns {Result<string>} */
export function normalizeLowS(sig) {
  const s = text(sig, 128); if (!s.ok) return s;
  try {
    const compact = unb64(s.value);
    if (compact.length !== 64) return fail('bad-signature');
    let sPart = BigInt(`0x${hex(compact.subarray(32))}`);
    const half = P256_ORDER / 2n;
    if (sPart > half) sPart = P256_ORDER - sPart;
    if (sPart === 0n) return fail('bad-signature');
    const out = new Uint8Array(64);
    out.set(compact.subarray(0, 32), 0);
    out.set(unhex(sPart.toString(16).padStart(64, '0')), 32);
    return ok(b64(out));
  } catch { return fail('bad-signature'); }
}

/** @param {number} issuedAt @param {number} now @param {number} [skew] */
function time(issuedAt, now, skew = 0) {
  return !integer(now) || !integer(skew) || skew > 300 ? fail('bad-record') : issuedAt > now + skew ? fail('future-record') : ok(true);
}

/** @param {PrincipalId} p @param {string} sig @param {Uint8Array} message */
export function ownerKeyVerify(p, sig, message) {
  const s = text(sig, 128); if (!s.ok) return false;
  try {
    const compact = unb64(s.value);
    const key = new Uint8Array([4, ...unb64(p.slice(0, 43)), ...unb64(p.slice(44))]);
    return p256.verify(compact, message, key, { prehash: true, lowS: true, format: 'compact' });
  } catch { return false; }
}

/** @param {Omit<OwnerRotate, 'prevSig' | 'nextSig'> & { prevSig?: string, nextSig?: string }} r */
export function ownerRotateBytes(r) {
  return lp([OWNER_ROTATE_DOMAIN, r.principal, String(r.seq), r.prevId, r.prevKey, r.nextKey, String(r.issuedAt)]);
}

/** @param {OwnerRotate} r */
export function ownerRotateId(r) {
  return hex(sha256(ownerRotateBytes(r)));
}

/** @param {unknown} raw @returns {Result<OwnerRotate>} */
export function parseOwnerRotate(raw) {
  const d = data(raw); if (!d.ok) return d;
  const r = d.value;
  if (r.v !== 1 || r.kind !== 'owner-rotate') return fail('bad-record');
  if (!only(r, OWNER_ROTATE_KEYS)) return fail('bad-record');
  const principal = parsePrincipalId(r.principal); if (!principal.ok) return principal;
  if (!integer(r.seq) || r.seq === 0) return fail('bad-sequence');
  const prev = parsePrincipalId(r.prevKey); if (!prev.ok) return prev;
  const next = parsePrincipalId(r.nextKey); if (!next.ok) return next;
  const prevId = text(r.prevId, 64); if (!prevId.ok || !/^[0-9a-f]{64}$/.test(prevId.value)) return fail('bad-record');
  if (!integer(r.issuedAt)) return fail('bad-record');
  const prevSig = text(r.prevSig, 128); if (!prevSig.ok) return fail('bad-signature');
  const nextSig = text(r.nextSig, 128); if (!nextSig.ok) return fail('bad-signature');
  return ok(Object.freeze({
    v: 1, kind: 'owner-rotate', principal: principal.value, seq: /** @type {number} */ (r.seq),
    prevKey: prev.value, nextKey: next.value, prevId: prevId.value, issuedAt: /** @type {number} */ (r.issuedAt),
    prevSig: prevSig.value, nextSig: nextSig.value,
  }));
}

/** @param {unknown} raw */
function witnessedRotateShape(raw) {
  const d = data(raw);
  return d.ok && d.value.kind === 'rotate';
}

/** @param {readonly OwnerRotate[]} history @param {OwnerChainContext} ctx */
function checkOwnerChainFloor(history, ctx) {
  if (ctx.minSeq !== undefined && ctx.minSeq > 0 && history.length < ctx.minSeq) return fail('bad-sequence');
  if (ctx.headSeq !== undefined) {
    const seq = ctx.headSeq;
  const h = text(ctx.headId, 64);
    if (!h.ok) return fail('bad-record');
    if (seq === 0) {
      if (h.value !== OWNER_CHAIN_GENESIS_PREV_ID) return fail('bad-sequence');
      return ok(true);
    }
    const anchored = history[seq - 1];
    if (!anchored || ownerRotateId(anchored) !== h.value) return fail('bad-sequence');
  }
  return ok(true);
}

const STORED_FLOOR_FIELDS = ['minSeq', 'headSeq', 'headId'];

/** @param {unknown} stored @returns {Result<import('./types.js').OwnerChainFloor | null>} */
export function parseStoredFloor(stored) {
  if (stored === null || stored === undefined) return ok(null);
  const d = data(stored); if (!d.ok) return d;
  const r = d.value;
  if (!only(r, STORED_FLOOR_FIELDS)) return fail('bad-record');
  const minSeq = r.minSeq;
  const headSeq = r.headSeq;
  if (!integer(minSeq) || /** @type {number} */ (minSeq) < 0 || !integer(headSeq) || /** @type {number} */ (headSeq) < 0) {
    return fail('bad-record');
  }
  const headId = text(r.headId, 64);
  if (!headId.ok || !/^[0-9a-f]{64}$/.test(headId.value)) return fail('bad-record');
  return ok(Object.freeze({
    minSeq: /** @type {number} */ (minSeq),
    headSeq: /** @type {number} */ (headSeq),
    headId: headId.value,
  }));
}

/** @param {readonly OwnerRotate[]} history @param {import('./types.js').OwnerChainFloor | null} stored
 * @returns {Result<import('./types.js').OwnerChainFloor>} */
function floorFromVerifiedHistory(history, stored) {
  const tipSeq = history.length;
  const tipId = ownerRotateId(history[tipSeq - 1]);
  if (!stored) {
    return ok(Object.freeze({ minSeq: tipSeq, headSeq: tipSeq, headId: tipId }));
  }
  if (stored.minSeq > tipSeq) return fail('bad-sequence');
  if (stored.headSeq > 0) {
    const anchored = history[stored.headSeq - 1];
    if (!anchored || ownerRotateId(anchored) !== stored.headId) return fail('bad-sequence');
  } else if (stored.headId !== OWNER_CHAIN_GENESIS_PREV_ID) return fail('bad-sequence');
  if (tipSeq < stored.headSeq) return ok(stored);
  if (tipSeq === stored.headSeq && tipId === stored.headId) return ok(stored);
  if (tipSeq > stored.headSeq) {
    return ok(Object.freeze({ minSeq: tipSeq, headSeq: tipSeq, headId: tipId }));
  }
  return ok(stored);
}

/** Advance a stored floor using only a verified owner chain. @param {unknown} stored
 * @param {unknown} genesis @param {unknown} rotations @param {unknown} ctx
 * @returns {Result<import('./types.js').OwnerChainFloor | null>} */
export function advanceOwnerChainFloor(stored, genesis, rotations, ctx) {
  if (genesis == null || rotations == null || ctx == null) return fail('bad-record');
  const prior = parseStoredFloor(stored); if (!prior.ok) return prior;
  const bounded = boundedOwnerContext(/** @type {OwnerChainContext} */ (ctx));
  if (!bounded.ok) return bounded;
  const g = parsePrincipalId(genesis); if (!g.ok) return g;
  if (!Array.isArray(rotations)) return fail('bad-record');
  const resolved = resolveOwnerChain(g.value, rotations, /** @type {OwnerChainContext} */ (ctx));
  if (!resolved.ok) return fail(resolved.reason);
  const history = resolved.value.rotations;
  if (!history.length) {
    const s = prior.value;
    if (s && (s.headSeq > 0 || s.headId !== OWNER_CHAIN_GENESIS_PREV_ID || s.minSeq > 0)) return fail('bad-sequence');
    return ok(s);
  }
  return floorFromVerifiedHistory(history, prior.value);
}

/** @param {PrincipalId} principal @param {string} purposeKind @param {Uint8Array} payload */
export function ownerSignOffBytes(principal, purposeKind, payload) {
  if (!(payload instanceof Uint8Array)) return fail('bad-record');
  const purpose = text(purposeKind, 128); if (!purpose.ok) return purpose;
  return ok(lp([OWNER_SIGNOFF_DOMAIN, principal, purpose.value, hex(sha256(payload))]));
}

/** @param {OwnerRotate} r @param {PrincipalId} currentKey @param {string} prevId @param {OwnerChainContext} ctx
 * @param {readonly OwnerRotate[]} history @returns {Result<OwnerRotate>} */
function checkOwnerRotate(r, currentKey, prevId, ctx, history) {
  const skew = ctx.policy?.clockSkewSeconds ?? 0;
  const t = time(r.issuedAt, ctx.now, skew); if (!t.ok) return t;
  if (r.prevKey !== currentKey || r.nextKey === currentKey) return fail('bad-sequence');
  if (r.prevId !== prevId) return fail('bad-sequence');
  const message = ownerRotateBytes(r);
  if (!ownerKeyVerify(r.prevKey, r.prevSig, message)) return fail('bad-signature');
  if (!ownerKeyVerify(r.nextKey, r.nextSig, message)) return fail('bad-signature');
  if (history.some(h => h.nextKey === r.nextKey)) return fail('bad-sequence');
  return ok(r);
}

/** @param {PrincipalId} genesis @param {readonly unknown[]} rotations @param {OwnerChainContext} ctx
 * @returns {Resolution<ResolvedOwnerAccount>} */
export function resolveOwnerChain(genesis, rotations, ctx) {
  /** @type {Diagnostic[]} */ const diagnostics = [];
  const rotationsList = boundedList(rotations);
  if (!rotationsList.ok) return { ...rotationsList, diagnostics };
  const bounded = boundedOwnerContext(ctx);
  if (!bounded.ok) return { ...bounded, diagnostics };
  const g = parsePrincipalId(genesis); if (!g.ok) return { ...g, diagnostics };
  if (!rotationsList.value.length) {
    const floor = checkOwnerChainFloor([], ctx);
    if (!floor.ok) return { ...floor, diagnostics };
    return { ...ok({ currentKey: g.value, rotations: [] }), diagnostics };
  }
  /** @type {{ r: OwnerRotate, index: number }[]} */ const admitted = [];
  for (const [index, raw] of rotationsList.value.entries()) {
    if (witnessedRotateShape(raw)) {
      diagnostics.push({ source: 'rotation', index, reason: /** @type {Reason} */ ('mixed-mode') });
      return { ...fail('mixed-mode'), diagnostics };
    }
    const p = parseOwnerRotate(raw);
    if (!p.ok) {
      diagnostics.push({ source: 'rotation', index, reason: p.reason });
      return { ...p, diagnostics };
    }
    if (p.value.principal !== g.value) {
      diagnostics.push({ source: 'rotation', index, reason: 'bad-record' });
      return { ...fail('bad-record'), diagnostics };
    }
    admitted.push({ r: p.value, index });
  }
  /** @type {Map<number, { r: OwnerRotate, index: number }[]>} */ const groups = new Map();
  for (const entry of admitted) {
    const list = groups.get(entry.r.seq) ?? []; list.push(entry); groups.set(entry.r.seq, list);
  }
  const maxSeq = Math.max(...groups.keys());
  /** @type {OwnerRotate[]} */ const history = [];
  let current = g.value, prevId = OWNER_CHAIN_GENESIS_PREV_ID, lastTime = -1;
  for (let expected = 1; expected <= maxSeq; expected++) {
    const group = groups.get(expected);
    if (!group) return { ...fail('bad-sequence'), diagnostics };
    /** @type {Map<string, OwnerRotate>} */ const validById = new Map();
    for (const { r, index } of group) {
      const seqFail = r.issuedAt <= lastTime || r.nextKey === g.value;
      const result = seqFail ? fail('bad-sequence') : checkOwnerRotate(r, current, prevId, ctx, history);
      if (!result.ok) {
        diagnostics.push({ source: 'rotation', index, reason: result.reason });
        return { ...fail(result.reason), diagnostics };
      }
      const id = ownerRotateId(result.value);
      if (!validById.has(id)) validById.set(id, result.value);
    }
    if (validById.size > 1) return { ...fail('rotation-fork'), diagnostics };
    const next = [...validById.values()][0];
    if (!next) {
      const fatal = diagnostics.at(-1)?.reason ?? 'bad-signature';
      return { ...fail(fatal), diagnostics };
    }
    prevId = ownerRotateId(next);
    current = next.nextKey;
    lastTime = next.issuedAt;
    history.push(next);
  }
  const floor = checkOwnerChainFloor(history, ctx);
  if (!floor.ok) return { ...floor, diagnostics };
  return { ...ok({ currentKey: current, rotations: Object.freeze(history) }), diagnostics };
}

/** @param {PrincipalId} principal @param {readonly unknown[]} rotations @param {OwnerChainContext} ctx
 * @param {string} purposeKind @param {Uint8Array} payload @param {string} sig @param {boolean} allowSociaclPurpose
 * @returns {Result<SignedAt>} */
function verifyOwnerSignOffImpl(principal, rotations, ctx, purposeKind, payload, sig, allowSociaclPurpose) {
  const p = parsePrincipalId(principal); if (!p.ok) return p;
  const account = resolveOwnerChain(p.value, rotations, ctx);
  if (!account.ok) return account;
  if (!(payload instanceof Uint8Array)) return fail('bad-record');
  const purpose = text(purposeKind, 128); if (!purpose.ok) return purpose;
  if (!allowSociaclPurpose && purpose.value.toLowerCase().startsWith('sociacl-')) return fail('bad-record');
  const message = lp([OWNER_SIGNOFF_DOMAIN, p.value, purpose.value, hex(sha256(payload))]);
  const s = text(sig, 128); if (!s.ok) return fail('bad-signature');
  if (ownerKeyVerify(account.value.currentKey, s.value, message)) {
    return ok(Object.freeze({ key: account.value.currentKey, mode: /** @type {const} */ ('owner-chain') }));
  }
  /** @type {PrincipalId[]} */
  const retired = [p.value, ...account.value.rotations.flatMap(r => [r.prevKey, r.nextKey])];
  for (const key of retired) {
    if (key !== account.value.currentKey && ownerKeyVerify(key, s.value, message)) return fail('retired-key');
  }
  return fail('bad-signature');
}

/** Generic owner sign-off; `sociacl-*` purposes are reserved for the row verifiers.
 * @param {PrincipalId} principal @param {readonly unknown[]} rotations @param {OwnerChainContext} ctx
 * @param {string} purposeKind @param {Uint8Array} payload @param {string} sig @returns {Result<SignedAt>} */
export function verifyOwnerSignOff(principal, rotations, ctx, purposeKind, payload, sig) {
  return verifyOwnerSignOffImpl(principal, rotations, ctx, purposeKind, payload, sig, false);
}

/** Verify a row against the account's resolved current key.
 * @param {PrincipalId} principal @param {readonly unknown[]} rotations @param {OwnerChainContext} ctx
 * @param {string} purposeKind @param {Uint8Array} payload @param {string} sig
 * @param {PrincipalId} [claimedWriterKey] @returns {Result<SignedAt>} */
export function verifyOwnerCurrentKeyRowSignOff(principal, rotations, ctx, purposeKind, payload, sig, claimedWriterKey) {
  const signed = verifyOwnerSignOffImpl(principal, rotations, ctx, purposeKind, payload, sig, false);
  if (!signed.ok) return signed;
  if (claimedWriterKey !== undefined) {
    const claimed = parsePrincipalId(claimedWriterKey);
    if (!claimed.ok) return claimed;
    if (claimed.value !== signed.value.key) return fail('bad-record');
  }
  return signed;
}

/** Typed row verifiers only; reserved `sociacl-*` purposes are allowed here.
 * @param {PrincipalId} principal @param {readonly unknown[]} rotations @param {OwnerChainContext} ctx
 * @param {string} purposeKind @param {Uint8Array} payload @param {string} sig
 * @param {PrincipalId} [claimedWriterKey] @returns {Result<SignedAt>} */
export function verifyOwnerRowSignOff(principal, rotations, ctx, purposeKind, payload, sig, claimedWriterKey) {
  const signed = verifyOwnerSignOffImpl(principal, rotations, ctx, purposeKind, payload, sig, true);
  if (!signed.ok) return signed;
  if (claimedWriterKey !== undefined) {
    const claimed = parsePrincipalId(claimedWriterKey);
    if (!claimed.ok) return claimed;
    if (claimed.value !== signed.value.key) return fail('bad-record');
  }
  return signed;
}