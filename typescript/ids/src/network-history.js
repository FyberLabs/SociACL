import { p384 } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { parsePrincipalId } from './ids.js';
import { ownerKeyVerify } from './owner-chain-core.js';
import { data, fail, hex, integer, lp, ok, unb64 } from './util.js';

/** @import { Reason, Result } from './types.js' */
/** @typedef {{v:number,kind:string,parameter:string,fallback:string}} NetworkPolicy */
/** @typedef {{principal:string,founderKey:string,now:number,headSeq?:number,headId?:string}} NetworkContext */
/** @typedef {{status:'pending'|'effective'|'cancelled',pendingId:string,recordedAt:number,endsAt:number}} Notice */
/** @typedef {{rootKey:string,policy:NetworkPolicy,notice:Notice|null,proposal:{nextKey:string,nextPolicy:NetworkPolicy|null}|null}} State */

const DOMAIN = 'sociacl-network-chain-v1';
const BREAK_GLASS = 'founding-organization-break-glass';
const FREEZE = 'freeze-until-out-of-band-proof';
const WAIT = 72 * 60 * 60;

class Invalid extends Error {
  /** @param {Reason} reason */
  constructor(reason) { super(reason); this.reason = reason; }
}
/** @param {unknown} raw */
function object(raw) {
  const parsed = data(raw);
  if (!parsed.ok) throw new Invalid('bad-record');
  return parsed.value;
}
/** @param {Record<string,unknown>} row @param {string[]} fields */
function exact(row, fields) {
  if (Object.keys(row).length !== fields.length || !fields.every(f => Object.hasOwn(row, f))) throw new Invalid('bad-record');
}
/** @param {unknown} raw */
function string(raw) {
  if (typeof raw !== 'string' || /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(raw)) throw new Invalid('bad-record');
  return raw;
}
/** @param {unknown} raw */
function number(raw) {
  if (typeof raw !== 'number' || !integer(raw)) throw new Invalid('bad-record');
  return raw;
}
/** @param {unknown} raw */
function key(raw) {
  const parsed = parsePrincipalId(raw);
  if (!parsed.ok) throw new Invalid('bad-key');
  return parsed.value;
}
/** @param {unknown} raw */
function p384Point(raw) {
  const value = string(raw);
  const parts = value.split('.');
  if (parts.length !== 2 || parts.some(p => p.length !== 64)) throw new Invalid('bad-key');
  try {
    const point = Uint8Array.of(4, ...unb64(parts[0]), ...unb64(parts[1]));
    p384.Point.fromBytes(point).assertValidity();
    return point;
  } catch { throw new Invalid('bad-key'); }
}
/** @param {unknown} raw */
function founderKey(raw) {
  p384Point(raw);
  return string(raw);
}
/** @param {unknown} raw */
function networkKey(raw) {
  const value = string(raw);
  return value.length === 129 ? founderKey(value) : key(value);
}
/** @param {string} kind @param {unknown} value */
function algorithm(kind, value) {
  if ((value === 'ES384' && ['network-genesis', 'network-recovery', 'network-rotate'].includes(kind)) ||
      (value === 'ES256' && (kind === 'network-rotate' || kind === 'network-cancel'))) return value;
  throw new Invalid('bad-record');
}
/** @param {unknown} raw */
function id(raw) {
  if (typeof raw !== 'string' || raw.length !== 64 || /[^0-9a-f]/.test(raw)) throw new Invalid('bad-record');
  return raw;
}
/** @param {unknown} raw */
function policy(raw) {
  const r = object(raw);
  exact(r, ['v', 'kind', 'parameter', 'fallback']);
  const p = {v:number(r.v), kind:string(r.kind), parameter:string(r.parameter), fallback:string(r.fallback)};
  if (!p.v || !p.kind || !p.fallback) throw new Invalid('bad-record');
  if (p.v === 1 && p.kind === BREAK_GLASS) founderKey(p.parameter);
  if (p.v === 1 && p.kind === FREEZE && p.parameter !== '') throw new Invalid('bad-record');
  return p;
}
/** Copy nested policy fields once at the untrusted object boundary. @param {unknown} raw */
function record(raw) {
  const r = object(raw);
  if (r.kind === 'network-genesis') r.policy = policy(r.policy);
  if (r.kind === 'network-recovery' && r.nextPolicy !== null) r.nextPolicy = policy(r.nextPolicy);
  return r;
}
/** @param {NetworkPolicy} p */
function policyFields(p) { return [String(p.v), p.kind, p.parameter, p.fallback]; }
/** @param {NetworkPolicy} p */
function canRecover(p) { return p.v === 1 && p.kind === BREAK_GLASS && p.fallback === FREEZE; }

/** @param {Record<string,unknown>} row @param {boolean} signed */
function signingBytes(row, signed) {
  const principal = string(row.principal);
  if (row.v !== 1 || !principal.length || principal.length > 255 || !/^[A-Za-z0-9]/.test(principal)
    || /[^A-Za-z0-9._:/-]/.test(principal)) throw new Invalid('bad-record');
  const kind = string(row.kind);
  const fields = ['v', 'kind', 'principal', 'alg'];
  const bytes = [DOMAIN, kind, principal, algorithm(kind, row.alg)];
  if (signed) fields.push('sig');
  if (kind !== 'network-genesis') {
    fields.push('seq', 'prevId');
    bytes.push(String(number(row.seq)), id(row.prevId));
  }
  switch (kind) {
    case 'network-genesis':
      fields.push('rootKey', 'policy');
      bytes.push(networkKey(row.rootKey), ...policyFields(policy(row.policy)));
      break;
    case 'network-rotate':
      fields.push('nextKey');
      if (signed) fields.push('nextSig');
      bytes.push(networkKey(row.nextKey));
      break;
    case 'network-recovery':
      fields.push('nextKey', 'nextPolicy');
      bytes.push(networkKey(row.nextKey));
      if (row.nextPolicy === null) bytes.push('0');
      else bytes.push('1', ...policyFields(policy(row.nextPolicy)));
      break;
    case 'network-cancel':
      fields.push('pendingId', 'signer', 'subject');
      if (!string(row.subject)) throw new Invalid('bad-record');
      bytes.push(id(row.pendingId), key(row.signer), string(row.subject));
      break;
    default: throw new Invalid('bad-record');
  }
  exact(row, fields);
  return lp(bytes);
}
/** Canonical signing bytes for an unsigned network record. @param {unknown} raw @returns {Result<Uint8Array>} */
export function networkRecordBytes(raw) {
  try { return ok(signingBytes(record(raw), false)); }
  catch (err) { return fail(err instanceof Invalid ? err.reason : 'bad-record'); }
}
/** @param {unknown} alg @param {string} signer @param {unknown} sig @param {Uint8Array} bytes */
function verify(alg, signer, sig, bytes) {
  if (typeof sig !== 'string') throw new Invalid('bad-signature');
  try {
    if (alg === 'ES384' && sig.length === 128 &&
        p384.verify(unb64(sig), bytes, p384Point(signer), {prehash:true, lowS:true, format:'compact'})) return;
    if (alg === 'ES256' && ownerKeyVerify(key(signer), sig, bytes)) return;
  } catch { /* malformed signature or mismatched curve */ }
  throw new Invalid('bad-signature');
}
/** @param {State} state @param {number} now */
function settle(state, now) {
  if (state.notice?.status === 'pending' && state.proposal && now >= state.notice.endsAt) {
    state.rootKey = state.proposal.nextKey;
    state.policy = state.proposal.nextPolicy ?? state.policy;
    state.notice.status = 'effective';
    state.proposal = null;
  }
}
/** @param {State} state @param {Record<string,unknown>} r @param {Uint8Array} bytes @param {Record<string,unknown>} entry @param {number} at */
function apply(state, r, bytes, entry, at) {
  settle(state, at);
  switch (r.kind) {
    case 'network-rotate': {
      const next = networkKey(r.nextKey);
      verify(r.alg, state.rootKey, r.sig, bytes);
      verify(r.alg, next, r.nextSig, bytes);
      state.rootKey = next;
      break;
    }
    case 'network-recovery': {
      if (!canRecover(state.policy) || state.proposal) throw new Invalid('bad-record');
      verify(r.alg, founderKey(state.policy.parameter), r.sig, bytes);
      const endsAt = number(at + WAIT);
      state.notice = {status:'pending', pendingId:hex(sha256(bytes)), recordedAt:at, endsAt};
      state.proposal = {nextKey:networkKey(r.nextKey), nextPolicy:r.nextPolicy === null ? null : policy(r.nextPolicy)};
      break;
    }
    case 'network-cancel': {
      if (state.notice?.status !== 'pending' || r.pendingId !== state.notice.pendingId
        || entry.adminSigner !== r.signer) throw new Invalid('bad-attestation');
      verify(r.alg, key(r.signer), r.sig, bytes);
      state.notice.status = 'cancelled';
      state.proposal = null;
      break;
    }
    default: throw new Invalid('bad-record');
  }
}

/** Resolve a complete authoritative history. Admission times and adminSigner are trusted storage facts.
 * @param {unknown} genesis @param {readonly unknown[]} entries @param {NetworkContext} ctx
 */
export function resolveNetworkHistory(genesis, entries, ctx) {
  try {
    const now = number(ctx.now);
    const g = record(genesis);
    const bytes = signingBytes(g, true);
    if (g.kind !== 'network-genesis' || g.principal !== ctx.principal || !Array.isArray(entries)) throw new Invalid('bad-record');
    verify(g.alg, founderKey(ctx.founderKey), g.sig, bytes);
    /** @type {State} */
    const state = {rootKey:networkKey(g.rootKey), policy:policy(g.policy), proposal:null, notice:null};
    let headId = hex(sha256(bytes));
    let headSeq = 0;
    let lastAt = 0;
    let anchored = ctx.headSeq === undefined && ctx.headId === undefined;
    if (ctx.headSeq === 0 && ctx.headId === headId) anchored = true;
    for (const raw of entries) {
      const entry = object(raw);
      const r = record(entry.record);
      const encoded = signingBytes(r, true);
      const at = number(entry.recordedAt);
      if (r.principal !== ctx.principal || r.seq !== headSeq + 1 || r.prevId !== headId
        || at < lastAt || at > now) throw new Invalid('bad-sequence');
      apply(state, r, encoded, entry, at);
      headId = hex(sha256(encoded));
      headSeq++;
      lastAt = at;
      if (ctx.headSeq === headSeq && ctx.headId === headId) anchored = true;
    }
    if (!anchored) throw new Invalid('bad-sequence');
    settle(state, now);
    const recovery = state.notice ?? (canRecover(state.policy) ? null : {status:'frozen'});
    return ok({principal:ctx.principal, rootKey:state.rootKey, policy:state.policy, headSeq, headId, recovery});
  } catch (err) { return fail(err instanceof Invalid ? err.reason : 'bad-record'); }
}
