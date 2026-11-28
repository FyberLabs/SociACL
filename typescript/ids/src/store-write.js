/**
 * Owner sign-off for recovery and wrap-store writes (`sociacl-store-write-v1`).
 * The store resolves the published owner chain head; the writer signs under that key.
 */
import { p256 } from '@noble/curves/nist.js';
import { lp, unb64 } from './util.js';
import { resolveCurrentKey } from './records.js';
/** @import {PrincipalId, StoreWriteAccount, ResolutionContext, Diagnostic} from './types.js' */

export const DOMAIN_STORE_WRITE = 'sociacl-store-write-v1';
export const STORE_GENERATION_MAX = Number.MAX_SAFE_INTEGER;
export const REPLACED_NONE = 'none';
export const STORE_CLASS_NONE = 'none';
export const STORE_CLASS_GENESIS = 'genesis';
export const STORE_CLASS_DELIVERY = 'delivery';

const SEA_PUB = /^[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}$/u;

/** Preflight before mutating a row; never round, wrap, saturate, or reset.
 * @param {number} generation */
export function nextStoreGeneration(generation) {
  if (!Number.isSafeInteger(generation) || generation < 0 || generation >= STORE_GENERATION_MAX) {
    throw new Error('store-rejected');
  }
  return generation + 1;
}

/** Monotonic per-principal head floor shared by the recovery and wrap stores. */
export class HeadFloor {
  /** @type {Map<string, number>} */
  #values = new Map();
  /** Record `head` when it is at least the floor. A smaller head is `store-rejected`.
   * @param {string} principal @param {number} head */
  observe(principal, head) {
    const floor = this.#values.get(principal) ?? 0;
    if (head < floor) throw new Error('store-rejected');
    if (head > floor) this.#values.set(principal, head);
  }
  /** Raise the floor to a stored current sequence.
   * @param {string} principal @param {number} seq */
  raise(principal, seq) {
    const floor = this.#values.get(principal) ?? 0;
    if (seq > floor) this.#values.set(principal, seq);
  }
}

/** @param {string} principal @param {string} operation @param {string} target
 * @param {string} envelopeHashHex @param {string} head @param {string} replaced
 * @param {string} className @param {string} generation */
export function storeWriteMessage(
  principal, operation, target, envelopeHashHex, head, replaced, className, generation,
) {
  return lp([
    DOMAIN_STORE_WRITE, principal, operation, target, envelopeHashHex,
    head, replaced, className, generation,
  ]);
}

/** @param {string} seaPriv @param {PrincipalId} principal @param {string} operation
 * @param {string} target @param {string} envelopeHashHex @param {string} head
 * @param {string} replaced @param {string} className @param {string} generation */
export function signStoreWrite(
  seaPriv, principal, operation, target, envelopeHashHex, head, replaced, className, generation,
) {
  const message = storeWriteMessage(
    principal, operation, target, envelopeHashHex, head, replaced, className, generation,
  );
  const key = unb64(seaPriv);
  try { return bytesToHex(p256.sign(message, key, { lowS: true, prehash: true })); }
  finally { key.fill(0); }
}

/**
 * Verify store sign-off under `account.currentKey`.
 * @param {PrincipalId} principal @param {string} operation @param {string} target
 * @param {string} envelopeHashHex @param {string} head @param {string} replaced
 * @param {string} className @param {string} generation @param {string} signature
 * @param {StoreWriteAccount} account */
export function verifyStoreWrite(
  principal, operation, target, envelopeHashHex, head, replaced, className, generation, signature, account,
) {
  const message = storeWriteMessage(
    principal, operation, target, envelopeHashHex, head, replaced, className, generation,
  );
  let ok = false;
  try {
    ok = p256.verify(hexToBytes(signature), message, uncompressedFromSea(account.currentKey), {
      lowS: true, prehash: true,
    });
  } catch { ok = false; }
  if (!ok) throw new Error('store-rejected');
}

/** Resolve the published owner chain before a store observes a head.
 * @param {PrincipalId} principal @param {readonly unknown[]} rotations
 * @param {ResolutionContext} context @param {Diagnostic[]} diagnostics
 * @returns {StoreWriteAccount} */
export function resolveStoreAccount(principal, rotations, context, diagnostics) {
  const resolved = resolveCurrentKey(principal, rotations, context);
  for (const diagnostic of resolved.diagnostics) diagnostics.push(diagnostic);
  if (!resolved.ok) throw new Error('store-rejected');
  return resolved.value;
}

/** @param {Uint8Array} bytes */
function bytesToHex(bytes) {
  return Array.from(bytes, x => x.toString(16).padStart(2, '0')).join('');
}
/** @param {string} hex */
function hexToBytes(hex) {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]*$/u.test(hex)) throw new Error('store-rejected');
  return Uint8Array.from(hex.match(/../g) ?? [], x => parseInt(x, 16));
}
/** @param {string} sea */
function uncompressedFromSea(sea) {
  if (sea.length !== 87 || !SEA_PUB.test(sea)) throw new Error('store-rejected');
  const x = unb64(sea.slice(0, 43));
  const y = unb64(sea.slice(44));
  if (x.length !== 32 || y.length !== 32) throw new Error('store-rejected');
  const out = new Uint8Array(65);
  out[0] = 4;
  out.set(x, 1);
  out.set(y, 33);
  return out;
}