import { p384 } from '@noble/curves/nist.js';
import { unb64 } from './util.js';

/** Decode an independently pinned witness or administrative P-384 public key.
 * @param {unknown} value */
export function witnessPoint(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{64}\.[A-Za-z0-9_-]{64}$/.test(value)) throw Error('bad-attestation');
  const [x, y] = value.split('.');
  const point = Uint8Array.of(4, ...unb64(x), ...unb64(y));
  p384.Point.fromBytes(point).assertValidity();
  return point;
}

/** @param {unknown} value */
export function isWitnessKey(value) {
  try { witnessPoint(value); return true; } catch { return false; }
}
