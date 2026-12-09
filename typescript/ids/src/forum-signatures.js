import { p384 } from '@noble/curves/nist.js';
import { uniqueJson } from './json.js';
import { b64, hex, lp, unb64, unhex } from './util.js';

const DOMAIN = 'sociacl-forum-signature-v1/ES384';
const PREFIX = 'SociACL.forum.v1.ES384.';
const MAX_PAYLOAD = 1024 * 1024;

/** @param {unknown} id */
function point(id) {
  if (typeof id !== 'string' || !/^[A-Za-z0-9_-]{64}\.[A-Za-z0-9_-]{64}$/.test(id)) throw Error('Invalid forum signer');
  const [x, y] = id.split('.');
  const bytes = Uint8Array.of(4, ...unb64(x), ...unb64(y));
  p384.Point.fromBytes(bytes).assertValidity();
  return bytes;
}

/** @param {unknown} id */
export function isForumSigningKey(id) {
  try { point(id); return true; } catch { return false; }
}

/** @param {unknown} id @returns {string|null} */
export function forumPrincipalKey(id) {
  try { return 'p_' + hex(point(id).subarray(1)); } catch { return null; }
}

/** @param {unknown} key @returns {string|null} */
export function forumPrincipalFromKey(key) {
  if (typeof key !== 'string' || !/^p_[0-9a-f]{192}$/.test(key)) return null;
  const bytes = unhex(key.slice(2));
  const id = b64(bytes.subarray(0,48)) + '.' + b64(bytes.subarray(48));
  return isForumSigningKey(id) ? id : null;
}

/** Cheap envelope recognition for routing. Authenticate with readForumSignature.
 * @param {unknown} value @returns {value is string} */
export function isForumSignature(value) {
  return typeof value === 'string' && value.startsWith(PREFIX)
    && value.length <= PREFIX.length + 129 + MAX_PAYLOAD && value[PREFIX.length + 128] === '.';
}

/** Detached ES384 over the caller's domain-separated transcript.
 * @param {Uint8Array} bytes @param {{pub:string,priv:string}} pair @returns {string|null} */
export function signForumBytes(bytes, pair) {
  if (!(bytes instanceof Uint8Array) || typeof pair?.priv !== 'string' || pair.priv.length !== 64) return null;
  let secret;
  try {
    secret = unb64(pair.priv);
    const pub = p384.getPublicKey(secret, false);
    const signer = b64(pub.subarray(1,49)) + '.' + b64(pub.subarray(49));
    if (pair.pub !== signer) return null;
    return b64(p384.sign(bytes, secret, {prehash:true, lowS:true, format:'compact'}));
  } catch { return null; }
  finally { secret?.fill(0); }
}

/** @param {unknown} signer @param {unknown} signature @param {Uint8Array} bytes */
export function verifyForumBytes(signer, signature, bytes) {
  if (!(bytes instanceof Uint8Array) || typeof signature !== 'string' || signature.length !== 128) return false;
  try {
    return p384.verify(unb64(signature), bytes, point(signer), {prehash:true, lowS:true, format:'compact'});
  } catch { return false; }
}

/** @param {unknown} record @param {{pub:string,priv:string}} pair @returns {string|null} */
export function signForumRecord(record, pair) {
  try {
    const payload = JSON.stringify(record);
    if (!payload || payload.length > MAX_PAYLOAD || uniqueJson(payload) === null) return null;
    const signature = signForumBytes(lp([DOMAIN, pair.pub, payload]), pair);
    return signature && PREFIX + signature + '.' + payload;
  } catch { return null; }
}

/** Return the authenticated JSON value. Null indicates rejection.
 * @param {unknown} envelope @param {string} signer @returns {unknown} */
export function readForumSignature(envelope, signer) {
  if (!isForumSignature(envelope)) return null;
  try {
    const signature = envelope.slice(PREFIX.length, PREFIX.length + 128);
    const payload = envelope.slice(PREFIX.length + 129);
    if (!verifyForumBytes(signer, signature, lp([DOMAIN, signer, payload]))) return null;
    return uniqueJson(payload);
  } catch { return null; }
}
