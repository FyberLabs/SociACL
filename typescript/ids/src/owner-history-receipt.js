import { sha256 } from '@noble/hashes/sha2.js';
import { parsePrincipalId } from './ids.js';
import { ownerKeyVerify, ownerSignOffBytes, resolveOwnerChain } from './owner-chain-core.js';
import { data, fail, hex, integer, lp, ok, text, unb64 } from './util.js';

/** @import { OwnerChainContext, OwnerSignOffEvidence, PrincipalId, Result, SignedAt } from './types.js' */

const RECEIPT_DOMAIN = 'sociacl-owner-acceptance-v1';

/** Canonical bytes for a service to attest to its own acceptance of one exact sign-off.
 * @param {string} audience @param {PrincipalId} principal @param {string} purposeKind
 * @param {Uint8Array} payload @param {string} sig @param {number} acceptedAt
 * @returns {Result<Uint8Array>} */
export function ownerAcceptanceReceiptBytes(audience, principal, purposeKind, payload, sig, acceptedAt) {
  const scope = text(audience, 256); if (!scope.ok) return scope;
  if (!integer(acceptedAt)) return fail('bad-record');
  const account = parsePrincipalId(principal); if (!account.ok) return account;
  const ownerMessage = ownerSignOffBytes(account.value, purposeKind, payload); if (!ownerMessage.ok) return ownerMessage;
  if (typeof sig !== 'string' || sig.length !== 128) return fail('bad-signature');
  try {
    if (unb64(sig).length !== 96) return fail('bad-signature');
  } catch { return fail('bad-signature'); }
  return ok(receiptMessage(scope.value, ownerMessage.value, sig, acceptedAt));
}

/** @param {string} audience @param {Uint8Array} ownerMessage @param {string} sig @param {number} at */
function receiptMessage(audience, ownerMessage, sig, at) {
  return lp([RECEIPT_DOMAIN, audience, hex(sha256(ownerMessage)), sig, String(at)]);
}

/** @param {PrincipalId} principal @param {readonly unknown[]} rotations @param {OwnerChainContext} ctx
 * @param {string} purposeKind @param {Uint8Array} payload @param {string} sig @param {OwnerSignOffEvidence} evidence
 * @returns {Result<SignedAt>} */
export function verifyOwnerSignOffAt(principal, rotations, ctx, purposeKind, payload, sig, evidence) {
  if (typeof purposeKind !== 'string' || purposeKind.toLowerCase().startsWith('sociacl-')) return fail('bad-record');
  return verifyOwnerSignOffReceipt(principal, rotations, ctx, purposeKind, payload, sig, evidence);
}

/** Internal receipt path shared by the typed row verifiers.
 * @param {PrincipalId} principal @param {readonly unknown[]} rotations @param {OwnerChainContext} ctx
 * @param {string} purposeKind @param {Uint8Array} payload @param {string} sig @param {OwnerSignOffEvidence} evidence
 * @param {number} [issuedAt] @returns {Result<SignedAt>} */
export function verifyOwnerSignOffReceipt(principal, rotations, ctx, purposeKind, payload, sig, evidence, issuedAt) {
  const parsedPrincipal = parsePrincipalId(principal); if (!parsedPrincipal.ok) return parsedPrincipal;
  const account = resolveOwnerChain(parsedPrincipal.value, rotations, ctx); if (!account.ok) return account;
  const trust = data(evidence); if (!trust.ok) return fail('bad-attestation');
  const receipt = data(trust.value.receipt); if (!receipt.ok) return fail('bad-attestation');
  const { acceptedAt, sig: receiptSig } = receipt.value;
  if (Object.keys(receipt.value).length !== 2 || typeof acceptedAt !== 'number' || !integer(acceptedAt) ||
      acceptedAt > ctx.now || (issuedAt !== undefined && issuedAt > acceptedAt) || typeof receiptSig !== 'string') {
    return fail('bad-attestation');
  }
  const observer = parsePrincipalId(trust.value.observerKey); if (!observer.ok) return observer;
  const history = account.value.rotations;
  if (observer.value === parsedPrincipal.value || history.some(rotation => rotation.nextKey === observer.value)) {
    return fail('untrusted-issuer');
  }
  const audience = text(trust.value.audience, 256); if (!audience.ok) return audience;
  const receiptBytes = ownerAcceptanceReceiptBytes(audience.value, parsedPrincipal.value, purposeKind, payload, sig, acceptedAt);
  if (!receiptBytes.ok) return receiptBytes;
  if (!ownerKeyVerify(observer.value, receiptSig, receiptBytes.value)) return fail('bad-attestation');

  let key = parsedPrincipal.value;
  for (const rotation of history) {
    if (rotation.issuedAt === acceptedAt) return fail('rotation-boundary');
    if (rotation.issuedAt > acceptedAt) break;
    key = rotation.nextKey;
  }
  const ownerMessage = ownerSignOffBytes(parsedPrincipal.value, purposeKind, payload);
  if (!ownerMessage.ok) return ownerMessage;
  if (!ownerKeyVerify(key, sig, ownerMessage.value)) return fail('bad-signature');
  return ok(Object.freeze({ key, mode: /** @type {const} */ ('owner-chain') }));
}
