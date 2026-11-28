import { test } from 'node:test';
import assert from 'node:assert/strict';
import { p256 } from '@noble/curves/nist.js';
import * as ids from '../src/index.js';

const secret = n => Uint8Array.from([...Array(31).fill(0), n]);
const principal = n => ids.principalFromSec1(p256.getPublicKey(secret(n), false)).value;
const b64 = b => Buffer.from(b).toString('base64url');
const bytes = r => ids.signingBytes(r).value;
const keySig = (r, n) => b64(p256.sign(bytes(r), secret(n), { lowS: false, format: 'compact' }));
const sign = (msg, n) => b64(p256.sign(msg, secret(n), { prehash: true, format: 'compact' }));
const utf8 = new TextEncoder();

const k1 = principal(1), k2 = principal(2), k3 = principal(4), k5 = principal(5), k9 = principal(9);
const at = 1_700_000_000;
const ctxBase = {
  now: at + 100,
  policy: { clockSkewSeconds: 0, allowedDomains: [], allowedUris: [], allowedChainIds: [] },
  jwks: { keys: [] },
  links: new Map(),
  revocations: [],
  pinnedIss: new Set(),
  genesisEpubBindings: [],
  history: (p, a, u) => ({ ok: true, value: ids.historyState(p, [], a, u) }),
};

/** @param {number} signer Secret scalar for `prevKey`. */
function ownerRotate(principalId, seq, prev, next, issuedAt, signer, patch = {}) {
  const r = {
    v: 1, kind: 'rotate', principal: principalId, seq, prevKey: prev, nextKey: next, issuedAt,
    retainedLinks: [], authorizer: { kind: 'oidc-fresh-login', link: 'ab'.repeat(32) },
    attest: 'owner-chain', ...patch,
  };
  return { ...r, nextSig: patch.nextSig ?? keySig(r, signer) };
}

const rot1 = ownerRotate(k1, 1, k1, k2, at + 10, 1);
const rot2 = ownerRotate(k1, 2, k2, k3, at + 20, 2);
const rotations = [rot1, rot2];

test('resolveOwnerChain accepts a valid prevKey-signed chain', () => {
  const resolved = ids.resolveOwnerChain(k1, rotations, ctxBase);
  assert.equal(resolved.ok, true);
  assert.equal(resolved.value.currentKey, k3);
});

test('rotations are verified by the prior key signature, not a site witness', () => {
  const brokenAttest = { ...rot1, attest: 'not-a-jwt' };
  assert.equal(ids.resolveOwnerChain(k1, [brokenAttest, rot2], ctxBase).ok, true);
  const forgedHandoff = { ...rot1, nextSig: keySig(rot1, 2) };
  const forged = ids.resolveOwnerChain(k1, [forgedHandoff, rot2], ctxBase);
  assert.equal(forged.ok, false);
  assert.notEqual(forged.reason, undefined);
});

test('rejects a forged next-key signature (nextSig not made by prevKey)', () => {
  const forged = { ...rot1, nextSig: keySig(rot1, 2) };
  const r = ids.resolveOwnerChain(k1, [forged, rot2], ctxBase);
  assert.equal(r.ok, false);
  assert.ok(typeof r.reason === 'string');
});

test('rejects a forged owner sign-off', () => {
  const ctx = { ...ctxBase, history: (p, a, u) => ({ ok: true, value: ids.historyState(p, rotations, a, u) }) };
  const msg = utf8.encode('payload');
  const good = ids.verifyOwnerSignOff(k1, rotations, ctx, msg, sign(msg, 4), at + 25);
  assert.equal(good.ok, true);
  const bad = ids.verifyOwnerSignOff(k1, rotations, ctx, msg, sign(msg, 1), at + 25);
  assert.equal(bad.ok, false);
  assert.equal(bad.reason, 'bad-signature');
});

test('rejects key9 takeover (rotation to attacker key9 with every signature by key9)', () => {
  const takeover = [
    ownerRotate(k1, 1, k1, k9, at + 10, 9),
    ownerRotate(k1, 2, k9, k3, at + 20, 9),
  ];
  const r = ids.resolveOwnerChain(k1, takeover, ctxBase);
  assert.equal(r.ok, false);
  assert.ok(r.reason === 'bad-signature' || r.reason === 'bad-sequence');
});

test('rejects sign-off by an unrelated key', () => {
  const ctx = { ...ctxBase, history: (p, a, u) => ({ ok: true, value: ids.historyState(p, rotations, a, u) }) };
  const msg = utf8.encode('unrelated');
  const r = ids.verifyOwnerSignOff(k1, rotations, ctx, msg, sign(msg, 9), at + 5);
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'bad-signature');
});

test('rejects a revoked key (rotation back to genesis)', () => {
  const rollback = ownerRotate(k1, 1, k1, k1, at + 10, 1);
  const r = ids.resolveOwnerChain(k1, [rollback], ctxBase);
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'bad-sequence');
});

test('fail-closed when a rotation signature cannot be verified', () => {
  const bad = { ...rot1, nextSig: b64(new Uint8Array(64)) };
  const r = ids.resolveOwnerChain(k1, [bad], ctxBase);
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'bad-signature');
  assert.notEqual(r.value?.currentKey, k3);
});

test('fail-closed on a sequence gap', () => {
  const r = ids.resolveOwnerChain(k1, [rot2], ctxBase);
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'bad-sequence');
});

test('fail-closed on a rotation fork', () => {
  const forkA = ownerRotate(k1, 1, k1, k2, at + 10, 1);
  const forkB = ownerRotate(k1, 1, k1, k5, at + 11, 1);
  const r = ids.resolveOwnerChain(k1, [forkA, forkB], ctxBase);
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'rotation-fork');
});

test('verifyOwnerSignOff fails closed when the published chain does not resolve', () => {
  const bad = { ...rot1, nextSig: keySig(rot1, 2) };
  const ctx = { ...ctxBase, history: (p, a, u) => ({ ok: true, value: ids.historyState(p, [bad], a, u) }) };
  const msg = utf8.encode('unresolved');
  const r = ids.verifyOwnerSignOff(k1, [bad], ctx, msg, sign(msg, 1), at + 5);
  assert.equal(r.ok, false);
  assert.ok(r.reason === 'bad-signature' || r.reason === 'bad-sequence');
});

test('owner-chain sign-off: key1 and key2 reject records issued after their rotation; key3 accepts', () => {
  const ctx = { ...ctxBase, history: (p, a, u) => ({ ok: true, value: ids.historyState(p, rotations, a, u) }) };
  const msg = (label) => utf8.encode(label);
  const verify = (n, issuedAt, label) => ids.verifyOwnerSignOff(k1, rotations, ctx, msg(label), sign(msg(label), n), issuedAt);

  assert.equal(verify(1, at + 5, 'before-rot1').ok, true);
  assert.equal(verify(1, at + 15, 'after-rot1-key1').ok, false);
  assert.equal(verify(1, at + 15, 'after-rot1-key1').reason, 'bad-signature');

  assert.equal(verify(2, at + 15, 'between-rotations-key2').ok, true);
  assert.equal(verify(2, at + 25, 'after-rot2-key2').ok, false);
  assert.equal(verify(2, at + 25, 'after-rot2-key2').reason, 'bad-signature');

  const present = verify(4, at + 25, 'current-key3');
  assert.equal(present.ok, true);
  assert.equal(present.value.mode, 'owner-chain');
  assert.equal(present.value.key, k3);
});

test('exported verifiers return discriminated { ok: false } on failure', () => {
  const bad = ids.verifyOwnerSignOff('not-a-principal', [], ctxBase, utf8.encode('x'), sign(utf8.encode('x'), 1), at);
  assert.equal(bad.ok, false);
  assert.ok('reason' in bad && !('value' in bad));
  const chain = ids.resolveOwnerChain('not-a-principal', rotations, ctxBase);
  assert.equal(chain.ok, false);
  assert.ok('reason' in chain);
  const keySigResult = ids.verifyKeySignature(k1, 'AAAA', utf8.encode('x'));
  assert.equal(keySigResult.ok, false);
  assert.equal(keySigResult.reason, 'bad-signature');
});