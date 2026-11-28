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

const k1 = principal(1), k2 = principal(2), k3 = principal(4);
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

function ownerRotate(principalId, seq, prev, next, issuedAt, signer) {
  const r = {
    v: 1, kind: 'rotate', principal: principalId, seq, prevKey: prev, nextKey: next, issuedAt,
    retainedLinks: [], authorizer: { kind: 'oidc-fresh-login', link: 'ab'.repeat(32) },
    attest: 'owner-chain',
  };
  return { ...r, nextSig: keySig(r, signer) };
}

const rot1 = ownerRotate(k1, 1, k1, k2, at + 10, 2);
const rot2 = ownerRotate(k1, 2, k2, k3, at + 20, 4);
const rotations = [rot1, rot2];
const resolved = ids.resolveOwnerChain(k1, rotations, ctxBase);
assert.equal(resolved.ok, true);
assert.equal(resolved.value.currentKey, k3);

test('owner-chain mode ignores site witness: resolve accepts rotations without attest verification', () => {
  const broken = { ...rot1, attest: 'not-a-jwt' };
  assert.equal(ids.resolveOwnerChain(k1, [broken, rot2], ctxBase).ok, true);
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