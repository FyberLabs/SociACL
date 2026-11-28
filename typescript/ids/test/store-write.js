import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as ids from '../src/index.js';

const vector = JSON.parse(readFileSync(new URL('../../../vectors/store-write/v1.json', import.meta.url), 'utf8'));
const keyring = JSON.parse(readFileSync(new URL('../../../vectors/encrypted-discovery/account-keyring.json', import.meta.url), 'utf8'));
const accountKey = JSON.parse(readFileSync(new URL('../../../vectors/encrypted-discovery/account-key.json', import.meta.url), 'utf8'));
const ctx = { now: 1_700_000_100, policy: { clockSkewSeconds: 60, maxResolutionInput: 1024, maxAttestationAgeSeconds: 300 },
  jwks: { keys: [] }, links: new Map(), revocations: [], genesisEpubBindings: [], pinnedIss: new Set() };

test('shared consume vector locks store-write domain, encoding and owner sign-off', () => {
  const put = vector.put;
  const message = ids.storeWriteMessage(
    vector.principal, put.operation, put.target, put.envelopeHash,
    put.head, put.replaced, put.class, put.generation,
  );
  assert.equal(Buffer.from(message).toString('hex'), put.messageHex);
  const account = { currentKey: vector.signingPub, currentEpub: vector.epub, rotations: [{ seq: 2 }] };
  ids.verifyStoreWrite(
    vector.principal, put.operation, put.target, put.envelopeHash,
    put.head, put.replaced, put.class, put.generation, put.signature, account,
  );
  const resigned = ids.signStoreWrite(
    accountKey.signingPriv, vector.principal, put.operation, put.target, put.envelopeHash,
    put.head, put.replaced, put.class, put.generation,
  );
  assert.equal(resigned, put.signature);
});

test('owner-chain rotation rejects a store sign-off under a retired chain-head key', () => {
  const put = vector.put;
  const rotatedAccount = {
    currentKey: keyring.mint.signingPub,
    currentEpub: keyring.mint.epub,
    rotations: [{ seq: 1 }],
  };
  assert.throws(
    () => ids.verifyStoreWrite(
      vector.principal, put.operation, put.target, put.envelopeHash,
      put.head, put.replaced, put.class, put.generation, put.signature, rotatedAccount,
    ),
    /store-rejected/,
  );
  const head = '1';
  const rotatedSig = ids.signStoreWrite(
    keyring.mint.signingPriv, vector.principal, put.operation, head, put.envelopeHash,
    head, put.replaced, put.class, put.generation,
  );
  ids.verifyStoreWrite(
    vector.principal, put.operation, head, put.envelopeHash,
    head, put.replaced, put.class, put.generation, rotatedSig, rotatedAccount,
  );
});

test('resolveStoreAccount maps resolver failure to store-rejected', () => {
  const diagnostics = [];
  assert.throws(
    () => ids.resolveStoreAccount('not-a-principal', [], ctx, diagnostics),
    /store-rejected/,
  );
});