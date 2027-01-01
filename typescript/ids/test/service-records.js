import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHm044DelegateState, verifyServiceRecord } from '../src/index.js';

const fixture = name => JSON.parse(readFileSync(new URL('../../../vectors/hm044-network/' + name + '.json', import.meta.url)));
const { generated, delegates } = fixture('v1');
const { newNetwork } = fixture('service-mapping');
const { certificate, revocation, reject } = fixture('service-records');
const now = 1_700_000_050;
const state = createHm044DelegateState();
const ctx = {
  network: { networkId: generated.networkId, spanopticonPrincipal: 'Example.Network' },
  clientId: 'catalog', kid: 'catalog-01', issuer: generated.genesis.keycloakIssuer,
  revokedDelegateIds: [], revokedKids: [],
};
const check = (row, changes = {}, at = now, signer = newNetwork) =>
  verifyServiceRecord(generated.genesis, signer, row, state, at, { ...ctx, ...changes });

assert.deepEqual(check(certificate).value.publicKey, certificate.publicKey);
assert.deepEqual(check(revocation).value, { kind: 'service-key-revocation', revokedAt: now });
assert.equal(check(revocation, {}, now - 1).ok, false);
assert.equal(check(certificate, {}, now - 41).reason, 'future-record');
assert.equal(check(certificate, {}, now + 50).reason, 'expired');
for (const [name, row] of Object.entries(reject)) assert.equal(check(row).ok, false, name);
for (const row of [certificate, revocation]) {
  assert.equal(check(row, {}, now, delegates.peering).ok, false);
  assert.equal(check(row, { revokedDelegateIds: [certificate.delegateKid] }).reason, 'revoked-link');
  for (const change of [{ clientId: 'other' }, { kid: 'catalog-02' }, { issuer: 'https://other.example.test' }])
    assert.equal(check(row, change).ok, false);
}
assert.equal(check(certificate, { revokedKids: [ctx.kid] }).reason, 'revoked-link');
assert.equal(check(revocation, { revokedKids: [ctx.kid] }).ok, true);
