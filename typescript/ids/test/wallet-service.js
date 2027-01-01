import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  createHm044DelegateState, verifyHm044Genesis, verifyWalletGenesis, verifyHm044Delegate, verifyServiceRecord,
} from '../src/index.js';

const fixture = JSON.parse(readFileSync(new URL('../../../vectors/hm044-network/wallet.json', import.meta.url)));
const { genesis, delegate, networkId, rejectGenesis, rejectDelegate } = fixture;
const now = 1_700_000_050;
const state = createHm044DelegateState();
const ctx = {
  network: { networkId, spanopticonPrincipal: 'Example.Network' },
  issuer: 'https://auth.vectors.example.test/realms/controlplane',
  clientId: 'catalog', kid: 'catalog-01', revokedKids: [], revokedDelegateIds: [],
};
assert.equal(verifyWalletGenesis(genesis, now).value.networkId, networkId);
assert.equal(verifyHm044Genesis(genesis, now).ok, false);
for (const row of [fixture.certificate, fixture.revocation])
  assert.equal(verifyServiceRecord(genesis, delegate, row, state, now, ctx).ok, true);
for (const [name, sig] of Object.entries(rejectGenesis))
  assert.equal(verifyWalletGenesis({ ...genesis, sig }, now).ok, false, name);
for (const [name, sig] of Object.entries(rejectDelegate))
  assert.equal(verifyHm044Delegate(genesis, { ...delegate, sig }, state, now).ok, false, name);
assert.equal(verifyHm044Delegate(genesis, { ...delegate, alg: 'ES384' }, state, now).ok, false);
const root = { source: 'wallet', address: '0x' + '0'.repeat(40) };
assert.equal(verifyWalletGenesis({ ...genesis, root }, now).ok, false);

const cases = JSON.parse(readFileSync(new URL('../../../vectors/hm044-network/recovery.json', import.meta.url)));
assert.deepEqual(verifyHm044Genesis(cases.generated, now).value.genesis.recoveryPublicKey, cases.generated.recoveryPublicKey);
assert.deepEqual(verifyWalletGenesis(cases.wallet, now).value.genesis.recoveryPublicKey, cases.generated.recoveryPublicKey);
assert.equal('recoveryPublicKey' in verifyHm044Genesis(cases.frozen, now).value.genesis, false);
for (const row of [cases.invalidFreeze, cases.sameKey]) assert.equal(verifyHm044Genesis(row, now).ok, false);
const { recoveryPublicKey, ...tampered } = cases.generated;
assert.equal(verifyHm044Genesis(tampered, now).ok, false);
