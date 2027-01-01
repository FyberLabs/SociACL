import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  createHm044DelegateState, parseHm044Delegate, verifyHm044Delegate, verifyServiceDelegate,
} from '../src/index.js';

const fixture = name => JSON.parse(readFileSync(new URL('../../../vectors/' + name + '.json', import.meta.url)));
const { generated, delegates } = fixture('hm044-network/v1');
const { existingNetwork, newNetwork } = fixture('hm044-network/service-mapping');
const { principal, ids } = fixture('network-history');
const state = createHm044DelegateState();
const now = 1_700_000_000;
const check = (record, pins) => verifyServiceDelegate(generated.genesis, record, state, now, pins);
const fresh = { networkId: generated.networkId, spanopticonPrincipal: 'Example.Network' };
const pins = { ...fresh, spanopticonPrincipal: principal, originalGenesisHash: ids['founding-organization-break-glass'] };

assert.deepEqual(check(existingNetwork, pins).value, existingNetwork);
assert.deepEqual(check(newNetwork, fresh).value, newNetwork);
assert.equal(check(existingNetwork, { ...pins, networkId: 'net:' + '0'.repeat(64) }).ok, false);
assert.equal(check(existingNetwork, { ...pins, originalGenesisHash: ids.rotate }).ok, false);
assert.equal(check(existingNetwork, { ...fresh, spanopticonPrincipal: principal }).ok, false);
assert.equal(check(newNetwork, { ...fresh, spanopticonPrincipal: principal }).ok, false);
assert.equal(check(newNetwork, { ...pins, spanopticonPrincipal: fresh.spanopticonPrincipal }).ok, false);
for (const legacy of [delegates.serviceCertification, delegates.peering]) {
  assert.equal(verifyHm044Delegate(generated.genesis, legacy, state, now).ok, true);
  assert.equal(check(legacy, fresh).ok, false);
}
for (const change of [{ spanopticonPrincipal: 'another.network' }, { originalGenesisHash: ids.rotate }]) {
  const changed = { ...existingNetwork, ...change };
  assert.equal(verifyHm044Delegate(generated.genesis, changed, state, now).reason, 'bad-signature');
}
const { spanopticonPrincipal, ...orphan } = existingNetwork;
assert.equal(parseHm044Delegate(orphan).ok, false);
for (const change of [
  { spanopticonPrincipal: null }, { spanopticonPrincipal: 'a'.repeat(256) }, { spanopticonPrincipal: 'a\n' },
  { originalGenesisHash: 'A'.repeat(64) }, { originalGenesisHash: null }, { purpose: 'peering' }, { extra: 1 },
]) assert.equal(parseHm044Delegate({ ...existingNetwork, ...change }).ok, false);
