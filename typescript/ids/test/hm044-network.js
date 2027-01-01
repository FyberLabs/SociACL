import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  genesisNetworkIdFromValue, parseHm044Genesis, parseHm044Delegate, parseEs384Jwk, verifyHm044Genesis,
  verifyHm044Delegate,
  createHm044DelegateState, admitHm044Delegate, es384PublicKeyBytes, es384PublicKeyBytesFromPem,
} from '../src/hm044-network.js';

const fixture = JSON.parse(readFileSync(new URL('../../../vectors/hm044-network/v1.json', import.meta.url), 'utf8'));

const now = 1_700_000_000;
const generated = fixture.generated.genesis;
const networkId = genesisNetworkIdFromValue(generated);
assert.equal(networkId.ok && networkId.value, fixture.generated.networkId);

const verified = verifyHm044Genesis(generated, now);
assert.ok(verified.ok);
assert.equal(verified.value.networkId, fixture.generated.networkId);

const state = createHm044DelegateState();
const delegate = verifyHm044Delegate(generated, fixture.delegates.serviceCertification, state, now);
assert.ok(delegate.ok);
admitHm044Delegate(state, delegate.value);
assert.equal(verifyHm044Delegate(generated, fixture.delegates.serviceCertification, state, now).reason, 'rotation-conflict');
assert.equal(verifyHm044Delegate(generated, fixture.delegates.expired, state, now).reason, 'expired');
assert.equal(verifyHm044Genesis(fixture.reject.badAlgGenesis, now).reason, 'bad-record');
assert.equal(verifyHm044Delegate(generated, fixture.delegates.wrongNetwork, state, now).reason, 'bad-record');

const badSig = { ...generated, sig: 'AA' };
assert.equal(verifyHm044Genesis(badSig, now).reason, 'bad-signature');

const generatedParsed = parseHm044Genesis(generated);
assert.ok(generatedParsed.ok);
assert.equal('certificatePem' in generatedParsed.value.root, false);
const round = verifyHm044Genesis(generatedParsed.value, now);
assert.ok(round.ok);

const floatV = JSON.parse(JSON.stringify({ ...generated, v: 1.0 }));
assert.equal(genesisNetworkIdFromValue(generated).value, genesisNetworkIdFromValue(floatV).value);

const badPemOrder = '-----END PUBLIC KEY-----\nAA==\n-----BEGIN PUBLIC KEY-----';
assert.throws(() => es384PublicKeyBytesFromPem(badPemOrder), /bad-key/);

assert.throws(() => es384PublicKeyBytes(parseEs384Jwk(fixture.reject.offCurveJwk)));
assert.equal(
  verifyHm044Delegate(generated, fixture.reject.offCurveDelegate, createHm044DelegateState(), now).reason,
  'bad-key',
);
assert.equal(verifyHm044Genesis(fixture.reject.offCurveGenesisRoot, now).reason, 'bad-key');

const tamperedDelegate = structuredClone(fixture.delegates.serviceCertification);
tamperedDelegate.seq = 999;
assert.equal(
  verifyHm044Delegate(generated, tamperedDelegate, createHm044DelegateState(), now).reason,
  'bad-signature',
);

const tamperedGenesis = structuredClone(generated);
tamperedGenesis.name = 'evil.network.test';
assert.equal(verifyHm044Genesis(tamperedGenesis, now).reason, 'bad-signature');

let delegateParsePhase = true;
const delegateProxy = new Proxy(structuredClone(fixture.delegates.serviceCertification), {
  get(target, prop, receiver) {
    if (delegateParsePhase) return Reflect.get(target, prop, receiver);
    if (prop === 'seq') return 1;
    return Reflect.get(target, prop, receiver);
  },
});
delegateProxy.seq = 999;
delegateParsePhase = true;
const proxyParsed = parseHm044Delegate(delegateProxy);
assert.ok(proxyParsed.ok && proxyParsed.value.seq === 999);
delegateParsePhase = false;
assert.equal(
  verifyHm044Delegate(generated, delegateProxy, createHm044DelegateState(), now).reason,
  'bad-signature',
);

assert.equal(parseHm044Genesis({ ...generated, sig: [generated.sig] }).reason, 'bad-record');
assert.equal(parseHm044Delegate({ ...fixture.delegates.serviceCertification, sig: [generated.sig] }).reason, 'bad-record');
assert.equal(
  parseHm044Delegate({ ...fixture.delegates.serviceCertification, networkId: [fixture.generated.networkId] }).reason,
  'bad-record',
);

const loneSurrogateGenesis = structuredClone(generated);
loneSurrogateGenesis.name = '\uD800';
assert.equal(parseHm044Genesis(loneSurrogateGenesis).reason, 'bad-record');
assert.equal(verifyHm044Genesis(loneSurrogateGenesis, now).reason, 'bad-record');

const { execSync } = await import('node:child_process');
const pubPem = execSync('openssl ecparam -name secp384r1 -genkey -noout 2>/dev/null | openssl ec -pubout 2>/dev/null', { encoding: 'utf8' });
assert.equal(es384PublicKeyBytesFromPem(pubPem).length, 97);