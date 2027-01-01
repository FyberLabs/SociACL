import { sha256 } from '@noble/hashes/sha2.js';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { p384 } from '@noble/curves/nist.js';
import {
  HM044_GENESIS_KIND, HM044_DELEGATE_KIND, canonicalJsonWithoutSig, genesisNetworkIdFromValue,
} from '../src/hm044-network.js';
import { b64, hex, utf8, val } from './vector-util.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '../../..');
const out = join(root, 'vectors/hm044-network/v1.json');

function secret(n) {
  const scalar = new Uint8Array(48);
  scalar[47] = n;
  return scalar;
}

function jwkFromSecret(n) {
  const pub = p384.getPublicKey(secret(n), false);
  return {
    kty: 'EC', crv: 'P-384', alg: 'ES384', use: 'sig', key_ops: ['verify'],
    x: b64(pub.slice(1, 49)), y: b64(pub.slice(49)),
  };
}

function signEs384(record, privateKey) {
  const body = { ...record, alg: 'ES384' };
  delete body.sig;
  const canonical = canonicalJsonWithoutSig(body);
  const message = new Uint8Array([...utf8.encode('hm044-es384-v1\n'), ...canonical]);
  const sig = p384.sign(message, privateKey, { prehash: true, lowS: true, format: 'compact' });
  return { ...body, alg: 'ES384', sig: b64(sig) };
}

function delegateKeyJwk(n) {
  return jwkFromSecret(40 + n);
}

const rootGenerated = 1;
const rootOperator = 2;
const rootGenJwk = jwkFromSecret(rootGenerated);
const rootOpJwk = jwkFromSecret(rootOperator);
const rootGenKey = secret(rootGenerated);
const rootOpKey = secret(rootOperator);

const baseGenesis = {
  v: 1,
  kind: HM044_GENESIS_KIND,
  name: 'vectors.example.test',
  networkClass: 'spanopticon',
  keycloakIssuer: 'https://auth.vectors.example.test/realms/controlplane',
  realm: 'controlplane',
  recoveryMethod: 'operator-offline-backup',
};

const generatedGenesis = signEs384({
  ...baseGenesis,
  root: { source: 'generated', publicKey: rootGenJwk },
}, rootGenKey);

const operatorGenesis = signEs384({
  ...baseGenesis,
  name: 'operator.vectors.example.test',
  root: { source: 'operator', publicKey: rootOpJwk },
}, rootOpKey);

const generatedNetworkId = val(genesisNetworkIdFromValue(generatedGenesis));
const operatorNetworkId = val(genesisNetworkIdFromValue(operatorGenesis));

const serviceDelegate = signEs384({
  v: 1,
  kind: HM044_DELEGATE_KIND,
  networkId: generatedNetworkId,
  seq: 1,
  purpose: 'service-certification',
  delegatePublicKey: delegateKeyJwk(1),
  notBefore: 1_700_000_000,
  notAfter: 1_733_000_000,
  revokedDelegateIds: [],
}, rootGenKey);

const peeringDelegate = signEs384({
  v: 1,
  kind: HM044_DELEGATE_KIND,
  networkId: generatedNetworkId,
  seq: 1,
  purpose: 'peering',
  delegatePublicKey: delegateKeyJwk(2),
  notBefore: 1_700_000_000,
  notAfter: 1_702_592_000,
  revokedDelegateIds: [],
}, rootGenKey);

const expiredDelegate = signEs384({
  v: 1,
  kind: HM044_DELEGATE_KIND,
  networkId: generatedNetworkId,
  seq: 2,
  purpose: 'service-certification',
  delegatePublicKey: delegateKeyJwk(3),
  notBefore: 1_600_000_000,
  notAfter: 1_610_000_000,
  revokedDelegateIds: [],
}, rootGenKey);

const wrongNetworkDelegate = signEs384({
  ...serviceDelegate,
  networkId: operatorNetworkId,
}, rootGenKey);

const badAlgGenesis = {
  ...generatedGenesis,
  alg: 'ES256',
  sig: generatedGenesis.sig,
};

const offCurveCoord = b64(Buffer.alloc(48, 1));
const offCurveJwk = {
  kty: 'EC', crv: 'P-384', alg: 'ES384', use: 'sig', key_ops: ['verify'],
  x: offCurveCoord, y: offCurveCoord,
};

const fixture = {
  generated: { genesis: generatedGenesis, networkId: generatedNetworkId },
  operator: { genesis: operatorGenesis, networkId: operatorNetworkId },
  delegates: {
    serviceCertification: serviceDelegate,
    peering: peeringDelegate,
    expired: expiredDelegate,
    wrongNetwork: wrongNetworkDelegate,
  },
  roots: {
    generatedPrivateScalarHex: hex(secret(rootGenerated)),
    operatorPrivateScalarHex: hex(secret(rootOperator)),
  },
  reject: {
    badAlgGenesis,
    unknownAlgDelegate: { ...serviceDelegate, alg: 'ES256' },
    forkedSeq: { ...serviceDelegate, seq: 1, delegatePublicKey: delegateKeyJwk(9) },
    offCurveJwk,
    offCurveDelegate: { ...serviceDelegate, delegatePublicKey: offCurveJwk },
    offCurveGenesisRoot: {
      ...generatedGenesis,
      root: { source: 'generated', publicKey: offCurveJwk },
    },
  },
};

mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, JSON.stringify(fixture, null, 2) + '\n');
console.log('wrote', out);
const history = JSON.parse(readFileSync(join(root, 'vectors/network-history.json'), 'utf8'));
const serviceMapping = {
  newNetwork: signEs384({
    ...serviceDelegate, spanopticonPrincipal: 'Example.Network',
  }, rootGenKey),
  existingNetwork: signEs384({
    ...serviceDelegate, spanopticonPrincipal: history.principal,
    originalGenesisHash: history.ids['founding-organization-break-glass'],
  }, rootGenKey),
};
writeFileSync(join(dirname(out), 'service-mapping.json'), JSON.stringify(serviceMapping, null, 2) + '\n');

const identity = {
  v: 1, networkId: generatedNetworkId, keycloakIssuer: generatedGenesis.keycloakIssuer,
  clientId: 'catalog', kid: 'catalog-01',
  delegateKid: hex(sha256(canonicalJsonWithoutSig(serviceDelegate.delegatePublicKey))),
};
const certificate = signEs384({
  ...identity, kind: 'service-key-certificate', publicKey: jwkFromSecret(51),
  notBefore: 1_700_000_010, notAfter: 1_700_000_100,
}, secret(41));
const revocation = signEs384({
  ...identity, kind: 'service-key-revocation', revokedAt: 1_700_000_050,
}, secret(41));
const records = {
  certificate, revocation,
  reject: {
    peeringSigner: signEs384(certificate, secret(42)),
    peeringRevocation: signEs384(revocation, secret(42)),
    wrongDelegate: signEs384({ ...certificate, delegateKid: '0'.repeat(64) }, secret(41)),
    outsideDelegate: signEs384({ ...certificate, notAfter: serviceDelegate.notAfter + 1 }, secret(41)),
    delegateAsService: signEs384({ ...certificate, publicKey: serviceDelegate.delegatePublicKey }, secret(41)),
    rootAsService: signEs384({ ...certificate, publicKey: rootGenJwk }, secret(41)),
    unknownAlgorithm: { ...certificate, alg: 'ES256' },
    alteredKey: { ...certificate, publicKey: jwkFromSecret(52) },
    alteredRevocation: { ...revocation, revokedAt: revocation.revokedAt - 1 },
    extraField: signEs384({ ...revocation, reason: 'other' }, secret(41)),
  },
};
writeFileSync(join(dirname(out), 'service-records.json'), JSON.stringify(records, null, 2) + '\n');
