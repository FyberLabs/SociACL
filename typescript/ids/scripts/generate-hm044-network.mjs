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
