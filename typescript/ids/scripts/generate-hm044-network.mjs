import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { checksum } from '../src/ids.js';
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

const walletKey = secret(4).subarray(16);
const address = checksum('0x' + hex(keccak_256(secp256k1.getPublicKey(walletKey, false).slice(1))).slice(-40));
function personalSign(message) {
  const digest = keccak_256(new Uint8Array([...utf8.encode('\x19Ethereum Signed Message:\n' + message.length), ...message]));
  const sig = secp256k1.sign(digest, walletKey, { prehash: false, format: 'recovered' });
  return '0x' + hex(Uint8Array.of(...sig.slice(1), 27 + sig[0]));
}
function walletSign(input, domain) {
  const record = { ...input, alg: 'EIP-191' };
  const header = utf8.encode(domain + '\n' + record.kind + '\n');
  return { ...record, sig: personalSign(new Uint8Array([...header, ...canonicalJsonWithoutSig(record)])) };
}
const genesisDomain = 'spanopticon-network-genesis/1';
const delegateDomain = 'spanopticon-network-delegate/1';
const genesis = walletSign({ ...baseGenesis, name: 'Réseau', root: { source: 'wallet', address } }, genesisDomain);
const networkId = val(genesisNetworkIdFromValue(genesis));
const delegate = walletSign({ ...serviceMapping.newNetwork, networkId }, delegateDomain);
const wallet = {
  genesis, networkId, delegate,
  certificate: signEs384({ ...certificate, networkId }, secret(41)),
  revocation: signEs384({ ...revocation, networkId }, secret(41)),
  rejectGenesis: {
    delegatePrefix: walletSign(genesis, delegateDomain).sig,
    bare: personalSign(canonicalJsonWithoutSig(genesis)),
    siwe: personalSign(utf8.encode('example.test wants you to sign in with your Ethereum account:\n' + address
      + '\n\n\nURI: https://example.test\nVersion: 1\nChain ID: 1\nNonce: abcdefgh\nIssued At: 2026-01-01T00:00:00Z')),
  },
  rejectDelegate: {
    genesisPrefix: walletSign(delegate, genesisDomain).sig,
    otherKind: walletSign({ ...delegate, kind: genesis.kind }, delegateDomain).sig,
    otherVersion: walletSign(delegate, 'spanopticon-network-delegate/2').sig,
    es384: serviceDelegate.sig,
  },
};
writeFileSync(join(dirname(out), 'wallet.json'), JSON.stringify(wallet, null, 2) + '\n');

const recovery = { recoveryMethod: 'offline-es384', recoveryPublicKey: jwkFromSecret(56) };
const freeze = { recoveryMethod: 'freeze-until-out-of-band-proof' };
const recoveryVectors = {
  generated: signEs384({ ...generatedGenesis, ...recovery }, rootGenKey),
  wallet: walletSign({ ...genesis, ...recovery }, genesisDomain),
  frozen: signEs384({ ...generatedGenesis, ...freeze }, rootGenKey),
  invalidFreeze: signEs384({ ...generatedGenesis, ...recovery, ...freeze }, rootGenKey),
  sameKey: signEs384({ ...generatedGenesis, ...recovery, recoveryPublicKey: rootGenJwk }, rootGenKey),
};
writeFileSync(join(dirname(out), 'recovery.json'), JSON.stringify(recoveryVectors, null, 2) + '\n');
