import { parseEip55 } from './ids.js';
import { verifyPersonalSignature } from './personal-sign.js';
import { compareStrings } from './compare-strings.js';
import { p384 } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { data, fail, hex, integer, ok, unb64, utf8 } from './util.js';

/** @import { Result } from './types.js' */

export const HM044_GENESIS_KIND = 'hm044-network-genesis';
export const HM044_DELEGATE_KIND = 'hm044-network-delegate';
const ES384_DOMAIN = utf8.encode('hm044-es384-v1\n');
const GENESIS_ID_PREFIX = 'net:';
const MAX_INTEGER = 9007199254740991;
const loneSurrogate = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

/** Wire JSON string: no coercion, reject unpaired UTF-16 surrogates (Rust/serde_json parity). @param {unknown} raw */
function wireString(raw) {
  if (typeof raw !== 'string' || loneSurrogate.test(raw)) throw Error('bad-record');
  return raw;
}

/** @typedef {`net:${string}`} GenesisNetworkId */
/** @typedef {{source:'generated'|'operator', publicKey: Es384Jwk, certificatePem?: string}} Hm044RootPin */
/** @typedef {{kty:'EC', crv:'P-384', x:string, y:string, alg:'ES384', use:'sig', key_ops:readonly['verify']}} Es384Jwk */
/** @typedef {{floors: Map<string, number>}} Hm044DelegateState */

/** @param {string} s @returns {Result<GenesisNetworkId>} */
export function parseGenesisNetworkId(s) {
  if (typeof s !== 'string' || !s.startsWith(GENESIS_ID_PREFIX)) return fail('bad-alphabet');
  const body = s.slice(GENESIS_ID_PREFIX.length);
  if (body.length !== 64 || /[^0-9a-f]/.test(body)) return fail('bad-length');
  return ok(/** @type {GenesisNetworkId} */ (s));
}

/** @param {Record<string, unknown>} obj @param {readonly string[]} fields */
function exact(obj, fields) {
  if (Object.keys(obj).length !== fields.length || !fields.every(f => Object.hasOwn(obj, f))) throw Error('bad-record');
}

/** @param {Record<string, unknown>} obj @param {readonly string[]} required @param {readonly string[]} optional */
function exactWithOptionals(obj, required, optional) {
  if (!required.every(f => Object.hasOwn(obj, f))) throw Error('bad-record');
  const allowed = new Set([...required, ...optional]);
  const keys = Object.keys(obj);
  if (keys.length > allowed.size || keys.some(k => !allowed.has(k))) throw Error('bad-record');
}

/** @param {unknown} v */
function parseJwkCoordinate(v) {
  if (typeof v !== 'string' || !v.length || v.length > 64) throw Error('bad-key');
  const bytes = unb64(v);
  if (btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replaceAll('=', '') !== v) throw Error('noncanonical');
  return v;
}

/** @param {unknown} v @returns {Es384Jwk} */
export function parseEs384Jwk(v) {
  const j = data(v).ok ? v : null;
  if (!j || typeof j !== 'object' || Array.isArray(j)) throw Error('bad-key');
  exact(/** @type {Record<string, unknown>} */ (j), ['kty', 'crv', 'x', 'y', 'alg', 'use', 'key_ops']);
  const r = /** @type {Record<string, unknown>} */ (j);
  if (r.kty !== 'EC' || r.crv !== 'P-384' || r.alg !== 'ES384' || r.use !== 'sig'
    || !Array.isArray(r.key_ops) || r.key_ops.length !== 1 || r.key_ops[0] !== 'verify') throw Error('bad-key');
  return { kty: 'EC', crv: 'P-384', x: parseJwkCoordinate(r.x), y: parseJwkCoordinate(r.y),
    alg: 'ES384', use: 'sig', key_ops: ['verify'] };
}

/** @param {Uint8Array} sec1 Uncompressed P-384 point (0x04 || x || y). */
function assertP384Sec1Point(sec1) {
  p384.Point.fromBytes(sec1).assertValidity();
  return sec1;
}

/** @param {Es384Jwk} jwk */
export function es384PublicKeyBytes(jwk) {
  const x = unb64(jwk.x), y = unb64(jwk.y);
  if (x.length !== 48 || y.length !== 48) throw Error('bad-key');
  return assertP384Sec1Point(Uint8Array.of(4, ...x, ...y));
}

/** @param {unknown} value @param {boolean} stripSig @returns {unknown} */
/** @param {unknown} v */
function schemaInteger(v) {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= MAX_INTEGER;
}

/** @param {unknown} value @param {boolean} stripSig @returns {unknown} */
function canonicalizeValue(value, stripSig) {
  if (typeof value === 'number') {
    if (!schemaInteger(value)) throw Error('bad-record');
    return value;
  }
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return value;
  if (Array.isArray(value)) return value.map(v => canonicalizeValue(v, stripSig));
  if (typeof value === 'object') {
    /** @type {Record<string, unknown>} */
    const out = Object.create(null);
    for (const key of Object.keys(/** @type {Record<string, unknown>} */ (value)).sort(compareStrings)) {
      if (stripSig && key === 'sig') continue;
      out[key] = canonicalizeValue(/** @type {Record<string, unknown>} */ (value)[key], stripSig);
    }
    return out;
  }
  throw Error('bad-record');
}

/** @param {unknown} value */
export function canonicalJsonWithoutSig(value) {
  return utf8.encode(JSON.stringify(canonicalizeValue(value, true)));
}

/** @param {unknown} value @returns {Result<GenesisNetworkId>} */
export function genesisNetworkIdFromValue(value) {
  const bytes = canonicalJsonWithoutSig(value);
  const digest = sha256(bytes);
  return parseGenesisNetworkId(`${GENESIS_ID_PREFIX}${hex(digest)}`);
}

/** @param {unknown} v */
function es384SignatureBytes(v) {
  if (typeof v !== 'string') throw Error('bad-signature');
  const raw = unb64(v);
  if (raw.length !== 96) throw Error('bad-signature');
  return raw;
}

/** @param {Uint8Array} publicKey @param {{ alg: string, sig: string }} snapshot Parsed immutable wire record. */
function verifyEs384OverCanonical(publicKey, snapshot) {
  try {
    if (snapshot.alg !== 'ES384') return fail('bad-record');
    const canonical = canonicalJsonWithoutSig(snapshot);
    const message = new Uint8Array([...ES384_DOMAIN, ...canonical]);
    const sig = es384SignatureBytes(snapshot.sig);
    if (!p384.verify(sig, message, publicKey, { prehash: true, lowS: true, format: 'compact' })) return fail('bad-signature');
    return ok(true);
  } catch (e) {
    const msg = e instanceof Error ? e.message : '';
    if (msg === 'bad-signature' || msg === 'base64url' || msg === 'noncanonical') return fail('bad-signature');
    if (msg === 'bad-key') return fail('bad-key');
    return fail('bad-record');
  }
}

/** @param {unknown} input */
function parseRootPin(input) {
  const raw = data(input); if (!raw.ok) throw Error('bad-record');
  exactWithOptionals(raw.value, ['source', 'publicKey'], ['certificatePem']);
  /** @type {'generated'|'operator'} */
  const source = raw.value.source === 'generated' ? 'generated' : raw.value.source === 'operator' ? 'operator' : (() => { throw Error('bad-record'); })();
  const publicKey = parseEs384Jwk(raw.value.publicKey);
  /** @type {Hm044RootPin} */
  const root = { source, publicKey };
  if (Object.hasOwn(raw.value, 'certificatePem')) {
    if (typeof raw.value.certificatePem !== 'string' || !raw.value.certificatePem.length) throw Error('bad-record');
    if (source !== 'operator') throw Error('bad-record');
    root.certificatePem = raw.value.certificatePem;
  }
  return root;
}

/** @param {unknown} input */
function parseAnyGenesis(input) {
  const raw = data(input); if (!raw.ok) return raw;
  const r = raw.value;
  const fields = ['v', 'kind', 'name', 'networkClass', 'keycloakIssuer', 'realm', 'recoveryMethod', 'root', 'alg', 'sig'];
  try {
    exactWithOptionals(r, fields, ['recoveryPublicKey']);
    if (!schemaInteger(r.v) || r.v !== 1 || r.kind !== HM044_GENESIS_KIND) return fail('bad-record');
    const name = wireString(r.name);
    if (!name.length || name.length > 255) return fail('bad-record');
    if (r.networkClass !== 'spanopticon' && r.networkClass !== 'browser-only') return fail('bad-record');
    const keycloakIssuer = wireString(r.keycloakIssuer);
    if (!keycloakIssuer.startsWith('https://') || !keycloakIssuer.length || keycloakIssuer.length > 2048) return fail('bad-record');
    const realm = wireString(r.realm);
    if (!realm.length || realm.length > 64) return fail('bad-record');
    const recoveryMethod = wireString(r.recoveryMethod);
    if (!recoveryMethod.length || recoveryMethod.length > 128) return fail('bad-record');
    const recovery = Object.hasOwn(r, 'recoveryPublicKey')
      ? { recoveryPublicKey: parseEs384Jwk(r.recoveryPublicKey) } : {};
    if (recovery.recoveryPublicKey) {
      if (recoveryMethod === 'freeze-until-out-of-band-proof') return fail('bad-record');
      es384PublicKeyBytes(recovery.recoveryPublicKey);
    }
    const sig = wireString(r.sig);
    if (r.alg === 'EIP-191') {
      const pin = data(r.root); if (!pin.ok) return pin;
      exact(pin.value, ['source', 'address']);
      if (pin.value.source !== 'wallet') return fail('bad-record');
      const address = parseEip55(pin.value.address); if (!address.ok) return address;
      const root = Object.freeze({ source: 'wallet', address: address.value });
      return ok(Object.freeze({ v: 1, kind: HM044_GENESIS_KIND, name, networkClass: r.networkClass,
        keycloakIssuer, realm, recoveryMethod, ...recovery, root, alg: 'EIP-191', sig }));
    }
    if (r.alg !== 'ES384') return fail('bad-record');
    const root = parseRootPin(r.root);
    if (recovery.recoveryPublicKey && root.publicKey.x === recovery.recoveryPublicKey.x
        && root.publicKey.y === recovery.recoveryPublicKey.y) return fail('bad-record');
    return ok(Object.freeze({ v: 1, kind: HM044_GENESIS_KIND, name, networkClass: r.networkClass,
      keycloakIssuer, realm, recoveryMethod, ...recovery, root,
      alg: 'ES384', sig }));
  } catch { return fail('bad-record'); }
}

/** @param {unknown} input */
export function parseHm044Genesis(input) {
  const result = parseAnyGenesis(input);
  if (!result.ok) return result;
  return result.value.alg === 'ES384' ? ok(result.value) : fail('bad-record');
}

/** @param {{sig:string,kind:string}} record @param {string} address @param {string} prefix */
function walletProof(record, address, prefix) {
  if (record.sig.length !== 132 || !/^0x[0-9a-fA-F]{128}(?:1[bBcC]|0[01])$/.test(record.sig))
    return fail('bad-signature');
  const header = utf8.encode(prefix + '\n' + record.kind + '\n');
  const message = new Uint8Array([...header, ...canonicalJsonWithoutSig(record)]);
  return verifyPersonalSignature(message, record.sig, address);
}

/** @param {unknown} input @param {number} now */
export function verifyWalletGenesis(input, now) {
  if (!schemaInteger(now)) return fail('bad-record');
  const parsed = parseAnyGenesis(input); if (!parsed.ok) return parsed;
  const genesis = parsed.value;
  if (genesis.alg !== 'EIP-191') return fail('bad-record');
  const proof = walletProof(genesis, genesis.root.address, 'spanopticon-network-genesis/1');
  if (!proof.ok) return proof;
  const id = genesisNetworkIdFromValue(genesis);
  return id.ok ? ok({ genesis, networkId: id.value }) : id;
}

/** @param {unknown} input @param {number} now */
export function verifyHm044Genesis(input, now) {
  if (!integer(now) || now > MAX_INTEGER) return fail('bad-record');
  const parsed = parseHm044Genesis(input); if (!parsed.ok) return parsed;
  const networkId = genesisNetworkIdFromValue(parsed.value); if (!networkId.ok) return networkId;
  let publicKey;
  try { publicKey = es384PublicKeyBytes(parsed.value.root.publicKey); }
  catch { return fail('bad-key'); }
  if (parsed.value.root.certificatePem) {
    try {
      const fromPem = es384PublicKeyBytesFromPem(parsed.value.root.certificatePem);
      if (!bytesEqual(fromPem, publicKey)) return fail('bad-key');
    } catch { return fail('bad-key'); }
  }
  const verified = verifyEs384OverCanonical(publicKey, parsed.value);
  if (!verified.ok) return verified;
  return ok({ genesis: parsed.value, networkId: networkId.value });
}

/** @param {unknown} input */
export function parseHm044Delegate(input) {
  return parseDelegate(input, 'ES384');
}

/** @param {unknown} input @param {'ES384'|'EIP-191'} algorithm */
function parseDelegate(input, algorithm) {
  const raw = data(input); if (!raw.ok) return raw;
  const r = raw.value;
  const fields = ['v', 'kind', 'networkId', 'seq', 'purpose', 'delegatePublicKey', 'notBefore', 'notAfter', 'revokedDelegateIds', 'alg', 'sig'];
  try {
    /** @type {{spanopticonPrincipal?: string, originalGenesisHash?: string}} */
    const mapping = {};
    if (r.purpose === 'service-certification' && Object.hasOwn(r, 'spanopticonPrincipal')) {
      const name = wireString(r.spanopticonPrincipal);
      if (name.length > 255 || !/^[A-Za-z0-9]/.test(name) || /[^A-Za-z0-9._:/-]/.test(name)) return fail('bad-record');
      mapping.spanopticonPrincipal = name;
      if (Object.hasOwn(r, 'originalGenesisHash')) {
        const id = wireString(r.originalGenesisHash);
        if (id.length !== 64 || /[^0-9a-f]/.test(id)) return fail('bad-record');
        mapping.originalGenesisHash = id;
      }
    }
    exact(r, [...fields, ...Object.keys(mapping)]);
    if (!schemaInteger(r.v) || r.v !== 1 || r.kind !== HM044_DELEGATE_KIND) return fail('bad-record');
    const networkId = parseGenesisNetworkId(wireString(r.networkId)); if (!networkId.ok) return networkId;
    if (!integer(r.seq) || r.seq === 0) return fail('bad-sequence');
    if (r.purpose !== 'service-certification' && r.purpose !== 'peering') return fail('bad-record');
    const notBefore = /** @type {number} */ (r.notBefore);
    const notAfter = /** @type {number} */ (r.notAfter);
    const seq = /** @type {number} */ (r.seq);
    if (!integer(notBefore) || !integer(notAfter) || notAfter <= notBefore) return fail('bad-record');
    if (!Array.isArray(r.revokedDelegateIds)) return fail('bad-record');
    for (const id of r.revokedDelegateIds) {
      if (typeof id !== 'string' || id.length !== 64 || /[^0-9a-f]/.test(id)) return fail('bad-record');
    }
    if (r.alg !== algorithm) return fail('bad-record');
    const delegatePublicKey = parseEs384Jwk(r.delegatePublicKey);
    const revoked = [];
    const seen = new Set();
    for (const id of r.revokedDelegateIds) {
      const s = String(id);
      if (seen.has(s)) return fail('bad-record');
      seen.add(s);
      revoked.push(s);
    }
    const sig = wireString(r.sig);
    return ok(Object.freeze({ v: 1, kind: HM044_DELEGATE_KIND, networkId: networkId.value, seq,
      purpose: String(r.purpose), ...mapping, delegatePublicKey, notBefore, notAfter,
      revokedDelegateIds: revoked, alg: algorithm, sig }));
  } catch { return fail('bad-record'); }
}

/** @param {unknown} genesis @param {unknown} delegate @param {Hm044DelegateState} state @param {number} now */
export function verifyHm044Delegate(genesis, delegate, state, now) {
  const raw = data(genesis); if (!raw.ok) return raw;
  const pinned = raw.value.alg === 'EIP-191' ? verifyWalletGenesis(raw.value, now) : verifyHm044Genesis(raw.value, now);
  if (!pinned.ok) return pinned;
  const root = pinned.value.genesis.root;
  const parsed = parseDelegate(delegate, pinned.value.genesis.alg); if (!parsed.ok) return parsed;
  if (parsed.value.networkId !== pinned.value.networkId) return fail('bad-record');
  const floorKey = `${parsed.value.networkId}\0${parsed.value.purpose}`;
  const floor = state.floors.get(floorKey) ?? 0;
  if (parsed.value.seq <= floor) return fail('rotation-conflict');
  if (!integer(now) || now > MAX_INTEGER) return fail('bad-record');
  if (now < parsed.value.notBefore) return fail('future-record');
  if (now >= parsed.value.notAfter) return fail('expired');
  try { es384PublicKeyBytes(parsed.value.delegatePublicKey); }
  catch { return fail('bad-key'); }
  const verified = root.source === 'wallet'
    ? walletProof(parsed.value, root.address, 'spanopticon-network-delegate/1')
    : verifyEs384OverCanonical(es384PublicKeyBytes(root.publicKey), parsed.value);
  if (!verified.ok) return verified;
  return ok(parsed.value);
}

/**
 * @param {unknown} genesis
 * @param {unknown} delegate
 * @param {Hm044DelegateState} state
 * @param {number} now
 * @param {{networkId:GenesisNetworkId,spanopticonPrincipal:string,originalGenesisHash?:string}} expected
 */
export function verifyServiceDelegate(genesis, delegate, state, now, expected) {
  const signed = verifyHm044Delegate(genesis, delegate, state, now);
  if (!signed.ok) return signed;
  const record = signed.value;
  if (!expected || record.purpose !== 'service-certification'
    || typeof expected.spanopticonPrincipal !== 'string'
    || record.networkId !== expected.networkId
    || record.spanopticonPrincipal !== expected.spanopticonPrincipal
    || record.originalGenesisHash !== expected.originalGenesisHash) return fail('bad-record');
  return signed;
}

/** @param {Hm044DelegateState} state @param {{networkId: GenesisNetworkId, purpose: string, seq: number}} delegate */
export function admitHm044Delegate(state, delegate) {
  const key = `${delegate.networkId}\0${delegate.purpose}`;
  const prev = state.floors.get(key) ?? 0;
  if (delegate.seq > prev) state.floors.set(key, delegate.seq);
}

/** @param {string} pem @returns {Uint8Array} */
export function es384PublicKeyBytesFromPem(pem) {
  const label = pem.includes('BEGIN CERTIFICATE') ? 'CERTIFICATE' : 'PUBLIC KEY';
  const begin = `-----BEGIN ${label}-----`;
  const end = `-----END ${label}-----`;
  const s = pem.trim();
  const i = s.indexOf(begin);
  if (i < 0) throw Error('bad-key');
  const bodyStart = i + begin.length;
  const j = s.indexOf(end, bodyStart);
  if (j < 0 || j < bodyStart) throw Error('bad-key');
  const b64 = s.slice(bodyStart, j).replace(/\s+/g, '');
  const der = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  const spki = label === 'CERTIFICATE' ? extractSpkiFromCert(der) : der;
  return extractP384FromSpki(spki);
}

/** @param {Uint8Array} a @param {Uint8Array} b */
function bytesEqual(a, b) {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/** @param {Uint8Array} der */
function extractSpkiFromCert(der) {
  if (der[0] !== 0x30) throw Error('bad-key');
  const certBody = readTlv(der, 0).value;
  if (certBody[0] !== 0x30) throw Error('bad-key');
  const tbsBody = readTlv(certBody, 0).value;
  let off = 0;
  if (tbsBody[off] === 0xa0) off = readTlv(tbsBody, off).next;
  for (let i = 0; i < 5; i++) off = readTlv(tbsBody, off).next;
  return readFullTlv(tbsBody, off).tlv;
}

/** @param {Uint8Array} spki */
function extractP384FromSpki(spki) {
  if (spki[0] !== 0x30) throw Error('bad-key');
  const seqBody = readTlv(spki, 0).value;
  let off = 0;
  off = readTlv(seqBody, off).next;
  const bits = readTlv(seqBody, off);
  if (bits.value[0] !== 0) throw Error('bad-key');
  const point = bits.value.slice(1);
  if (point.length !== 97 || point[0] !== 4) throw Error('bad-key');
  return assertP384Sec1Point(point);
}

/** @param {Uint8Array} der @param {number} off */
function readLength(der, off) {
  const lenByte = der[off++];
  let len = lenByte;
  if (lenByte & 0x80) {
    const count = lenByte & 0x7f;
    len = 0;
    for (let i = 0; i < count; i++) len = (len << 8) | der[off++];
  }
  return { len, next: off };
}

/** @param {Uint8Array} der @param {number} off */
function readTlv(der, off) {
  const tag = der[off++];
  const { len, next } = readLength(der, off);
  const value = der.slice(next, next + len);
  return { value, next: next + len };
}

/** @param {Uint8Array} der @param {number} off */
function readFullTlv(der, off) {
  const start = off;
  const tag = der[off++];
  const { len, next } = readLength(der, off);
  return { tlv: der.slice(start, next + len), next: next + len };
}

/** @returns {Hm044DelegateState} */
export function createHm044DelegateState() {
  return { floors: new Map() };
}
/**
 * @param {unknown} genesis
 * @param {unknown} delegate
 * @param {unknown} record
 * @param {Hm044DelegateState} state Delegate floors before this admission.
 * @param {number} now
 * @param {{network:{networkId:GenesisNetworkId, spanopticonPrincipal:string, originalGenesisHash?:string},
 *   issuer:string, clientId:string, kid:string, revokedDelegateIds:readonly string[], revokedKids:readonly string[]}} expected
 */
export function verifyServiceRecord(genesis, delegate, record, state, now, expected) {
  const root = parseAnyGenesis(genesis); if (!root.ok) return root;
  const signed = verifyServiceDelegate(root.value, delegate, state, now, expected.network);
  if (!signed.ok) return signed;
  const signer = signed.value;
  const delegateKid = hex(sha256(canonicalJsonWithoutSig(signer.delegatePublicKey)));
  if (signer.revokedDelegateIds.includes(delegateKid) || expected.revokedDelegateIds.includes(delegateKid))
    return fail('revoked-link');
  const raw = data(record); if (!raw.ok) return raw;
  const r = raw.value;
  try {
    const fields = ['v', 'kind', 'networkId', 'keycloakIssuer', 'clientId', 'kid', 'delegateKid', 'alg', 'sig'];
    if (r.v !== 1 || r.networkId !== signer.networkId || r.delegateKid !== delegateKid
      || r.keycloakIssuer !== expected.issuer || root.value.keycloakIssuer !== expected.issuer
      || !wireString(r.clientId) || r.clientId !== expected.clientId
      || !wireString(r.kid) || r.kid !== expected.kid || r.alg !== 'ES384') return fail('bad-record');
    const key = es384PublicKeyBytes(signer.delegatePublicKey);
    const common = { ...r, alg: r.alg, sig: wireString(r.sig) };
    if (r.kind === 'service-key-revocation') {
      exact(r, [...fields, 'revokedAt']);
      const verified = verifyEs384OverCanonical(key, common);
      if (!verified.ok) return verified;
      const revokedAt = r.revokedAt;
      if (typeof revokedAt !== 'number' || !integer(revokedAt)
        || revokedAt < signer.notBefore || revokedAt > now) return fail('bad-record');
      return ok({ kind: r.kind, revokedAt });
    }
    if (r.kind !== 'service-key-certificate') return fail('bad-record');
    exact(r, [...fields, 'publicKey', 'notBefore', 'notAfter']);
    const publicKey = parseEs384Jwk(r.publicKey);
    const snapshot = { ...common, publicKey };
    const verified = verifyEs384OverCanonical(key, snapshot);
    if (!verified.ok) return verified;
    if (expected.revokedKids.includes(expected.kid)) return fail('revoked-link');
    const { notBefore, notAfter } = r;
    if (typeof notBefore !== 'number' || typeof notAfter !== 'number'
      || !integer(notBefore) || !integer(notAfter) || notBefore < signer.notBefore
      || notAfter > signer.notAfter || notAfter <= notBefore) return fail('bad-record');
    if (now < notBefore) return fail('future-record');
    if (now >= notAfter) return fail('expired');
    const bytes = es384PublicKeyBytes(publicKey);
    if (bytesEqual(bytes, key) || (root.value.alg === 'ES384' && bytesEqual(bytes, es384PublicKeyBytes(root.value.root.publicKey))))
      return fail('bad-key');
    return ok({ kind: r.kind, publicKey, notBefore, notAfter });
  } catch { return fail('bad-record'); }
}
