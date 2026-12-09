// Public, deterministic witness material for interoperability vectors.
import { p384 } from '@noble/curves/nist.js';
import { b64, utf8 } from './vector-util.mjs';

const secret = new Uint8Array(48);
secret[47] = 5;
const point = p384.getPublicKey(secret, false);
export const witnessJwks = {keys: [{
  kty:'EC', crv:'P-384', kid:'fixture-1', x:b64(point.slice(1,49)), y:b64(point.slice(49)),
  alg:'ES384', use:'sig', key_ops:['verify'], notBefore:1699999000, notAfter:1700010000,
}]};
export const signWitness = body => b64(p384.sign(utf8.encode(body), secret, {prehash:true, lowS:true}));

export function rawWitnessJws(header, claims) {
  const input = b64(utf8.encode(header)) + '.' + b64(utf8.encode(claims));
  return input + '.' + signWitness(input);
}

export const witnessJws = claims => rawWitnessJws(
  JSON.stringify({alg:'ES384',kid:'fixture-1',typ:'JWT'}), JSON.stringify(claims));

export function signWitnessEnvelope(doc, scalar, kind) {
  const payload = Buffer.from(JSON.stringify(doc));
  const signature = p384.sign(Buffer.concat([Buffer.from(`sociacl-witness-${kind}-v1\n`),payload]),
    Buffer.from(scalar.toString(16).padStart(96,'0'),'hex'), {lowS:true});
  return JSON.stringify({type:`sociacl-witness-${kind}-envelope-v1`,
    payload:payload.toString('base64url'), signature:Buffer.from(signature).toString('base64url')});
}
