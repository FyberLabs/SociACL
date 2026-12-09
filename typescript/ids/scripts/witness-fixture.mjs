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
