export { hex, b64, utf8 } from '../src/util.js';
export { checksum, pct } from '../src/ids.js';

import { p384 } from '@noble/curves/nist.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { parsePrincipalId, parseWalletInput } from '../src/index.js';
import { b64, hex } from '../src/util.js';

export function val(result) {
  if (!result.ok) throw Error(result.reason);
  return result.value;
}

export function secret(n) {
  const scalar = new Uint8Array(48);
  scalar[47] = n;
  return scalar;
}

export function principal(n) {
  const pub = p384.getPublicKey(secret(n), false);
  return val(parsePrincipalId(b64(pub.slice(1, 49)) + '.' + b64(pub.slice(49))));
}

export function fixtureWallet(n) {
  const pub = secp256k1.getPublicKey(secret(n).subarray(16), false);
  return val(parseWalletInput('0x' + hex(keccak_256(pub.slice(1))).slice(-40)));
}
