import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { checksum } from './ids.js';
import { ok, fail, hex, unhex, utf8 } from './util.js';

/** @param {Uint8Array} encoded @param {string} signature @param {string} address */
export function verifyPersonalSignature(encoded, signature, address) {
  try {
    const sig = unhex(signature.slice(2));
    const recovery = sig[64] >= 27 ? sig[64] - 27 : sig[64];
    if (recovery > 1) return fail('bad-signature');
    const digest = keccak_256(new Uint8Array([...utf8.encode('\x19Ethereum Signed Message:\n' + encoded.length), ...encoded]));
    const recovered = secp256k1.recoverPublicKey(new Uint8Array([recovery, ...sig.slice(0, 64)]), digest, { prehash: false });
    const raw = secp256k1.Point.fromBytes(recovered).toBytes(false);
    return checksum('0x' + hex(keccak_256(raw.slice(1))).slice(-40)) === address ? ok(true) : fail('bad-signature');
  } catch { return fail('bad-signature'); }
}
