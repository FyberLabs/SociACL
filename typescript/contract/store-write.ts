/**
 * Authorization for a recovery-copy or wrap-store write.
 *
 * Every put, commit, and delete is a signed compare-and-swap by the
 * account's current chain-head key. The message is `sociacl-store-write-v1`,
 * the PrincipalId, the operation, the target sequence or wrap id, the
 * envelope hash, the published head sequence, the hash of the row being
 * replaced or `none`, the wrap class or `none`, and the per-principal write
 * generation.
 *
 * The store does not take that chain from the writer. It asks a resolver,
 * which an adapter fills from the published source. Panopticon reads the Gun
 * chain. It verifies and witnesses. It is never the authority. Session
 * authentication is not this check.
 *
 * A write whose resolved head is below the store's monotonic per-principal
 * floor is `store-rejected` and changes nothing. The floor records every
 * head the resolver reports, including a read or a rejected write, plus
 * every stored current recovery sequence. A pending sequence is not
 * included. The recovery store and the wrap store share one floor per
 * principal.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import {hex as portableHex, unhex as portableUnhex} from "../ids/src/util.js";
import { lengthPrefixed, canonicalDecimal, sha256Hex } from "./canonical.ts";

export {
  DOMAIN_STORE_WRITE,
  STORE_GENERATION_MAX,
  REPLACED_NONE,
  STORE_CLASS_NONE,
  STORE_CLASS_GENESIS,
  STORE_CLASS_DELIVERY,
  nextStoreGeneration,
  HeadFloor,
  storeWriteMessage,
  signStoreWrite,
  verifyStoreWrite,
  resolveStoreAccount,
} from "../ids/src/store-write.js";

export type { PrincipalId, StoreWriteAccount } from "../ids/src/index.js";

/** Domain-separated commitment to every stored wrap field. */
export function wrapRowHash(wrap: {
  principal: string;
  wrapId: string;
  epub: string;
  class: string;
  ciphertextHex: string;
  signature: string;
}): string {
  return sha256Hex(lengthPrefixed([
    "sociacl-wrap-row-v1", wrap.principal, wrap.wrapId, wrap.epub, wrap.class,
    wrap.ciphertextHex, wrap.signature,
  ]));
}

/** Legacy ciphertext digest only; use wrapRowHash for store-write authorization. */
export function wrapCiphertextHash(ciphertextHex: string): string {
  return sha256Hex(hexToBytes(ciphertextHex));
}

export function recoveryEnvelopeHash(envelope: {
  principal: string;
  rotationSeq: number;
  signingPub: string;
  epub: string;
  bytes: Uint8Array;
}): string {
  return sha256Hex(
    lengthPrefixed([
      envelope.principal,
      canonicalDecimal(envelope.rotationSeq),
      envelope.signingPub,
      envelope.epub,
      bytesToHex(envelope.bytes),
    ]),
  );
}

function bytesToHex(bytes: Uint8Array): string {
  return portableHex(bytes);
}

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]*$/u.test(hex)) throw new Error("store-rejected");
  return portableUnhex(hex);
}