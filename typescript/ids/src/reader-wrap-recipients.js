import { compareStrings } from './compare-strings.js';
import { decodeEncryptionPublicKey, parsePrincipalId } from './ids.js';
import { data } from './util.js';

/** Snapshot bounded arrays without invoking getters or caller-supplied methods.
 * @param {unknown} value @returns {unknown[]} */
function list(value) {
  if (!Array.isArray(value)) throw Error();
  const descriptors = Object.getOwnPropertyDescriptors(/** @type {object} */ (value)), length = descriptors.length;
  if (!length || !('value' in length) || typeof length.value !== 'number' || !Number.isSafeInteger(length.value) || length.value < 0 || length.value > 64 ||
      Reflect.ownKeys(descriptors).length !== length.value + 1) throw Error();
  const output = [];
  for (let index = 0; index < length.value; index++) {
    const entry = descriptors[String(index)];
    if (!entry || !('value' in entry)) throw Error();
    output.push(entry.value);
  }
  return output;
}
/** @param {unknown} readers @param {unknown} named */
export function readerWrapRecipients(readers, named) {
  const readerList = list(readers), namedList = list(named);
  const authorized = new Set(namedList.map(value => { const p = parsePrincipalId(value); if (!p.ok) throw Error(); return p.value; }));
  if (authorized.size !== namedList.length) throw Error();
  const seen = new Set();
  return readerList.map(raw => {
    const d = data(raw); if (!d.ok || Object.keys(d.value).sort(compareStrings).join() !== 'account,epub,identityPub,pub') throw Error();
    const { account, pub, epub, identityPub } = d.value;
    const owner = parsePrincipalId(account), signer = parsePrincipalId(pub);
    if (!owner.ok || !signer.ok || identityPub !== signer.value || !authorized.has(owner.value) || seen.has(owner.value)) throw Error();
    seen.add(owner.value); return decodeEncryptionPublicKey(epub);
  });
}
