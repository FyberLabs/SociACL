/** Owner-chain forum row domains, signing bytes and parsers (`sociacl-*-v2`). */
import { parseObjectId, parsePrincipalId, objectPrincipal, membershipSoul, objectSetSoul } from './ids.js';
import { data, fail, integer, lp, ok, text } from './util.js';

export const MEMBERSHIP_ASSENT_DOMAIN = 'sociacl-membership-assent-v2';
export const OWNER_OBJECT_SET_DOMAIN = 'sociacl-object-set-v2';
export const GROUP_CANCEL_DOMAIN = 'sociacl-cancel-v2';

/** @param {unknown} value */
function predicateOf(value) {
  return value === 'same-group' || value === 'named-circle';
}

/** @param {unknown} value @returns {import('./types.js').Result<readonly string[]>} */
function cancelList(value) {
  if (!Array.isArray(value)) return fail('bad-record');
  /** @type {string[]} */
  const ids = [];
  for (const id of value) {
    if (typeof id !== 'string' || !/^[0-9a-f]{64}$/.test(id) || ids.includes(id)) return fail('bad-record');
    ids.push(id);
  }
  const sorted = [...ids].sort((a, b) => a.localeCompare(b));
  for (let i = 0; i < ids.length; i += 1) if (ids[i] !== sorted[i]) return fail('bad-record');
  return ok(Object.freeze(ids));
}

/** @param {unknown} value */
function parseSetId(value) {
  const id = parseObjectId(value);
  if (!id.ok) return id;
  if (!id.value.startsWith('set_')) return fail('bad-alphabet');
  const owner = objectPrincipal(id.value);
  if (!owner.ok) return owner;
  return ok(Object.freeze({ id: id.value, owner: owner.value }));
}

/** @param {import('./group-signing.d.ts').MembershipAssent} row */
export function membershipAssentBytes(row) {
  return lp([
    MEMBERSHIP_ASSENT_DOMAIN, row.role, row.predicate, row.set, row.member, row.setOwner,
    String(row.stated), String(row.hamState), String(row.issuedAt), String(row.cancels.length), ...row.cancels,
  ]);
}

/** @param {import('./group-signing.d.ts').ObjectSetRow} row */
export function ownerObjectSetBytes(row) {
  return lp([
    OWNER_OBJECT_SET_DOMAIN, row.owner, row.object, row.predicate, row.set,
    String(row.stated), String(row.hamState), String(row.issuedAt), String(row.cancels.length), ...row.cancels,
  ]);
}

/** @param {import('./group-signing.d.ts').GroupCancel} row */
export function groupCancelBytes(row) {
  return lp([
    GROUP_CANCEL_DOMAIN, row.kind, row.rowSoul, row.cancelId,
    String(row.issuedAt), String(row.prior.length), ...row.prior,
  ]);
}

/** @param {unknown} row */
export function parseOwnerMembershipAssent(row) {
  const d = data(row); if (!d.ok) return d;
  const r = d.value;
  if (r.domain !== undefined && r.domain !== MEMBERSHIP_ASSENT_DOMAIN) return fail('legacy-row');
  if (!Object.hasOwn(r, 'sig')) return fail('legacy-row');
  if (r.role !== 'member' && r.role !== 'set') return fail('bad-record');
  if (!predicateOf(r.predicate)) return fail('bad-record');
  const set = parseSetId(r.set); if (!set.ok) return set;
  const member = parsePrincipalId(r.member); if (!member.ok) return member;
  const setOwner = parsePrincipalId(r.setOwner); if (!setOwner.ok) return setOwner;
  if (setOwner.value !== set.value.owner) return fail('bad-record');
  if (r.stated !== 0 && r.stated !== 1) return fail('bad-record');
  if (!integer(r.hamState) || !integer(r.issuedAt)) return fail('bad-record');
  const cancels = cancelList(r.cancels); if (!cancels.ok) return cancels;
  const sig = text(r.sig, 128); if (!sig.ok) return fail('bad-signature');
  if (Object.hasOwn(r, 'attest') && typeof r.attest !== 'string') return fail('bad-record');
  /** @type {import('./group-signing.d.ts').MembershipAssent} */
  const assent = Object.freeze({
    role: /** @type {'member'|'set'} */ (r.role),
    predicate: /** @type {import('./group-signing.d.ts').GroupPredicate} */ (r.predicate),
    set: set.value.id,
    member: member.value,
    setOwner: setOwner.value,
    stated: /** @type {0|1} */ (r.stated),
    hamState: /** @type {number} */ (r.hamState),
    issuedAt: /** @type {number} */ (r.issuedAt),
    cancels: cancels.value,
    sig: sig.value,
    ...(typeof r.attest === 'string' ? { attest: r.attest } : {}),
  });
  return ok(Object.freeze({ assent, bytes: membershipAssentBytes(assent), account: assent.role === 'member' ? member.value : setOwner.value }));
}

/** @param {unknown} row */
export function parseOwnerObjectSet(row) {
  const d = data(row); if (!d.ok) return d;
  const r = d.value;
  if (r.domain !== undefined && r.domain !== OWNER_OBJECT_SET_DOMAIN) return fail('legacy-row');
  if (!Object.hasOwn(r, 'sig')) return fail('legacy-row');
  const owner = parsePrincipalId(r.owner); if (!owner.ok) return owner;
  const object = parseObjectId(r.object); if (!object.ok) return object;
  const embedded = objectPrincipal(object.value); if (!embedded.ok || embedded.value !== owner.value) return fail('bad-record');
  if (!predicateOf(r.predicate)) return fail('bad-record');
  const set = parseSetId(r.set); if (!set.ok) return set;
  if (r.stated !== 0 && r.stated !== 1) return fail('bad-record');
  if (!integer(r.hamState) || !integer(r.issuedAt)) return fail('bad-record');
  const cancels = cancelList(r.cancels); if (!cancels.ok) return cancels;
  const sig = text(r.sig, 128); if (!sig.ok) return fail('bad-signature');
  if (Object.hasOwn(r, 'attest') && typeof r.attest !== 'string') return fail('bad-record');
  /** @type {import('./group-signing.d.ts').ObjectSetRow} */
  const assent = Object.freeze({
    owner: owner.value,
    object: object.value,
    predicate: /** @type {import('./group-signing.d.ts').GroupPredicate} */ (r.predicate),
    set: set.value.id,
    stated: /** @type {0|1} */ (r.stated),
    hamState: /** @type {number} */ (r.hamState),
    issuedAt: /** @type {number} */ (r.issuedAt),
    cancels: cancels.value,
    sig: sig.value,
    ...(typeof r.attest === 'string' ? { attest: r.attest } : {}),
  });
  return ok(Object.freeze({ assent, bytes: ownerObjectSetBytes(assent), account: owner.value }));
}

/** @param {unknown} row */
export function parseOwnerGroupCancel(row) {
  const d = data(row); if (!d.ok) return d;
  const r = d.value;
  if (r.domain !== undefined && r.domain !== GROUP_CANCEL_DOMAIN) return fail('legacy-row');
  if (!Object.hasOwn(r, 'sig')) return fail('legacy-row');
  if (r.kind !== 'membership' && r.kind !== 'object-set') return fail('bad-record');
  if (!predicateOf(r.predicate)) return fail('bad-record');
  const set = parseSetId(r.set); if (!set.ok) return set;
  const member = parsePrincipalId(r.member); if (!member.ok) return member;
  const setOwner = parsePrincipalId(r.setOwner); if (!setOwner.ok) return setOwner;
  if (setOwner.value !== set.value.owner) return fail('bad-record');
  const signer = parsePrincipalId(r.signer); if (!signer.ok) return signer;
  const prior = cancelList(r.prior); if (!prior.ok) return prior;
  const cancelId = text(r.cancelId, 64); if (!cancelId.ok || !/^[0-9a-f]{64}$/.test(cancelId.value)) return fail('bad-record');
  if (prior.value.includes(cancelId.value)) return fail('bad-record');
  if (!integer(r.issuedAt)) return fail('bad-record');
  const sig = text(r.sig, 128); if (!sig.ok) return fail('bad-signature');
  const rowSoul = text(r.rowSoul, 512); if (!rowSoul.ok) return fail('bad-record');
  /** @type {string} */
  let expected;
  /** @type {import('./types.js').ObjectId | undefined} */
  let object;
  if (r.kind === 'membership') {
    expected = membershipSoul(setOwner.value, r.predicate, set.value.id, member.value);
    if (signer.value !== member.value && signer.value !== setOwner.value) return fail('bad-record');
  } else {
    const id = parseObjectId(r.object); if (!id.ok) return id;
    const embedded = objectPrincipal(id.value); if (!embedded.ok) return embedded;
    object = id.value;
    expected = objectSetSoul(embedded.value, id.value, r.predicate, set.value.id);
    if (signer.value !== embedded.value) return fail('bad-record');
  }
  if (rowSoul.value !== expected) return fail('bad-record');
  /** @type {import('./group-signing.d.ts').GroupCancel} */
  const cancel = Object.freeze({
    kind: /** @type {'membership'|'object-set'} */ (r.kind),
    rowSoul: rowSoul.value,
    cancelId: cancelId.value,
    prior: prior.value,
    signer: signer.value,
    predicate: /** @type {import('./group-signing.d.ts').GroupPredicate} */ (r.predicate),
    set: set.value.id,
    member: member.value,
    setOwner: setOwner.value,
    ...(object ? { object } : {}),
    issuedAt: /** @type {number} */ (r.issuedAt),
    sig: sig.value,
    ...(typeof r.attest === 'string' ? { attest: r.attest } : {}),
  });
  return ok(Object.freeze({ cancel, bytes: groupCancelBytes(cancel), account: signer.value }));
}