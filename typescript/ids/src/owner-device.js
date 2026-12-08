import { sha256 } from '@noble/hashes/sha2.js';
import { parsePrincipalId } from './ids.js';
import { OWNER_CHAIN_GENESIS_PREV_ID, MAX_OWNER_CHAIN_INPUT, ownerKeyVerify, ownerRotateId } from './owner-chain-core.js';
import { resolveOwnerHistory } from './records.js';
import { data, fail, hex, integer, lp, ok, text } from './util.js';

/** @import { PrincipalId, Result } from './types.js' */
/** @typedef {'owner-device-approve' | 'owner-device-revoke'} DeviceKeyKind */
/** @typedef {{v: 1, kind: DeviceKeyKind, principal: PrincipalId, ownerHead: string, seq: number, prevId: string, deviceKey: PrincipalId, signerKey: PrincipalId, issuedAt: number}} UnsignedOwnerDeviceRecord */
/** @typedef {UnsignedOwnerDeviceRecord & {sig: string}} OwnerDeviceRecord */
/** @typedef {{ownerSeq: number, ownerHead: string, seq: number, id: string}} OwnerDeviceFloor */
/** @typedef {{v: 1, kind: 'owner-device-checkpoint', principal: PrincipalId, ownerHead: string, seq: number, id: string}} UnsignedOwnerDeviceCheckpoint */
/** @typedef {UnsignedOwnerDeviceCheckpoint & {sig: string}} OwnerDeviceCheckpoint */
/** @typedef {import('./types.js').OwnerHistoryContext & {trustedCheckpoint: unknown, deviceFloor?: OwnerDeviceFloor | null}} OwnerDeviceContext */
/** @typedef {{head: OwnerDeviceFloor, currentOwner: PrincipalId, isApproved: (key: unknown) => boolean, isApprovedAt: (key: unknown, seq: number) => boolean}} ResolvedOwnerDevices */

export const OWNER_DEVICE_DOMAIN = 'sociacl-owner-device-v1';
export const OWNER_DEVICE_CHECKPOINT_DOMAIN = 'sociacl-owner-device-checkpoint-v1';
const recordFields = ['v','kind','principal','ownerHead','seq','prevId','deviceKey','signerKey','issuedAt','sig'];
/** @param {unknown} value */
const isId = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);

/** @param {UnsignedOwnerDeviceRecord} row */
export function ownerDeviceRecordBytes(row) {
  return lp([OWNER_DEVICE_DOMAIN, row.kind, row.principal, row.ownerHead, String(row.seq),
    row.prevId, row.deviceKey, row.signerKey, String(row.issuedAt)]);
}

/** @param {UnsignedOwnerDeviceRecord} row */
export function ownerDeviceRecordId(row) {
  return hex(sha256(ownerDeviceRecordBytes(row)));
}

/** @param {unknown} raw @returns {Result<OwnerDeviceRecord>} */
export function parseOwnerDeviceRecord(raw) {
  const d = data(raw); if (!d.ok) return d;
  const r = d.value;
  if (r.v !== 1 || (r.kind !== 'owner-device-approve' && r.kind !== 'owner-device-revoke')
    || !Object.keys(r).every(key => recordFields.includes(key))
    || typeof r.ownerHead !== 'string' || !isId(r.ownerHead)
    || typeof r.prevId !== 'string' || !isId(r.prevId)) return fail('bad-record');
  if (typeof r.seq !== 'number' || !integer(r.seq) || r.seq === 0) return fail('bad-sequence');
  if (typeof r.issuedAt !== 'number' || !integer(r.issuedAt)) return fail('bad-record');
  const principal = parsePrincipalId(r.principal); if (!principal.ok) return principal;
  const deviceKey = parsePrincipalId(r.deviceKey); if (!deviceKey.ok) return deviceKey;
  const signerKey = parsePrincipalId(r.signerKey); if (!signerKey.ok) return signerKey;
  const sig = text(r.sig, 128); if (!sig.ok) return fail('bad-signature');
  return ok(Object.freeze({v: 1, kind: r.kind, principal: principal.value, ownerHead: r.ownerHead,
    seq: r.seq, prevId: r.prevId, deviceKey: deviceKey.value, signerKey: signerKey.value,
    issuedAt: r.issuedAt, sig: sig.value}));
}

/**
 * Canonical bytes for the current owner key to sign after authoritative head admission.
 * @param {UnsignedOwnerDeviceCheckpoint} checkpoint
 */
export function ownerDeviceCheckpointBytes(checkpoint) {
  return lp([OWNER_DEVICE_CHECKPOINT_DOMAIN, checkpoint.principal, checkpoint.ownerHead,
    String(checkpoint.seq), checkpoint.id]);
}

/** @param {unknown} raw @returns {Result<OwnerDeviceCheckpoint>} */
export function parseOwnerDeviceCheckpoint(raw) {
  const d = data(raw); if (!d.ok) return d;
  const c = d.value;
  if (c.v !== 1 || c.kind !== 'owner-device-checkpoint'
    || !Object.keys(c).every(key => ['v','kind','principal','ownerHead','seq','id','sig'].includes(key))
    || typeof c.ownerHead !== 'string' || !isId(c.ownerHead)
    || typeof c.id !== 'string' || !isId(c.id)
    || typeof c.seq !== 'number' || !integer(c.seq)
    || (c.seq === 0) !== (c.id === OWNER_CHAIN_GENESIS_PREV_ID)) return fail('bad-record');
  const principal = parsePrincipalId(c.principal); if (!principal.ok) return principal;
  const sig = text(c.sig, 128); if (!sig.ok) return fail('bad-signature');
  return ok(Object.freeze({v: 1, kind: c.kind, principal: principal.value, ownerHead: c.ownerHead,
    seq: c.seq, id: c.id, sig: sig.value}));
}

/** @param {unknown} raw @returns {Result<OwnerDeviceFloor | null>} */
function parseFloor(raw) {
  if (raw == null) return ok(null);
  const d = data(raw); if (!d.ok) return d;
  const r = d.value;
  if (!Object.keys(r).every(key => ['ownerSeq','ownerHead','seq','id'].includes(key))
    || typeof r.ownerSeq !== 'number' || !integer(r.ownerSeq)
    || typeof r.seq !== 'number' || !integer(r.seq)
    || typeof r.ownerHead !== 'string' || !isId(r.ownerHead)
    || typeof r.id !== 'string' || !isId(r.id)
    || (r.seq === 0) !== (r.id === OWNER_CHAIN_GENESIS_PREV_ID)) return fail('bad-record');
  return ok({ownerSeq: r.ownerSeq, ownerHead: r.ownerHead, seq: r.seq, id: r.id});
}

/** Resolve the complete device history in the current verified owner-rotation epoch.
 * The caller must obtain `trustedCheckpoint` as the latest accepted head from an authoritative
 * current-state read independent of the supplied device rows. A valid signature alone is
 * not freshness evidence. Fail closed without that read; do not use a checkpoint from an
 * untrusted request, or substitute a locally saved floor for the current checkpoint.
 * Persist the returned head as the device floor with the owner's durable history.
 * `isApproved` uses the verified checkpoint; `isApprovedAt` is historical only.
 * @param {PrincipalId} principal @param {readonly unknown[]} rotations
 * @param {readonly unknown[]} records @param {OwnerDeviceContext} ctx
 * @returns {Result<ResolvedOwnerDevices>}
 */
export function resolveOwnerDevices(principal, rotations, records, ctx) {
  if (!ctx || !Array.isArray(records)) return fail('bad-record');
  if (records.length > MAX_OWNER_CHAIN_INPUT) return fail('too-long');
  const parsedCheckpoint = parseOwnerDeviceCheckpoint(ctx.trustedCheckpoint);
  if (!parsedCheckpoint.ok) return parsedCheckpoint;
  const checkpoint = parsedCheckpoint.value;
  const owner = resolveOwnerHistory(principal, rotations, ctx); if (!owner.ok) return owner;
  const floor = parseFloor(ctx.deviceFloor); if (!floor.ok) return floor;
  const {head, currentKey, rotations: history} = owner.value;
  if (checkpoint.principal !== principal) return fail('bad-record');
  if (checkpoint.ownerHead !== head.headId || checkpoint.seq !== records.length) return fail('bad-sequence');
  if (!ownerKeyVerify(currentKey, checkpoint.sig, ownerDeviceCheckpointBytes(checkpoint))) return fail('bad-signature');
  const f = floor.value;
  if (f) {
    const rotation = f.ownerSeq ? history[f.ownerSeq - 1] : null;
    if (f.ownerSeq > head.headSeq || f.ownerHead !== (rotation ? ownerRotateId(rotation) : OWNER_CHAIN_GENESIS_PREV_ID)) {
      return fail('bad-sequence');
    }
  }
  /** @type {OwnerDeviceRecord[]} */ const rows = [];
  for (const raw of records) {
    const row = parseOwnerDeviceRecord(raw); if (!row.ok) return row;
    rows.push(row.value);
  }
  rows.sort((a, b) => a.seq - b.seq);
  const ownerKeys = new Set([principal, ...history.map(row => row.nextKey)]);
  /** @type {Map<PrincipalId, {start: number, end?: number}>} */ const devices = new Map();
  let prevId = OWNER_CHAIN_GENESIS_PREV_ID;
  let priorTime = history.at(-1)?.issuedAt ?? 0;
  let floorMet = !f || f.ownerSeq !== head.headSeq || f.seq === 0;
  for (const [index, row] of rows.entries()) {
    if (index && rows[index - 1].seq === row.seq) return fail('rotation-fork');
    if (row.principal !== principal || ownerKeys.has(row.deviceKey)) return fail('bad-record');
    if (row.ownerHead !== head.headId || row.seq !== index + 1 || row.prevId !== prevId
      || row.issuedAt < priorTime) return fail('bad-sequence');
    if (row.issuedAt > ctx.now) return fail('future-record');
    const signer = devices.get(row.signerKey);
    if (row.signerKey !== currentKey && (!signer || signer.end !== undefined)) return fail('bad-signature');
    if (!ownerKeyVerify(row.signerKey, row.sig, ownerDeviceRecordBytes(row))) return fail('bad-signature');
    const target = devices.get(row.deviceKey);
    if (row.kind === 'owner-device-approve') {
      if (target) return fail('bad-sequence');
      devices.set(row.deviceKey, {start: row.seq});
    } else {
      if (!target || target.end !== undefined) return fail('bad-sequence');
      target.end = row.seq;
    }
    prevId = ownerDeviceRecordId(row);
    priorTime = row.issuedAt;
    if (f && f.ownerSeq === head.headSeq && f.seq === row.seq) floorMet = f.id === prevId;
  }
  if (!floorMet || checkpoint.id !== prevId) return fail('bad-sequence');
  /** @param {unknown} key @param {number} seq */
  const isApprovedAt = (key, seq) => {
    if (typeof key !== 'string' || !integer(seq) || seq > rows.length) return false;
    const device = devices.get(/** @type {PrincipalId} */ (key));
    return !!device && device.start <= seq && (device.end === undefined || seq < device.end);
  };
  return ok(Object.freeze({
    head: Object.freeze({ownerSeq: head.headSeq, ownerHead: head.headId, seq: rows.length, id: prevId}),
    currentOwner: currentKey,
    /** @param {unknown} key */
    isApproved: key => isApprovedAt(key, checkpoint.seq),
    isApprovedAt,
  }));
}
