import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  ownerDeviceCheckpointBytes, ownerDeviceRecordId, parseOwnerDeviceCheckpoint, resolveOwnerDevices,
} from '../src/owner-chain.js';

const v = JSON.parse(readFileSync(new URL('../../../vectors/owner-device.json', import.meta.url)));
const cp = v.checkpoints;
const ctx = {now: 200, trustedCheckpoint: cp.current};
const resolve = (rows, context = ctx) => resolveOwnerDevices(v.principal, [], rows, context);
const withCheckpoint = name => ({...ctx, trustedCheckpoint: cp[name]});

test('shared vectors preserve the principal and revoke authority at the recorded position', () => {
  assert.deepEqual(v.records.map(ownerDeviceRecordId), v.ids);
  assert.equal(parseOwnerDeviceCheckpoint(cp.current).ok, true);
  assert.equal(Buffer.from(ownerDeviceCheckpointBytes(cp.current)).toString('hex'), v.checkpointBytes);
  const result = resolve([...v.records].reverse());
  assert.equal(result.ok, true);
  const state = result.value;
  assert.equal(state.currentOwner, v.principal);
  assert.equal(state.isApprovedAt(v.a, 0), false);
  assert.equal(state.isApprovedAt(v.a, 1), true);
  assert.equal(state.isApprovedAt(v.a, 2), true);
  assert.equal(state.isApprovedAt(v.a, 3), false);
  assert.equal(state.isApprovedAt(v.b, 4), false);
  assert.equal(state.isApproved(v.a), false);
  assert.equal(state.isApproved(v.pending), false);
  assert.equal(state.isApproved(v.b), true);
});

test('the latest checkpoint must bind the owner, exact head, and exact length', () => {
  assert.equal(resolve(v.records, {...ctx, trustedCheckpoint: undefined}).reason, 'bad-record');
  assert.equal(resolve(v.records, withCheckpoint('wrongSigner')).reason, 'bad-signature');
  assert.equal(resolve(v.records, withCheckpoint('wrongPrincipal')).reason, 'bad-record');
  assert.equal(resolve(v.records, withCheckpoint('wrongId')).reason, 'bad-sequence');
  assert.equal(resolve([], ctx).reason, 'bad-sequence');
  const empty = resolve([], withCheckpoint('empty'));
  assert.equal(empty.ok, true);
  assert.equal(empty.value.isApproved(v.a), false);
  assert.equal(parseOwnerDeviceCheckpoint({...cp.empty, id: '1'.repeat(64)}).reason, 'bad-record');
  assert.equal(parseOwnerDeviceCheckpoint({...cp.current, extra: true}).reason, 'bad-record');
});

test('checkpoint authentication is separate from validating each device record and the local floor', () => {
  assert.equal(resolve([v.refusals.unapproved], withCheckpoint('unapproved')).reason, 'bad-signature');
  assert.equal(resolve([v.refusals.wrongPrincipal], withCheckpoint('wrongPrincipalRow')).reason, 'bad-record');
  assert.equal(resolve([...v.records, v.refusals.revoked], withCheckpoint('revoked')).reason, 'bad-signature');
  assert.equal(resolve([v.records[0], v.refusals.fork], withCheckpoint('fork')).reason, 'rotation-fork');
  assert.equal(resolve([v.records[0], v.records[2]], withCheckpoint('gap')).reason, 'bad-sequence');
  assert.equal(resolve([{...v.records[0], extra: true}, ...v.records.slice(1)]).reason, 'bad-record');
  assert.equal(resolve(v.records, {...ctx, now: 102}).reason, 'future-record');
  const {head} = resolve(v.records).value;
  assert.equal(resolve([], {...withCheckpoint('empty'), deviceFloor: head}).reason, 'bad-sequence');
  assert.equal(resolve(v.records, {...ctx, deviceFloor: head}).ok, true);
  assert.equal(resolve(v.records, {...ctx, deviceFloor: {...head, id: '1'.repeat(64)}}).reason, 'bad-sequence');
});

test('owner rotation requires a new owner-signed checkpoint and fresh device approvals', () => {
  const {head: deviceFloor} = resolve(v.records).value;
  assert.equal(resolveOwnerDevices(v.principal, [v.rotation], [], {...ctx, deviceFloor, trustedCheckpoint: cp.empty}).reason, 'bad-sequence');
  const empty = resolveOwnerDevices(v.principal, [v.rotation], [], {...ctx, deviceFloor, trustedCheckpoint: cp.rotatedEmpty});
  assert.equal(empty.ok, true);
  assert.equal(empty.value.isApproved(v.b), false);
  const result = resolveOwnerDevices(v.principal, [v.rotation], [v.rotated], {...ctx, deviceFloor, trustedCheckpoint: cp.rotated});
  assert.equal(result.ok, true);
  assert.equal(result.value.isApproved(v.b), true);
  assert.equal(result.value.isApproved(v.a), false);
  assert.equal(resolve(v.records, {...ctx, deviceFloor: result.value.head}).reason, 'bad-sequence');
});
