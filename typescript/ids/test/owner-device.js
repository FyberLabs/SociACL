import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { ownerDeviceRecordId, resolveOwnerDevices } from '../src/owner-chain.js';

const v = JSON.parse(readFileSync(new URL('../../../vectors/ids/owner-device.json', import.meta.url)));
const ctx = {now: 200};
const resolve = (rows, context = ctx) => resolveOwnerDevices(v.principal, [], rows, context);

test('shared device-approval vectors preserve principal and revoke at the recorded sequence', () => {
  assert.deepEqual(v.records.map(ownerDeviceRecordId), v.ids);
  const result = resolve([...v.records].reverse());
  assert.equal(result.ok, true);
  const state = result.value;
  assert.equal(state.currentOwner, v.principal);
  assert.equal(state.isApprovedAt(v.a, 0), false);
  assert.equal(state.isApprovedAt(v.a, 1), true);
  assert.equal(state.isApprovedAt(v.a, 2), true);
  assert.equal(state.isApprovedAt(v.a, 3), false);
  assert.equal(state.isApprovedAt(v.pending, 3), false);
  assert.equal(state.isApprovedAt(v.b, 3), true);
  assert.equal(state.isApprovedAt(v.b, 4), false);
});

test('approval admits only an active signer, and requires an unbroken principal-bound history', () => {
  assert.equal(resolve([v.refusals.unapproved]).reason, 'bad-signature');
  assert.equal(resolve([v.refusals.wrongPrincipal]).reason, 'bad-record');
  assert.equal(resolve([...v.records, v.refusals.revoked]).reason, 'bad-signature');
  assert.equal(resolve([v.records[0], v.refusals.fork]).reason, 'rotation-fork');
  assert.equal(resolve([v.records[0], v.records[2]]).reason, 'bad-sequence');
  assert.equal(resolve([{...v.records[0], extra: true}]).reason, 'bad-record');
  assert.equal(resolve(v.records, {now: 102}).reason, 'future-record');
  const {head} = resolve(v.records).value;
  assert.equal(resolve(v.records.slice(0, 2), {...ctx, deviceFloor: head}).reason, 'bad-sequence');
  assert.equal(resolve(v.records, {...ctx, deviceFloor: head}).ok, true);
  assert.equal(resolve(v.records, {...ctx, deviceFloor: {...head, id: '1'.repeat(64)}}).reason, 'bad-sequence');
});

test('a rotated owner cannot be rolled back by presenting the earlier device epoch', () => {
  const {head: deviceFloor} = resolve(v.records).value;
  assert.equal(resolveOwnerDevices(v.principal, [v.rotation], v.records, {...ctx, deviceFloor}).reason, 'bad-sequence');
  const result = resolveOwnerDevices(v.principal, [v.rotation], [v.rotated], {...ctx, deviceFloor});
  assert.equal(result.ok, true);
  assert.equal(result.value.isApprovedAt(v.b, 1), true);
  assert.equal(result.value.isApprovedAt(v.a, 1), false);
  assert.equal(resolve(v.records, {...ctx, deviceFloor: result.value.head}).reason, 'bad-sequence');
});
