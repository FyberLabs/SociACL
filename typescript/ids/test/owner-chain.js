import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { p256, p384 } from '@noble/curves/nist.js';
import * as ids from '../src/index.js';

const secret = n => Uint8Array.from([...Array(47).fill(0), n]);
const principal = n => ids.principalFromSec1(p384.getPublicKey(secret(n), false)).value;
const b64 = b => Buffer.from(b).toString('base64url');
const signScalar = (msg, n, lowS = true) => b64(p384.sign(msg, secret(n), { prehash: true, lowS, format: 'compact' }));
const utf8 = s => new TextEncoder().encode(s);

const k1 = principal(1), k2 = principal(2), k3 = principal(4), kAlice = principal(7), kOther = principal(9);
const at = 1_700_000_000;
const ctx = { now: at + 100, policy: { clockSkewSeconds: 0 } };
const witnessedCtx = {
  now: at + 100,
  policy: { clockSkewSeconds: 0, allowedDomains: [], allowedUris: [], allowedChainIds: [] },
  jwks: { keys: [] },
  links: new Map(),
  revocations: [],
  pinnedIss: new Set(),
  genesisEpubBindings: [],
  history: (p, a, u) => ({ ok: true, value: ids.historyState(p, [], a, u) }),
};

function unsignedOwnerRotate(principalId, seq, prev, next, prevId, issuedAt) {
  return { v: 1, kind: 'owner-rotate', principal: principalId, seq, prevKey: prev, nextKey: next, prevId, issuedAt };
}

function signedOwnerRotate(body, prevScalar, nextScalar) {
  const msg = ids.ownerRotateBytes(body);
  return { ...body, prevSig: signScalar(msg, prevScalar), nextSig: signScalar(msg, nextScalar) };
}

function chainBody(k = k1) {
  const r1u = unsignedOwnerRotate(k, 1, k1, k2, ids.OWNER_CHAIN_GENESIS_PREV_ID, at + 10);
  const r1 = signedOwnerRotate(r1u, 1, 2);
  const r2u = unsignedOwnerRotate(k, 2, k2, k3, ids.ownerRotateId(r1), at + 20);
  const r2 = signedOwnerRotate(r2u, 2, 4);
  return [r1, r2];
}

function signOff(owner, purpose, payload, scalar, rotations) {
  const built = ids.ownerSignOffBytes(owner, purpose, payload);
  assert.equal(built.ok, true);
  const sig = signScalar(built.value, scalar);
  return ids.verifyOwnerSignOff(owner, rotations, ctx, purpose, payload, sig);
}

function highS(sig) {
  const value = p384.Signature.fromBytes(Buffer.from(sig, 'base64url'), 'compact');
  const high = value.hasHighS() ? value : new p384.Signature(value.r, p384.Point.Fn.ORDER - value.s);
  return b64(high.toBytes('compact'));
}

const chain = chainBody();

test('resolves a valid owner-rotate chain with dual signatures', () => {
  const r = ids.resolveOwnerChain(k1, chain, ctx);
  assert.equal(r.ok, true);
  assert.equal(r.value.currentKey, k3);
});

test('cross-account replay is rejected', () => {
  const foreign = signedOwnerRotate(unsignedOwnerRotate(kOther, 1, kOther, k2, ids.OWNER_CHAIN_GENESIS_PREV_ID, at + 10), 9, 2);
  const r = ids.resolveOwnerChain(k1, [foreign], ctx);
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'bad-record');
});

test('reordered chain still resolves when sequence is linked', () => {
  const r = ids.resolveOwnerChain(k1, [chain[1], chain[0]], ctx);
  assert.equal(r.ok, true);
  assert.equal(r.value.currentKey, k3);
});

test('valid r1 plus same-seq bad-signature row fails closed', () => {
  const bad = { ...chain[0], nextSig: b64(new Uint8Array(64)) };
  assert.equal(ids.resolveOwnerChain(k1, [chain[0], bad], ctx).ok, false);
});

test('valid r1 plus bad-signature copy of r1 fails closed', () => {
  const copy = { ...chain[0], prevSig: b64(new Uint8Array(64)) };
  assert.equal(ids.resolveOwnerChain(k1, [chain[0], copy], ctx).ok, false);
});

test('bad-signature row at any sequence fails closed', () => {
  assert.equal(ids.resolveOwnerChain(k1, [{ ...chain[1], prevSig: 'AA'.repeat(43) }], ctx).ok, false);
});

test('identical verified duplicate at the same sequence is collapsed; distinct same-seq still forks', () => {
  const dup = ids.resolveOwnerChain(k1, [chain[0], chain[0]], ctx);
  assert.equal(dup.ok, true);
  const forkAlt = signedOwnerRotate(unsignedOwnerRotate(k1, 1, k1, principal(5), ids.OWNER_CHAIN_GENESIS_PREV_ID, at + 11), 1, 5);
  assert.equal(ids.resolveOwnerChain(k1, [chain[0], forkAlt], ctx).reason, 'rotation-fork');
});

test('high-S malleated rotation signature is rejected', () => {
  const bad = { ...chain[0], nextSig: highS(chain[0].nextSig) };
  const r = ids.resolveOwnerChain(k1, [bad], ctx);
  assert.equal(r.ok, false);
});

test('retired-key backdated sign-off fork is rejected', () => {
  const payload = utf8('backdated');
  const purpose = 'test-purpose';
  const retired = signOff(k1, purpose, payload, 1, chain);
  assert.equal(retired.ok, false);
  assert.equal(retired.reason, 'retired-key');
});

test('new-key-only record (missing prior authority) fails closed', () => {
  const body = unsignedOwnerRotate(k1, 1, kAlice, k3, ids.OWNER_CHAIN_GENESIS_PREV_ID, at + 10);
  const msg = ids.ownerRotateBytes(body);
  const onlyNext = { ...body, prevSig: signScalar(msg, 1), nextSig: signScalar(msg, 4) };
  assert.equal(ids.resolveOwnerChain(k1, [onlyNext], ctx).ok, false);
});

test('junk-only list fails closed', () => {
  const r = ids.resolveOwnerChain(k1, [{ v: 1, kind: 'owner-rotate', extra: true }], ctx);
  assert.equal(r.ok, false);
});

test('junk plus valid record fails closed like junk-only', () => {
  const r = ids.resolveOwnerChain(k1, [{ noop: 1 }, chain[0]], ctx);
  assert.equal(r.ok, false);
});

test('tampered nextKey after signing fails closed', () => {
  const tampered = { ...chain[0], nextKey: kAlice };
  const r = ids.resolveOwnerChain(k1, [tampered], ctx);
  assert.equal(r.ok, false);
});

test('future record fails closed', () => {
  const body = unsignedOwnerRotate(k1, 1, k1, k2, ids.OWNER_CHAIN_GENESIS_PREV_ID, ctx.now + 50);
  const r = ids.resolveOwnerChain(k1, [signedOwnerRotate(body, 1, 2)], { ...ctx, now: at });
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'future-record');
});

test('rotate onto alice public key without her proof-of-possession is rejected', () => {
  const body = unsignedOwnerRotate(k1, 1, k1, kAlice, ids.OWNER_CHAIN_GENESIS_PREV_ID, at + 10);
  const msg = ids.ownerRotateBytes(body);
  const forged = { ...body, prevSig: signScalar(msg, 1), nextSig: signScalar(msg, 1) };
  const r = ids.resolveOwnerChain(k1, [forged], ctx);
  assert.equal(r.ok, false);
});

test("alice's signature is not accepted as k1 owner sign-off", () => {
  const payload = utf8('alice-forgery');
  const r = ids.verifyOwnerSignOff(k1, chain, ctx, 'purpose', payload, signScalar(ids.ownerSignOffBytes(k1, 'purpose', payload).value, 7));
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'bad-signature');
});

test('retired key1 sign-off rejected; current key3 sign-off accepted', () => {
  const payload = utf8('timeline');
  const purpose = 'timeline-purpose';
  assert.equal(signOff(k1, purpose, payload, 1, chain).reason, 'retired-key');
  assert.equal(signOff(k1, purpose, payload, 2, chain).reason, 'retired-key');
  const ok3 = signOff(k1, purpose, payload, 4, chain);
  assert.equal(ok3.ok, true);
  assert.equal(ok3.value.key, k3);
});

test('rotation signature reused as owner sign-off is rejected', () => {
  const payload = ids.ownerRotateBytes(chain[0]);
  const purpose = ids.OWNER_ROTATE_DOMAIN;
  const r = ids.verifyOwnerSignOff(k1, chain, ctx, purpose, payload, chain[0].prevSig);
  assert.equal(r.ok, false);
});

test('padded signature, extra fields, and seq-as-string are rejected', () => {
  const padded = `${chain[0].nextSig}AA`;
  assert.equal(ids.resolveOwnerChain(k1, [{ ...chain[0], nextSig: padded }], ctx).ok, false);
  assert.equal(ids.resolveOwnerChain(k1, [{ ...chain[0], junk: 1 }], ctx).ok, false);
  const seqString = { ...chain[0], seq: '1' };
  assert.equal(ids.resolveOwnerChain(k1, [seqString], ctx).ok, false);
});

test('mixed witnessed rotate and owner-rotate list fails closed', () => {
  const witnessed = {
    v: 1, kind: 'rotate', principal: k1, seq: 1, prevKey: k1, nextKey: k2, issuedAt: at + 10,
    retainedLinks: [], authorizer: { kind: 'oidc-fresh-login', link: 'ab'.repeat(32) },
    attest: 'x', nextSig: 'A'.repeat(86),
  };
  const r = ids.resolveOwnerChain(k1, [witnessed, chain[0]], ctx);
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'mixed-mode');
});

test('sequence gap and fork fail closed', () => {
  assert.equal(ids.resolveOwnerChain(k1, [chain[1]], ctx).reason, 'bad-sequence');
  const alt = signedOwnerRotate(unsignedOwnerRotate(k1, 1, k1, principal(5), ids.OWNER_CHAIN_GENESIS_PREV_ID, at + 11), 1, 5);
  assert.equal(ids.resolveOwnerChain(k1, [chain[0], alt], ctx).reason, 'rotation-fork');
});

test('exported verifiers return discriminated { ok: false } on failure', () => {
  const bad = ids.verifyOwnerSignOff('not-a-principal', [], ctx, 'p', utf8('x'), signScalar(new Uint8Array(32), 1));
  assert.equal(bad.ok, false);
  assert.ok('reason' in bad && !('value' in bad));
});

test('witnessed resolveCurrentKey, verifySignedAt, resolveStoreAccount, and publish checks fail mixed-mode', () => {
  const ownerChain = chain;
  const cur = ids.resolveCurrentKey(k1, ownerChain, witnessedCtx);
  assert.equal(cur.ok, false);
  assert.equal(cur.reason, 'mixed-mode');
  const payload = utf8('witnessed');
  const sig = signScalar(ids.ownerSignOffBytes(k1, 'app-purpose', payload).value, 4);
  assert.equal(ids.verifySignedAt(k1, ownerChain, witnessedCtx, payload, sig, at + 25).reason, 'mixed-mode');
  const diags = [];
  assert.throws(() => ids.resolveStoreAccount(k1, ownerChain, witnessedCtx, diags), /store-rejected/);
  assert.equal(ids.checkRotationPublish({}, [], k1, ownerChain, witnessedCtx).reason, 'mixed-mode');
  assert.equal(ids.checkRotationDraft({}, [], k1, ownerChain, witnessedCtx).reason, 'mixed-mode');
});

test('signWithKeyring round-trips owner sign-off and owner-rotate over many messages', () => {
  const scalar4 = secret(4);
  for (let i = 0; i < 40; i++) {
    const payload = utf8(`round-trip-${i}`);
    const built = ids.ownerSignOffBytes(k1, 'app-purpose', payload);
    assert.equal(built.ok, true);
    const signed = ids.signWithKeyring(scalar4, built.value, k3);
    assert.equal(signed.ok, true);
    assert.equal(ids.verifyOwnerSignOff(k1, chain, ctx, 'app-purpose', payload, signed.value).ok, true);
  }
  const body = unsignedOwnerRotate(k1, 1, k1, k2, ids.OWNER_CHAIN_GENESIS_PREV_ID, at + 10);
  const msg = ids.ownerRotateBytes(body);
  const row = signedOwnerRotate(body, 1, 2);
  assert.equal(ids.resolveOwnerChain(k1, [row], ctx).ok, true);
  const hi = highS(signScalar(msg, 1));
  assert.equal(ids.ownerKeyVerify(k1, hi, msg), false);
  const norm = ids.normalizeLowS(hi);
  assert.equal(norm.ok, true);
  assert.equal(ids.ownerKeyVerify(k1, norm.value, msg), true);
});

test('minSeq and anchored headSeq/headId floor', () => {
  assert.equal(ids.resolveOwnerChain(k1, [chain[0]], { ...ctx, minSeq: 2 }).reason, 'bad-sequence');
  const r1 = ids.ownerRotateId(chain[0]);
  const r2 = ids.ownerRotateId(chain[1]);
  assert.equal(ids.resolveOwnerChain(k1, chain, { ...ctx, headSeq: 2, headId: r2 }).ok, true);
  assert.equal(ids.resolveOwnerChain(k1, chain, { ...ctx, headSeq: 1, headId: r1 }).ok, true);
  assert.equal(ids.resolveOwnerChain(k1, [chain[0]], { ...ctx, headSeq: 2, headId: r2 }).reason, 'bad-sequence');
});

test('chain extending past the stored anchor passes; stale shorter chain fails', () => {
  const r1 = ids.ownerRotateId(chain[0]);
  const extended = chainBody();
  const r3u = unsignedOwnerRotate(k1, 3, k3, principal(5), ids.ownerRotateId(extended[1]), at + 30);
  extended.push(signedOwnerRotate(r3u, 4, 5));
  assert.equal(ids.resolveOwnerChain(k1, extended, { ...ctx, headSeq: 1, headId: r1 }).ok, true);
  assert.equal(ids.resolveOwnerChain(k1, [chain[0]], { ...ctx, headSeq: 1, headId: r1 }).ok, true);
  assert.equal(ids.resolveOwnerChain(k1, [chain[0]], { ...ctx, minSeq: 2 }).reason, 'bad-sequence');
});

test('fork from the stored anchor fails', () => {
  const r1 = ids.ownerRotateId(chain[0]);
  const forkAlt = signedOwnerRotate(unsignedOwnerRotate(k1, 1, k1, principal(5), ids.OWNER_CHAIN_GENESIS_PREV_ID, at + 11), 1, 5);
  const forked = signedOwnerRotate(unsignedOwnerRotate(k1, 2, principal(5), k3, ids.ownerRotateId(forkAlt), at + 21), 5, 4);
  assert.equal(ids.resolveOwnerChain(k1, [forkAlt, forked], { ...ctx, headSeq: 1, headId: r1 }).reason, 'bad-sequence');
});

test('empty owner list fails floor when minSeq or anchor require history', () => {
  assert.equal(ids.resolveOwnerChain(k1, [], { ...ctx, minSeq: 1 }).reason, 'bad-sequence');
  const r2 = ids.ownerRotateId(chain[1]);
  assert.equal(ids.resolveOwnerChain(k1, [], { ...ctx, headSeq: 2, headId: r2 }).reason, 'bad-sequence');
  assert.equal(
    ids.resolveOwnerChain(k1, [], { ...ctx, headSeq: 0, headId: ids.OWNER_CHAIN_GENESIS_PREV_ID }).ok,
    true,
  );
});

test('verifyOwnerSignOff empty list with floor rejects genesis-key signature', () => {
  const payload = utf8('floored-empty-list');
  const built = ids.ownerSignOffBytes(k1, 'app-purpose', payload);
  assert.equal(built.ok, true);
  const sig = signScalar(built.value, 1);
  const r2 = ids.ownerRotateId(chain[1]);
  assert.equal(
    ids.verifyOwnerSignOff(k1, [], { ...ctx, minSeq: 1 }, 'app-purpose', payload, sig).reason,
    'bad-sequence',
  );
  assert.equal(
    ids.verifyOwnerSignOff(k1, [], { ...ctx, headSeq: 2, headId: r2 }, 'app-purpose', payload, sig).reason,
    'bad-sequence',
  );
});

test('advanceOwnerChainFloor resolves rotations and returns a result object', () => {
  const r1 = ids.ownerRotateId(chain[0]);
  const r2 = ids.ownerRotateId(chain[1]);
  const stored = { minSeq: 1, headSeq: 1, headId: r1 };
  assert.deepEqual(ids.advanceOwnerChainFloor(stored, k1, chain, ctx), { ok: true, value: { minSeq: 2, headSeq: 2, headId: r2 } });
  assert.deepEqual(ids.advanceOwnerChainFloor(stored, k1, [chain[0]], ctx), { ok: true, value: stored });
  assert.equal(ids.advanceOwnerChainFloor(stored, k1, [chain[0], { ...chain[1], nextSig: b64(new Uint8Array(64)) }], ctx).reason, 'bad-signature');
  assert.equal(ids.advanceOwnerChainFloor(stored, k1, [], ctx).reason, 'bad-sequence');
  assert.equal(ids.advanceOwnerChainFloor(stored, k1, undefined, ctx).reason, 'bad-record');
  assert.equal(ids.advanceOwnerChainFloor(stored, undefined, chain, ctx).reason, 'bad-record');
  const genesisFloor = { minSeq: 0, headSeq: 0, headId: ids.OWNER_CHAIN_GENESIS_PREV_ID };
  assert.equal(ids.advanceOwnerChainFloor({ ...genesisFloor, extra: 1 }, k1, [], ctx).ok, false);
  assert.equal(ids.advanceOwnerChainFloor({ ...genesisFloor, extra: 1 }, k1, [], ctx).reason, 'bad-record');
});

test('owner forum cancel id lists cap at 64 before signature verification', () => {
  const ascendingCancelIds = n => Array.from({ length: n }, (_, i) => (i + 1).toString(16).padStart(64, '0'));
  const set = ids.mintObjectId('set', k1).value;
  const draft = {
    role: 'member', predicate: 'same-group', set, member: k2, setOwner: k1,
    stated: 1, hamState: 0, issuedAt: at + 25, sig: 'a'.repeat(128),
  };
  const ok64 = ids.parseOwnerMembershipAssent({ ...draft, cancels: ascendingCancelIds(64) });
  assert.equal(ok64.ok, true);
  assert.equal(ok64.value.assent.cancels.length, 64);
  assert.equal(ids.parseOwnerMembershipAssent({ ...draft, cancels: ascendingCancelIds(65) }).reason, 'bad-record');
});

test('verifyOwnerCurrentKeyRowSignOff rejects sociacl-* and writerKey mismatch', () => {
  const payload = utf8('writer-key');
  const built = ids.ownerSignOffBytes(k1, 'sociacl-made-up-v9', payload);
  assert.equal(built.ok, true);
  const sig = signScalar(built.value, 4);
  assert.equal(ids.verifyOwnerCurrentKeyRowSignOff(k1, chain, ctx, 'sociacl-made-up-v9', payload, sig).reason, 'bad-record');
  const app = ids.ownerSignOffBytes(k1, 'application-purpose', payload);
  const appSig = signScalar(app.value, 1);
  assert.equal(ids.verifyOwnerCurrentKeyRowSignOff(k1, chain, ctx, 'application-purpose', payload, appSig).reason, 'retired-key');
  const good = signScalar(app.value, 4);
  assert.equal(ids.verifyOwnerCurrentKeyRowSignOff(k1, chain, ctx, 'application-purpose', payload, good, k2).reason, 'bad-record');
  assert.equal(ids.verifyOwnerCurrentKeyRowSignOff(k1, chain, ctx, 'application-purpose', payload, good, k3).ok, true);
});

test('owner object verifier enforces claimedWriterKey', () => {
  const object = ids.mintObjectId('forum', k1).value;
  const rec = { object, owner: k1, issuedAt: at + 25 };
  const objBytes = ids.objectRecordBytes(rec);
  const objSig = signScalar(ids.ownerSignOffBytes(k1, 'sociacl-object-v2', objBytes).value, 4);
  const row = { ...rec, sig: objSig };
  assert.equal(ids.verifyOwnerObjectRecord(row, chain, ctx, k2).reason, 'bad-record');
  assert.equal(ids.verifyOwnerObjectRecord(row, chain, ctx, k3).ok, true);
});

test('owner forum row verifiers sign and reject retired keys', () => {
  const set = ids.mintObjectId('set', k1).value;
  const chat = ids.mintObjectId('chat', k1).value;
  const setAssent = {
    role: 'set', predicate: 'same-group', set, member: k2, setOwner: k1,
    stated: 1, hamState: 0, issuedAt: at + 25, cancels: [],
  };
  const setRow = ids.signOwnerMembershipAssent(setAssent, secret(4), k3).value;
  assert.equal(ids.verifyOwnerMembershipAssent(setRow, chain, ctx).ok, true);
  assert.equal(ids.verifyOwnerMembershipAssent(ids.signOwnerMembershipAssent(setAssent, secret(1), k1).value, chain, ctx).reason, 'retired-key');
  const edge = {
    owner: k1, object: chat, predicate: 'same-group', set, stated: 1, hamState: 0, issuedAt: at + 25, cancels: [],
  };
  const edgeRow = ids.signOwnerObjectSetRow(edge, secret(4), k3).value;
  assert.equal(ids.verifyOwnerObjectSetRow(edgeRow, chain, ctx).ok, true);
  assert.equal(ids.verifyOwnerObjectSetRow(ids.signOwnerObjectSetRow(edge, secret(1), k1).value, chain, ctx).reason, 'retired-key');
  const memberAssent = { ...setAssent, role: 'member' };
  const memberRow = ids.signOwnerMembershipAssent(memberAssent, secret(4), k3).value;
  const r1m = unsignedOwnerRotate(k2, 1, k2, k3, ids.OWNER_CHAIN_GENESIS_PREV_ID, at + 10);
  const memberChain = [signedOwnerRotate(r1m, 2, 4)];
  assert.equal(ids.verifyOwnerMembershipAssent(memberRow, memberChain, ctx).ok, true);
  assert.equal(
    ids.verifyOwnerMembershipAssent(ids.signOwnerMembershipAssent(memberAssent, secret(2), k2).value, memberChain, ctx).reason,
    'retired-key',
  );
  const cancelDraft = {
    kind: 'membership', rowSoul: ids.membershipSoul(k1, 'same-group', set, k2), cancelId: 'a'.repeat(64), prior: [],
    signer: k2, predicate: 'same-group', set, member: k2, setOwner: k1, issuedAt: at + 25,
  };
  const cancelRow = ids.signOwnerGroupCancel(cancelDraft, secret(4), k3).value;
  assert.equal(ids.verifyOwnerGroupCancel(cancelRow, memberChain, ctx).ok, true);
  assert.equal(ids.verifyOwnerGroupCancel(ids.signOwnerGroupCancel(cancelDraft, secret(2), k2).value, memberChain, ctx).reason, 'retired-key');
});

test('witnessed history rejects owner-rotate variants and nonprintable kinds', () => {
  const junk = { kind: 'unknown' };
  const baseline = ids.resolveCurrentKey(k1, [junk], witnessedCtx);
  assert.equal(baseline.ok, true);
  assert.deepEqual(baseline.diagnostics, [{ source: 'rotation', index: 0, reason: 'bad-record' }]);

  for (const kind of [
    ' Owner-Rotate ',
    'owner\u200b-rotate',
    'owner\u2011rotate',
    '\uff4fwner-rotate',
    'owner-rotate\0',
    'unknown\u00e9',
    'unknown\x7f',
  ]) {
    const row = { ...chain[0], kind };
    const rotations = [junk, row];
    assert.deepEqual(ids.resolveCurrentKey(k1, rotations, witnessedCtx), {
      ok: false,
      reason: 'mixed-mode',
      diagnostics: [{ source: 'rotation', index: 1, reason: 'mixed-mode' }],
    });
    assert.equal(ids.checkRotationPublish({}, [], k1, rotations, witnessedCtx).reason, 'mixed-mode');
    assert.equal(ids.checkRotationDraft({}, [], k1, rotations, witnessedCtx).reason, 'mixed-mode');
    assert.equal(ids.parseOwnerRotate(row).reason, 'bad-record');
  }
});

test('generic verifyOwnerSignOff rejects sociacl-* purposes reserved for row verifiers', () => {
  const object = ids.mintObjectId('room', k1).value;
  const grant = { owner: k1, object, accessor: k2, stated: 1, from: at, until: at + 200, hamState: 0, issuedAt: at + 25 };
  const bytes = ids.seeGrantBytes(grant);
  const sig = signScalar(ids.ownerSignOffBytes(k1, 'sociacl-see-grant-v2', bytes).value, 4);
  const bypass = ids.verifyOwnerSignOff(k1, chain, ctx, 'sociacl-see-grant-v2', bytes, sig);
  assert.equal(bypass.ok, false);
  assert.equal(bypass.reason, 'bad-record');
  const fold = ids.verifyOwnerSignOff(k1, chain, ctx, 'SOCIACL-custom', bytes, sig);
  assert.equal(fold.ok, false);
  assert.equal(fold.reason, 'bad-record');
});

test('owner-chain see/post/object verifiers use signoff-v1', () => {
  const object = ids.mintObjectId('room', k1).value;
  const grant = { owner: k1, object, accessor: k2, stated: 1, from: at, until: at + 200, hamState: 0, issuedAt: at + 25 };
  const bytes = ids.seeGrantBytes(grant);
  const sig = signScalar(ids.ownerSignOffBytes(k1, 'sociacl-see-grant-v2', bytes).value, 4);
  assert.equal(ids.verifyOwnerSeeGrant({ ...grant, sig }, chain, ctx).ok, true);
  const post = { ...grant, stated: 0 };
  const postBytes = ids.postGrantBytes(post);
  const postSig = signScalar(ids.ownerSignOffBytes(k1, ids.POST_DOMAIN, postBytes).value, 4);
  assert.equal(ids.verifyOwnerPostGrant({ ...post, sig: postSig }, chain, ctx).ok, true);
  const obj = ids.mintObjectId('forum', k1).value;
  const rec = { object: obj, owner: k1, issuedAt: at + 25 };
  const objBytes = ids.objectRecordBytes(rec);
  const objSig = signScalar(ids.ownerSignOffBytes(k1, 'sociacl-object-v2', objBytes).value, 4);
  const objRow = ids.verifyOwnerObjectRecord({ ...rec, sig: objSig }, chain, ctx);
  assert.equal(objRow.ok, true);
  assert.equal(objRow.value.mode, 'owner-chain');
});
test('owner history returns a durable head and a key timeline without deployment JWKS', () => {
  const wrappingKey = n => {
    const point = p256.getPublicKey(secret(n).subarray(16), false);
    return b64(point.subarray(1, 33)) + '.' + b64(point.subarray(33));
  };
  const epub = wrappingKey(9);
  const binding = { v: 1, kind: 'genesis-epub', principal: k1, epub, issuedAt: at };
  binding.keySig = signScalar(ids.signingBytes(binding).value, 1);
  const genesisEpubBindings = [binding, { ...binding, attest: 'untrusted witness' }];
  const initial = ids.resolveOwnerHistory(k1, [], { now: ctx.now, genesisEpubBindings });
  assert.equal(initial.ok, true);
  assert.equal(initial.value.bindingEpub, epub);
  const forged = ids.resolveOwnerHistory(k1, [], {
    now: ctx.now, genesisEpubBindings: [{ ...binding, epub: wrappingKey(7) }],
  });
  assert.equal(forged.value.bindingEpub, null);

  // Even a correctly signed, predated binding cannot be proven older than the rotation.
  const first = ids.resolveOwnerHistory(k1, [chain[0]], { now: ctx.now, genesisEpubBindings });
  assert.equal(first.ok, true);
  assert.equal(first.value.bindingEpub, null);
  assert.deepEqual(first.value.head, { minSeq: 1, headSeq: 1, headId: ids.ownerRotateId(chain[0]) });

  const options = { now: ctx.now, floor: first.value.head, genesisEpubBindings };
  const extended = ids.resolveOwnerHistory(k1, [chain[1], chain[0]], options);
  assert.equal(extended.ok, true);
  assert.equal(extended.value.currentKey, k3);
  assert.equal(extended.value.head.headId, ids.ownerRotateId(chain[1]));
  assert.deepEqual(ids.historyState(k1, extended.value.rotations, at + 10, ctx.now),
    { key: k1, currentKey: k3, retainedLinks: [] });
  assert.deepEqual(ids.historyState(k1, extended.value.rotations, at + 11, at + 19),
    { key: k2, currentKey: k2, retainedLinks: null });
  assert.equal(ids.resolveOwnerHistory(k1, [], options).reason, 'bad-sequence');

  const fork = signedOwnerRotate(unsignedOwnerRotate(k1, 1, k1, kAlice, ids.OWNER_CHAIN_GENESIS_PREV_ID, at + 10), 1, 7);
  assert.equal(ids.resolveOwnerHistory(k1, [fork], options).reason, 'bad-sequence');
  assert.equal(extended.value.bindingEpub, null);
  assert.equal(initial.value.head.headId, ids.OWNER_CHAIN_GENESIS_PREV_ID);
});

test('typed object and grant signers produce the existing verifier wire signatures', () => {
  const object = ids.mintObjectId('room', k1).value;
  const objectRow = { object, owner: k1, issuedAt: ctx.now };
  const grant = { ...objectRow, accessor: kAlice, stated: 1, from: at, until: ctx.now + 50, hamState: 1 };
  const cancellation = { ...grant, stated: 0 };
  for (const [signer, verify, row] of [
    [ids.signOwnerObjectRecord, ids.verifyOwnerObjectRecord, objectRow],
    [ids.signOwnerSeeGrant, ids.verifyOwnerSeeGrant, grant],
    [ids.signOwnerPostGrant, ids.verifyOwnerPostGrant, cancellation],
  ]) {
    const signed = signer(row, secret(4), k3);
    assert.equal(signed.ok, true);
    assert.equal(verify(signed.value, chain, ctx).value.key, k3);
    assert.equal(signer(row, secret(1), k3).reason, 'bad-key');
    assert.equal(verify({ ...signed.value, issuedAt: ctx.now - 1 }, chain, ctx).reason, 'bad-signature');
  }
  const signedSee = ids.signOwnerSeeGrant(grant, secret(4), k3).value;
  assert.equal(ids.verifyOwnerPostGrant(signedSee, chain, ctx).reason, 'bad-signature');
  assert.equal(ids.signOwnerObjectRecord({ ...objectRow, owner: kOther }, secret(4), k3).reason, 'bad-record');
});

function receiptEvidence(owner, purpose, payload, sig, acceptedAt) {
  const audience = 'forum-test';
  const bytes = ids.ownerAcceptanceReceiptBytes(audience, owner, purpose, payload, sig, acceptedAt);
  assert.equal(bytes.ok, true);
  return { observerKey: kOther, audience, receipt: { acceptedAt, sig: signScalar(bytes.value, 9) } };
}

test('historical acceptance binds the signed content, audience and full owner chain', () => {
  const payload = utf8('archived discussion');
  const purpose = 'forum-discussion-v1';
  const sig = signScalar(ids.ownerSignOffBytes(k1, purpose, payload).value, 1);
  const evidence = receiptEvidence(k1, purpose, payload, sig, at + 9);
  assert.equal(ids.verifyOwnerSignOff(k1, chain, ctx, purpose, payload, sig).reason, 'retired-key');
  assert.deepEqual(ids.verifyOwnerSignOffAt(k1, chain, ctx, purpose, payload, sig, evidence),
    { ok: true, value: { key: k1, mode: 'owner-chain' } });
  assert.equal(ids.verifyOwnerSignOffAt(k1, chain, ctx, purpose, payload, sig,
    { ...evidence, audience: 'other-scope' }).reason, 'bad-attestation');
  assert.equal(ids.verifyOwnerSignOffAt(k1, chain, ctx, purpose, utf8('edited discussion'), sig, evidence).reason, 'bad-attestation');
  assert.equal(ids.verifyOwnerSignOffAt(k1, chain, ctx, purpose, payload, sig,
    { ...evidence, receipt: { ...evidence.receipt, acceptedAt: at + 8 } }).reason, 'bad-attestation');
  assert.equal(ids.verifyOwnerSignOffAt(k1, chain, ctx, purpose, payload, sig,
    { ...evidence, observerKey: k1 }).reason, 'untrusted-issuer');
  assert.equal(ids.verifyOwnerSignOffAt(k1, [chain[0]], { ...ctx, headSeq: 2, headId: ids.ownerRotateId(chain[1]) },
    purpose, payload, sig, evidence).reason, 'bad-sequence');
});

test('historical acceptance selects the key at the observation time', () => {
  const payload = utf8('middle key discussion');
  const purpose = 'forum-discussion-v1';
  const sig = signScalar(ids.ownerSignOffBytes(k1, purpose, payload).value, 2);
  for (const [acceptedAt, expected] of [[at + 9, 'bad-signature'], [at + 10, 'rotation-boundary'],
    [at + 15, 'owner-chain'], [at + 20, 'rotation-boundary'], [at + 21, 'bad-signature'], [ctx.now + 1, 'bad-attestation']]) {
    const result = ids.verifyOwnerSignOffAt(k1, chain, ctx, purpose, payload, sig, receiptEvidence(k1, purpose, payload, sig, acceptedAt));
    assert.equal(result.ok ? result.value.mode : result.reason, expected);
  }
});

test('typed historical rows preserve the grant and its cancellation', () => {
  const object = ids.mintObjectId('room', k1).value;
  const purpose = 'sociacl-see-grant-v2';
  const grant = { owner: k1, object, accessor: k2, stated: 1, from: at, until: at + 200, hamState: 0, issuedAt: at + 2 };
  const cancel = { ...grant, stated: 0, hamState: 1, issuedAt: at + 5 };
  function withReceipt(row, acceptedAt) {
    const bytes = ids.seeGrantBytes(row);
    const sig = signScalar(ids.ownerSignOffBytes(k1, purpose, bytes).value, 1);
    return { row: { ...row, sig }, evidence: receiptEvidence(k1, purpose, bytes, sig, acceptedAt) };
  }
  const granted = withReceipt(grant, at + 3);
  const canceled = withReceipt(cancel, at + 6);
  const results = [granted, canceled].map(({ row, evidence }) => ids.verifyOwnerSeeGrant(row, chain, ctx, k1, evidence));
  assert.ok(results.every(result => result.ok));
  assert.deepEqual(results.map(result => [result.value.grant.stated, result.value.grant.hamState]), [[1, 0], [0, 1]]);
  assert.equal(ids.verifyOwnerSeeGrant(canceled.row, chain, ctx, k1).reason, 'retired-key');
  assert.equal(ids.verifyOwnerSeeGrant(granted.row, chain, ctx, k2, granted.evidence).reason, 'bad-record');
  assert.equal(ids.verifyOwnerSeeGrant(canceled.row, chain, ctx, k1, granted.evidence).reason, 'bad-attestation');
  assert.equal(ids.verifyOwnerSignOffAt(k1, chain, ctx, purpose, ids.seeGrantBytes(grant), granted.row.sig, granted.evidence).reason, 'bad-record');
});
