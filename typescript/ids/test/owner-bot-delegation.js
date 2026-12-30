import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { p384 } from '@noble/curves/nist.js';
import * as ids from '../src/index.js';
const fixture = JSON.parse(readFileSync(new URL('../../../vectors/ids/records.json', import.meta.url), 'utf8'));
const secret = n => Uint8Array.from([...Array(47).fill(0), n]);
const principal = n => ids.principalFromSec1(p384.getPublicKey(secret(n), false)).value;
const owner = principal(1), agent = principal(2), now = fixture.context.now;
const bot = 'a1111111-1111-4111-8111-111111111111';
const ctx = { ...fixture.context, links: new Map(), pinnedIss: new Set(fixture.context.pinnedIss),
  history: (p, at, until) => ({ ok: true, value: ids.historyState(p, [], at, until) }) };
const b64 = b => Buffer.from(b).toString('base64url');
const sign = (bytes, n = 1) => b64(p384.sign(bytes, secret(n), { prehash: true, lowS: true, format: 'compact' }));
function grant(overrides = {}) {
  const row = { v: 1, principal: owner, bot, agent, assurance: 'bound', audience: 'https://s3r.ch',
    scopes: ['forum:read', 'turn:allocate'], nonce: 'ab'.repeat(32), issuedAt: now - 10, expiresAt: now + 300, ...overrides };
  return { ...row, sig: sign(ids.ownerBotDelegationBytes({ ...row, agent: row.agent ?? null })) };
}
const request = { principal: owner, bot, audience: 'https://s3r.ch', scopes: ['forum:read'], revocations: [] };
const verify = (row, req = request, context = ctx) => ids.verifyOwnerBotDelegation(row, [], context, req);

test('owner-signed (owner, bot) delegation permits only the specified owner, bot, audience and exact scopes', () => {
  const row = grant(); assert.equal(verify(row).ok, true);
  assert.equal(verify(row).value.assurance, 'bound');
  for (const change of [{ bot: 'b2222222-2222-4222-8222-222222222222' }, { principal: principal(3) },
    { audience: 'https://other.example' }, { scopes: ['forum:write'] }, { scopes: ['forum'] },
    { scopes: ['*'] }, { scopes: [] }]) {
    assert.equal(verify(row, { ...request, ...change }).ok, false);
  }
});
test('expiry, future issuance, wrong signing key and signature domain fail closed', () => {
  assert.equal(verify(grant({ expiresAt: now })).reason, 'expired');
  assert.equal(verify(grant({ issuedAt: now + 1 })).reason, 'future-record');
  const row = grant(), bytes = ids.ownerBotDelegationBytes({ ...row, agent, assurance: 'bound' });
  assert.equal(verify({ ...row, sig: sign(bytes, 2) }).reason, 'bad-signature');
  assert.equal(verify({ ...row, sig: sign(new TextEncoder().encode(JSON.stringify(row))) }).reason, 'bad-signature');
  assert.equal(ids.parseOwnerBotDelegation(grant({ expiresAt: now + 86400 })).ok, false);
});
test('authenticated revocation denies and missing or invalid revocation history never allows', () => {
  const row = grant(), id = ids.parseOwnerBotDelegation(row).value.id;
  const r = { v: 1, principal: owner, delegationId: id, issuedAt: now - 1 };
  const rev = { ...r, sig: sign(ids.ownerBotRevocationBytes(r)) };
  assert.equal(verify(row, { ...request, revocations: [rev] }).reason, 'revoked-link');
  assert.equal(verify(row, { ...request, revocations: undefined }).reason, 'missing-history');
  assert.equal(verify(row, { ...request, revocations: [{ ...rev, sig: sign(ids.ownerBotRevocationBytes(r), 2) }] }).ok, false);
  const unrelated = { ...r, delegationId: 'cd'.repeat(32) };
  assert.equal(verify(row, { ...request, revocations: [{ ...unrelated, sig: sign(ids.ownerBotRevocationBytes(unrelated)) }] }).ok, true);
  assert.equal(verify(row, { ...request, revocations: [{ ...rev, principal: agent }] }).reason, 'owner-mismatch');
});
test('strict records reject alternate origins, wildcard/duplicate scopes, aliases and getters', () => {
  const row = grant();
  for (const change of [{ audience: 'http://localhost:8080' }, { audience: 'https://s3r.ch/' },
    { scopes: ['*'] }, { scopes: ['forum:read', 'forum:read'] }, { scopes: ['turn:allocate', 'forum:read'] },
    { principal: '0x' + '11'.repeat(20) }, { agent: owner }, { extra: true }, { nonce: 'AB'.repeat(32) },
    { issuedAt: -0 }, { assurance: 'BOUND' }, { bot: 'Bad_Bot' }, { assurance: 'owner-fallback', agent }]) {
    assert.equal(ids.parseOwnerBotDelegation({ ...row, ...change }).ok, false);
  }
  const fallback = grant({ assurance: 'owner-fallback' }); delete fallback.agent;
  fallback.sig = sign(ids.ownerBotDelegationBytes({ ...fallback, agent: null, assurance: 'owner-fallback' }));
  const out = verify(fallback);
  assert.equal(out.ok, true);
  assert.equal(out.value.assurance, 'owner-fallback');
  assert.notEqual(out.value.assurance, 'bound');
});
test('shared consume vector locks domain, encoding, ID and owner signatures', () => {
  const v = JSON.parse(readFileSync(new URL('../../../vectors/owner-bot-delegation/v1.json', import.meta.url), 'utf8'));
  const parsed = ids.parseOwnerBotDelegation(v.record); assert.equal(parsed.ok, true);
  assert.equal(Buffer.from(parsed.value.bytes).toString('hex'), v.signingBytesHex);
  assert.equal(parsed.value.id, v.id);
  assert.equal(ids.verifyKeySignature(v.record.principal, v.record.sig, parsed.value.bytes).ok, true);
  const rev = ids.parseOwnerBotRevocation(v.revocation); assert.equal(rev.ok, true);
  assert.equal(Buffer.from(rev.value.bytes).toString('hex'), v.revocationBytesHex);
  assert.equal(ids.verifyKeySignature(v.record.principal, v.revocation.sig, rev.value.bytes).ok, true);
});
test('owner rotation prevents reuse of an old-key delegation', () => {
  const rotation = fixture.accept.find(c => c.name === 'wallet-rotate').input;
  const context = { ...ctx, links: new Map(fixture.context.links) };
  const row = grant({ issuedAt: rotation.issuedAt - 1, expiresAt: ctx.now + 100 });
  const verified = ids.verifyOwnerBotDelegation(row, [rotation], context, request);
  assert.equal(verified.ok, false);
  assert.equal(verified.reason, 'unwitnessed-retired-key');
});
test('retained old revocations do not block a new delegation after owner rotation', () => {
  const rotation = fixture.accept.find(c => c.name === 'wallet-rotate').input;
  const context = { ...ctx, links: new Map(fixture.context.links) };
  const old = grant({ issuedAt: rotation.issuedAt - 3, expiresAt: ctx.now + 100 });
  const rev = { v: 1, principal: owner, delegationId: ids.parseOwnerBotDelegation(old).value.id, issuedAt: rotation.issuedAt - 2 };
  const cancelled = { ...rev, sig: sign(ids.ownerBotRevocationBytes(rev)) };
  const freshBody = { v: 1, principal: owner, bot: 'c3333333-3333-4333-8333-333333333333', agent: principal(3),
    assurance: 'bound', audience: 'https://s3r.ch', scopes: ['forum:read'], nonce: 'ef'.repeat(32),
    issuedAt: rotation.issuedAt + 1, expiresAt: ctx.now + 100 };
  const fresh = { ...freshBody, sig: sign(ids.ownerBotDelegationBytes({ ...freshBody, agent: principal(3) }), 2) };
  const req = { ...request, bot: freshBody.bot, scopes: ['forum:read'], revocations: [cancelled] };
  const check = (rs) => ids.verifyOwnerBotDelegation(fresh, [rotation], context, { ...req, revocations: rs });
  assert.equal(check([cancelled]).ok, true);
  const attack = { ...rev, delegationId: ids.parseOwnerBotDelegation(fresh).value.id };
  assert.equal(check([{ ...attack, sig: sign(ids.ownerBotRevocationBytes(attack)) }]).ok, false);
});
test('parsed owner-fallback delegations remain verifiable without an agent field', () => {
  const fallback = grant({ assurance: 'owner-fallback' }); delete fallback.agent;
  fallback.sig = sign(ids.ownerBotDelegationBytes({ ...fallback, agent: null, assurance: 'owner-fallback' }));
  const parsed = ids.parseOwnerBotDelegation(fallback);
  assert.equal(parsed.ok, true);
  assert.equal('agent' in parsed.value.delegation, false);
  const slugBot = 'codex-bot';
  const slugReq = { principal: owner, bot: slugBot, audience: 'https://s3r.ch', scopes: ['forum:read'], revocations: [] };
  const slugBody = { v: 1, principal: owner, bot: slugBot, assurance: 'owner-fallback', audience: 'https://s3r.ch',
    scopes: ['forum:read'], nonce: 'ef'.repeat(32), issuedAt: now - 10, expiresAt: now + 300 };
  const slugRow = { ...slugBody, sig: sign(ids.ownerBotDelegationBytes({ ...slugBody, agent: null })) };
  const slugParsed = ids.parseOwnerBotDelegation(slugRow);
  assert.equal(ids.verifyOwnerBotDelegation(slugParsed.value.delegation, [], ctx, slugReq).ok, true);
  assert.equal(ids.verifyOwnerBotDelegation(parsed.value.delegation, [], ctx, request).ok, true);
  assert.equal(ids.parseOwnerBotDelegation({ ...slugRow, agent }).ok, false);
});
test('parsed keyless bound delegations remain verifiable', () => {
  const body = { v: 1, principal: owner, bot, assurance: 'bound', audience: 'https://s3r.ch',
    scopes: ['forum:read'], nonce: 'cd'.repeat(32), issuedAt: now - 10, expiresAt: now + 300 };
  const row = { ...body, sig: sign(ids.ownerBotDelegationBytes({ ...body, agent: null })) };
  const parsed = ids.parseOwnerBotDelegation(row);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.value.delegation.agent, null);
  assert.equal(ids.verifyOwnerBotDelegation(parsed.value.delegation, [], ctx, request).ok, true);
});
test('owner-chain mode applies rollback and rotation to delegations and revocations', () => {
  const rotation = { v: 1, kind: 'owner-rotate', principal: owner, seq: 1, prevKey: owner, nextKey: principal(4),
    prevId: ids.OWNER_CHAIN_GENESIS_PREV_ID, issuedAt: now - 20 };
  const bytes = ids.ownerRotateBytes(rotation);
  const signed = { ...rotation, prevSig: sign(bytes), nextSig: sign(bytes, 4) };
  const context = { mode: 'owner-chain', now, floor: { minSeq: 1, headSeq: 1, headId: ids.ownerRotateId(signed) } };
  const current = grant();
  current.sig = sign(ids.ownerBotDelegationBytes({ ...current, agent, assurance: 'bound' }), 4);
  const prior = grant({ issuedAt: now - 25 });
  const verifyChain = (row, revocations = [], rotations = [signed]) =>
    ids.verifyOwnerBotDelegation(row, rotations, context, { ...request, revocations });
  assert.equal(verifyChain(current).ok, true);
  assert.equal(verifyChain(prior).reason, 'unwitnessed-retired-key');
});