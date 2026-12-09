import { grantSoul, membershipSoul, objectSetSoul, parsePrincipalId, parseObjectId, mintObjectId } from '../src/index.js';
// @ts-expect-error Unparsed strings cannot cross the core boundary.
grantSoul('a', 'b', 'c');
// @ts-expect-error Unparsed strings cannot cross the core boundary.
membershipSoul('a', 'same-group', 'b', 'c');
// @ts-expect-error Unparsed strings cannot cross the core boundary.
objectSetSoul('a', 'b', 'same-group', 'c');
const p = parsePrincipalId('untrusted');
const o = parseObjectId('untrusted');
if (p.ok && o.ok) {
  grantSoul(p.value, o.value, p.value);
  // @ts-expect-error Membership predicates are only same-group and named-circle.
  membershipSoul(p.value, 'nope', o.value, p.value);
  objectSetSoul(p.value, o.value, 'same-group', o.value);
  // @ts-expect-error Object-set predicates are only same-group and named-circle.
  objectSetSoul(p.value, o.value, 'nope', o.value);
}
const minted = p.ok ? mintObjectId('room', p.value) : p;
if (p.ok && minted.ok) grantSoul(p.value, minted.value, p.value);
import { verifyWalletLink, verifyRotate, resolveWalletLink, type ResolutionContext } from '../src/index.js';
declare const ctx: ResolutionContext;
// @ts-expect-error Wallet verification must receive an authenticated signing key.
verifyWalletLink({},ctx.jwks,ctx.policy,ctx.now);
// @ts-expect-error Resolution context must include an authenticated history resolver.
const missingHistory: ResolutionContext = {jwks:ctx.jwks,links:ctx.links,now:ctx.now,policy:ctx.policy};

import { verifyWitnessPolicyEnvelope, type WitnessPolicy } from '../src/index.js';
const policyResult = verifyWitnessPolicyEnvelope('{}', 'independently pinned root', 'deployment', 1700000000);
if (policyResult.ok) {
  const policy: WitnessPolicy = policyResult.value;
  // @ts-expect-error Authenticated output is immutable.
  policy.revision = 0;
}

import { advanceWitnessPolicy, type WitnessPolicyState } from '../src/index.js';
const transition = advanceWitnessPolicy('{}', null, '', 'deployment', 7, 1700000000);
if (transition.ok) {
  const saved: WitnessPolicyState = transition.value;
  // @ts-expect-error A consumer cannot erase retained removal history.
  saved.history[0].removed = false;
}

import { verifyWitnessCheckpoint, type WitnessCheckpointExpectations, type WitnessCheckpoint } from '../src/index.js';
declare const checkpointContext: WitnessCheckpointExpectations;
const checkpointResult = verifyWitnessCheckpoint('{}', '{}', checkpointContext);
if (checkpointResult.ok) {
  const checkpoint: WitnessCheckpoint = checkpointResult.value;
  // @ts-expect-error Authenticated history is immutable.
  checkpoint.state.history[0].removed = false;
}
// @ts-expect-error All independently trusted request bindings are mandatory.
verifyWitnessCheckpoint('{}', '{}', {root: '', audience: '', now: 1});

import { advanceWitnessCheckpoint } from '../src/index.js';
const advancedCheckpoint = advanceWitnessCheckpoint('{}', '{}', '{}', checkpointContext);
if (advancedCheckpoint.ok) {
  // @ts-expect-error Returned reconciled history is immutable.
  advancedCheckpoint.value.state.history[0].removed = false;
}

import { wrapItemDekToReaders, openItemDekReaderWrap, type ItemReaderWrap } from '../src/index.js';
declare const itemWrap: ItemReaderWrap;
void wrapItemDekToReaders(new Uint8Array(32), {}, [], []);
void openItemDekReaderWrap(itemWrap, '', '', {});
// @ts-expect-error Wrapped routing metadata is immutable.
itemWrap.revisionId = 'changed';
// @ts-expect-error The expected current authorization context is mandatory.
void openItemDekReaderWrap(itemWrap, '', '');

import { resolveOwnerHistory, signOwnerObjectRecord, signOwnerSeeGrant, signOwnerPostGrant } from '../src/owner-chain.js';
import { historyState, verifyAgentDelegation } from '../src/index.js';
if (p.ok && o.ok) {
  const now = 1_700_000_000;
  const owner = resolveOwnerHistory(p.value, [], { now, genesisEpubBindings: [] });
  if (owner.ok) {
    const { currentKey, head, rotations } = owner.value;
    historyState(p.value, rotations, now, now);
    verifyAgentDelegation({}, rotations, { mode: 'owner-chain', now, floor: head },
      { audience: 'https://s3r.ch', agent: p.value, scopes: ['forum:read'], revocations: [] });
    const scalar = new Uint8Array(32);
    const row = { object: o.value, owner: p.value, issuedAt: now };
    signOwnerObjectRecord(row, scalar, currentKey);
    const grant = { ...row, accessor: p.value, stated: 1 as const, from: now, until: now, hamState: now };
    signOwnerSeeGrant(grant, scalar, currentKey);
    signOwnerPostGrant(grant, scalar, currentKey);
    // @ts-expect-error The signing key must be a validated principal.
    signOwnerPostGrant(grant, scalar, 'unparsed');
  }
}
