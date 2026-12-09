import assert from 'node:assert/strict';
import { generateKeyPairSync, verify } from 'node:crypto';
import test from 'node:test';
import { forumPrincipalFromKey, forumPrincipalKey, isForumSigningKey, isForumSignature, readForumSignature, signForumRecord } from '../src/forum-signatures.js';
import { lp } from '../src/util.js';

function signer(curve) {
  const {privateKey, publicKey} = generateKeyPairSync('ec', {namedCurve:curve});
  const {x,y,d} = privateKey.export({format:'jwk'});
  return {publicKey, pair:{pub:x+'.'+y,priv:d}};
}
test('P-384 forum records bind the signer, domain and exact JSON text', () => {
  const {publicKey, pair} = signer('secp384r1');
  const record = {message:'hello.世界',round:1};
  const envelope = signForumRecord(record,pair);
  assert.equal(isForumSigningKey(pair.pub),true);
  assert.equal(forumPrincipalFromKey(forumPrincipalKey(pair.pub)),pair.pub);
  assert.ok(isForumSignature(envelope));
  const payload = JSON.stringify(record);
  const raw = Buffer.from(envelope.split('.')[4],'base64url');
  assert.equal(raw.length,96);
  assert.ok(verify('sha384',lp(['sociacl-forum-signature-v1/ES384',pair.pub,payload]),
    {key:publicKey,dsaEncoding:'ieee-p1363'},raw));
  assert.deepEqual(readForumSignature(envelope,pair.pub),record);
  assert.equal(readForumSignature(envelope.replace('hello','Hello'),pair.pub),null);
  assert.equal(readForumSignature(envelope,signer('secp384r1').pair.pub),null);
  assert.equal(readForumSignature(signForumRecord('challenge',pair),pair.pub),'challenge');
});
test('P-256 and legacy SEA envelopes are refused', () => {
  const old = signer('prime256v1').pair;
  const pair = signer('secp384r1').pair;
  assert.equal(isForumSigningKey(old.pub),false);
  assert.equal(signForumRecord('challenge',old),null);
  assert.equal(signForumRecord('challenge',{...pair,pub:old.pub}),null);
  assert.equal(readForumSignature(signForumRecord('challenge',pair),old.pub),null);
  assert.equal(readForumSignature('SEA{"m":"challenge","s":"legacy"}',pair.pub),null);
});
