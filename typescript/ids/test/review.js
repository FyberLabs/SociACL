import { test } from 'node:test';
import { p256, p384 } from '@noble/curves/nist.js';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as ids from '../src/index.js';
const f=JSON.parse(readFileSync(new URL('../../../vectors/ids/records.json',import.meta.url),'utf8'));
const ctx={...f.context,links:new Map(f.context.links),pinnedIss:new Set(f.context.pinnedIss),history:(p,at,until)=>({ok:true,value:ids.historyState(p,[],at,until)})};
const rotation=f.accept.find(c=>c.name==='wallet-rotate').input;
test('hostile link-map values and retained-link arrays never run getters',()=>{
  let reads=0;
  const hostile={get issuedAt(){reads++;throw Error('getter');},get principal(){reads++;throw Error('getter');}};
  for(const raw of [hostile,new Proxy({},{ownKeys(){throw Error('proxy');}})]) {
    const links=new Map([[rotation.authorizer.link,raw]]);
    assert.deepEqual(ids.prepareRetainedLinksNow([rotation.authorizer.link],{...ctx,links}),{ok:false,reason:'missing-history'});
    assert.deepEqual(ids.verifyRotate(rotation,ctx.currentKey,{...ctx,links}),{ok:false,reason:'missing-history'});
    const r=ids.resolveCurrentKey(ctx.genesis,[rotation],{...ctx,links});
    assert.equal(r.ok,false);assert.equal(r.reason,'missing-history');assert.equal(r.diagnostics[0].reason,'missing-history');assert.equal('value' in r,false);
  }
  const retained=[];Object.defineProperty(retained,0,{get(){reads++;throw Error('getter');}});
  assert.deepEqual(ids.signingBytes({...rotation,retainedLinks:retained}),{ok:false,reason:'bad-record'});
  const revoked=Proxy.revocable([],{});revoked.revoke();
  assert.deepEqual(ids.signingBytes({...rotation,retainedLinks:revoked.proxy}),{ok:false,reason:'bad-record'});
  assert.equal(reads,0);
});
test('runtime collection checks and explicit verifier history',()=>{
  assert.throws(()=>ids.objectSoul('acl','room_'+'00'.repeat(16)),/collection/);
  const w=f.accept.find(c=>c.name==='wallet').input;
  assert.deepEqual(ids.verifyWalletLink(w,ctx.jwks,ctx.policy,ctx.now),{ok:false,reason:'missing-history'});
  assert.deepEqual(ids.verifyRotate(rotation,ctx.currentKey,{...ctx,history:undefined}),{ok:false,reason:'missing-history'});
});

test('optional revoke witness never invokes getters and historical apis stay witness-only',()=>{
  const offline=f.accept.find(c=>c.name==='offline-current-key-revoke').input;
  const w=f.accept.find(c=>c.name==='wallet').input;
  let reads=0;
  const hostile={...offline};Object.defineProperty(hostile,'attest',{enumerable:true,get(){reads++;throw Error('getter');}});
  assert.deepEqual(ids.verifyRevokeNow(hostile,ctx.currentKey,ctx.now),{ok:false,reason:'bad-record'});
  const result=ids.resolveWalletLinkNow(w.address,[w],[hostile],ctx);
  assert.equal(result.ok,true);assert.deepEqual(result.diagnostics.map(d=>d.reason),['bad-record']);
  assert.equal(reads,0);
  const historical=ids.resolveWalletLink(w.address,[w],[offline],{...ctx,present:true});
  assert.equal(historical.ok,true);assert.deepEqual(historical.diagnostics.map(d=>d.reason),['bad-attestation']);
  assert.equal(ids.verifyRotate(rotation,ctx.currentKey,{...ctx,revocations:[offline],present:true}).ok,true);
  const present=ids.resolveWalletLinkNow(w.address,[w],[offline],ctx);
  assert.equal(present.ok,false);assert.equal(present.reason,'revoked-link');
});

test('damaged duplicate rotation proof getters cannot run or veto a valid copy',()=>{
  let reads=0;
  const damaged={...rotation,authorizer:{...rotation.authorizer,siwe:{
    get message(){reads++;throw Error('getter');},signature:'0x'+'00'.repeat(65),
  }}};
  for(const copies of [[damaged,rotation],[rotation,damaged]]) {
    const r=ids.resolveCurrentKey(ctx.genesis,copies,ctx);
    assert.equal(r.ok,true);assert.equal(r.value.currentKey,rotation.nextKey);
    assert.deepEqual(r.diagnostics.map(d=>d.reason),['missing-history']);
    assert.deepEqual(r.value.rotations,[rotation]);
  }
  assert.equal(reads,0);
});

test('future retained links fail before consulting history, regardless of skew',()=>{
  for (const name of ['wallet','oidc']) {
    const link=f.accept.find(c=>c.name===name).input;
    const id=ids.linkId(link).value;
    let calls=0;
    const future={...ctx,now:link.issuedAt-1,policy:{...ctx.policy,clockSkewSeconds:60},links:new Map([[id,link]]),history(){calls++;throw Error('future link reached history');}};
    assert.deepEqual(ids.prepareRetainedLinksNow([id],future),{ok:false,reason:'future-record'});
    assert.equal(calls,0);
  }
});

test('direct rotation verifiers bound every context collection before history lookup',()=>{
  const oversized=Array.from({length:1025},()=>({}));
  for (const patch of [
    {links:new Map(oversized.map((row,index)=>[String(index),row]))},
    {revocations:oversized},
    {genesisEpubBindings:oversized},
  ]) {
    const bounded={...ctx,...patch,history(){throw Error('oversized input reached history');}};
    for (const verify of [ids.verifyRotate,ids.verifyRotationRequest]) {
      assert.deepEqual(verify(rotation,ctx.currentKey,bounded),{ok:false,reason:'too-long'});
    }
  }
});

test('v4 proof getters cannot restore a retired key or veto its verified copy',()=>{
  const v4=f.accept.find(c=>c.name==='rotate-v3-resolve').input[0];
  let reads=0;
  const damaged={...v4,authorizer:{...v4.authorizer,siwe:{
    get message(){reads++;throw Error('getter');},signature:'0x'+'00'.repeat(65),
  }}};
  const missing=ids.resolveCurrentKey(ctx.genesis,[damaged],ctx);
  assert.equal(missing.ok,false);assert.equal(missing.reason,'missing-history');
  assert.equal('value' in missing,false);
  for(const copies of [[damaged,v4],[v4,damaged]]) {
    const r=ids.resolveCurrentKey(ctx.genesis,copies,ctx);
    assert.equal(r.ok,true);assert.equal(r.value.currentKey,v4.nextKey);
    assert.deepEqual(r.diagnostics.map(d=>d.reason),['missing-history']);
  }
  assert.equal(reads,0);
});

test('rotation attestation capacity is bounded without enlarging wallet proofs',()=>{
  const large={...rotation,attest:'a'.repeat(128*1024)};
  assert.equal(ids.verifyRotate(large,ctx.currentKey,ctx).reason,'bad-attestation');
  assert.equal(ids.verifyRotate({...large,attest:large.attest+'a'},ctx.currentKey,ctx).reason,'too-long');
  const wallet=f.accept.find(c=>c.name==='wallet').input;
  assert.equal(ids.verifyWalletLink({...wallet,attest:'a'.repeat(16385)},ctx.jwks,ctx.policy,ctx.now,
    ids.historyState(wallet.principal,[],wallet.issuedAt,ctx.now)).reason,'too-long');
});

test('a large correctly signed rotation witness retains normal verification',()=>{
  const scalar=new Uint8Array(48);scalar[47]=7;
  const pub=p384.getPublicKey(scalar,false),b64=value=>Buffer.from(value).toString('base64url');
  const key={kid:'capacity-test',kty:'EC',crv:'P-384',x:b64(pub.slice(1,49)),y:b64(pub.slice(49)),
    notBefore:0,notAfter:Number.MAX_SAFE_INTEGER};
  const claims=Buffer.from(rotation.attest.split('.')[1],'base64url').toString('utf8');
  const message=b64(JSON.stringify({alg:'ES384',kid:key.kid,typ:'JWT'}))+'.'+b64(claims+' '.repeat(20000));
  const attest=message+'.'+b64(p384.sign(new TextEncoder().encode(message),scalar,{prehash:true,format:'compact'}));
  assert.ok(attest.length>16384&&attest.length<128*1024);
  assert.ok(ids.verifyRotate({...rotation,attest},ctx.currentKey,{...ctx,jwks:{keys:[...ctx.jwks.keys,key]}}).ok);
  assert.equal(ids.verifyRotate({...rotation,attest:attest.slice(0,-5)+'AAAAA'},ctx.currentKey,
    {...ctx,jwks:{keys:[...ctx.jwks.keys,key]}}).ok,false);
});
