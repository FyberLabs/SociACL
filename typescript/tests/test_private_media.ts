// Signature and native transcript contracts: CI only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { signPrivateMediaGrant, signPrivateMediaEpoch, signPrivateMediaFinalization, signPrivateMediaStatus, signPrivateMediaDeletion, signPrivateMediaGroupConfig } from '../contract/private-media.ts';
const {p:owner,p2:other,obj} = JSON.parse(readFileSync(new URL('../ids/test/test-keys.json',import.meta.url),'utf8'));
const object=String(obj).replace('room_','media_'), scalar=new Uint8Array(48);scalar[47]=1;
const deletionDraft={tenant:'11111111-1111-4111-8111-111111111111',object,owner,objectVersion:3,fence:'a'.repeat(64),issuedAt:1000,expiresAt:61000};
const claims={object,owner,accessor:owner,from:0,until:7200000,stated:1,epoch:1,grantRevision:1,itemCiphertextDigest:'a'.repeat(64)};
const snapshot={entries:[{accessor:owner,grantRevision:1,stated:1,from:0,until:7200000,scope:'direct',setId:'',hamState:0}]};
const draft={object,previousEpoch:0,epoch:1,deviceId:'browser',keyCommitment:'b'.repeat(64),settleWindowMs:3600000};
const epoch=signPrivateMediaEpoch(draft,snapshot,scalar,owner);
const groupSnapshot={entries:[...snapshot.entries,{accessor:other,grantRevision:1,stated:1,from:0,until:7200000,
  scope:'same-group',setId:object.replace('media_','set_'),hamState:3}].sort((a,b)=>a.accessor<b.accessor?-1:1),
  objectSet:{predicate:'same-group',setId:object.replace('media_','set_'),stated:1,hamState:5}};
const groupPolicies=['same-group','named-circle'].map(predicate=>signPrivateMediaGroupConfig({owner,
  setId:object.replace('media_','set_'),predicate,settleWindowMs:3600000,configRevision:2},scalar,owner));
const groupEpoch=signPrivateMediaEpoch(draft,groupSnapshot,scalar,owner);
const groupFinalization=signPrivateMediaFinalization({object,previousEpoch:0,epoch:1,revisionId:groupEpoch.manifest.revisionId,
  candidateRevisionIds:[groupEpoch.manifest.revisionId],previousFinalizationId:''},scalar,owner);
const finalDraft={object,previousEpoch:0,epoch:1,revisionId:epoch.manifest.revisionId,candidateRevisionIds:[epoch.manifest.revisionId],previousFinalizationId:''};
const statusDraft={object,epoch:1,revisionId:epoch.manifest.revisionId,accessor:owner,grantRevision:1,stated:1,signedAt:3601000,maxAgeMs:60000,zookie:{object,objectVersion:3,snapshotHash:epoch.manifest.aclSnapshot}};
test('browser producers preserve drafts and caller-held keys',()=>{
  const held=scalar.slice(),input=structuredClone(claims);
  const grant=signPrivateMediaGrant(claims,scalar,owner);
  assert.deepEqual(grant.claims,input);assert.deepEqual(claims,input);assert.deepEqual(scalar,held);
  assert.match(grant.proof.signature,/^[0-9a-f]{192}$/);
  const finalization=signPrivateMediaFinalization(finalDraft,scalar,owner);
  const status=signPrivateMediaStatus(statusDraft,scalar,owner);
  if(process.env.PRIVATE_MEDIA_VECTOR)writeFileSync(process.env.PRIVATE_MEDIA_VECTOR,JSON.stringify({owner,object,grant,
    cancel:signPrivateMediaGrant({...claims,stated:0,grantRevision:2},scalar,owner),epoch,finalization,status,groupEpoch,groupFinalization,groupPolicies,deletion:signPrivateMediaDeletion(deletionDraft,scalar,owner)}));
});
test('grant fields, key mismatch and accessors reject before signing',()=>{
  for(const change of [{epoch:0},{grantRevision:0},{from:7200000},{until:-1},{until:-0},{stated:2},{stated:-0},{owner:'bad'},
    {accessor:'bad'},{object:'room_bad'},{itemCiphertextDigest:'bad'},{extra:true},{epoch:Number.NaN},{epoch:2**54}])
    assert.throws(()=>signPrivateMediaGrant({...claims,...change},scalar,owner));
  assert.throws(()=>signPrivateMediaGrant(claims,scalar,other));
  assert.throws(()=>signPrivateMediaGrant(claims,new Uint8Array(32),owner));
  assert.throws(()=>signPrivateMediaGrant(null,scalar,owner));
  let reads=0;const hostile={...claims};Object.defineProperty(hostile,'owner',{get(){reads++;return owner;}});
  assert.throws(()=>signPrivateMediaGrant(hostile,scalar,owner));assert.equal(reads,0);
  assert.throws(()=>signPrivateMediaGrant({...claims,[Symbol('hidden')]:1},scalar,owner));
});
test('direct snapshots and epoch steps are bounded and never coerced',()=>{
  for(const change of [{epoch:3},{previousEpoch:2},{settleWindowMs:1},{deviceId:''},{deviceId:'bad\n'},
    {keyCommitment:'bad'},{object:'bad'}])assert.throws(()=>signPrivateMediaEpoch({...draft,...change},snapshot,scalar,owner));
  for(const invalid of [{entries:[...snapshot.entries,...snapshot.entries]},{entries:new Array(65).fill(snapshot.entries[0])},
    {entries:[{...snapshot.entries[0],scope:'same-group'}]},{entries:[{...snapshot.entries[0],hamState:1}]},
    {entries:[{...snapshot.entries[0],hamState:-0}]},{entries:[{...snapshot.entries[0],setId:'group'}]},
    {entries:new Array(1)},{entries:{}},{entries:[],objectSet:{}},null])
    assert.throws(()=>signPrivateMediaEpoch(draft,invalid,scalar,owner));
  let reads=0;const entries:unknown[]=[];Object.defineProperty(entries,'0',{get(){reads++;return snapshot.entries[0];}});
  assert.throws(()=>signPrivateMediaEpoch(draft,{entries},scalar,owner));assert.equal(reads,0);
});
test('finalization candidates and status windows reject ambiguity',()=>{
  for(const change of [{candidateRevisionIds:[]},{candidateRevisionIds:[finalDraft.revisionId,finalDraft.revisionId]},
    {candidateRevisionIds:['bad']},{previousFinalizationId:'a'.repeat(64)},{epoch:2}])
    assert.throws(()=>signPrivateMediaFinalization({...finalDraft,...change},scalar,owner));
  for(const change of [{maxAgeMs:60001},{maxAgeMs:0},{epoch:0},{grantRevision:0},{signedAt:-1},
    {zookie:{...statusDraft.zookie,object:'bad'}},{zookie:{...statusDraft.zookie,snapshotHash:'bad'}}])
    assert.throws(()=>signPrivateMediaStatus({...statusDraft,...change},scalar,owner));
});

test('oversized arrays reject before enumerating entries',()=>{
  let enumerations=0;
  const oversized=new Proxy(new Array(65),{ownKeys(target){enumerations++;return Reflect.ownKeys(target);}});
  assert.throws(()=>signPrivateMediaEpoch(draft,{entries:oversized},scalar,owner));
  assert.throws(()=>signPrivateMediaFinalization({...finalDraft,candidateRevisionIds:oversized},scalar,owner));
  assert.equal(enumerations,0);
});

test('deletion is explicit, scoped, bounded and preserves the caller key',()=>{
 const original=structuredClone(deletionDraft),held=scalar.slice();
 const signed=signPrivateMediaDeletion(deletionDraft,scalar,owner);
 assert.deepEqual(signed.claims,original);assert.deepEqual(deletionDraft,original);assert.deepEqual(scalar,held);
 assert.match(Buffer.from(signed.proof.deletionBytes,'hex').toString(),/^SOCIACL_PRIVATE_MEDIA_DELETE_V1\n/);
 for(const change of [{tenant:'bad'},{tenant:'00000000-0000-0000-0000-000000000000'},{tenant:1},{object:'room_bad'},
  {owner:'bad'},{objectVersion:-1},{objectVersion:-0},{objectVersion:2**54},{fence:'A'.repeat(64)},{issuedAt:-1},{expiresAt:1000},{expiresAt:61001},{extra:true}])
  assert.throws(()=>signPrivateMediaDeletion({...deletionDraft,...change},scalar,owner));
 assert.throws(()=>signPrivateMediaDeletion(deletionDraft,scalar,other));
 assert.throws(()=>signPrivateMediaDeletion({...claims,stated:0},scalar,owner));
 let reads=0;const hostile={...deletionDraft};Object.defineProperty(hostile,'fence',{get(){reads++;return deletionDraft.fence;}});
 assert.throws(()=>signPrivateMediaDeletion(hostile,scalar,owner));assert.equal(reads,0);
});

test('group epochs preserve independent membership and object-set state alongside direct entries',()=>{
  const held=structuredClone(groupSnapshot),key=scalar.slice();
  assert.deepEqual(groupEpoch.snapshot,held);assert.deepEqual(groupSnapshot,held);assert.deepEqual(scalar,key);
  assert.notEqual(groupEpoch.manifest.aclSnapshot,epoch.manifest.aclSnapshot);
  for(const scope of ['same-group','named-circle']) {
    const changed=structuredClone(groupSnapshot);changed.objectSet.predicate=scope;
    changed.entries=changed.entries.map(e=>e.scope==='direct'?e:{...e,scope});
    assert.deepEqual(signPrivateMediaEpoch(draft,changed,scalar,owner).snapshot,changed);
  }
  for(const part of ['member','edge']) {
    const changed=structuredClone(groupSnapshot);
    if(part==='member')changed.entries.find(e=>e.scope!=='direct')!.stated=0;else changed.objectSet.stated=0;
    assert.notEqual(signPrivateMediaEpoch(draft,changed,scalar,owner).manifest.revisionId,groupEpoch.manifest.revisionId);
  }
  groupEpoch.snapshot.entries[0]!.hamState=99;
  assert.deepEqual(groupSnapshot,held);groupEpoch.snapshot.entries[0]!.hamState=held.entries[0]!.hamState;
});
test('group epoch input refuses wrong scope, edge, duplicate accessor and hostile fields',()=>{
  for(const change of [{predicate:'direct'},{setId:'set_bad'},{setId:object},{stated:2},{stated:-0},{hamState:-1},{hamState:-0},{extra:1}])
    assert.throws(()=>signPrivateMediaEpoch(draft,{...groupSnapshot,objectSet:{...groupSnapshot.objectSet,...change}},scalar,owner));
  const member=groupSnapshot.entries.find(e=>e.scope!=='direct')!;
  for(const change of [{scope:'direct'},{scope:'see'},{setId:object},{hamState:-1},{stated:2},{accessor:'bad'}])
    assert.throws(()=>signPrivateMediaEpoch(draft,{...groupSnapshot,entries:[{...member,...change}]},scalar,owner));
  assert.throws(()=>signPrivateMediaEpoch(draft,{...groupSnapshot,entries:[member,member]},scalar,owner));
  assert.throws(()=>signPrivateMediaEpoch(draft,{...groupSnapshot,objectSet:undefined},scalar,owner));
  let reads=0;const hostile={...groupSnapshot.objectSet};Object.defineProperty(hostile,'hamState',{get(){reads++;return 5;}});
  assert.throws(()=>signPrivateMediaEpoch(draft,{...groupSnapshot,objectSet:hostile},scalar,owner));assert.equal(reads,0);
});

test('group policy signs exact owner scope and bounded policy without retaining keys',()=>{
  const draft={owner,setId:object.replace('media_','set_'),predicate:'same-group',settleWindowMs:3600000,configRevision:2};
  const held=structuredClone(draft),key=scalar.slice();
  assert.deepEqual(signPrivateMediaGroupConfig(draft,scalar,owner),groupPolicies[0]);assert.deepEqual(draft,held);assert.deepEqual(scalar,key);
  for(const change of [{owner:other},{owner:'bad'},{setId:object},{setId:'set_bad'},{predicate:'direct'},
      {settleWindowMs:1},{settleWindowMs:259200001},{configRevision:-1},{configRevision:-0},{configRevision:2**54},{extra:1}])
    assert.throws(()=>signPrivateMediaGroupConfig({...draft,...change},scalar,owner));
  assert.throws(()=>signPrivateMediaGroupConfig(draft,scalar,other));
  let reads=0;const hostile={...draft};Object.defineProperty(hostile,'configRevision',{get(){reads++;return 2;}});
  assert.throws(()=>signPrivateMediaGroupConfig(hostile,scalar,owner));assert.equal(reads,0);
});
