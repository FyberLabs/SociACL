/** Explicit wallet-authorized next-key signing for an opaque prepared rotation. */
import { compareStrings } from '../ids/src/compare-strings.js';
import {data,unb64} from '../ids/src/util.js';
import {signingBytes,signWithKeyring,checkRotationPublish,resolveWalletLinkNow,linkId,type PrincipalId} from '../ids/src/index.js';
import {exportPendingKeyring} from './keyring-browser.ts';
import {decodeKeyring} from './keyring-codec.ts';
import type {PendingKeyringRotation,KeyringState} from '../ids/src/keyring.js';
const rejected=():never=>{throw Error('recovery-rejected');};
export function signPendingWalletRotation(pending:PendingKeyringRotation,input:unknown,
 currentState:KeyringState):Readonly<Record<string,unknown>> {
 let plain:Uint8Array|undefined,scalar:Uint8Array|undefined;
 try{
  const parsed=data(input);
  if(!parsed.ok||Object.keys(parsed.value).sort(compareStrings).join()!=='authorizer,issuedAt,kind,nextEpub,nextKey,prevKey,principal,retainedLinks,seq,v')return rejected();
  const r=parsed.value,a=data(r.authorizer);
  if(!a.ok||Object.keys(a.value).sort(compareStrings).join()!=='kind,link,siwe'||a.value.kind!=='wallet')return rejected();
  const proof=data(a.value.siwe);
  if(!proof.ok||Object.keys(proof.value).sort(compareStrings).join()!=='message,signature'||
   typeof proof.value.message!=='string'||typeof proof.value.signature!=='string')return rejected();
  if(!Array.isArray(r.retainedLinks)||r.retainedLinks.length>1024)return rejected();
  const retainedLinks:string[]=[];
  for(let i=0;i<r.retainedLinks.length;i++){
   const descriptor=Object.getOwnPropertyDescriptor(r.retainedLinks,String(i));
   if(!descriptor||!('value' in descriptor)||typeof descriptor.value!=='string')return rejected();
   retainedLinks.push(descriptor.value);
  }
  const candidate={...r,retainedLinks,authorizer:{...a.value,siwe:{...proof.value}}};
  const draft=pending.draft;
  if(r.v!==1||r.kind!=='rotate'||r.principal!==draft.principal||r.seq!==draft.seq||r.prevKey!==draft.prevKey||
   r.nextKey!==draft.nextKey||r.nextEpub!==draft.nextEpub)return rejected();
  const transcript=signingBytes(candidate as any);if(!transcript.ok)return rejected();
  const requireWallet=(state:ReturnType<KeyringState>)=>{
   const own=data(state.context.links.get(String(a.value.link)));
   if(!own.ok||own.value.kind!=='wallet'||typeof own.value.address!=='string')return rejected();
   const selected=resolveWalletLinkNow(own.value.address as any,[...state.context.links.values()],
    state.context.revocations??[],state.context);
   if(!selected.ok||selected.value.principal!==draft.principal)return rejected();
   const id=linkId(selected.value);if(!id.ok||id.value!==a.value.link)return rejected();
  };
  requireWallet(currentState());
  plain=exportPendingKeyring(pending,currentState);
  const fields=decodeKeyring(plain);scalar=unb64(fields.priv);
  const signature=signWithKeyring(scalar,transcript.value,fields.pub as PrincipalId);if(!signature.ok)return rejected();
  const state=currentState();requireWallet(state);
  const checked=checkRotationPublish({...candidate,nextSig:signature.value},[],fields.principal as PrincipalId,state.rotations,state.context);
  if(!checked.ok)return rejected();
  const final=exportPendingKeyring(pending,()=>{const latest=currentState();requireWallet(latest);return latest;});final.fill(0);
  const {attest:_,...request}=checked.value;
  return Object.freeze(request);
 }catch{return rejected();}
 finally{plain?.fill(0);scalar?.fill(0);}
}
