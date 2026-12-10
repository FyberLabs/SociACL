/** Portable rotation material. The entropy callback must fill the supplied buffer
 * from a cryptographically secure source; callers retain no buffer ownership. */
import {p256,p384} from '@noble/curves/nist.js';
import {b64,hex} from '../ids/src/util.js';
import type {RotationMint} from './keyring-rotation.ts';

export function mintRotationMaterial(fill:(bytes:Uint8Array<ArrayBuffer>)=>void=(bytes)=>{crypto.getRandomValues(bytes);}):RotationMint {
  const owned:Uint8Array[]=[];
  const draw=(length=32)=>{const bytes=new Uint8Array(length);owned.push(bytes);fill(bytes);return bytes;};
  const scalar=(curve: typeof p256 | typeof p384, length:number)=>{
    // Bound refusal if a broken entropy source repeatedly supplies invalid scalars.
    for(let attempt=0;attempt<128;attempt++){
      const bytes=draw(length);
      if(curve.utils.isValidSecretKey(bytes))return bytes;
      bytes.fill(0);
    }
    throw Error('rotation-entropy');
  };
  const point=(curve: typeof p256 | typeof p384, secret:Uint8Array)=>{const raw=curve.getPublicKey(secret,false), split=1+secret.length;return `${b64(raw.subarray(1,split))}.${b64(raw.subarray(split))}`;};
  try{
    const signing=scalar(p384,48),encryption=scalar(p256,32),lane=draw(),contact=draw();
    if(hex(contact)===hex(lane))contact[0]=contact[0]!^1;
    return {signingPub:point(p384,signing),signingPriv:b64(signing),epub:point(p256,encryption),epriv:b64(encryption),
      laneId:hex(lane),contactLaneSecret:hex(contact)};
  }finally{for(const bytes of owned)bytes.fill(0);}
}
