import type { Jwks } from '../src/types.js';

export const witnessJwks: Jwks;
export function signWitness(body: string): string;
export function rawWitnessJws(header: string, claims: string): string;
export function witnessJws(claims: object): string;
export function signWitnessEnvelope(doc: object, scalar: number, kind: 'policy' | 'checkpoint'): string;
