import type { OwnerChainContext, OwnerSignOffEvidence, PrincipalId, Result, SignedAt } from './types.js';

/** Canonical bytes for an independent service to attest where and when it accepted this exact sign-off. */
export function ownerAcceptanceReceiptBytes(audience: string, principal: PrincipalId, purposeKind: string,
  payload: Uint8Array, sig: string, acceptedAt: number): Result<Uint8Array>;

/** Verify an application sign-off at an independently authenticated acceptance time. */
export function verifyOwnerSignOffAt(principal: PrincipalId, rotations: readonly unknown[], ctx: OwnerChainContext,
  purposeKind: string, payload: Uint8Array, sig: string, evidence: OwnerSignOffEvidence): Result<SignedAt>;

/** Internal receipt path shared by the typed row verifiers. */
export function verifyOwnerSignOffReceipt(principal: PrincipalId, rotations: readonly unknown[], ctx: OwnerChainContext,
  purposeKind: string, payload: Uint8Array, sig: string, evidence: OwnerSignOffEvidence, issuedAt?: number): Result<SignedAt>;
