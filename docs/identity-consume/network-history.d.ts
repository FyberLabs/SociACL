import type { PrincipalId, Result } from './types.js';

export interface NetworkContext {
  principal: string;
  founderKey: string;
  now: number;
  headSeq?: number;
  headId?: string;
}

export interface NetworkPolicy {
  v: number;
  kind: string;
  parameter: string;
  fallback: string;
}

export interface ResolvedNetworkHistory {
  principal: string;
  rootKey: PrincipalId;
  policy: NetworkPolicy;
  headSeq: number;
  headId: string;
  recovery: null | { status: 'frozen' } | {
    status: 'pending' | 'effective' | 'cancelled';
    pendingId: string;
    recordedAt: number;
    endsAt: number;
  };
}

export function networkRecordBytes(raw: unknown): Result<Uint8Array>;
export function resolveNetworkHistory(genesis: unknown, entries: readonly unknown[],
  context: NetworkContext): Result<ResolvedNetworkHistory>;
