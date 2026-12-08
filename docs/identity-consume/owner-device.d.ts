/** @param {UnsignedOwnerDeviceRecord} row */
export function ownerDeviceRecordBytes(row: UnsignedOwnerDeviceRecord): Uint8Array<ArrayBuffer>;
/** @param {UnsignedOwnerDeviceRecord} row */
export function ownerDeviceRecordId(row: UnsignedOwnerDeviceRecord): string;
/** @param {unknown} raw @returns {Result<OwnerDeviceRecord>} */
export function parseOwnerDeviceRecord(raw: unknown): Result<OwnerDeviceRecord>;
/**
 * Canonical bytes for the current owner key to sign after authoritative head admission.
 * @param {UnsignedOwnerDeviceCheckpoint} checkpoint
 */
export function ownerDeviceCheckpointBytes(checkpoint: UnsignedOwnerDeviceCheckpoint): Uint8Array<ArrayBuffer>;
/** @param {unknown} raw @returns {Result<OwnerDeviceCheckpoint>} */
export function parseOwnerDeviceCheckpoint(raw: unknown): Result<OwnerDeviceCheckpoint>;
/** Resolve the complete device history in the current verified owner-rotation epoch.
 * The caller must obtain `trustedCheckpoint` as the latest accepted head from an authoritative
 * current-state read independent of the supplied device rows. A valid signature alone is
 * not freshness evidence. Fail closed without that read; do not use a checkpoint from an
 * untrusted request, or substitute a locally saved floor for the current checkpoint.
 * Persist the returned head as the device floor with the owner's durable history.
 * `isApproved` uses the verified checkpoint; `isApprovedAt` is historical only.
 * @param {PrincipalId} principal @param {readonly unknown[]} rotations
 * @param {readonly unknown[]} records @param {OwnerDeviceContext} ctx
 * @returns {Result<ResolvedOwnerDevices>}
 */
export function resolveOwnerDevices(principal: PrincipalId, rotations: readonly unknown[], records: readonly unknown[], ctx: OwnerDeviceContext): Result<ResolvedOwnerDevices>;
/** @import { PrincipalId, Result } from './types.js' */
/** @typedef {'owner-device-approve' | 'owner-device-revoke'} DeviceKeyKind */
/** @typedef {{v: 1, kind: DeviceKeyKind, principal: PrincipalId, ownerHead: string, seq: number, prevId: string, deviceKey: PrincipalId, signerKey: PrincipalId, issuedAt: number}} UnsignedOwnerDeviceRecord */
/** @typedef {UnsignedOwnerDeviceRecord & {sig: string}} OwnerDeviceRecord */
/** @typedef {{ownerSeq: number, ownerHead: string, seq: number, id: string}} OwnerDeviceFloor */
/** @typedef {{v: 1, kind: 'owner-device-checkpoint', principal: PrincipalId, ownerHead: string, seq: number, id: string}} UnsignedOwnerDeviceCheckpoint */
/** @typedef {UnsignedOwnerDeviceCheckpoint & {sig: string}} OwnerDeviceCheckpoint */
/** @typedef {import('./types.js').OwnerHistoryContext & {trustedCheckpoint: unknown, deviceFloor?: OwnerDeviceFloor | null}} OwnerDeviceContext */
/** @typedef {{head: OwnerDeviceFloor, currentOwner: PrincipalId, isApproved: (key: unknown) => boolean, isApprovedAt: (key: unknown, seq: number) => boolean}} ResolvedOwnerDevices */
export const OWNER_DEVICE_DOMAIN: "sociacl-owner-device-v1";
export const OWNER_DEVICE_CHECKPOINT_DOMAIN: "sociacl-owner-device-checkpoint-v1";
export type DeviceKeyKind = "owner-device-approve" | "owner-device-revoke";
export type UnsignedOwnerDeviceRecord = {
    v: 1;
    kind: DeviceKeyKind;
    principal: PrincipalId;
    ownerHead: string;
    seq: number;
    prevId: string;
    deviceKey: PrincipalId;
    signerKey: PrincipalId;
    issuedAt: number;
};
export type OwnerDeviceRecord = UnsignedOwnerDeviceRecord & {
    sig: string;
};
export type OwnerDeviceFloor = {
    ownerSeq: number;
    ownerHead: string;
    seq: number;
    id: string;
};
export type UnsignedOwnerDeviceCheckpoint = {
    v: 1;
    kind: "owner-device-checkpoint";
    principal: PrincipalId;
    ownerHead: string;
    seq: number;
    id: string;
};
export type OwnerDeviceCheckpoint = UnsignedOwnerDeviceCheckpoint & {
    sig: string;
};
export type OwnerDeviceContext = import("./types.js").OwnerHistoryContext & {
    trustedCheckpoint: unknown;
    deviceFloor?: OwnerDeviceFloor | null;
};
export type ResolvedOwnerDevices = {
    head: OwnerDeviceFloor;
    currentOwner: PrincipalId;
    isApproved: (key: unknown) => boolean;
    isApprovedAt: (key: unknown, seq: number) => boolean;
};
import type { Result } from './types.js';
import type { PrincipalId } from './types.js';
