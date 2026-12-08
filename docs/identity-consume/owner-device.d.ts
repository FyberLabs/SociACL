/** @param {UnsignedOwnerDeviceRecord} row */
export function ownerDeviceRecordBytes(row: UnsignedOwnerDeviceRecord): Uint8Array<ArrayBuffer>;
/** @param {UnsignedOwnerDeviceRecord} row */
export function ownerDeviceRecordId(row: UnsignedOwnerDeviceRecord): string;
/** @param {unknown} raw @returns {Result<OwnerDeviceRecord>} */
export function parseOwnerDeviceRecord(raw: unknown): Result<OwnerDeviceRecord>;
/** Resolve the complete device history in the current verified owner-rotation epoch.
 * Store the returned head with the owner's durable history; never derive a floor from untrusted input.
 * `isApprovedAt` is inclusive of the named record and does not grant historical acceptance by itself.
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
/** @typedef {import('./types.js').OwnerHistoryContext & {deviceFloor?: OwnerDeviceFloor | null}} OwnerDeviceContext */
/** @typedef {{head: OwnerDeviceFloor, currentOwner: PrincipalId, isApprovedAt: (key: unknown, seq: number) => boolean}} ResolvedOwnerDevices */
export const OWNER_DEVICE_DOMAIN: "sociacl-owner-device-v1";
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
export type OwnerDeviceContext = import("./types.js").OwnerHistoryContext & {
    deviceFloor?: OwnerDeviceFloor | null;
};
export type ResolvedOwnerDevices = {
    head: OwnerDeviceFloor;
    currentOwner: PrincipalId;
    isApprovedAt: (key: unknown, seq: number) => boolean;
};
import type { Result } from './types.js';
import type { PrincipalId } from './types.js';
