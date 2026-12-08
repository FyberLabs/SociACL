/** @param {import('./group-signing.d.ts').MembershipAssent} row */
export function membershipAssentBytes(row: import("./group-signing.d.ts").MembershipAssent): Uint8Array<ArrayBuffer>;
/** @param {import('./group-signing.d.ts').ObjectSetRow} row */
export function ownerObjectSetBytes(row: import("./group-signing.d.ts").ObjectSetRow): Uint8Array<ArrayBuffer>;
/** @param {import('./group-signing.d.ts').GroupCancel} row */
export function groupCancelBytes(row: import("./group-signing.d.ts").GroupCancel): Uint8Array<ArrayBuffer>;
/** @param {unknown} row */
export function parseOwnerMembershipAssent(row: unknown): import("./types.js").Result<Readonly<{
    assent: Readonly<{
        role: "member" | "set";
        predicate: import("./group-signing.d.ts").GroupPredicate;
        set: string;
        member: string;
        setOwner: string;
        stated: 0 | 1;
        hamState: number;
        issuedAt: number;
        cancels: readonly string[];
        sig: string;
    }>;
    bytes: Uint8Array<ArrayBuffer>;
    account: import("./types.js").PrincipalId;
}>>;
/** @param {unknown} row */
export function parseOwnerObjectSet(row: unknown): import("./types.js").Result<Readonly<{
    assent: Readonly<{
        owner: string;
        object: string;
        predicate: import("./group-signing.d.ts").GroupPredicate;
        set: string;
        stated: 0 | 1;
        hamState: number;
        issuedAt: number;
        cancels: readonly string[];
        sig: string;
    }>;
    bytes: Uint8Array<ArrayBuffer>;
    account: import("./types.js").PrincipalId;
}>>;
/** @param {unknown} row */
export function parseOwnerGroupCancel(row: unknown): import("./types.js").Result<Readonly<{
    cancel: Readonly<{
        kind: "membership" | "object-set";
        rowSoul: string;
        cancelId: string;
        prior: readonly string[];
        signer: string;
        predicate: import("./group-signing.d.ts").GroupPredicate;
        set: string;
        member: string;
        setOwner: string;
        object?: string;
        issuedAt: number;
        sig: string;
    }>;
    bytes: Uint8Array<ArrayBuffer>;
    account: import("./types.js").PrincipalId;
}>>;
export const MEMBERSHIP_ASSENT_DOMAIN: "sociacl-membership-assent-v2";
export const OWNER_OBJECT_SET_DOMAIN: "sociacl-object-set-v2";
export const GROUP_CANCEL_DOMAIN: "sociacl-cancel-v2";
