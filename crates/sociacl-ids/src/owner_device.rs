//! Append-only device approval and revocation records within an owner-chain epoch.
use crate::records::{bounded, field, number, only, record_id_of, verify_p384_signature};
use crate::{
    is_hex, lp, owner_rotate_id, parse_principal_id, resolve_owner_history, OwnerHistoryContext,
    PrincipalId, Reason, OWNER_CHAIN_GENESIS_PREV_ID,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const OWNER_DEVICE_DOMAIN: &str = "sociacl-owner-device-v1";
pub const OWNER_DEVICE_CHECKPOINT_DOMAIN: &str = "sociacl-owner-device-checkpoint-v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum OwnerDeviceKind {
    OwnerDeviceApprove,
    OwnerDeviceRevoke,
}

impl OwnerDeviceKind {
    fn wire(self) -> &'static str {
        match self {
            Self::OwnerDeviceApprove => "owner-device-approve",
            Self::OwnerDeviceRevoke => "owner-device-revoke",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnerDeviceRecord {
    pub v: u8,
    pub kind: OwnerDeviceKind,
    pub principal: PrincipalId,
    pub owner_head: String,
    pub seq: u64,
    pub prev_id: String,
    pub device_key: PrincipalId,
    pub signer_key: PrincipalId,
    pub issued_at: u64,
    pub sig: String,
}

impl<'de> Deserialize<'de> for OwnerDeviceRecord {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        parse_owner_device_record(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// An owner-signed head, authenticated for integrity, not for freshness.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename = "owner-device-checkpoint",
    rename_all = "camelCase"
)]
pub struct OwnerDeviceCheckpoint {
    pub v: u8,
    pub principal: PrincipalId,
    pub owner_head: String,
    pub seq: u64,
    pub id: String,
    pub sig: String,
}

impl<'de> Deserialize<'de> for OwnerDeviceCheckpoint {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        parse_owner_device_checkpoint(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OwnerDeviceFloor {
    pub owner_seq: u64,
    pub owner_head: String,
    pub seq: u64,
    pub id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedOwnerDevices {
    head: OwnerDeviceFloor,
    pub current_owner: PrincipalId,
    // Inclusive approval, exclusive revocation.
    devices: BTreeMap<PrincipalId, (u64, Option<u64>)>,
}

impl ResolvedOwnerDevices {
    pub fn head(&self) -> &OwnerDeviceFloor {
        &self.head
    }

    /// Query live authority at the independently sourced, verified checkpoint.
    pub fn is_approved(&self, device: &PrincipalId) -> bool {
        self.is_approved_at(device, self.head.seq)
    }

    /// Query device authority just after this verified position, including revocation at that position.
    /// A historic position does not prove acceptance. For live requests use `is_approved`.
    pub fn is_approved_at(&self, device: &PrincipalId, seq: u64) -> bool {
        seq <= self.head.seq
            && self
                .devices
                .get(device)
                .is_some_and(|(start, end)| *start <= seq && end.is_none_or(|end| seq < end))
    }
}

pub fn owner_device_record_bytes(row: &OwnerDeviceRecord) -> Vec<u8> {
    lp(&[
        OWNER_DEVICE_DOMAIN,
        row.kind.wire(),
        row.principal.as_ref(),
        &row.owner_head,
        &row.seq.to_string(),
        &row.prev_id,
        row.device_key.as_ref(),
        row.signer_key.as_ref(),
        &row.issued_at.to_string(),
    ])
}

pub fn owner_device_record_id(row: &OwnerDeviceRecord) -> String {
    record_id_of(&owner_device_record_bytes(row))
}

pub fn parse_owner_device_record(raw: &Value) -> Result<OwnerDeviceRecord, Reason> {
    if number(&raw["v"]) != Ok(1)
        || !only(
            raw,
            &[
                "v",
                "kind",
                "principal",
                "ownerHead",
                "seq",
                "prevId",
                "deviceKey",
                "signerKey",
                "issuedAt",
                "sig",
            ],
        )
    {
        return Err(Reason::BadRecord);
    }
    let kind = match raw["kind"].as_str() {
        Some("owner-device-approve") => OwnerDeviceKind::OwnerDeviceApprove,
        Some("owner-device-revoke") => OwnerDeviceKind::OwnerDeviceRevoke,
        _ => return Err(Reason::BadRecord),
    };
    let get_key = |name: &str| parse_principal_id(raw[name].as_str().ok_or(Reason::NotString)?);
    let get_id = |name: &str| {
        raw[name]
            .as_str()
            .filter(|id| is_hex(id, 64))
            .map(str::to_string)
            .ok_or(Reason::BadRecord)
    };
    let owner_head = get_id("ownerHead")?;
    let prev_id = get_id("prevId")?;
    let seq = number(&raw["seq"]).map_err(|_| Reason::BadSequence)?;
    if seq == 0 {
        return Err(Reason::BadSequence);
    }
    let issued_at = number(&raw["issuedAt"])?;
    let principal = get_key("principal")?;
    let device_key = get_key("deviceKey")?;
    let signer_key = get_key("signerKey")?;
    let sig = field(raw, "sig", 128).map_err(|_| Reason::BadSignature)?;
    Ok(OwnerDeviceRecord {
        v: 1,
        kind,
        principal,
        owner_head,
        seq,
        prev_id,
        device_key,
        signer_key,
        issued_at,
        sig: sig.into(),
    })
}

/// Canonical bytes for the current owner key to sign after authoritative head admission.
pub fn owner_device_checkpoint_bytes(checkpoint: &OwnerDeviceCheckpoint) -> Vec<u8> {
    lp(&[
        OWNER_DEVICE_CHECKPOINT_DOMAIN,
        checkpoint.principal.as_ref(),
        &checkpoint.owner_head,
        &checkpoint.seq.to_string(),
        &checkpoint.id,
    ])
}

pub fn parse_owner_device_checkpoint(raw: &Value) -> Result<OwnerDeviceCheckpoint, Reason> {
    if number(&raw["v"]) != Ok(1)
        || raw["kind"].as_str() != Some("owner-device-checkpoint")
        || !only(
            raw,
            &["v", "kind", "principal", "ownerHead", "seq", "id", "sig"],
        )
    {
        return Err(Reason::BadRecord);
    }
    let get_id = |name: &str| {
        raw[name]
            .as_str()
            .filter(|id| is_hex(id, 64))
            .map(str::to_string)
            .ok_or(Reason::BadRecord)
    };
    let owner_head = get_id("ownerHead")?;
    let id = get_id("id")?;
    let seq = number(&raw["seq"])?;
    if (seq == 0) != (id == OWNER_CHAIN_GENESIS_PREV_ID) {
        return Err(Reason::BadRecord);
    }
    let principal = parse_principal_id(raw["principal"].as_str().ok_or(Reason::NotString)?)?;
    let sig = field(raw, "sig", 128)
        .map_err(|_| Reason::BadSignature)?
        .into();
    Ok(OwnerDeviceCheckpoint {
        v: 1,
        principal,
        owner_head,
        seq,
        id,
        sig,
    })
}

/// Resolve the complete active-epoch device chain, requiring an owner-signed checkpoint.
///
/// The caller must obtain `trusted_checkpoint` as the latest accepted head from an authoritative
/// current-state read independent of the supplied device rows. A valid signature does not prove
/// freshness. Fail closed without that read; never substitute an untrusted request checkpoint or
/// a locally stored rollback floor. Persist the returned head alongside the trusted owner state.
pub fn resolve_owner_devices(
    principal: &PrincipalId,
    rotations: &[Value],
    records: &[Value],
    context: &OwnerHistoryContext<'_>,
    floor: Option<&OwnerDeviceFloor>,
    trusted_checkpoint: &Value,
) -> Result<ResolvedOwnerDevices, Reason> {
    bounded(records.len())?;
    let checkpoint = parse_owner_device_checkpoint(trusted_checkpoint)?;
    let owner = resolve_owner_history(principal, rotations, context)?;
    if &checkpoint.principal != principal {
        return Err(Reason::BadRecord);
    }
    if checkpoint.owner_head != owner.head.head_id || checkpoint.seq != records.len() as u64 {
        return Err(Reason::BadSequence);
    }
    if !verify_p384_signature(
        &owner.current_key,
        &checkpoint.sig,
        &owner_device_checkpoint_bytes(&checkpoint),
        true,
    ) {
        return Err(Reason::BadSignature);
    }
    if let Some(f) = floor {
        if !is_hex(&f.owner_head, 64)
            || !is_hex(&f.id, 64)
            || (f.seq == 0) != (f.id == OWNER_CHAIN_GENESIS_PREV_ID)
        {
            return Err(Reason::BadRecord);
        }
        let anchored_id = if f.owner_seq == 0 {
            OWNER_CHAIN_GENESIS_PREV_ID.to_owned()
        } else if f.owner_seq > owner.head.head_seq {
            return Err(Reason::BadSequence);
        } else {
            owner_rotate_id(&owner.rotations[(f.owner_seq - 1) as usize])
        };
        if anchored_id != f.owner_head {
            return Err(Reason::BadSequence);
        }
    }
    let mut rows = records
        .iter()
        .map(parse_owner_device_record)
        .collect::<Result<Vec<_>, _>>()?;
    rows.sort_by_key(|row| row.seq);
    let owner_keys: BTreeSet<_> = std::iter::once(principal)
        .chain(owner.rotations.iter().map(|row| &row.next_key))
        .collect();
    let mut devices = BTreeMap::<PrincipalId, (u64, Option<u64>)>::new();
    let mut prev_id = OWNER_CHAIN_GENESIS_PREV_ID.to_owned();
    let mut prior_time = owner.rotations.last().map_or(0, |row| row.issued_at);
    let mut floor_met = floor.is_none_or(|f| f.owner_seq != owner.head.head_seq || f.seq == 0);
    for (index, row) in rows.iter().enumerate() {
        if index > 0 && rows[index - 1].seq == row.seq {
            return Err(Reason::RotationFork);
        }
        if &row.principal != principal || owner_keys.contains(&row.device_key) {
            return Err(Reason::BadRecord);
        }
        if row.owner_head != owner.head.head_id
            || row.seq != index as u64 + 1
            || row.prev_id != prev_id
            || row.issued_at < prior_time
        {
            return Err(Reason::BadSequence);
        }
        if row.issued_at > context.now {
            return Err(Reason::FutureRecord);
        }
        let active_signer = devices
            .get(&row.signer_key)
            .is_some_and(|(_, end)| end.is_none());
        if (row.signer_key != owner.current_key && !active_signer)
            || !verify_p384_signature(
                &row.signer_key,
                &row.sig,
                &owner_device_record_bytes(row),
                true,
            )
        {
            return Err(Reason::BadSignature);
        }
        match row.kind {
            OwnerDeviceKind::OwnerDeviceApprove => {
                if devices
                    .insert(row.device_key.clone(), (row.seq, None))
                    .is_some()
                {
                    return Err(Reason::BadSequence);
                }
            }
            OwnerDeviceKind::OwnerDeviceRevoke => {
                let (_, end) = devices
                    .get_mut(&row.device_key)
                    .ok_or(Reason::BadSequence)?;
                if end.replace(row.seq).is_some() {
                    return Err(Reason::BadSequence);
                }
            }
        }
        prev_id = owner_device_record_id(row);
        prior_time = row.issued_at;
        if let Some(f) = floor.filter(|f| f.owner_seq == owner.head.head_seq && f.seq == row.seq) {
            floor_met = f.id == prev_id;
        }
    }
    if !floor_met || checkpoint.id != prev_id {
        return Err(Reason::BadSequence);
    }
    let head = OwnerDeviceFloor {
        owner_seq: owner.head.head_seq,
        owner_head: owner.head.head_id,
        seq: rows.len() as u64,
        id: prev_id,
    };
    Ok(ResolvedOwnerDevices {
        head,
        current_owner: owner.current_key,
        devices,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_owner_device_vectors() {
        let v: Value = serde_json::from_str(include_str!("../../../vectors/owner-device.json"))
            .expect("public owner-device fixture");
        let cp = &v["checkpoints"];
        let key = |name: &str| parse_principal_id(v[name].as_str().unwrap()).unwrap();
        let principal = key("principal");
        let a = key("a");
        let b = key("b");
        let pending = key("pending");
        let records = v["records"].as_array().unwrap();
        let ctx = OwnerHistoryContext {
            now: 200,
            ..Default::default()
        };
        let resolve = |rows: &[Value], checkpoint: &Value| {
            resolve_owner_devices(&principal, &[], rows, &ctx, None, checkpoint)
        };
        let ids: Vec<_> = records
            .iter()
            .map(|row| owner_device_record_id(&parse_owner_device_record(row).unwrap()))
            .collect();
        assert_eq!(serde_json::to_value(ids).unwrap(), v["ids"]);
        let checkpoint = parse_owner_device_checkpoint(&cp["current"]).unwrap();
        assert_eq!(serde_json::to_value(&checkpoint).unwrap(), cp["current"]);
        let bytes: String = owner_device_checkpoint_bytes(&checkpoint)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(bytes, v["checkpointBytes"].as_str().unwrap());
        let reversed = records.iter().rev().cloned().collect::<Vec<_>>();
        let state = resolve(&reversed, &cp["current"]).unwrap();
        assert_eq!(state.current_owner, principal);
        assert!(!state.is_approved_at(&a, 0));
        assert!(state.is_approved_at(&a, 1));
        assert!(state.is_approved_at(&a, 2));
        assert!(!state.is_approved_at(&a, 3));
        assert!(!state.is_approved_at(&b, 4));
        assert!(!state.is_approved(&a));
        assert!(!state.is_approved(&pending));
        assert!(state.is_approved(&b));

        assert_eq!(resolve(records, &Value::Null), Err(Reason::BadRecord));
        assert_eq!(
            resolve(records, &cp["wrongSigner"]),
            Err(Reason::BadSignature)
        );
        assert_eq!(
            resolve(records, &cp["wrongPrincipal"]),
            Err(Reason::BadRecord)
        );
        assert_eq!(resolve(records, &cp["wrongId"]), Err(Reason::BadSequence));
        assert_eq!(resolve(&[], &cp["current"]), Err(Reason::BadSequence));
        assert!(!resolve(&[], &cp["empty"]).unwrap().is_approved(&a));
        let mut malformed = cp["empty"].clone();
        malformed["id"] = Value::String("1".repeat(64));
        assert_eq!(
            parse_owner_device_checkpoint(&malformed),
            Err(Reason::BadRecord)
        );

        assert_eq!(
            resolve(&[v["refusals"]["unapproved"].clone()], &cp["unapproved"]),
            Err(Reason::BadSignature)
        );
        assert_eq!(
            resolve(
                &[v["refusals"]["wrongPrincipal"].clone()],
                &cp["wrongPrincipalRow"]
            ),
            Err(Reason::BadRecord)
        );
        let mut later = records.clone();
        later.push(v["refusals"]["revoked"].clone());
        assert_eq!(resolve(&later, &cp["revoked"]), Err(Reason::BadSignature));
        assert_eq!(
            resolve(
                &[records[0].clone(), v["refusals"]["fork"].clone()],
                &cp["fork"]
            ),
            Err(Reason::RotationFork)
        );
        assert_eq!(
            resolve(&[records[0].clone(), records[2].clone()], &cp["gap"]),
            Err(Reason::BadSequence)
        );
        let mut extra = records.clone();
        extra[0]["extra"] = Value::Bool(true);
        assert_eq!(resolve(&extra, &cp["current"]), Err(Reason::BadRecord));
        assert_eq!(
            resolve_owner_devices(
                &principal,
                &[],
                records,
                &OwnerHistoryContext { now: 102, ..ctx },
                None,
                &cp["current"]
            ),
            Err(Reason::FutureRecord)
        );
        assert_eq!(
            resolve_owner_devices(&principal, &[], &[], &ctx, Some(state.head()), &cp["empty"]),
            Err(Reason::BadSequence)
        );
        assert!(resolve_owner_devices(
            &principal,
            &[],
            records,
            &ctx,
            Some(state.head()),
            &cp["current"]
        )
        .is_ok());
        let rotation = [v["rotation"].clone()];
        assert_eq!(
            resolve_owner_devices(
                &principal,
                &rotation,
                &[],
                &ctx,
                Some(state.head()),
                &cp["empty"]
            ),
            Err(Reason::BadSequence)
        );
        let empty = resolve_owner_devices(
            &principal,
            &rotation,
            &[],
            &ctx,
            Some(state.head()),
            &cp["rotatedEmpty"],
        )
        .unwrap();
        assert!(!empty.is_approved(&b));
        let advanced = resolve_owner_devices(
            &principal,
            &rotation,
            &[v["rotated"].clone()],
            &ctx,
            Some(state.head()),
            &cp["rotated"],
        )
        .unwrap();
        assert!(advanced.is_approved(&b));
        assert!(!advanced.is_approved(&a));
        assert_eq!(
            resolve_owner_devices(
                &principal,
                &[],
                records,
                &ctx,
                Some(advanced.head()),
                &cp["current"]
            ),
            Err(Reason::BadSequence)
        );
    }
}
