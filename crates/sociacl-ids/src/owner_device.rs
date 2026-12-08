//! Append-only device approval and revocation records within an owner-chain epoch.
use crate::records::{bounded, field, number, only, record_id_of, verify_p256_signature};
use crate::{
    is_hex, lp, owner_rotate_id, parse_principal_id, resolve_owner_history, OwnerHistoryContext,
    PrincipalId, Reason, OWNER_CHAIN_GENESIS_PREV_ID,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const OWNER_DEVICE_DOMAIN: &str = "sociacl-owner-device-v1";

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
    pub head: OwnerDeviceFloor,
    pub current_owner: PrincipalId,
    // Inclusive approval, exclusive revocation.
    devices: BTreeMap<PrincipalId, (u64, Option<u64>)>,
}

impl ResolvedOwnerDevices {
    /// Query device authority just after this verified position, including revocation at that position.
    /// For live requests use the verified head. A historic position does not prove acceptance.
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

/// Resolve the complete active-epoch device chain using existing owner history.
/// Persist the returned device floor with the owner state and never trust a caller-supplied history floor.
pub fn resolve_owner_devices(
    principal: &PrincipalId,
    rotations: &[Value],
    records: &[Value],
    context: &OwnerHistoryContext<'_>,
    floor: Option<&OwnerDeviceFloor>,
) -> Result<ResolvedOwnerDevices, Reason> {
    bounded(records.len())?;
    let owner = resolve_owner_history(principal, rotations, context)?;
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
            || !verify_p256_signature(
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
    if !floor_met {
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
        let v: Value = serde_json::from_str(include_str!("../../../vectors/ids/owner-device.json"))
            .expect("public owner-device fixture");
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
        let resolve = |rows: &[Value]| resolve_owner_devices(&principal, &[], rows, &ctx, None);
        let ids: Vec<_> = records
            .iter()
            .map(|row| owner_device_record_id(&parse_owner_device_record(row).unwrap()))
            .collect();
        assert_eq!(serde_json::to_value(ids).unwrap(), v["ids"]);
        let reversed = records.iter().rev().cloned().collect::<Vec<_>>();
        let state = resolve(&reversed).unwrap();
        assert_eq!(state.current_owner, principal);
        assert!(!state.is_approved_at(&a, 0));
        assert!(state.is_approved_at(&a, 1));
        assert!(state.is_approved_at(&a, 2));
        assert!(!state.is_approved_at(&a, 3));
        assert!(!state.is_approved_at(&pending, 3));
        assert!(state.is_approved_at(&b, 3));
        assert!(!state.is_approved_at(&b, 4));
        assert_eq!(
            resolve(&[v["refusals"]["unapproved"].clone()]),
            Err(Reason::BadSignature)
        );
        assert_eq!(
            resolve(&[v["refusals"]["wrongPrincipal"].clone()]),
            Err(Reason::BadRecord)
        );
        let mut later = records.clone();
        later.push(v["refusals"]["revoked"].clone());
        assert_eq!(resolve(&later), Err(Reason::BadSignature));
        assert_eq!(
            resolve(&[records[0].clone(), v["refusals"]["fork"].clone()]),
            Err(Reason::RotationFork)
        );
        assert_eq!(
            resolve(&[records[0].clone(), records[2].clone()]),
            Err(Reason::BadSequence)
        );
        let mut extra = records[0].clone();
        extra["extra"] = Value::Bool(true);
        assert_eq!(resolve(&[extra]), Err(Reason::BadRecord));
        assert_eq!(
            resolve_owner_devices(
                &principal,
                &[],
                records,
                &OwnerHistoryContext { now: 102, ..ctx },
                None
            ),
            Err(Reason::FutureRecord)
        );
        assert_eq!(
            resolve_owner_devices(&principal, &[], &records[..2], &ctx, Some(&state.head)),
            Err(Reason::BadSequence)
        );
        assert!(resolve_owner_devices(&principal, &[], records, &ctx, Some(&state.head)).is_ok());
        let rotation = [v["rotation"].clone()];
        assert_eq!(
            resolve_owner_devices(&principal, &rotation, records, &ctx, Some(&state.head)),
            Err(Reason::BadSequence)
        );
        let advanced = resolve_owner_devices(
            &principal,
            &rotation,
            &[v["rotated"].clone()],
            &ctx,
            Some(&state.head),
        )
        .unwrap();
        assert!(advanced.is_approved_at(&b, 1));
        assert!(!advanced.is_approved_at(&a, 1));
        assert_eq!(
            resolve_owner_devices(&principal, &[], records, &ctx, Some(&advanced.head)),
            Err(Reason::BadSequence)
        );
    }
}
