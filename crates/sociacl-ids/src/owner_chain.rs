//! Owner-authorized P-384 rotation and current-key sign-off.
use crate::records::{
    bounded, field, number, only, proof_time, record_id_of, verify_owner_genesis_epub,
    verify_p384_signature, MAX_SAFE, OBJECT_DOMAIN, POST_DOMAIN, SEE_DOMAIN,
};
use crate::{
    is_hex, lp, parse_object_record, parse_post_grant, parse_principal_id, parse_see_grant, text,
    Diagnostic, EncryptionPublicKey, KeyState, PrincipalId, Reason, Resolution, SignedAt, VerifiedObject, VerifiedSee,
    MAX_RESOLUTION_INPUT,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const OWNER_ROTATE_DOMAIN: &str = "sociacl-owner-rotate-v1";
pub const OWNER_SIGNOFF_DOMAIN: &str = "sociacl-owner-signoff-v1";
pub const OWNER_CHAIN_GENESIS_PREV_ID: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
pub const MAX_OWNER_CHAIN_INPUT: usize = MAX_RESOLUTION_INPUT;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename = "owner-rotate", rename_all = "camelCase")]
pub struct OwnerRotate {
    pub v: u8,
    pub principal: PrincipalId,
    pub seq: u64,
    pub prev_key: PrincipalId,
    pub next_key: PrincipalId,
    pub prev_id: String,
    pub issued_at: u64,
    pub prev_sig: String,
    pub next_sig: String,
}

impl<'de> Deserialize<'de> for OwnerRotate {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        parse_owner_rotate(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OwnerChainContext<'a> {
    pub now: u64,
    pub clock_skew_seconds: u64,
    /// Minimum accepted rotation sequence. Genesis is sequence zero.
    pub min_seq: Option<u64>,
    /// Anchor owner-rotate sequence (0 = genesis; 1..n indexes verified history).
    pub head_seq: Option<u64>,
    /// Require a verified rotation with this id at `head_seq`.
    pub head_id: Option<&'a str>,
}

/// Persisted owner-chain floor after a verified history update.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnerChainFloor {
    pub min_seq: u64,
    pub head_seq: u64,
    pub head_id: String,
}

const STORED_FLOOR_FIELDS: &[&str] = &["minSeq", "headSeq", "headId"];

/// Parse a persisted floor snapshot; rejects unknown JSON keys.
pub fn parse_owner_chain_floor(value: &Value) -> Result<Option<OwnerChainFloor>, Reason> {
    if value.is_null() {
        return Ok(None);
    }
    if !only(value, STORED_FLOOR_FIELDS) {
        return Err(Reason::BadRecord);
    }
    let min_seq = number(&value["minSeq"]).map_err(|_| Reason::BadRecord)?;
    let head_seq = number(&value["headSeq"]).map_err(|_| Reason::BadRecord)?;
    let head_id = text(value["headId"].as_str().ok_or(Reason::BadRecord)?, 64)?;
    if !is_hex(head_id, 64) {
        return Err(Reason::BadRecord);
    }
    Ok(Some(OwnerChainFloor {
        min_seq,
        head_seq,
        head_id: head_id.to_string(),
    }))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedOwnerAccount {
    pub current_key: PrincipalId,
    pub rotations: Vec<OwnerRotate>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OwnerHistoryContext<'a> {
    pub now: u64,
    /// Locally trusted rollback floor for this account.
    pub floor: Option<&'a OwnerChainFloor>,
    /// Optional genesis-signed EPUB evidence. No deployment witness is consulted.
    pub genesis_epub_bindings: &'a [Value],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedOwnerHistory {
    pub current_key: PrincipalId,
    pub rotations: Vec<OwnerRotate>,
    pub head: OwnerChainFloor,
    /// Unique genesis-signed EPUB while the genesis signing key is current.
    pub binding_epub: Option<EncryptionPublicKey>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OwnerSignedAtMode {
    OwnerChain,
}

/// Parse a strict owner-rotate wire row. Signature verification requires the chain.
pub fn parse_owner_rotate(row: &Value) -> Result<OwnerRotate, Reason> {
    const FIELDS: &[&str] = &[
        "v",
        "kind",
        "principal",
        "seq",
        "prevKey",
        "nextKey",
        "prevId",
        "issuedAt",
        "prevSig",
        "nextSig",
    ];
    if row["kind"].as_str() != Some("owner-rotate")
        || number(&row["v"]) != Ok(1)
        || !only(row, FIELDS)
    {
        return Err(Reason::BadRecord);
    }
    let principal = parse_principal_id(row["principal"].as_str().ok_or(Reason::NotString)?)?;
    let seq = number(&row["seq"]).map_err(|_| Reason::BadSequence)?;
    if seq == 0 {
        return Err(Reason::BadSequence);
    }
    let prev_key = parse_principal_id(row["prevKey"].as_str().ok_or(Reason::NotString)?)?;
    let next_key = parse_principal_id(row["nextKey"].as_str().ok_or(Reason::NotString)?)?;
    let prev_id = row["prevId"]
        .as_str()
        .filter(|id| is_hex(id, 64))
        .ok_or(Reason::BadRecord)?;
    let issued_at = number(&row["issuedAt"])?;
    let prev_sig = field(row, "prevSig", 128).map_err(|_| Reason::BadSignature)?;
    let next_sig = field(row, "nextSig", 128).map_err(|_| Reason::BadSignature)?;
    Ok(OwnerRotate {
        v: 1,
        principal,
        seq,
        prev_key,
        next_key,
        prev_id: prev_id.into(),
        issued_at,
        prev_sig: prev_sig.into(),
        next_sig: next_sig.into(),
    })
}

/// Both keys sign these bytes. The record ID excludes both signatures.
pub fn owner_rotate_bytes(rotation: &OwnerRotate) -> Vec<u8> {
    lp(&[
        OWNER_ROTATE_DOMAIN,
        rotation.principal.as_ref(),
        &rotation.seq.to_string(),
        &rotation.prev_id,
        rotation.prev_key.as_ref(),
        rotation.next_key.as_ref(),
        &rotation.issued_at.to_string(),
    ])
}

pub fn owner_rotate_id(rotation: &OwnerRotate) -> String {
    record_id_of(&owner_rotate_bytes(rotation))
}

impl OwnerChainContext<'_> {
    fn validate(&self) -> Result<(), Reason> {
        if self.now > MAX_SAFE
            || self.clock_skew_seconds > 300
            || self.min_seq.is_some_and(|seq| seq > MAX_SAFE)
            || self.head_seq.is_some_and(|seq| seq > MAX_SAFE)
            || self.head_id.is_some_and(|id| !is_hex(id, 64))
            || self.head_id.is_some() != self.head_seq.is_some()
        {
            return Err(Reason::BadRecord);
        }
        Ok(())
    }
}

/// Check the caller's floor against an already verified, ordered rotation history.
pub fn check_owner_chain_floor(
    history: &[OwnerRotate],
    ctx: &OwnerChainContext<'_>,
) -> Result<(), Reason> {
    ctx.validate()?;
    if ctx.min_seq.is_some_and(|seq| (history.len() as u64) < seq) {
        return Err(Reason::BadSequence);
    }
    let Some(seq) = ctx.head_seq else {
        return Ok(());
    };
    let head_id = ctx.head_id.ok_or(Reason::BadRecord)?;
    if seq == 0 {
        return if head_id == OWNER_CHAIN_GENESIS_PREV_ID {
            Ok(())
        } else {
            Err(Reason::BadSequence)
        };
    }
    let anchored = usize::try_from(seq - 1)
        .ok()
        .and_then(|index| history.get(index));
    match anchored {
        Some(rotation) if owner_rotate_id(rotation) == head_id => Ok(()),
        _ => Err(Reason::BadSequence),
    }
}

fn floor_from_verified(
    history: &[OwnerRotate],
    stored: Option<OwnerChainFloor>,
) -> Result<Option<OwnerChainFloor>, Reason> {
    let tip_seq = history.len() as u64;
    let tip_id = owner_rotate_id(history.last().unwrap());
    let Some(stored) = stored else {
        return Ok(Some(OwnerChainFloor {
            min_seq: tip_seq,
            head_seq: tip_seq,
            head_id: tip_id,
        }));
    };
    if stored.min_seq > tip_seq {
        return Err(Reason::BadSequence);
    }
    if stored.head_seq > 0 {
        let anchored = usize::try_from(stored.head_seq - 1)
            .ok()
            .and_then(|index| history.get(index));
        match anchored {
            Some(rotation) if owner_rotate_id(rotation) == stored.head_id => {}
            _ => return Err(Reason::BadSequence),
        }
    } else if stored.head_id != OWNER_CHAIN_GENESIS_PREV_ID {
        return Err(Reason::BadSequence);
    }
    if tip_seq < stored.head_seq {
        return Ok(Some(stored));
    }
    if tip_seq == stored.head_seq && tip_id == stored.head_id {
        return Ok(Some(stored));
    }
    if tip_seq > stored.head_seq {
        return Ok(Some(OwnerChainFloor {
            min_seq: tip_seq,
            head_seq: tip_seq,
            head_id: tip_id,
        }));
    }
    Ok(Some(stored))
}

/// Return the floor to persist when `rotations` resolve cleanly and extend `stored`.
pub fn advance_owner_chain_floor(
    stored: Option<&OwnerChainFloor>,
    genesis: &PrincipalId,
    rotations: &[Value],
    ctx: &OwnerChainContext<'_>,
) -> Result<Option<OwnerChainFloor>, Reason> {
    let prior = stored.cloned();
    let account = resolve_owner_chain(genesis, rotations, ctx).result?;
    let history = account.rotations;
    if history.is_empty() {
        if let Some(ref s) = prior {
            if s.head_seq > 0
                || s.head_id != OWNER_CHAIN_GENESIS_PREV_ID
                || s.min_seq > 0
            {
                return Err(Reason::BadSequence);
            }
        }
        return Ok(prior);
    }
    floor_from_verified(&history, prior)
}

/// Resolve from genesis to the current owner. Every supplied copy must verify.
/// Diagnostics identify the original input index for invalid rows.
pub fn resolve_owner_chain(
    genesis: &PrincipalId,
    rotations: &[Value],
    ctx: &OwnerChainContext<'_>,
) -> Resolution<ResolvedOwnerAccount> {
    let mut diagnostics = Vec::new();
    let result = resolve(genesis, rotations, ctx, &mut diagnostics);
    Resolution {
        result,
        diagnostics,
    }
}

fn resolve(
    genesis: &PrincipalId,
    rotations: &[Value],
    ctx: &OwnerChainContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<ResolvedOwnerAccount, Reason> {
    bounded(rotations.len())?;
    ctx.validate()?;
    let mut at_row = |index, reason| {
        diagnostics.push(Diagnostic {
            source: "rotation".into(),
            index,
            reason,
        });
        reason
    };
    let mut groups = BTreeMap::<u64, Vec<(usize, OwnerRotate)>>::new();
    for (index, row) in rotations.iter().enumerate() {
        if row["kind"].as_str() == Some("rotate") {
            return Err(at_row(index, Reason::MixedMode));
        }
        let rotation = parse_owner_rotate(row).map_err(|reason| at_row(index, reason))?;
        if rotation.principal != *genesis {
            return Err(at_row(index, Reason::BadRecord));
        }
        groups
            .entry(rotation.seq)
            .or_default()
            .push((index, rotation));
    }

    let mut current_key = genesis.clone();
    let mut seen = BTreeSet::from([genesis.clone()]);
    let mut tip = OWNER_CHAIN_GENESIS_PREV_ID.to_owned();
    let mut history: Vec<OwnerRotate> = Vec::with_capacity(groups.len());
    for (expected, (seq, copies)) in (1..).zip(groups) {
        if seq != expected {
            return Err(Reason::BadSequence);
        }
        let mut verified = BTreeMap::new();
        for (index, rotation) in copies {
            let check = (|| {
                if history
                    .last()
                    .is_some_and(|last| rotation.issued_at <= last.issued_at)
                    || rotation.next_key == *genesis
                {
                    return Err(Reason::BadSequence);
                }
                proof_time(rotation.issued_at, ctx.now, ctx.clock_skew_seconds)?;
                if rotation.prev_key != current_key
                    || rotation.next_key == current_key
                    || rotation.prev_id != tip
                {
                    return Err(Reason::BadSequence);
                }
                let bytes = owner_rotate_bytes(&rotation);
                verify_low_s(&rotation.prev_key, &rotation.prev_sig, &bytes)?;
                verify_low_s(&rotation.next_key, &rotation.next_sig, &bytes)?;
                if seen.contains(&rotation.next_key) {
                    return Err(Reason::BadSequence);
                }
                Ok(record_id_of(&bytes))
            })();
            let id = check.map_err(|reason| at_row(index, reason))?;
            verified.entry(id).or_insert(rotation);
        }
        if verified.len() > 1 {
            return Err(Reason::RotationFork);
        }
        let (id, rotation) = verified.pop_first().ok_or(Reason::BadSignature)?;
        tip = id;
        current_key = rotation.next_key.clone();
        seen.insert(current_key.clone());
        history.push(rotation);
    }
    check_owner_chain_floor(&history, ctx)?;
    Ok(ResolvedOwnerAccount {
        current_key,
        rotations: history,
    })
}

/// Resolve complete owner signing-key history through now and return a persistable head.
pub fn resolve_owner_history(
    genesis: &PrincipalId,
    rotations: &[Value],
    ctx: &OwnerHistoryContext<'_>,
) -> Result<ResolvedOwnerHistory, Reason> {
    bounded(ctx.genesis_epub_bindings.len())?;
    let chain_ctx = OwnerChainContext {
        now: ctx.now,
        min_seq: ctx.floor.map(|floor| floor.min_seq),
        head_seq: ctx.floor.map(|floor| floor.head_seq),
        head_id: ctx.floor.map(|floor| floor.head_id.as_str()),
        ..OwnerChainContext::default()
    };
    let account = resolve_owner_chain(genesis, rotations, &chain_ctx).result?;
    let head_seq = account.rotations.len() as u64;
    let head_id = account
        .rotations
        .last()
        .map_or_else(|| OWNER_CHAIN_GENESIS_PREV_ID.into(), owner_rotate_id);
    // A retired genesis key can backdate its own signature.
    let binding_epub = if head_seq == 0 {
        let epubs: BTreeSet<_> = ctx
            .genesis_epub_bindings
            .iter()
            .filter_map(|raw| verify_owner_genesis_epub(raw, genesis, ctx.now).ok())
            .map(|binding| binding.epub)
            .collect();
        if epubs.len() == 1 {
            epubs.into_iter().next()
        } else {
            None
        }
    } else {
        None
    };
    Ok(ResolvedOwnerHistory {
        current_key: account.current_key,
        rotations: account.rotations,
        head: OwnerChainFloor {
            min_seq: head_seq,
            head_seq,
            head_id,
        },
        binding_epub,
    })
}

/// Derive state from authenticated, ordered owner history complete through until.
pub fn owner_history_state(
    genesis: &PrincipalId,
    history: &[OwnerRotate],
    at: u64,
    until: u64,
) -> KeyState {
    let past = &history[..history.partition_point(|row| row.issued_at <= until)];
    let before = &past[..past.partition_point(|row| row.issued_at < at)];
    let key_at_tip = |rows: &[OwnerRotate]| {
        rows.last()
            .map_or_else(|| genesis.clone(), |row| row.next_key.clone())
    };
    KeyState {
        key: key_at_tip(before),
        current_key: key_at_tip(past),
        retained_links: (before.len() < past.len()).then(Vec::new),
    }
}

fn verify_low_s(key: &PrincipalId, signature: &str, bytes: &[u8]) -> Result<(), Reason> {
    text(signature, 128).map_err(|_| Reason::BadSignature)?;
    if verify_p384_signature(key, signature, bytes, true) {
        Ok(())
    } else {
        Err(Reason::BadSignature)
    }
}

/// Bind the stable principal, purpose, and SHA-256 of the canonical payload.
pub fn owner_sign_off_bytes(
    principal: &PrincipalId,
    purpose: &str,
    payload: &[u8],
) -> Result<Vec<u8>, Reason> {
    let purpose = text(purpose, 128)?;
    Ok(lp(&[
        OWNER_SIGNOFF_DOMAIN,
        principal.as_ref(),
        purpose,
        &record_id_of(payload),
    ]))
}

/// Verify a generic sign-off using only the resolved current key.
/// SociACL row domains are reserved for their respective typed verifiers.
pub fn verify_owner_sign_off(
    principal: &PrincipalId,
    rotations: &[Value],
    ctx: &OwnerChainContext<'_>,
    purpose: &str,
    payload: &[u8],
    signature: &str,
) -> Result<SignedAt<OwnerSignedAtMode>, Reason> {
    let account = resolve_owner_chain(principal, rotations, ctx).result?;
    let bytes = owner_sign_off_bytes(principal, purpose, payload)?;
    if purpose.to_ascii_lowercase().starts_with("sociacl-") {
        return Err(Reason::BadRecord);
    }
    verify_sign_off(account, &bytes, signature)
}

fn verify_sign_off(
    account: ResolvedOwnerAccount,
    bytes: &[u8],
    signature: &str,
) -> Result<SignedAt<OwnerSignedAtMode>, Reason> {
    if verify_low_s(&account.current_key, signature, bytes).is_ok() {
        return Ok(SignedAt {
            key: account.current_key,
            mode: OwnerSignedAtMode::OwnerChain,
        });
    }
    // Every prior key appears once as a previous key in the verified chain.
    if account
        .rotations
        .iter()
        .any(|r| verify_low_s(&r.prev_key, signature, bytes).is_ok())
    {
        return Err(Reason::RetiredKey);
    }
    Err(Reason::BadSignature)
}

/// Verify a canonical object row using its owner and the object signing domain.
pub fn verify_owner_object_record(
    row: &Value,
    rotations: &[Value],
    ctx: &OwnerChainContext<'_>,
) -> Result<VerifiedObject<OwnerSignedAtMode>, Reason> {
    let (record, bytes) = parse_object_record(row)?;
    proof_time(record.issued_at, ctx.now, ctx.clock_skew_seconds)?;
    let account = resolve_owner_chain(&record.owner, rotations, ctx).result?;
    let message = owner_sign_off_bytes(&record.owner, OBJECT_DOMAIN, &bytes)?;
    let signed = verify_sign_off(account, &message, &record.sig)?;
    Ok(VerifiedObject {
        key: signed.key,
        mode: signed.mode,
        record,
        bytes,
    })
}

/// Verify a canonical see grant or cancel using the current owner's sign-off.
pub fn verify_owner_see_grant(
    row: &Value,
    rotations: &[Value],
    ctx: &OwnerChainContext<'_>,
) -> Result<VerifiedSee<OwnerSignedAtMode>, Reason> {
    verify_grant(row, rotations, ctx, SEE_DOMAIN, parse_see_grant)
}

/// Verify a canonical post grant or cancel using the current owner's sign-off.
pub fn verify_owner_post_grant(
    row: &Value,
    rotations: &[Value],
    ctx: &OwnerChainContext<'_>,
) -> Result<VerifiedSee<OwnerSignedAtMode>, Reason> {
    verify_grant(row, rotations, ctx, POST_DOMAIN, parse_post_grant)
}

fn verify_grant(
    row: &Value,
    rotations: &[Value],
    ctx: &OwnerChainContext<'_>,
    domain: &str,
    parse: fn(&Value) -> Result<(crate::SeeGrant, Vec<u8>), Reason>,
) -> Result<VerifiedSee<OwnerSignedAtMode>, Reason> {
    let (grant, bytes) = parse(row)?;
    proof_time(grant.issued_at, ctx.now, ctx.clock_skew_seconds)?;
    let account = resolve_owner_chain(&grant.owner, rotations, ctx).result?;
    let message = owner_sign_off_bytes(&grant.owner, domain, &bytes)?;
    let signed = verify_sign_off(account, &message, &grant.sig)?;
    Ok(VerifiedSee {
        key: signed.key,
        mode: signed.mode,
        grant,
        bytes,
    })
}

#[cfg(test)]
mod floor_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn stored_floor_rejects_unknown_keys() {
        assert_eq!(
            parse_owner_chain_floor(&json!({
                "minSeq": 0,
                "headSeq": 0,
                "headId": OWNER_CHAIN_GENESIS_PREV_ID,
                "extra": 1,
            })),
            Err(Reason::BadRecord),
        );
    }
}
