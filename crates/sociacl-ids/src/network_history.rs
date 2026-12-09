//! Signed genesis and recovery journal for a stable network principal.
use crate::records::{number, record_id_of, verify_p256_signature, MAX_SAFE};
use crate::{is_hex, length_prefixed, parse_principal_id, Reason};
use base64ct::{Base64UrlUnpadded, Encoding};
use p384::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const DOMAIN: &str = "sociacl-network-chain-v1";
const BREAK_GLASS: &str = "founding-organization-break-glass";
const FREEZE: &str = "freeze-until-out-of-band-proof";
const WAIT: u64 = 72 * 60 * 60;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    #[serde(deserialize_with = "crate::records::deserialize_integer")]
    pub v: u64,
    pub kind: String,
    pub parameter: String,
    pub fallback: String,
}

impl NetworkPolicy {
    fn parse(value: &Value) -> Result<Self, Reason> {
        let p: Self = serde_json::from_value(value.clone()).map_err(|_| Reason::BadRecord)?;
        if p.v == 0 || p.v > MAX_SAFE || p.kind.is_empty() || p.fallback.is_empty() {
            return Err(Reason::BadRecord);
        }
        if p.v == 1 && p.kind == BREAK_GLASS {
            p384_key(&p.parameter)?;
        }
        if p.v == 1 && p.kind == FREEZE && !p.parameter.is_empty() {
            return Err(Reason::BadRecord);
        }
        Ok(p)
    }

    fn can_recover(&self) -> bool {
        self.v == 1 && self.kind == BREAK_GLASS && self.fallback == FREEZE
    }

    fn fields(self) -> [String; 4] {
        [self.v.to_string(), self.kind, self.parameter, self.fallback]
    }
}

fn string<'a>(row: &'a Value, name: &str) -> Result<&'a str, Reason> {
    row[name].as_str().ok_or(Reason::BadRecord)
}

pub(crate) fn p384_key(value: &str) -> Result<VerifyingKey, Reason> {
    let (x, y) = value.split_once('.').ok_or(Reason::BadKey)?;
    let mut point = [0u8; 97];
    point[0] = 4;
    for (part, dest) in [(x, 1), (y, 49)] {
        if part.len() != 64 {
            return Err(Reason::BadKey);
        }
        Base64UrlUnpadded::decode(part, &mut point[dest..dest + 48]).map_err(|_| Reason::BadKey)?;
    }
    VerifyingKey::from_sec1_bytes(&point).map_err(|_| Reason::BadKey)
}

fn network_key<'a>(row: &'a Value, name: &str) -> Result<&'a str, Reason> {
    let key = string(row, name)?;
    if key.len() == 129 {
        p384_key(key)?;
    } else {
        parse_principal_id(key).map_err(|_| Reason::BadKey)?;
    }
    Ok(key)
}

fn algorithm<'a>(row: &'a Value, kind: &str) -> Result<&'a str, Reason> {
    match (string(row, "alg")?, kind) {
        (alg @ "ES384", "network-genesis" | "network-recovery" | "network-rotate")
        | (alg @ "ES256", "network-rotate" | "network-cancel") => Ok(alg),
        _ => Err(Reason::BadRecord),
    }
}

fn id<'a>(row: &'a Value, name: &str) -> Result<&'a str, Reason> {
    string(row, name).and_then(|s| is_hex(s, 64).then_some(s).ok_or(Reason::BadRecord))
}

fn signing_bytes(row: &Value, signed: bool) -> Result<Vec<u8>, Reason> {
    let principal = string(row, "principal")?;
    let kind = string(row, "kind")?;
    if number(&row["v"])? != 1
        || principal.len() > 255
        || !principal.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !principal
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._:/-".contains(&c))
    {
        return Err(Reason::BadRecord);
    }
    let mut fields = vec!["v", "kind", "principal", "alg"];
    let mut parts = vec![
        DOMAIN.to_string(),
        kind.to_string(),
        principal.to_string(),
        algorithm(row, kind)?.to_string(),
    ];
    if signed {
        fields.push("sig");
    }
    if kind != "network-genesis" {
        fields.extend(["seq", "prevId"]);
        parts.extend([
            number(&row["seq"])?.to_string(),
            id(row, "prevId")?.to_string(),
        ]);
    }
    match kind {
        "network-genesis" => {
            fields.extend(["rootKey", "policy"]);
            parts.push(network_key(row, "rootKey")?.to_string());
            parts.extend(NetworkPolicy::parse(&row["policy"])?.fields());
        }
        "network-rotate" => {
            fields.push("nextKey");
            if signed {
                fields.push("nextSig");
            }
            parts.push(network_key(row, "nextKey")?.to_string());
        }
        "network-recovery" => {
            fields.extend(["nextKey", "nextPolicy"]);
            parts.push(network_key(row, "nextKey")?.to_string());
            if row["nextPolicy"].is_null() {
                parts.push("0".into());
            } else {
                parts.push("1".into());
                parts.extend(NetworkPolicy::parse(&row["nextPolicy"])?.fields());
            }
        }
        "network-cancel" => {
            fields.extend(["pendingId", "signer", "subject"]);
            let subject = string(row, "subject")?;
            if subject.is_empty() {
                return Err(Reason::BadRecord);
            }
            parts.extend([
                id(row, "pendingId")?.to_string(),
                parse_principal_id(string(row, "signer")?)
                    .map_err(|_| Reason::BadKey)?
                    .to_string(),
                subject.into(),
            ]);
        }
        _ => return Err(Reason::BadRecord),
    }
    let map = row.as_object().ok_or(Reason::BadRecord)?;
    if fields.len() != map.len() || !fields.iter().all(|k| map.contains_key(*k)) {
        return Err(Reason::BadRecord);
    }
    length_prefixed(&parts.iter().map(String::as_str).collect::<Vec<_>>())
}

/// Bytes for a signer. Supply the record before adding signature fields.
pub fn network_record_bytes(row: &Value) -> Result<Vec<u8>, Reason> {
    signing_bytes(row, false)
}

#[derive(Clone, Debug, Serialize)]
#[serde(
    tag = "status",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
pub enum NetworkRecovery {
    Frozen,
    Pending {
        pending_id: String,
        recorded_at: u64,
        ends_at: u64,
    },
    Effective {
        pending_id: String,
        recorded_at: u64,
        ends_at: u64,
    },
    Cancelled {
        pending_id: String,
        recorded_at: u64,
        ends_at: u64,
    },
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkHistory {
    pub principal: String,
    pub root_key: String,
    pub policy: NetworkPolicy,
    pub head_seq: u64,
    pub head_id: String,
    pub recovery: Option<NetworkRecovery>,
}

pub struct NetworkContext<'a> {
    pub principal: &'a str,
    pub founder_key: &'a str,
    pub now: u64,
    pub anchor: Option<(u64, &'a str)>,
}

struct Journal {
    history: NetworkHistory,
    proposal: Option<(String, Option<NetworkPolicy>)>,
}

fn verify(key: &str, row: &Value, field: &str, bytes: &[u8]) -> Result<(), Reason> {
    let sig = string(row, field)?;
    let verified = match string(row, "alg")? {
        "ES256" => {
            parse_principal_id(key).is_ok_and(|key| verify_p256_signature(&key, sig, bytes, true))
        }
        "ES384" => {
            let public = p384_key(key).map_err(|_| Reason::BadSignature)?;
            if sig.len() != 128 {
                return Err(Reason::BadSignature);
            }
            let mut raw = [0; 96];
            Base64UrlUnpadded::decode(sig, &mut raw).map_err(|_| Reason::BadSignature)?;
            let signature = Signature::from_slice(&raw).map_err(|_| Reason::BadSignature)?;
            signature.normalize_s() == signature && public.verify(bytes, &signature).is_ok()
        }
        _ => false,
    };
    if verified {
        Ok(())
    } else {
        Err(Reason::BadSignature)
    }
}

impl Journal {
    fn settle(&mut self, now: u64) {
        if let Some(NetworkRecovery::Pending {
            pending_id,
            recorded_at,
            ends_at,
        }) = &self.history.recovery
        {
            if now >= *ends_at {
                if let Some((next, policy)) = self.proposal.take() {
                    self.history.root_key = next;
                    if let Some(p) = policy {
                        self.history.policy = p;
                    }
                    self.history.recovery = Some(NetworkRecovery::Effective {
                        pending_id: pending_id.clone(),
                        recorded_at: *recorded_at,
                        ends_at: *ends_at,
                    });
                }
            }
        }
    }

    fn apply(&mut self, entry: &Value, at: u64, bytes: &[u8]) -> Result<(), Reason> {
        self.settle(at);
        let row = &entry["record"];
        match string(row, "kind")? {
            "network-rotate" => {
                let next = network_key(row, "nextKey")?;
                verify(&self.history.root_key, row, "sig", bytes)?;
                verify(next, row, "nextSig", bytes)?;
                self.history.root_key = next.into();
            }
            "network-recovery" => {
                if !self.history.policy.can_recover()
                    || self.proposal.is_some()
                    || at > MAX_SAFE - WAIT
                {
                    return Err(Reason::BadRecord);
                }
                verify(&self.history.policy.parameter, row, "sig", bytes)?;
                let next_policy = (!row["nextPolicy"].is_null())
                    .then(|| NetworkPolicy::parse(&row["nextPolicy"]))
                    .transpose()?;
                self.proposal = Some((network_key(row, "nextKey")?.into(), next_policy));
                self.history.recovery = Some(NetworkRecovery::Pending {
                    pending_id: record_id_of(bytes),
                    recorded_at: at,
                    ends_at: at + WAIT,
                });
            }
            "network-cancel" => {
                let Some(NetworkRecovery::Pending {
                    pending_id,
                    recorded_at,
                    ends_at,
                }) = &self.history.recovery
                else {
                    return Err(Reason::BadAttestation);
                };
                if string(row, "pendingId")? != pending_id || entry["adminSigner"] != row["signer"]
                {
                    return Err(Reason::BadAttestation);
                }
                verify(string(row, "signer")?, row, "sig", bytes)?;
                self.history.recovery = Some(NetworkRecovery::Cancelled {
                    pending_id: pending_id.clone(),
                    recorded_at: *recorded_at,
                    ends_at: *ends_at,
                });
                self.proposal = None;
            }
            _ => return Err(Reason::BadRecord),
        }
        Ok(())
    }
}

/// Replay ACL's ordered admissions. The caller supplies the independently trusted founder,
/// admission times, and the signer User authorized when each cancel was admitted.
pub fn resolve_network_history(
    genesis: &Value,
    entries: &[Value],
    ctx: &NetworkContext<'_>,
) -> Result<NetworkHistory, Reason> {
    let bytes = signing_bytes(genesis, true)?;
    if ctx.now > MAX_SAFE
        || string(genesis, "kind")? != "network-genesis"
        || string(genesis, "principal")? != ctx.principal
    {
        return Err(Reason::BadRecord);
    }
    verify(ctx.founder_key, genesis, "sig", &bytes)?;
    let mut journal = Journal {
        history: NetworkHistory {
            principal: ctx.principal.into(),
            root_key: network_key(genesis, "rootKey")?.into(),
            policy: NetworkPolicy::parse(&genesis["policy"])?,
            head_seq: 0,
            head_id: record_id_of(&bytes),
            recovery: None,
        },
        proposal: None,
    };
    let mut anchored =
        ctx.anchor.is_none() || ctx.anchor == Some((0, journal.history.head_id.as_str()));
    let mut last_at = 0;
    for entry in entries {
        let row = &entry["record"];
        let bytes = signing_bytes(row, true)?;
        let at = number(&entry["recordedAt"])?;
        if string(row, "principal")? != ctx.principal
            || number(&row["seq"])? != journal.history.head_seq + 1
            || id(row, "prevId")? != journal.history.head_id
            || at < last_at
            || at > ctx.now
        {
            return Err(Reason::BadSequence);
        }
        journal.apply(entry, at, &bytes)?;
        journal.history.head_id = record_id_of(&bytes);
        journal.history.head_seq += 1;
        anchored |=
            ctx.anchor == Some((journal.history.head_seq, journal.history.head_id.as_str()));
        last_at = at;
    }
    if !anchored {
        return Err(Reason::BadSequence);
    }
    journal.settle(ctx.now);
    if journal.history.recovery.is_none() && !journal.history.policy.can_recover() {
        journal.history.recovery = Some(NetworkRecovery::Frozen);
    }
    Ok(journal.history)
}
