//! Signed service-key records. Callers supply pins and durable revocation state.
use super::*;

pub struct ServiceContext<'a> {
    pub network: ServiceNetwork<'a>,
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub kid: &'a str,
    pub revoked_delegate_ids: &'a [String],
    /// Previously admitted revocations for this network, issuer and client.
    pub revoked_kids: &'a [String],
}

#[derive(Debug, Eq, PartialEq)]
pub enum ServiceRecord {
    Certificate {
        public_key: Hm044Es384Jwk,
        not_before: u64,
        not_after: u64,
    },
    Revocation {
        revoked_at: u64,
    },
}

/// Verify against the pinned genesis and the delegate admission state before this delegate.
pub fn verify_service_record(
    genesis: &Value,
    delegate: &Value,
    record: &Value,
    state: &Hm044DelegateState,
    now: u64,
    expected: &ServiceContext<'_>,
) -> Result<ServiceRecord, Reason> {
    let signer = verify_service_delegate(genesis, delegate, state, now, &expected.network)?;
    let issuer_id = hex(&Sha256::digest(canonical_json_without_sig(
        &delegate["delegatePublicKey"],
    )?));
    if signer.revoked_delegate_ids.contains(&issuer_id)
        || expected.revoked_delegate_ids.contains(&issuer_id)
    {
        return Err(Reason::RevokedLink);
    }
    if integer(&record["v"])? != 1
        || record["networkId"] != signer.network_id.as_ref()
        || record["keycloakIssuer"] != expected.issuer
        || genesis["keycloakIssuer"] != expected.issuer
        || expected.client_id.is_empty()
        || record["clientId"] != expected.client_id
        || expected.kid.is_empty()
        || record["kid"] != expected.kid
        || record["delegateKid"] != issuer_id
    {
        return Err(Reason::BadRecord);
    }
    let mut fields = vec![
        "v",
        "kind",
        "networkId",
        "keycloakIssuer",
        "clientId",
        "kid",
        "delegateKid",
        "alg",
        "sig",
    ];
    let key = es384_verifying_key(&signer.delegate_public_key)?;
    let certificate = match record["kind"].as_str() {
        Some("service-key-certificate") => {
            fields.extend(["publicKey", "notBefore", "notAfter"]);
            true
        }
        Some("service-key-revocation") => {
            fields.push("revokedAt");
            false
        }
        _ => return Err(Reason::BadRecord),
    };
    exact(record, &fields)?;
    verify_es384_over_canonical(&key, record, ES384_DOMAIN)?;
    if !certificate {
        let revoked_at = integer(&record["revokedAt"])?;
        if revoked_at < signer.not_before || revoked_at > now {
            return Err(Reason::BadRecord);
        }
        return Ok(ServiceRecord::Revocation { revoked_at });
    }
    if expected.revoked_kids.iter().any(|id| id == expected.kid) {
        return Err(Reason::RevokedLink);
    }
    let not_before = integer(&record["notBefore"])?;
    let not_after = integer(&record["notAfter"])?;
    if not_before < signer.not_before || not_after > signer.not_after || not_after <= not_before {
        return Err(Reason::BadRecord);
    }
    if now < not_before {
        return Err(Reason::FutureRecord);
    }
    if now >= not_after {
        return Err(Reason::Expired);
    }
    let public_key = parse_es384_jwk(&record["publicKey"])?;
    es384_verifying_key(&public_key)?;
    if public_key == signer.delegate_public_key
        || record["publicKey"] == genesis["root"]["publicKey"]
    {
        return Err(Reason::BadKey);
    }
    Ok(ServiceRecord::Certificate {
        public_key,
        not_before,
        not_after,
    })
}
