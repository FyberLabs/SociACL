//! HM-044 Spanopticon network genesis (`net:<sha256>`) and root-signed delegates.
//! Separate from [`network_history`] (Spanopticon v1 principal journal) and [`NetworkId`].
use crate::records::unique_json;
use crate::{hex, is_hex, unb64, Reason};
use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use p384::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const HM044_GENESIS_KIND: &str = "hm044-network-genesis";
pub const HM044_DELEGATE_KIND: &str = "hm044-network-delegate";
const MAX_INTEGER: u64 = 9_007_199_254_740_991;
const ES384_DOMAIN: &[u8] = b"hm044-es384-v1\n";
const GENESIS_ID_PREFIX: &str = "net:";

/// Self-certifying network identifier: `net:<sha256(canonical_genesis_json)>`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct GenesisNetworkId(String);

/// Pinned ES384 root material carried in genesis.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Hm044RootSource {
    Generated,
    Operator,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hm044Es384Jwk {
    pub x: String,
    pub y: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hm044RootPin {
    pub source: Hm044RootSource,
    pub public_key: Hm044Es384Jwk,
    pub certificate_pem: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hm044Genesis<R = Hm044RootPin> {
    pub v: u8,
    pub name: String,
    pub network_class: String,
    pub keycloak_issuer: String,
    pub realm: String,
    pub recovery_method: String,
    pub recovery_public_key: Option<Hm044Es384Jwk>,
    pub root: R,
    pub alg: String,
    pub sig: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hm044DelegatePurpose(&'static str);

impl Hm044DelegatePurpose {
    pub const SERVICE_CERTIFICATION: Self = Self("service-certification");
    pub const PEERING: Self = Self("peering");
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hm044Delegate {
    pub v: u8,
    pub network_id: GenesisNetworkId,
    pub seq: u64,
    pub purpose: String,
    pub spanopticon_principal: Option<String>,
    pub original_genesis_hash: Option<String>,
    pub delegate_public_key: Hm044Es384Jwk,
    pub not_before: u64,
    pub not_after: u64,
    pub revoked_delegate_ids: Vec<String>,
    pub alg: String,
    pub sig: String,
}

#[derive(Clone, Debug, Default)]
pub struct Hm044DelegateState {
    floors: BTreeMap<(String, String), u64>,
}

impl Hm044DelegateState {
    pub fn seq_floor(&self, network_id: &GenesisNetworkId, purpose: &str) -> u64 {
        self.floors
            .get(&(network_id.0.clone(), purpose.to_string()))
            .copied()
            .unwrap_or(0)
    }

    pub fn admit(&mut self, delegate: &Hm044Delegate) {
        let key = (delegate.network_id.0.clone(), delegate.purpose.clone());
        let entry = self.floors.entry(key).or_insert(0);
        if delegate.seq > *entry {
            *entry = delegate.seq;
        }
    }
}

pub fn parse_genesis_network_id(s: &str) -> Result<GenesisNetworkId, Reason> {
    let hex_id = s.strip_prefix(GENESIS_ID_PREFIX).ok_or(Reason::BadAlphabet)?;
    if !is_hex(hex_id, 64) {
        return Err(Reason::BadLength);
    }
    Ok(GenesisNetworkId(format!("{GENESIS_ID_PREFIX}{hex_id}")))
}

impl AsRef<str> for GenesisNetworkId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for GenesisNetworkId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn integer(v: &Value) -> Result<u64, Reason> {
    if let Some(n) = v.as_u64() {
        if n > MAX_INTEGER {
            return Err(Reason::BadRecord);
        }
        return Ok(n);
    }
    if let Some(f) = v.as_f64() {
        if !f.is_finite() || f.fract() != 0.0 || f < 0.0 || f > MAX_INTEGER as f64 {
            return Err(Reason::BadRecord);
        }
        return Ok(f as u64);
    }
    Err(Reason::BadRecord)
}

fn normalize_json_number(n: &serde_json::Number) -> Result<Value, Reason> {
    integer(&Value::Number(n.clone())).map(|u| Value::Number(serde_json::Number::from(u)))
}

fn exact(obj: &Value, fields: &[&str]) -> Result<(), Reason> {
    let Some(map) = obj.as_object() else {
        return Err(Reason::BadRecord);
    };
    if map.len() != fields.len() || !fields.iter().all(|k| map.contains_key(*k)) {
        return Err(Reason::BadRecord);
    }
    Ok(())
}

fn exact_with_optionals(obj: &Value, required: &[&str], optional: &[&str]) -> Result<(), Reason> {
    let Some(map) = obj.as_object() else {
        return Err(Reason::BadRecord);
    };
  if !required.iter().all(|k| map.contains_key(*k)) {
        return Err(Reason::BadRecord);
    }
    let allowed: std::collections::BTreeSet<&str> = required
        .iter()
        .chain(optional.iter())
        .copied()
        .collect();
    if map.len() > allowed.len() || !map.keys().all(|k| allowed.contains(k.as_str())) {
        return Err(Reason::BadRecord);
    }
    Ok(())
}

fn schema_text(s: &str, max_utf16: usize) -> Result<&str, Reason> {
    if s.is_empty() || s.encode_utf16().count() > max_utf16 {
        return Err(Reason::BadRecord);
    }
    Ok(s)
}

fn parse_jwk_coordinate(v: &Value) -> Result<String, Reason> {
    let s = v.as_str().ok_or(Reason::BadKey)?;
    if s.is_empty() || s.len() > 64 {
        return Err(Reason::BadKey);
    }
    let bytes = unb64(s).map_err(|_| Reason::BadKey)?;
    if Base64UrlUnpadded::encode_string(&bytes) != s {
        return Err(Reason::NonCanonical);
    }
    Ok(s.to_string())
}

pub fn parse_es384_jwk(v: &Value) -> Result<Hm044Es384Jwk, Reason> {
    exact(
        v,
        &["kty", "crv", "x", "y", "alg", "use", "key_ops"],
    )?;
    if v["kty"] != "EC"
        || v["crv"] != "P-384"
        || v["alg"] != "ES384"
        || v["use"] != "sig"
        || v["key_ops"] != serde_json::json!(["verify"])
    {
        return Err(Reason::BadKey);
    }
    Ok(Hm044Es384Jwk {
        x: parse_jwk_coordinate(&v["x"])?,
        y: parse_jwk_coordinate(&v["y"])?,
    })
}

pub fn es384_verifying_key(jwk: &Hm044Es384Jwk) -> Result<VerifyingKey, Reason> {
    let mut point = [0u8; 97];
    point[0] = 4;
    for (coord, dest) in [(&jwk.x, 1), (&jwk.y, 49)] {
        let raw = unb64(coord).map_err(|_| Reason::BadKey)?;
        if raw.len() != 48 {
            return Err(Reason::BadKey);
        }
        point[dest..dest + 48].copy_from_slice(&raw);
    }
    VerifyingKey::from_sec1_bytes(&point).map_err(|_| Reason::BadKey)
}

fn parse_root_pin(v: &Value) -> Result<Hm044RootPin, Reason> {
    exact_with_optionals(v, &["source", "publicKey"], &["certificatePem"])?;
    let source = match v["source"].as_str() {
        Some("generated") => Hm044RootSource::Generated,
        Some("operator") => Hm044RootSource::Operator,
        _ => return Err(Reason::BadRecord),
    };
    let public_key = parse_es384_jwk(&v["publicKey"])?;
    let certificate_pem = match v.get("certificatePem") {
        None => None,
        Some(p) => {
            let pem = p.as_str().ok_or(Reason::BadRecord)?;
            if pem.is_empty() {
                return Err(Reason::BadRecord);
            }
            Some(pem.to_string())
        }
    };
    if certificate_pem.is_some() && !matches!(source, Hm044RootSource::Operator) {
        return Err(Reason::BadRecord);
    }
    Ok(Hm044RootPin {
        source,
        public_key,
        certificate_pem,
    })
}

/// UTF-8 JSON with lexicographically sorted object keys, compact separators, no `sig`.
pub fn canonical_json_without_sig(value: &Value) -> Result<Vec<u8>, Reason> {
    let canon = canonicalize_value(value, true)?;
    serde_json::to_vec(&canon).map_err(|_| Reason::BadRecord)
}

fn canonicalize_value(value: &Value, strip_sig: bool) -> Result<Value, Reason> {
    match value {
        Value::Null | Value::Bool(_) => Ok(value.clone()),
        Value::Number(n) => normalize_json_number(n),
        Value::String(_) => Ok(value.clone()),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_value(item, strip_sig)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                if strip_sig && k == "sig" {
                    continue;
                }
                sorted.insert(k.clone(), canonicalize_value(v, strip_sig)?);
            }
            Ok(Value::Object(sorted.into_iter().collect()))
        }
    }
}

pub fn genesis_network_id_from_value(value: &Value) -> Result<GenesisNetworkId, Reason> {
    let bytes = canonical_json_without_sig(value)?;
    let digest = Sha256::digest(&bytes);
    parse_genesis_network_id(&format!("{GENESIS_ID_PREFIX}{}", hex(&digest)))
}

fn es384_signature_bytes(v: &Value) -> Result<Vec<u8>, Reason> {
    let sig = v.as_str().ok_or(Reason::BadSignature)?;
    let raw = unb64(sig).map_err(|_| Reason::BadSignature)?;
    if raw.len() != 96 {
        return Err(Reason::BadSignature);
    }
    Ok(raw)
}

fn verify_es384_over_canonical(
    key: &VerifyingKey,
    record: &Value,
    domain: &[u8],
) -> Result<(), Reason> {
    let alg = record["alg"].as_str().ok_or(Reason::BadRecord)?;
    if alg != "ES384" {
        return Err(Reason::BadRecord);
    }
    let canonical = canonical_json_without_sig(record)?;
    let mut message = domain.to_vec();
    message.extend_from_slice(&canonical);
    let signature = Signature::from_slice(&es384_signature_bytes(&record["sig"])?)
        .map_err(|_| Reason::BadSignature)?;
    if signature.normalize_s() != signature {
        return Err(Reason::BadSignature);
    }
    key.verify(&message, &signature)
        .map_err(|_| Reason::BadSignature)
}

pub fn parse_hm044_genesis(input: &Value) -> Result<Hm044Genesis, Reason> {
    parse_genesis(input, "ES384", parse_root_pin)
}

fn parse_genesis<R>(
    input: &Value,
    expected_alg: &str,
    parse_pin: impl FnOnce(&Value) -> Result<R, Reason>,
) -> Result<Hm044Genesis<R>, Reason> {
    exact_with_optionals(
        input,
        &[
            "v",
            "kind",
            "name",
            "networkClass",
            "keycloakIssuer",
            "realm",
            "recoveryMethod",
            "root",
            "alg",
            "sig",
        ],
        &["recoveryPublicKey"],
    )?;
    if input["kind"] != HM044_GENESIS_KIND || integer(&input["v"])? != 1 {
        return Err(Reason::BadRecord);
    }
    let name = schema_text(input["name"].as_str().ok_or(Reason::BadRecord)?, 255)?;
    let network_class = input["networkClass"].as_str().ok_or(Reason::BadRecord)?;
    if !matches!(network_class, "spanopticon" | "browser-only") {
        return Err(Reason::BadRecord);
    }
    let keycloak_issuer =
        schema_text(input["keycloakIssuer"].as_str().ok_or(Reason::BadRecord)?, 2048)?;
    if !keycloak_issuer.starts_with("https://") {
        return Err(Reason::BadRecord);
    }
    let realm = schema_text(input["realm"].as_str().ok_or(Reason::BadRecord)?, 64)?;
    let recovery_method =
        schema_text(input["recoveryMethod"].as_str().ok_or(Reason::BadRecord)?, 128)?;
    let recovery_public_key = input.get("recoveryPublicKey").map(parse_es384_jwk).transpose()?;
    if let Some(recovery) = &recovery_public_key {
        es384_verifying_key(recovery)?;
        if recovery_method == "freeze-until-out-of-band-proof"
            || input["root"]["publicKey"] == input["recoveryPublicKey"]
        {
            return Err(Reason::BadRecord);
        }
    }
    let root = parse_pin(&input["root"])?;
    let alg = input["alg"].as_str().ok_or(Reason::BadRecord)?;
    if alg != expected_alg {
        return Err(Reason::BadRecord);
    }
    let sig = input["sig"]
        .as_str()
        .ok_or(Reason::BadSignature)?
        .to_string();
    Ok(Hm044Genesis {
        v: 1,
        name: name.to_string(),
        network_class: network_class.to_string(),
        keycloak_issuer: keycloak_issuer.to_string(),
        realm: realm.to_string(),
        recovery_method: recovery_method.to_string(),
        recovery_public_key,
        root,
        alg: alg.to_string(),
        sig,
    })
}

pub fn verify_hm044_genesis(
    input: &Value,
    now: u64,
) -> Result<(Hm044Genesis, GenesisNetworkId), Reason> {
    if now > MAX_INTEGER {
        return Err(Reason::BadRecord);
    }
    let genesis = parse_hm044_genesis(input)?;
    let network_id = genesis_network_id_from_value(input)?;
    let root_key = es384_verifying_key(&genesis.root.public_key)?;
    if let Some(pem) = &genesis.root.certificate_pem {
        let cert_key = es384_verifying_key_from_pem_certificate(pem)?;
        if cert_key.to_sec1_bytes() != root_key.to_sec1_bytes() {
            return Err(Reason::BadKey);
        }
    }
    verify_es384_over_canonical(&root_key, input, ES384_DOMAIN)?;
    Ok((genesis, network_id))
}

pub fn parse_hm044_delegate(input: &Value) -> Result<Hm044Delegate, Reason> {
    parse_delegate(input, "ES384")
}

fn parse_delegate(input: &Value, expected_alg: &str) -> Result<Hm044Delegate, Reason> {
    exact_with_optionals(
        input,
        &[
            "v",
            "kind",
            "networkId",
            "seq",
            "purpose",
            "delegatePublicKey",
            "notBefore",
            "notAfter",
            "revokedDelegateIds",
            "alg",
            "sig",
        ],
        &["spanopticonPrincipal", "originalGenesisHash"],
    )?;
    if input["kind"] != HM044_DELEGATE_KIND || integer(&input["v"])? != 1 {
        return Err(Reason::BadRecord);
    }
    let network_id = parse_genesis_network_id(input["networkId"].as_str().ok_or(Reason::BadRecord)?)?;
    let seq = integer(&input["seq"])?;
    if seq == 0 {
        return Err(Reason::BadSequence);
    }
    let purpose = input["purpose"].as_str().ok_or(Reason::BadRecord)?;
    if purpose != Hm044DelegatePurpose::SERVICE_CERTIFICATION.0
        && purpose != Hm044DelegatePurpose::PEERING.0
    {
        return Err(Reason::BadRecord);
    }
    let spanopticon_principal = match input.get("spanopticonPrincipal") {
        None => None,
        Some(Value::String(name))
            if purpose == Hm044DelegatePurpose::SERVICE_CERTIFICATION.0
                && name.len() <= 255
                && name.starts_with(|c: char| c.is_ascii_alphanumeric())
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b)) =>
        {
            Some(name.clone())
        }
        _ => return Err(Reason::BadRecord),
    };
    let original_genesis_hash = match input.get("originalGenesisHash") {
        None => None,
        Some(Value::String(id)) if spanopticon_principal.is_some() && is_hex(id, 64) => {
            Some(id.clone())
        }
        _ => return Err(Reason::BadRecord),
    };
    let delegate_public_key = parse_es384_jwk(&input["delegatePublicKey"])?;
    let not_before = integer(&input["notBefore"])?;
    let not_after = integer(&input["notAfter"])?;
    if not_after <= not_before {
        return Err(Reason::BadRecord);
    }
    let revoked = input["revokedDelegateIds"].as_array().ok_or(Reason::BadRecord)?;
    let mut revoked_delegate_ids = Vec::with_capacity(revoked.len());
    let mut seen = BTreeSet::new();
    for item in revoked {
        let id = item.as_str().ok_or(Reason::BadRecord)?;
        if id.len() != 64 || !is_hex(id, 64) {
            return Err(Reason::BadRecord);
        }
        if !seen.insert(id.to_string()) {
            return Err(Reason::BadRecord);
        }
        revoked_delegate_ids.push(id.to_string());
    }
    let alg = input["alg"].as_str().ok_or(Reason::BadRecord)?;
    if alg != expected_alg {
        return Err(Reason::BadRecord);
    }
    let sig = input["sig"]
        .as_str()
        .ok_or(Reason::BadSignature)?
        .to_string();
    Ok(Hm044Delegate {
        v: 1,
        network_id,
        seq,
        purpose: purpose.to_string(),
        spanopticon_principal,
        original_genesis_hash,
        delegate_public_key,
        not_before,
        not_after,
        revoked_delegate_ids,
        alg: alg.to_string(),
        sig,
    })
}

/// Deployment pins obtained independently of the incoming records.
pub struct ServiceNetwork<'a> {
    pub network_id: &'a GenesisNetworkId,
    pub spanopticon_principal: &'a str,
    /// Original Spanopticon v1 genesis record ID, absent for a new network.
    pub original_genesis_hash: Option<&'a str>,
}

pub fn verify_service_delegate(
    genesis: &Value,
    delegate: &Value,
    state: &Hm044DelegateState,
    now: u64,
    expected: &ServiceNetwork<'_>,
) -> Result<Hm044Delegate, Reason> {
    let signed = verify_hm044_delegate(genesis, delegate, state, now)?;
    if signed.purpose != Hm044DelegatePurpose::SERVICE_CERTIFICATION.0
        || &signed.network_id != expected.network_id
        || signed.spanopticon_principal.as_deref() != Some(expected.spanopticon_principal)
        || signed.original_genesis_hash.as_deref() != expected.original_genesis_hash
    {
        return Err(Reason::BadRecord);
    }
    Ok(signed)
}

/// Verify a delegate against the pinned genesis root and monotonic state.
pub fn verify_hm044_delegate(
    genesis: &Value,
    delegate: &Value,
    state: &Hm044DelegateState,
    now: u64,
) -> Result<Hm044Delegate, Reason> {
    enum Signer {
        Wallet(crate::Eip55),
        Root(Hm044Es384Jwk),
    }
    let (root, network_id, parsed) = if genesis["alg"] == "EIP-191" {
        let (wallet, id) = verify_wallet_genesis(genesis, now)?;
        (Signer::Wallet(wallet.root), id, parse_delegate(delegate, "EIP-191")?)
    } else {
        let (pinned, id) = verify_hm044_genesis(genesis, now)?;
        (Signer::Root(pinned.root.public_key), id, parse_hm044_delegate(delegate)?)
    };
    if parsed.network_id != network_id {
        return Err(Reason::BadRecord);
    }
    let floor = state.seq_floor(&network_id, &parsed.purpose);
    if parsed.seq <= floor {
        return Err(Reason::RotationConflict);
    }
    if now > MAX_INTEGER {
        return Err(Reason::BadRecord);
    }
    if now < parsed.not_before {
        return Err(Reason::FutureRecord);
    }
    if now >= parsed.not_after {
        return Err(Reason::Expired);
    }
    es384_verifying_key(&parsed.delegate_public_key)?;
    match root {
        Signer::Root(jwk) => {
            verify_es384_over_canonical(&es384_verifying_key(&jwk)?, delegate, ES384_DOMAIN)?;
        }
        Signer::Wallet(address) => verify_wallet_record(
            delegate, &address, "spanopticon-network-delegate/1", HM044_DELEGATE_KIND,
        )?,
    }
    Ok(parsed)
}

/// Load an operator ES384 root from a PEM-wrapped SPKI or X.509 certificate.
pub fn es384_verifying_key_from_pem(pem: &str) -> Result<VerifyingKey, Reason> {
    let body = pem_label_body(pem, &["PUBLIC KEY", "CERTIFICATE"])?;
    if pem.contains("BEGIN CERTIFICATE") {
        es384_verifying_key_from_der_certificate(&body)
    } else {
        es384_verifying_key_from_spki_der(&body)
    }
}

fn es384_verifying_key_from_pem_certificate(pem: &str) -> Result<VerifyingKey, Reason> {
    let body = pem_label_body(pem, &["CERTIFICATE"])?;
    es384_verifying_key_from_der_certificate(&body)
}

fn pem_label_body(pem: &str, labels: &[&str]) -> Result<Vec<u8>, Reason> {
    let trimmed = pem.trim();
    let label = labels
        .iter()
        .find(|l| trimmed.contains(&format!("BEGIN {l}")))
        .ok_or(Reason::BadKey)?;
    let begin_marker = format!("-----BEGIN {label}-----");
    let start = trimmed.find(&begin_marker).ok_or(Reason::BadKey)?;
    let body_start = start + begin_marker.len();
    let end_marker = format!("-----END {label}-----");
    let end = trimmed[body_start..]
        .find(&end_marker)
        .map(|off| body_start + off)
        .ok_or(Reason::BadKey)?;
    let b64: String = trimmed[body_start..end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    Base64::decode_vec(&b64).map_err(|_| Reason::BadKey)
}

/// Minimal DER reader for ES384 SPKI and certificate SubjectPublicKeyInfo.
fn es384_verifying_key_from_spki_der(der: &[u8]) -> Result<VerifyingKey, Reason> {
    let point = extract_p384_sec1_from_spki(der)?;
    VerifyingKey::from_sec1_bytes(&point).map_err(|_| Reason::BadKey)
}

fn es384_verifying_key_from_der_certificate(der: &[u8]) -> Result<VerifyingKey, Reason> {
    let spki = extract_spki_from_cert(der)?;
    es384_verifying_key_from_spki_der(&spki)
}

fn extract_spki_from_cert(der: &[u8]) -> Result<Vec<u8>, Reason> {
    let mut cert = DerReader::new(der)?;
    cert.expect_tag(0x30)?;
    let _ = cert.read_length()?;
    let tbs = cert.read_tlv()?;
    let mut tbs_reader = DerReader::new(&tbs)?;
    tbs_reader.expect_tag(0x30)?;
    let _ = tbs_reader.read_length()?;
    if tbs_reader.peek_tag() == Some(0xa0) {
        tbs_reader.read_tlv()?;
    }
    for _ in 0..5 {
        tbs_reader.read_tlv()?;
    }
    tbs_reader.read_tlv()
}

fn extract_p384_sec1_from_spki(spki: &[u8]) -> Result<Vec<u8>, Reason> {
    let mut reader = DerReader::new(spki)?;
    reader.expect_tag(0x30)?;
    let _ = reader.read_length()?;
    let _alg = reader.read_tlv()?;
    let bit_tlv = reader.read_tlv()?;
    let mut bits = DerReader::new(&bit_tlv)?;
    bits.expect_tag(0x03)?;
    let content_len = bits.read_length()?;
    let unused = bits.read_u8()?;
    if unused != 0 {
        return Err(Reason::BadKey);
    }
    let point_len = content_len.checked_sub(1).ok_or(Reason::BadKey)?;
    let point = bits.read_rest()?;
    if point.len() != point_len || point.len() != 97 || point[0] != 4 {
        return Err(Reason::BadKey);
    }
    Ok(point.to_vec())
}

struct DerReader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> DerReader<'a> {
    fn new(data: &'a [u8]) -> Result<Self, Reason> {
        if data.is_empty() {
            return Err(Reason::BadKey);
        }
        Ok(Self { data, offset: 0 })
    }

    fn read_u8(&mut self) -> Result<u8, Reason> {
        let b = *self.data.get(self.offset).ok_or(Reason::BadKey)?;
        self.offset += 1;
        Ok(b)
    }

    fn read_length(&mut self) -> Result<usize, Reason> {
        let first = self.read_u8()?;
        if first & 0x80 == 0 {
            return Ok(first as usize);
        }
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 {
            return Err(Reason::BadKey);
        }
        let mut len = 0usize;
        for _ in 0..count {
            len = (len << 8) | self.read_u8()? as usize;
        }
        Ok(len)
    }

    fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.offset).copied()
    }

    fn expect_tag(&mut self, tag: u8) -> Result<(), Reason> {
        if self.read_u8()? != tag {
            return Err(Reason::BadKey);
        }
        Ok(())
    }

    fn read_tlv(&mut self) -> Result<Vec<u8>, Reason> {
        let tag = self.read_u8()?;
        let len = self.read_length()?;
        let value_start = self.offset;
        let end = value_start
            .checked_add(len)
            .filter(|e| *e <= self.data.len())
            .ok_or(Reason::BadKey)?;
        self.offset = end;
        let mut tlv = Vec::with_capacity(2 + len);
        tlv.push(tag);
        if len < 128 {
            tlv.push(len as u8);
        } else if len < 256 {
            tlv.extend([0x81, len as u8]);
        } else if len < 65536 {
            tlv.extend([0x82, (len >> 8) as u8, len as u8]);
        } else {
            return Err(Reason::BadKey);
        }
        tlv.extend_from_slice(&self.data[value_start..end]);
        Ok(tlv)
    }

    fn read_rest(&mut self) -> Result<&'a [u8], Reason> {
        if self.offset > self.data.len() {
            return Err(Reason::BadKey);
        }
        Ok(&self.data[self.offset..])
    }
}

/// Parse genesis from strict JSON text with duplicate-member rejection.
pub fn parse_hm044_genesis_json(text: &str) -> Result<Value, Reason> {
    unique_json(text).map_err(|_| Reason::BadRecord)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_sorts_keys() {
        let v = serde_json::json!({"b":1,"a":{"d":2,"c":3}});
        let bytes = canonical_json_without_sig(&v).unwrap();
        assert_eq!(bytes, br#"{"a":{"c":3,"d":2},"b":1}"#);
    }

    #[test]
    fn canonical_json_normalizes_integral_floats() {
        let v = serde_json::json!({"v":1.0,"kind":"x"});
        let bytes = canonical_json_without_sig(&v).unwrap();
        assert_eq!(bytes, br#"{"kind":"x","v":1}"#);
    }

    #[test]
    fn malformed_pem_marker_order_returns_bad_key() {
        let pem = "-----END PUBLIC KEY-----\nAA==\n-----BEGIN PUBLIC KEY-----";
        assert_eq!(
            es384_verifying_key_from_pem(pem),
            Err(Reason::BadKey)
        );
    }
}
mod wallet;
pub use wallet::verify_wallet_genesis;
use wallet::verify_wallet_record;

mod service;
pub use service::{verify_service_record, ServiceContext, ServiceRecord};
