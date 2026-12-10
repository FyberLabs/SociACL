//! P-384 ECDSA signing and P-256 ECDH wrapping keys.

use base64ct::{Base64UrlUnpadded, Encoding};
use p384::ecdsa::signature::{Signer, Verifier};
use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use zeroize::{Zeroize, Zeroizing};

use crate::error::EncDiscError;
use crate::hexutil::encode_hex;

pub fn sign_sea(sea_priv: &str, message: &[u8]) -> Result<String, EncDiscError> {
    let signing = signing_key(sea_priv)?;
    let signature: Signature = signing
        .try_sign(message)
        .map_err(|_| EncDiscError::SignatureRejected)?;
    // RFC 6979 can emit a high s. Low-s is the only encoding we accept.
    let signature = signature.normalize_s();
    Ok(encode_hex(signature.to_bytes().as_slice()))
}

pub fn verify_sea(sea_pub: &str, message: &[u8], signature_hex: &str) -> Result<(), EncDiscError> {
    if signature_hex.len() != 192 {
        return Err(EncDiscError::SignatureRejected);
    }
    let bytes =
        crate::hexutil::decode_hex(signature_hex).map_err(|_| EncDiscError::SignatureRejected)?;
    let signature = Signature::from_slice(&bytes).map_err(|_| EncDiscError::SignatureRejected)?;
    if signature.normalize_s() != signature {
        return Err(EncDiscError::SignatureRejected);
    }
    let verifying = verifying_key(sea_pub)?;
    verifying
        .verify(message, &signature)
        .map_err(|_| EncDiscError::SignatureRejected)
}

pub fn sea_pub_from_signing(signing: &SigningKey) -> Result<String, EncDiscError> {
    let point = signing.verifying_key().to_sec1_point(false);
    let x = encode_b64(point.x().ok_or(EncDiscError::BadKey)?)?;
    let y = encode_b64(point.y().ok_or(EncDiscError::BadKey)?)?;
    Ok(format!("{}.{}", x.as_str(), y.as_str()))
}

pub fn sea_priv_from_signing(signing: &SigningKey) -> Result<Zeroizing<String>, EncDiscError> {
    let mut raw = signing.to_bytes();
    let encoded = scalar_to_sea(raw.as_slice());
    raw.zeroize();
    encoded
}

pub fn sea_pub_from_secret(secret: &SecretKey) -> Result<String, EncDiscError> {
    point_to_sea(&secret.public_key().to_sec1_point(false))
}

pub(crate) fn sea_pub_from_point(point: &PublicKey) -> Result<String, EncDiscError> {
    point_to_sea(&point.to_sec1_point(false))
}

pub fn sea_priv_from_secret(secret: &SecretKey) -> Result<Zeroizing<String>, EncDiscError> {
    let mut raw = secret.to_bytes();
    let encoded = scalar_to_sea(raw.as_slice());
    raw.zeroize();
    encoded
}

pub fn signing_key(sea_priv: &str) -> Result<SigningKey, EncDiscError> {
    let scalar = decode_b64_component(sea_priv, 64)?;
    SigningKey::from_slice(scalar.as_slice()).map_err(|_| EncDiscError::BadKey)
}

pub fn ecdh_secret(sea_epriv: &str) -> Result<SecretKey, EncDiscError> {
    let scalar = decode_scalar(sea_epriv)?;
    SecretKey::from_slice(scalar.as_slice()).map_err(|_| EncDiscError::BadKey)
}

pub fn parse_sea_point(sea_pub: &str) -> Result<PublicKey, EncDiscError> {
    if !sea_pub_shape(sea_pub) {
        return Err(EncDiscError::BadKey);
    }
    let x_text = &sea_pub[..SEA_COMPONENT_B64_LEN];
    let y_text = &sea_pub[SEA_COMPONENT_B64_LEN + 1..];
    let x = decode_coord(x_text)?;
    let y = decode_coord(y_text)?;
    let mut uncompressed = [0u8; 65];
    uncompressed[0] = 0x04;
    uncompressed[1..33].copy_from_slice(&x);
    uncompressed[33..].copy_from_slice(&y);
    PublicKey::from_sec1_bytes(&uncompressed).map_err(|_| EncDiscError::BadKey)
}

pub fn ecdh_x(secret: &SecretKey, peer: &PublicKey) -> Result<Zeroizing<[u8; 32]>, EncDiscError> {
    let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), *peer.as_affine());
    let raw = shared.raw_secret_bytes();
    if raw.len() != 32 {
        return Err(EncDiscError::BadKey);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(raw);
    Ok(out)
}

pub fn uncompressed_point(public: &PublicKey) -> Result<[u8; 65], EncDiscError> {
    let encoded = public.to_sec1_point(false);
    let bytes = encoded.as_bytes();
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(EncDiscError::BadKey);
    }
    let mut out = [0u8; 65];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn verifying_key(sea_pub: &str) -> Result<VerifyingKey, EncDiscError> {
    let key = sociacl_ids::parse_principal_id(sea_pub).map_err(|_| EncDiscError::BadKey)?;
    let (x, y) = key.as_ref().split_once('.').ok_or(EncDiscError::BadKey)?;
    let mut point = vec![4];
    point.extend(decode_b64_component(x, 64)?.iter().copied());
    point.extend(decode_b64_component(y, 64)?.iter().copied());
    VerifyingKey::from_sec1_bytes(&point).map_err(|_| EncDiscError::BadKey)
}

fn point_to_sea(encoded: &p256::Sec1Point) -> Result<String, EncDiscError> {
    let x = encoded.x().ok_or(EncDiscError::BadKey)?;
    let y = encoded.y().ok_or(EncDiscError::BadKey)?;
    if x.len() != 32 || y.len() != 32 {
        return Err(EncDiscError::BadKey);
    }
    let x_text = encode_b64(x)?;
    let y_text = encode_b64(y)?;
    Ok(format!("{}.{}", x_text.as_str(), y_text.as_str()))
}

fn scalar_to_sea(scalar: &[u8]) -> Result<Zeroizing<String>, EncDiscError> {
    encode_b64(scalar)
}

fn encode_b64(bytes: &[u8]) -> Result<Zeroizing<String>, EncDiscError> {
    let len = Base64UrlUnpadded::encoded_len(bytes);
    let mut buf = Zeroizing::new(vec![0u8; len]);
    let encoded = Base64UrlUnpadded::encode(bytes, &mut buf).map_err(|_| EncDiscError::BadKey)?;
    Ok(Zeroizing::new(encoded.to_string()))
}

fn decode_scalar(text: &str) -> Result<Zeroizing<[u8; 32]>, EncDiscError> {
    let bytes = decode_b64(text)?;
    if bytes.len() != 32 {
        return Err(EncDiscError::BadKey);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn decode_coord(text: &str) -> Result<[u8; 32], EncDiscError> {
    let scalar = decode_scalar(text)?;
    Ok(*scalar)
}

#[cfg(test)]
pub(crate) mod test_keys {
    use super::*;

    pub(crate) fn signing_key_from_number(n: u16) -> SigningKey {
        let mut bytes = Zeroizing::new([0u8; 48]);
        bytes[46..].copy_from_slice(&n.to_be_bytes());
        SigningKey::from_slice(bytes.as_ref()).unwrap()
    }

    pub(crate) fn signing_pair(n: u16) -> (String, Zeroizing<String>) {
        let key = signing_key_from_number(n);
        (sea_pub_from_signing(&key).unwrap(), sea_priv_from_signing(&key).unwrap())
    }

    pub(crate) fn wrapping_pair(n: u16) -> (String, Zeroizing<String>) {
        let mut bytes = Zeroizing::new([0u8; 32]);
        bytes[30..].copy_from_slice(&n.to_be_bytes());
        let key = SecretKey::from_slice(bytes.as_ref()).unwrap();
        (sea_pub_from_secret(&key).unwrap(), sea_priv_from_secret(&key).unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        decode_b64, decode_scalar, parse_sea_point, sea_priv_from_signing, sign_sea, signing_key,
        verify_sea, SEA_COMPONENT_B64_LEN,
    };
    use serde::Deserialize;
    use zeroize::Zeroizing;

    #[derive(Deserialize)]
    struct Fixture {
        signing: Signing,
    }

    #[derive(Deserialize)]
    struct Signing {
        #[serde(rename = "priv")]
        sea_priv: String,
        #[serde(rename = "pub")]
        sea_pub: String,
        #[serde(rename = "sampleMessage")]
        sample_message: String,
        #[serde(rename = "sampleSignatureLowS")]
        low_s: String,
        #[serde(rename = "sampleSignatureHighS")]
        high_s: String,
    }

    #[test]
    fn rfc6979_sample_is_low_s() {
        let fixture: Fixture = serde_json::from_str(include_str!(
            "../../../vectors/encrypted-discovery/sea-fixture.json"
        ))
        .unwrap();
        let signing = &fixture.signing;
        let signature = sign_sea(&signing.sea_priv, signing.sample_message.as_bytes()).unwrap();
        assert_eq!(signature, signing.low_s);
        verify_sea(
            &signing.sea_pub,
            signing.sample_message.as_bytes(),
            &signature,
        )
        .unwrap();
        assert!(verify_sea(
            &signing.sea_pub,
            signing.sample_message.as_bytes(),
            &signing.high_s
        )
        .is_err());
    }

    #[test]
    fn decoded_private_scalar_stays_in_zeroizing_storage() {
        let fixture: Fixture = serde_json::from_str(include_str!(
            "../../../vectors/encrypted-discovery/sea-fixture.json"
        ))
        .unwrap();
        let scalar = decode_scalar(&fixture.signing.sea_priv).unwrap();
        let held: &Zeroizing<[u8; 32]> = &scalar;
        assert_eq!(held.len(), 32);
        assert_ne!(held.as_slice(), &[0u8; 32]);
        let signing = signing_key(&fixture.signing.sea_priv).unwrap();
        assert_eq!(signing.to_bytes().as_slice(), held.as_slice());
        let decoded = decode_b64(&fixture.signing.sea_priv).unwrap();
        let _: &Zeroizing<Vec<u8>> = &decoded;
        assert_eq!(decoded.as_slice(), held.as_slice());
    }

    #[test]
    fn generated_scalar_encoding_is_zeroizing() {
        let fixture: Fixture = serde_json::from_str(include_str!(
            "../../../vectors/encrypted-discovery/sea-fixture.json"
        ))
        .unwrap();
        let signing = signing_key(&fixture.signing.sea_priv).unwrap();
        let encoded = sea_priv_from_signing(&signing).unwrap();
        let held: &Zeroizing<String> = &encoded;
        assert_eq!(held.len(), SEA_COMPONENT_B64_LEN);
        assert_eq!(held.as_str(), fixture.signing.sea_priv);
    }

    #[test]
    fn oversized_sea_component_is_rejected_before_decode() {
        let fixture: Fixture = serde_json::from_str(include_str!(
            "../../../vectors/encrypted-discovery/sea-fixture.json"
        ))
        .unwrap();
        let (x_text, y_text) = fixture.signing.sea_pub.split_once('.').unwrap();
        assert_eq!(x_text.len(), SEA_COMPONENT_B64_LEN);
        assert_eq!(y_text.len(), SEA_COMPONENT_B64_LEN);
        assert!(parse_sea_point(&fixture.signing.sea_pub).is_ok());
        assert!(decode_b64(&"A".repeat(SEA_COMPONENT_B64_LEN - 1)).is_err());
        assert!(decode_b64(&"A".repeat(SEA_COMPONENT_B64_LEN + 1)).is_err());
        assert!(decode_b64(&"A".repeat(1_000_000)).is_err());
        let oversized = format!("{x_text}.{y_text}A");
        assert!(parse_sea_point(&oversized).is_err());
        assert!(parse_sea_point("").is_err());
        assert!(parse_sea_point(&"A".repeat(86)).is_err());
        assert!(parse_sea_point(&"A".repeat(87)).is_err());
        assert!(parse_sea_point(&"A".repeat(88)).is_err());
        assert!(parse_sea_point(&"A".repeat(100_000)).is_err());
    }
}

/// base64url (no padding) of 32 bytes. A longer component is rejected
/// before a buffer is allocated.
const SEA_COMPONENT_B64_LEN: usize = 43;

/// `base64url(x).base64url(y)`. Length is checked before any decode.
fn sea_pub_shape(sea_pub: &str) -> bool {
    let bytes = sea_pub.as_bytes();
    if bytes.len() != SEA_COMPONENT_B64_LEN * 2 + 1 {
        return false;
    }
    if bytes[SEA_COMPONENT_B64_LEN] != b'.' {
        return false;
    }
    bytes[..SEA_COMPONENT_B64_LEN]
        .iter()
        .copied()
        .all(is_b64url)
        && bytes[SEA_COMPONENT_B64_LEN + 1..]
            .iter()
            .copied()
            .all(is_b64url)
}

fn is_b64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

fn decode_b64(text: &str) -> Result<Zeroizing<Vec<u8>>, EncDiscError> {
    decode_b64_component(text, SEA_COMPONENT_B64_LEN)
}

fn decode_b64_component(text: &str, expected_len: usize) -> Result<Zeroizing<Vec<u8>>, EncDiscError> {
    if text.len() != expected_len {
        return Err(EncDiscError::BadKey);
    }
    let mut buf = Zeroizing::new(vec![0u8; text.len()]);
    let decoded_len = {
        let decoded =
            Base64UrlUnpadded::decode(text, &mut buf).map_err(|_| EncDiscError::BadKey)?;
        decoded.len()
    };
    buf.truncate(decoded_len);
    Ok(buf)
}
