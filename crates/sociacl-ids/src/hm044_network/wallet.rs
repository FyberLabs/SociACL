use super::*;
use crate::{parse_eip55, records::verify_personal_signature, Eip55};

pub fn verify_wallet_genesis(
    input: &Value,
    now: u64,
) -> Result<(Hm044Genesis<Eip55>, GenesisNetworkId), Reason> {
    if now > MAX_INTEGER {
        return Err(Reason::BadRecord);
    }
    let genesis = parse_genesis(input, "EIP-191", |pin| {
        exact(pin, &["source", "address"])?;
        if pin["source"] != "wallet" {
            return Err(Reason::BadRecord);
        }
        parse_eip55(pin["address"].as_str().ok_or(Reason::BadRecord)?)
    })?;
    verify_wallet_record(
        input,
        &genesis.root,
        "spanopticon-network-genesis/1",
        HM044_GENESIS_KIND,
    )?;
    Ok((genesis, genesis_network_id_from_value(input)?))
}

pub(super) fn verify_wallet_record(
    input: &Value,
    address: &Eip55,
    prefix: &str,
    kind: &str,
) -> Result<(), Reason> {
    let sig = input["sig"].as_str().ok_or(Reason::BadSignature)?;
    let body = sig.strip_prefix("0x").ok_or(Reason::BadSignature)?;
    if body.len() != 130
        || !body.bytes().all(|c| c.is_ascii_hexdigit())
        || !matches!(&body[128..], "1b" | "1c" | "1B" | "1C" | "00" | "01")
    {
        return Err(Reason::BadSignature);
    }
    let mut message = format!("{prefix}\n{kind}\n").into_bytes();
    message.extend_from_slice(&canonical_json_without_sig(input)?);
    verify_personal_signature(&message, sig, address)
}
