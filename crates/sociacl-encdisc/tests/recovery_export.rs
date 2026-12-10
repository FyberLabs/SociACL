//! An adapter outside this crate can hash a recovery envelope before it
//! verifies a store write. `recovery_envelope_hash` is part of that contract.

use sociacl_encdisc::{
    account_id_from_label, recovery_envelope_hash, store_write_message, RecoveryEnvelope,
    DOMAIN_STORE_WRITE,
};

const PRINCIPAL: &str =
    "qofKIr6LBTeOscce8yCtdG4dO2KLp5uYWfdB4IJUKjhVAvJdv1UpbDpUXjhydgq3.NhfeSpYmLG9dnpi_kpLcKfj0Hb0omhR86doxE7XwuMAKYLHOHX6BnXpDHXyQ6g5f";
const EPUB: &str =
    "EMvdmXTv89JPyMx5n3blU3L_D70U-6JoVaVzTvSzgYg.B_b0CP3o9X3I7tWrxA_F1VhXpjeMuIJCtQWnOh7LN5c";
const ENVELOPE_HASH: &str = "64af5b777d05dc34364ba7805055150e4a09797b5e504c04dfc351b5eb87010f";
const PUT_MESSAGE: &str = "16000000736f636961636c2d73746f72652d77726974652d763181000000716f664b4972364c4254654f7363636538794374644734644f324b4c703575595766644234494a554b6a685641764a647631557062447055586a6879646771332e4e6866655370596d4c4739646e70695f6b704c634b666a304862306f6d68523836646f7845375877754d414b594c484f485836426e587044485879513667356603000000707574010000003240000000363461663562373737643035646333343336346261373830353035353135306534613039373937623565353034633034646663333531623565623837303130660100000032040000006e6f6e65040000006e6f6e650100000030";

struct OutsideRecoveryAdapter;

impl OutsideRecoveryAdapter {
    fn envelope_hash(&self, envelope: &RecoveryEnvelope) -> String {
        recovery_envelope_hash(envelope).expect("pinned sample hashes")
    }
}

#[test]
fn an_outside_adapter_hashes_the_pinned_recovery_envelope() {
    assert_eq!(DOMAIN_STORE_WRITE, "sociacl-store-write-v1");
    let principal = account_id_from_label(PRINCIPAL).unwrap();
    let epub = sociacl_ids::parse_encryption_public_key(EPUB).unwrap();
    let envelope = RecoveryEnvelope {
        principal: principal.clone(),
        rotation_seq: 2,
        signing_pub: principal.clone(),
        epub,
        bytes: vec![1, 2, 3],
    };
    let adapter = OutsideRecoveryAdapter;
    assert_eq!(adapter.envelope_hash(&envelope), ENVELOPE_HASH);
    let message = store_write_message(
        principal.as_ref(),
        "put",
        "2",
        ENVELOPE_HASH,
        "2",
        "none",
        "none",
        "0",
    )
    .unwrap();
    assert_eq!(hex(&message), PUT_MESSAGE);
}

fn hex(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(ALPHABET[(byte >> 4) as usize] as char);
        out.push(ALPHABET[(byte & 0x0f) as usize] as char);
    }
    out
}
