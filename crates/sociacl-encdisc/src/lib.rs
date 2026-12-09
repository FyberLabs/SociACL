//! Encrypted-discovery reference slice.
//!
//! This crate implements the account SEA key, device enrollment, the
//! wrapped-key edge, blinded grant rows, commitment opening, author fast
//! unwrap, [`check_presented_grant`], and inbox admission. Canonical ids
//! are checked against `vectors/encrypted-discovery/`. Epoch admission,
//! convergent finalization, [`epoch_step_current`], [`settled_key_open`],
//! [`rotate_on_revoke`], and in-place migration run here. A shard-close
//! watermark is not in this slice.
//!
//! s3r.ch copies `docs/s3rch-check.d.ts` and reimplements that contract
//! in TypeScript. It does not import this crate. `sociacl-gun` evaluates
//! plaintext `MeshSeeGrant` rows and direct `same-group` / `named-circle`
//! edges. It does not evaluate a wrap. This crate does not change that
//! Check. A hop, a hint, or a wrap never mints. SEA `priv` and `epriv`
//! are not on the Gun public view.
//!
//! # Wire choices
//!
//! Where the spec names SEA primitives but not the byte layout, this
//! crate fails closed:
//!
//! * `pub` and `epub` are SEA JWK coordinates, `base64url(x).base64url(y)`,
//!   no padding. `priv` and `epriv` are base64url of the 32-byte scalar.
//! * A signature is P-256 ECDSA-SHA256 over the length-prefixed bytes,
//!   once. The string is lowercase hex of low-s IEEE P1363 `r || s`.
//!   A SEA `{m,s}` envelope, a DER encoding, or a high-s encoding does
//!   not verify.
//! * A reader wrap is ECDH P-256. The shared secret is the 32-byte x
//!   coordinate. The AES-256-GCM key is SHA-256 of the length-prefixed
//!   fields `s3rch-sea-secret-v1` and the lowercase hex of that
//!   coordinate. SEA.encrypt's password salt envelope is not this wrap.
//! * A group-epoch wrap has no reader `epub`. Its AES key is SHA-256 of
//!   `s3rch-group-epoch-wrap-v1` and the lowercase hex of the 32-byte
//!   group key.
//! * The AES-GCM plaintext is the length-prefixed wrapped-key fields,
//!   including `revisionId` and the key. The cleartext label on
//!   [`WrappedKey`] must match. Version `1` is a reader wrap (65-byte
//!   uncompressed ephemeral point, 12-byte nonce, ciphertext and tag).
//!   Version `2` is a group-epoch wrap (nonce, ciphertext and tag).
//! * `keyCommitment` stays an opaque string. This slice does not define it.
//! * `laneId` is 32 random bytes chosen when the account key is minted.
//!   Enrollment copies it. It is not derived from the account id. That
//!   value is the disclosed base lane. A per-contact lane id is
//!   HKDF-SHA256 of a separate 32-byte contact-lane secret. Salt is 32
//!   zero bytes. Info is the length-prefixed fields
//!   `sociacl-contact-lane-v1`, version `1`, the recipient PrincipalId,
//!   then the sender PrincipalId. Output is 32 bytes, lowercase hex.
//!   Swapping the two ids is a different lane. HKDF of the disclosed
//!   base lane is a different value. The recipient signs the lane id and
//!   seals that signature to the sender's resolved `current_epub` under
//!   `sociacl-contact-lane-grant-v1`. The signature domain is
//!   `sociacl-contact-lane-grant-sig-v1`. The outer envelope is the
//!   ciphertext. A null `current_epub` is refused. The contact-lane
//!   secret is not written to Gun. Callers index the lane id hex alone.
//! * A grant commitment is SHA-256 of the length-prefixed blinding and
//!   the canonical grant. The blinding is not on the visible row.
//! * A presenter binding is a P-256 signature over the length-prefixed
//!   domain, nonce, commitment hash, and verifier audience.
//! * `AuthenticatedPresenterChannel` is minted only by its `open`
//!   constructor. `AuthenticatedWriterChannel` is minted only by
//!   `open_with_possession`, after a signature over
//!   `s3rch-writer-channel-v1` and the writer id verifies. The private
//!   brand is not a public field.
//! * A writer append and an inbox stamp are P-256 signatures over the
//!   length-prefixed domain and `entryId`. Proof-of-work is SHA-256 of
//!   the length-prefixed domain, nonce, `entryId`, and solution.
//! * A wrap receipt is a P-256 signature over the length-prefixed fields
//!   `s3rch-wrap-receipt-v1`, object, accessor, decimal `toVersion`,
//!   `revisionId`, and `entryId`. A caller boolean is not that receipt.
//! * A migrated item is format byte `0x01`, big-endian `toVersion`,
//!   big-endian epoch, a 12-byte random nonce, and AES-256-GCM under the
//!   raw 32-byte item DEK. The AES plaintext is the length-prefixed fields
//!   `s3rch-migrated-item-v1`, decimal version, decimal epoch,
//!   `revisionId`, the item-auth signature, and the lowercase hex of the
//!   raw plaintext. The header version and epoch must match the inner
//!   fields. The grant ciphertext under that DEK is `0x01`, a different
//!   nonce, and AES-256-GCM of `s3rch-grant-ciphertext-v1`, the blinding,
//!   the owner signature, and the hex of the grant payload. There is no
//!   public deterministic nonce helper.
//! * The relay that accepts an append learns the writer id. The stored
//!   row does not carry it. An append, an opened wrap, and an opened
//!   migrated item never grant.

#![forbid(unsafe_code)]

fn fill_random(bytes: &mut [u8]) {
    use rand::{rngs::SysRng, TryRng};

    SysRng
        .try_fill_bytes(bytes)
        .expect("system entropy unavailable");
}

fn random_array<const N: usize>() -> [u8; N] {
    use rand::{rand_core::UnwrapErr, rngs::SysRng, RngExt};

    UnwrapErr(SysRng).random()
}

mod account;
mod canonical;
mod consume;
mod contact_lane;
mod delivery;
mod emoji_variation;
mod epoch;
mod error;
mod first_contact;
mod grant;
mod hexutil;
mod identity;
mod inbox;
mod keyring;
mod limits;
mod migration;
mod passphrase;
mod present;
mod presenter;
mod recovery;
mod rotation;
mod sea;
mod see;
mod store_write;
mod unicode16;
#[cfg(unix)]
mod vault_file;
mod vault_format;
mod vault_local;
mod vault_read;
mod wrap;
mod writer;

pub use account::{
    accept_first_contact, verify_item_auth, AcceptedIntro, AccountKeyBinding, AccountSeaKey,
    AccountSeaSecret, DeviceEnrollment, EnrolledSeaPub, FirstContactIntro, RecipientInbox,
};
pub use canonical::{
    account_binding_bytes, account_binding_sha256, canonical_decimal, decode_length_prefixed,
    epoch_finalization_bytes, epoch_finalization_id, epoch_finalization_sig_bytes,
    epoch_manifest_sig_bytes, epoch_revision_bytes, epoch_revision_id, epoch_status_bytes,
    epoch_status_sha256, grant_commitment_bytes, grant_commitment_hash, grant_payload_bytes,
    grant_payload_digest, group_epoch_config_bytes, group_epoch_config_digest, inbox_entry_bytes,
    inbox_entry_encoded_len, inbox_entry_id, inbox_pow_bytes, inbox_pow_digest, inbox_pow_sha256,
    inbox_stamp_bytes, inbox_stamp_sha256, item_auth_bytes, item_auth_sha256, leading_zero_bits,
    length_prefixed, parse_canonical_decimal, plaintext_digest, presenter_binding_bytes,
    presenter_binding_sha256, sha256, sha256_fields, sha256_hex, wrap_receipt_bytes,
    wrap_receipt_sha256, writer_append_bytes, writer_append_sha256, writer_channel_bytes,
    writer_channel_sha256, EpochManifestBody, EpochStatusBody, GrantPayloadBody, InboxEntryBody,
    InboxWrapFields, ItemAuthFields, DOMAIN_ACCOUNT_BINDING, DOMAIN_ACL_SNAPSHOT, DOMAIN_EPOCH,
    DOMAIN_EPOCH_FINALIZATION, DOMAIN_EPOCH_FINALIZATION_SIG, DOMAIN_EPOCH_MANIFEST_SIG,
    DOMAIN_EPOCH_STATUS, DOMAIN_GRANT_COMMITMENT, DOMAIN_GRANT_PAYLOAD, DOMAIN_GROUP_EPOCH_CONFIG,
    DOMAIN_GROUP_WRAP, DOMAIN_INBOX, DOMAIN_INBOX_POW, DOMAIN_INBOX_STAMP, DOMAIN_ITEM_AUTH,
    DOMAIN_PRESENTER_BINDING, DOMAIN_SEA_SECRET, DOMAIN_WRAPPED_KEY, DOMAIN_WRAP_RECEIPT,
    DOMAIN_WRITER_APPEND, DOMAIN_WRITER_CHANNEL, JS_SAFE_INTEGER_MAX,
};
pub use consume::{
    accept_current_key, accept_envelope, accept_grant_manifest, accept_group_inbox_sender,
    accept_item_locator, accept_revision_manifest, accept_status_signer, account_key_entry_hash,
    account_key_head_bytes, account_key_head_signed_by_sea, account_key_log_bytes,
    consume_statement_mints, env_digest, grant_manifest_bytes, group_inbox_body_hash,
    group_inbox_sig_bytes, group_inbox_soul, item_revision_soul, item_root_soul, manifest_soul,
    revision_manifest_bytes, status_authority_bytes, AccountKeyAnchor, AccountKeyLogEntry,
    AccountKeyLogHead, ConsumeDecision, CurrentKeyDecision, GroupInboxWriteSig, RevisionManifest,
    StatusAuthorityBinding, ACCOUNT_KEY_HEAD_MAX_AGE_MS,
};
pub use contact_lane::{
    derive_contact_lane, lane_lookup_key, open_contact_lane_grant, regrant_contact_lanes,
    resolve_contact_lane, seal_contact_lane_grant, ContactLaneGrant, ContactTarget,
    OpenedContactLane,
};
pub use delivery::{deliver_keyring, open_delivered_keyring};
pub use epoch::{
    acl_snapshot_bytes, acl_snapshot_id, epoch_read_key, epoch_step_current, epoch_winner,
    rebuild_grant_revision, select_group_epoch_config, settle_window_in_range,
    settle_window_or_default, settled_key_open, status_is_fresh, write_disposition, AclObjectSet,
    AclScope, AclSnapshotBody, AclSnapshotEntry, EpochChain, EpochFinalization, EpochManifest,
    EpochReadKey, EpochReplicaView, EpochStatusProof, GroupEpochConfig, LightZookie,
    WriteDisposition, SETTLE_WINDOW_DEFAULT_MS, SETTLE_WINDOW_MAX_MS, SETTLE_WINDOW_MIN_MS,
};
pub use error::EncDiscError;
pub use grant::{
    commit_grant, decode_grant_bytes, encode_grant_bytes, fresh_blinding, grant_digest,
    inbox_body_of, open_commitment, row_entry_matches, row_exposes_opening, seal_blinded_row,
    AuthorFastUnwrap, BlindedGrantRow, GrantCommitment, GrantPresentation, GrantStated,
    MeshSeeGrant, SignedGrantPayload,
};
pub use identity::{
    account_id_from_label, current_signing_key, delete_account_wrap, delivery_mints_grant,
    open_account_backup, parse_wrap_object, seal_account_backup, EncryptedAccountWrap,
    GenesisAccount, InheritedDevice, KeyWrapStore, LinkedCredential, MemoryKeyWrapStore,
    TransportKey, WrapClass, WrapIndex,
};
pub use inbox::{
    filter_inbox_append, lane_id_is_opaque, lanes_per_device, replicated_row_admitted,
    scan_daily_shard, shard_close_watermark_implemented, shard_scan_uses_device_cursor,
    stored_row_reveals_writer, writer_from_stored_row, AdmissionChallenge, AdmissionEvidence,
    DailyShardScan, InboxAdmission, InboxAppendResult, InboxLane, InboxWriteDecision,
    InboxWriteFilter, InboxWriteHook, InboxWritePolicy, ReaderInboxes, SenderQuota, ShardScan,
    VerifierAdmissionState, INBOX_ENTRY_MAX_BYTES,
};
pub use keyring::{
    epub_for_new_seal, mint_rotation, rotate_keyring, AccountKeyring, KeyringDevice,
    KeyringRotation, RetiredEpriv, RotationDraft, RotationMint,
};
pub use limits::{
    Argon2Bound, Argon2IdLimits, ARGON2ID_LIMITS, DELIVERY_BLOB_MAX, KEYRING_HISTORY_MAX,
    KEYRING_SERIAL_MAX, KEYRING_SERIAL_V2_MAX, MAX_WRAPS_PER_PRINCIPAL, RECOVERY_ABSOLUTE_MAX,
    RECOVERY_ENVELOPE_MAX,
};
pub use migration::{
    accept_migration, apply_protocol_migration, open_migrated_item, prepare_protocol_migration,
    sign_wrap_receipt, EncryptedMigration, MigrationAdmissionInput, MigrationEpoch, MigrationGrant,
    MigrationOutcome, MigrationReader, PreparedMigration, ProtocolMigration, ReaderMigration,
    ReaderVersion, WrapReceipt,
};
pub use passphrase::check_recovery_passphrase;
pub use present::{
    check_presented_grant, PresentedGrantDecision, PresentedGrantInput, VerifierGrantRevision,
    VerifierGrantRevisionState,
};
pub use presenter::{
    binding_for, verify_presenter_binding, AuthenticatedPresenterChannel, PresenterBinding,
    PresenterChallenge, VerifierChallengeState,
};
pub use recovery::{
    commit_recovery_copy, delete_recovery_copy, encode_passphrase, open_recovery_copy,
    open_recovery_copy_by_code, open_recovery_copy_str, recovery_envelope_hash, rotate_and_reseal,
    seal_recovery_copy, seal_recovery_copy_str, seal_recovery_copy_with_code, MemoryRecoveryStore,
    RecoveryCopyStore, RecoveryEnvelope,
};
pub use rotation::{
    rotate_on_revoke, CancelledGrant, EpochRotation, GrantStorage, PlainGrant, PriorRevision,
    RevokeCipherMode, RotationCancel, RotationContext, RotationOutcome,
};
pub use sea::{sign_sea, verify_sea};
pub use see::{
    check_group_see, check_opened_grant, hop_forbidden, CheckResult, GroupPredicate, HandoffHint,
    HopFactor, IdentitySeeGrant, MeshMembership, ObjectSetName, PresentedGroup, SeeGraph,
};
pub use store_write::{
    resolve_store_account, sign_store_write, store_write_message, verify_store_write,
    wrap_ciphertext_hash, wrap_row_hash, HeadFloor, PublishedChain, DOMAIN_STORE_WRITE,
    REPLACED_NONE, STORE_CLASS_DELIVERY, STORE_CLASS_GENESIS, STORE_CLASS_NONE,
    STORE_GENERATION_MAX,
};
pub use wrap::{
    open_group_epoch_wrap, open_reader_wrap, wrap_group_key_to_members,
    wrap_item_dek_to_group_epoch, wrap_item_dek_to_readers, GroupEpochKey, ItemDek, NamedSet,
    OpenedWrap, WrapScope, WrapTarget, WrappedKey,
};
#[cfg(any(test, feature = "deterministic-wrap"))]
pub use wrap::{
    wrap_group_key_to_members_with, wrap_item_dek_to_group_epoch_with,
    wrap_item_dek_to_readers_with, DetachedEphemeral,
};
pub use writer::{
    signature_covers_claimed_id, verify_inbox_envelope, AuthenticatedWriterChannel, InboxEnvelope,
    WriterAppendAuth, WriterAppendProof,
};

pub use first_contact::{
    open_first_contact_request, seal_first_contact_request, FirstContactSealDescriptor,
    FIRST_CONTACT_ENVELOPE_MAX_BYTES, FIRST_CONTACT_SEAL_DOMAIN,
};

pub use vault_format::{
    vault_audit_signing_bytes, vault_version_signing_bytes, VaultAudit, VaultVersion,
    VAULT_AUDIT_DOMAIN, VAULT_MAX_PARENTS, VAULT_VERSION_DOMAIN,
};

#[cfg(unix)]
pub use vault_file::{LocalVaultFileStore, VaultFileHead};
pub use vault_local::{
    open_local_vault_item, seal_local_vault_item, LocalVaultEnvelope, OpenedLocalVaultItem,
    VAULT_ITEM_MAX_BYTES, VAULT_LOCAL_MAX_BYTES, VAULT_METADATA_MAX_BYTES,
};

pub use vault_read::{read_authorized_local_vault, SignedVaultVersion, VaultReadExpectation};

mod vault_history;
pub use vault_history::{
    open_vault_history, seal_vault_history, VaultHistoryHead, VaultVersionHistory,
};

mod vault_audit;
pub use vault_audit::{SignedVaultAudit, VaultAuditHistory};

mod vault_journal;
pub use vault_journal::{open_vault_journal, seal_vault_journal, VaultJournal, VaultJournalHead};

mod group_epoch;
pub use group_epoch::{
    group_key_snapshot_bytes, group_key_snapshot_id, GroupKeyMember, GroupKeySnapshot,
};

mod vault_sync;
pub use vault_sync::{
    parse_vault_sync_head, validate_vault_sync_successor, vault_sync_head_floor,
    vault_sync_head_signing_bytes, verify_vault_sync_head, VaultSyncHead, VaultSyncHeadFloor,
    VAULT_SYNC_HEAD_DOMAIN,
};

mod vault_native;
pub use vault_native::{open_native_vault_head, seal_native_vault_head};
#[cfg(unix)]
mod vault_native_file;
#[cfg(unix)]
pub use vault_native_file::NativeVaultCustody;

#[cfg(unix)]
mod vault_http;
#[cfg(unix)]
pub use vault_http::{NativeVaultHttp, VaultHttpHead};

#[cfg(test)]
fn sign_fixture_witness(message: &[u8]) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use p384::ecdsa::{signature::Signer, Signature, SigningKey};
    let mut scalar = [0u8; 48];
    scalar[47] = 5;
    let signature: Signature = SigningKey::from_slice(&scalar).unwrap().sign(message);
    Base64UrlUnpadded::encode_string(&signature.normalize_s().to_bytes())
}
