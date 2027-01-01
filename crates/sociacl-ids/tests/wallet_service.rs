use serde_json::{json, Value};
use sociacl_ids::{
    verify_hm044_delegate, verify_hm044_genesis, verify_service_record, verify_wallet_genesis,
    Hm044DelegateState, ServiceContext, ServiceNetwork,
};

#[test]
fn wallet_root_only_signs_domain_separated_envelopes() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../vectors/hm044-network/wallet.json")).unwrap();
    let now = 1_700_000_050;
    let genesis = &fixture["genesis"];
    let delegate = &fixture["delegate"];
    let (_, id) = verify_wallet_genesis(genesis, now).unwrap();
    assert_eq!(fixture["networkId"], id.as_ref());
    assert!(verify_hm044_genesis(genesis, now).is_err());
    let state = Hm044DelegateState::default();
    let ctx = ServiceContext {
        network: ServiceNetwork {
            network_id: &id,
            spanopticon_principal: "Example.Network",
            original_genesis_hash: None,
        },
        issuer: "https://auth.vectors.example.test/realms/controlplane",
        client_id: "catalog",
        kid: "catalog-01",
        revoked_kids: &[],
        revoked_delegate_ids: &[],
    };
    for key in ["certificate", "revocation"] {
        verify_service_record(genesis, delegate, &fixture[key], &state, now, &ctx).unwrap();
    }
    for sig in fixture["rejectGenesis"].as_object().unwrap().values() {
        let mut wrong = genesis.clone();
        wrong["sig"] = sig.clone();
        assert!(verify_wallet_genesis(&wrong, now).is_err());
    }
    for sig in fixture["rejectDelegate"].as_object().unwrap().values() {
        let mut wrong = delegate.clone();
        wrong["sig"] = sig.clone();
        assert!(verify_hm044_delegate(genesis, &wrong, &state, now).is_err());
    }
    let mut wrong = delegate.clone();
    wrong["alg"] = json!("ES384");
    assert!(verify_hm044_delegate(genesis, &wrong, &state, now).is_err());
    let mut wrong = genesis.clone();
    wrong["root"]["address"] = json!("0x0000000000000000000000000000000000000000");
    assert!(verify_wallet_genesis(&wrong, now).is_err());
}

#[test]
fn genesis_pins_a_distinct_optional_recovery_key() {
    let cases: Value =
        serde_json::from_str(include_str!("../../../vectors/hm044-network/recovery.json")).unwrap();
    let (generated, _) = verify_hm044_genesis(&cases["generated"], 0).unwrap();
    let (wallet, _) = verify_wallet_genesis(&cases["wallet"], 0).unwrap();
    assert!(generated.recovery_public_key.is_some());
    assert_eq!(wallet.recovery_public_key, generated.recovery_public_key);
    let (frozen, _) = verify_hm044_genesis(&cases["frozen"], 0).unwrap();
    assert!(frozen.recovery_public_key.is_none());
    for name in ["sameKey", "invalidFreeze"] {
        assert!(verify_hm044_genesis(&cases[name], 0).is_err());
    }
    let mut tampered = cases["generated"].clone();
    tampered.as_object_mut().unwrap().remove("recoveryPublicKey");
    assert!(verify_hm044_genesis(&tampered, 0).is_err());
}
