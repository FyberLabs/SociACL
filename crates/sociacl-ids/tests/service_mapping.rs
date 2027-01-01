use serde_json::{json, Value};
use sociacl_ids::{
    genesis_network_id_from_value, parse_hm044_delegate, verify_hm044_delegate,
    verify_service_delegate, Hm044DelegateState, Reason, ServiceNetwork,
};

const NOW: u64 = 1_700_000_000;

#[test]
fn service_mapping_uses_independent_pins() {
    let base: Value =
        serde_json::from_str(include_str!("../../../vectors/hm044-network/v1.json")).unwrap();
    let cases: Value = serde_json::from_str(include_str!(
        "../../../vectors/hm044-network/service-mapping.json"
    ))
    .unwrap();
    let history: Value =
        serde_json::from_str(include_str!("../../../vectors/network-history.json")).unwrap();
    let genesis = &base["generated"]["genesis"];
    let id = genesis_network_id_from_value(genesis).unwrap();
    let other = genesis_network_id_from_value(&base["operator"]["genesis"]).unwrap();
    let state = Hm044DelegateState::default();
    let mut pins = ServiceNetwork {
        network_id: &id,
        spanopticon_principal: history["principal"].as_str().unwrap(),
        original_genesis_hash: history["ids"]["founding-organization-break-glass"].as_str(),
    };
    let existing = &cases["existingNetwork"];
    let new = &cases["newNetwork"];
    let check = |record: &Value, expected: &ServiceNetwork<'_>| {
        verify_service_delegate(genesis, record, &state, NOW, expected)
    };
    assert!(check(existing, &pins).is_ok());
    assert!(check(new, &pins).is_err());
    pins.network_id = &other;
    assert!(check(existing, &pins).is_err());
    pins.network_id = &id;
    pins.original_genesis_hash = history["ids"]["rotate"].as_str();
    assert!(check(existing, &pins).is_err());
    pins.original_genesis_hash = None;
    assert!(check(existing, &pins).is_err());
    assert!(check(new, &pins).is_err());
    pins.spanopticon_principal = "Example.Network";
    assert!(check(new, &pins).is_ok());
    for key in ["serviceCertification", "peering"] {
        let legacy = &base["delegates"][key];
        assert!(verify_hm044_delegate(genesis, legacy, &state, NOW).is_ok());
        assert!(check(legacy, &pins).is_err());
    }

    for (field, value) in [
        ("spanopticonPrincipal", json!("another.network")),
        ("originalGenesisHash", history["ids"]["rotate"].clone()),
    ] {
        let mut changed = existing.clone();
        changed[field] = value;
        assert_eq!(
            verify_hm044_delegate(genesis, &changed, &state, NOW),
            Err(Reason::BadSignature)
        );
    }
    let mut orphan = existing.clone();
    orphan.as_object_mut().unwrap().remove("spanopticonPrincipal");
    assert!(parse_hm044_delegate(&orphan).is_err());
    for (field, value) in [
        ("spanopticonPrincipal", json!(null)),
        ("spanopticonPrincipal", json!("a".repeat(256))),
        ("spanopticonPrincipal", json!("a\n")),
        ("originalGenesisHash", json!("A".repeat(64))),
        ("originalGenesisHash", json!(null)),
        ("purpose", json!("peering")),
        ("extra", json!(1)),
    ] {
        let mut invalid = existing.clone();
        invalid[field] = value;
        assert!(parse_hm044_delegate(&invalid).is_err());
    }
}
