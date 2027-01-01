use sociacl_ids::{
    genesis_network_id_from_value, verify_hm044_delegate, verify_hm044_genesis,
    Hm044DelegateState, Reason,
};

#[test]
fn hm044_vectors_match_rust_and_typescript_ids() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../vectors/hm044-network/v1.json")).unwrap();
    let generated = &fixture["generated"];
    let genesis = &generated["genesis"];
    let network_id = generated["networkId"].as_str().unwrap();
    let parsed_id = genesis_network_id_from_value(genesis).unwrap();
    assert_eq!(parsed_id.as_ref(), network_id);
    let (g, id) = verify_hm044_genesis(genesis, 1_700_000_000).unwrap();
    assert_eq!(id.as_ref(), network_id);
    assert_eq!(g.name, "vectors.example.test");
    let operator = verify_hm044_genesis(&fixture["operator"]["genesis"], 1_700_000_000).unwrap();
    assert_ne!(operator.1.as_ref(), network_id);

    let mut state = Hm044DelegateState::default();
    let delegate = &fixture["delegates"]["serviceCertification"];
    let verified =
        verify_hm044_delegate(genesis, delegate, &state, 1_700_000_000).unwrap();
    assert_eq!(verified.purpose, "service-certification");
    state.admit(&verified);
    assert_eq!(
        verify_hm044_delegate(genesis, delegate, &state, 1_700_000_000),
        Err(Reason::RotationConflict)
    );
    let fork = &fixture["reject"]["forkedSeq"];
    assert_eq!(
        verify_hm044_delegate(genesis, fork, &state, 1_700_000_000),
        Err(Reason::RotationConflict)
    );
    assert_eq!(
        verify_hm044_delegate(genesis, &fixture["delegates"]["expired"], &state, 1_700_000_000),
        Err(Reason::Expired)
    );
    assert_eq!(
        verify_hm044_delegate(
            genesis,
            &fixture["delegates"]["wrongNetwork"],
            &state,
            1_700_000_000
        ),
        Err(Reason::BadRecord)
    );
    assert_eq!(
        verify_hm044_genesis(&fixture["reject"]["badAlgGenesis"], 1_700_000_000),
        Err(Reason::BadRecord)
    );
}