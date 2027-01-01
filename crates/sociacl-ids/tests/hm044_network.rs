use sociacl_ids::{
    es384_verifying_key, genesis_network_id_from_value, parse_es384_jwk, verify_hm044_delegate,
    verify_hm044_genesis, Hm044DelegateState, Reason,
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
    let off_curve = parse_es384_jwk(&fixture["reject"]["offCurveJwk"]).unwrap();
    assert_eq!(es384_verifying_key(&off_curve), Err(Reason::BadKey));
    assert_eq!(
        verify_hm044_delegate(
            genesis,
            &fixture["reject"]["offCurveDelegate"],
            &Hm044DelegateState::default(),
            1_700_000_000
        ),
        Err(Reason::BadKey)
    );
    assert_eq!(
        verify_hm044_genesis(&fixture["reject"]["offCurveGenesisRoot"], 1_700_000_000),
        Err(Reason::BadKey)
    );

    let mut bad_sig = genesis.clone();
    bad_sig["sig"] = serde_json::json!("AA");
    assert_eq!(
        verify_hm044_genesis(&bad_sig, 1_700_000_000),
        Err(Reason::BadSignature)
    );

    let mut bad_network = delegate.clone();
    bad_network["networkId"] = serde_json::json!([network_id]);
    assert_eq!(
        verify_hm044_delegate(genesis, &bad_network, &Hm044DelegateState::default(), 1_700_000_000),
        Err(Reason::BadRecord)
    );
}

#[test]
fn operator_pem_spki_loads_p384_points() {
    use sociacl_ids::es384_verifying_key_from_pem;
    let pub_pem = std::process::Command::new("bash")
        .args(["-lc", "openssl ecparam -name secp384r1 -genkey -noout | openssl ec -pubout"])
        .output()
        .expect("bash openssl");
    assert!(pub_pem.status.success());
    let pem_str = std::str::from_utf8(&pub_pem.stdout).unwrap();
    assert!(es384_verifying_key_from_pem(pem_str).is_ok());
}