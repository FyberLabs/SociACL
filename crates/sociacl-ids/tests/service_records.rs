use serde_json::Value;
use sociacl_ids::{
    genesis_network_id_from_value, verify_service_record, Hm044DelegateState, Reason,
    ServiceContext, ServiceNetwork, ServiceRecord,
};

#[test]
fn verify_service_chain() {
    let base: Value =
        serde_json::from_str(include_str!("../../../vectors/hm044-network/v1.json")).unwrap();
    let mappings: Value = serde_json::from_str(include_str!(
        "../../../vectors/hm044-network/service-mapping.json"
    ))
    .unwrap();
    let records: Value = serde_json::from_str(include_str!(
        "../../../vectors/hm044-network/service-records.json"
    ))
    .unwrap();
    let genesis = &base["generated"]["genesis"];
    let network_id = genesis_network_id_from_value(genesis).unwrap();
    let delegate = &mappings["newNetwork"];
    let cert = &records["certificate"];
    let revoke = &records["revocation"];
    let now = 1_700_000_050;
    let state = Hm044DelegateState::default();
    let revoked = [cert["delegateKid"].as_str().unwrap().to_owned()];
    let kids = ["catalog-01".to_owned()];
    let mut ctx = ServiceContext {
        network: ServiceNetwork {
            network_id: &network_id,
            spanopticon_principal: "Example.Network",
            original_genesis_hash: None,
        },
        issuer: "https://auth.vectors.example.test/realms/controlplane",
        client_id: "catalog",
        kid: "catalog-01",
        revoked_delegate_ids: &[],
        revoked_kids: &[],
    };
    let check = |row: &Value, time, pins: &ServiceContext<'_>| {
        verify_service_record(genesis, delegate, row, &state, time, pins)
    };
    assert!(matches!(
        check(cert, now, &ctx),
        Ok(ServiceRecord::Certificate { .. })
    ));
    assert_eq!(
        check(revoke, now, &ctx),
        Ok(ServiceRecord::Revocation { revoked_at: now })
    );
    assert!(check(revoke, now - 1, &ctx).is_err());
    assert_eq!(check(cert, now - 41, &ctx), Err(Reason::FutureRecord));
    assert_eq!(check(cert, now + 50, &ctx), Err(Reason::Expired));
    for (case, record) in records["reject"].as_object().unwrap() {
        assert!(check(record, now, &ctx).is_err(), "{case}");
    }
    for row in [cert, revoke] {
        assert!(verify_service_record(
            genesis,
            &base["delegates"]["peering"],
            row,
            &state,
            now,
            &ctx
        )
        .is_err());
        ctx.client_id = "other";
        assert!(check(row, now, &ctx).is_err());
        ctx.client_id = "catalog";
        ctx.kid = "catalog-02";
        assert!(check(row, now, &ctx).is_err());
        ctx.kid = "catalog-01";
        ctx.issuer = "https://other.example.test";
        assert!(check(row, now, &ctx).is_err());
        ctx.issuer = "https://auth.vectors.example.test/realms/controlplane";
        ctx.revoked_delegate_ids = &revoked;
        assert_eq!(check(row, now, &ctx), Err(Reason::RevokedLink));
        ctx.revoked_delegate_ids = &[];
    }
    ctx.revoked_kids = &kids;
    assert_eq!(check(cert, now, &ctx), Err(Reason::RevokedLink));
    assert!(check(revoke, now, &ctx).is_ok());
}
