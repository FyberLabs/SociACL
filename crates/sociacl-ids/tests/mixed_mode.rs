use serde_json::json;
use sociacl_ids::*;
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn witnessed_resolve_fails_mixed_mode_on_owner_rotate() {
    let genesis = parse_principal_id(
        "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY.T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
    )
    .unwrap();
    let jwks = Jwks { keys: vec![] };
    let links = BTreeMap::new();
    let issuers = BTreeSet::new();
    let policy = SiwePolicy {
        allowed_domains: vec![],
        allowed_uris: vec![],
        allowed_chain_ids: vec![],
        clock_skew_seconds: 0,
    };
    let history = |_: &PrincipalId, _, _| panic!("unused");
    let ctx = ResolutionContext {
        jwks: &jwks,
        links: &links,
        revocations: &[],
        now: 1_700_000_100,
        policy: &policy,
        pinned_iss: &issuers,
        history: &history,
        genesis_epub_bindings: &[],
    };
    let owner = json!({
        "v": 1,
        "kind": " owner-rotate ",
        "principal": genesis.as_ref(),
        "seq": 1,
        "prevKey": genesis.as_ref(),
        "nextKey": genesis.as_ref(),
        "prevId": "0".repeat(64),
        "issuedAt": 1_700_000_010_i64,
        "prevSig": "AA",
        "nextSig": "AA",
    });
    let out = resolve_current_key(&genesis, &[owner], &ctx);
    assert!(matches!(out.result, Err(Reason::MixedMode)));
}