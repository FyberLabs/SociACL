use serde_json::json;
use sociacl_ids::*;
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn witnessed_history_rejects_owner_rotate_variants_and_nonprintable_kinds() {
    let genesis = parse_principal_id(
        "qofKIr6LBTeOscce8yCtdG4dO2KLp5uYWfdB4IJUKjhVAvJdv1UpbDpUXjhydgq3.NhfeSpYmLG9dnpi_kpLcKfj0Hb0omhR86doxE7XwuMAKYLHOHX6BnXpDHXyQ6g5f",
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
    let junk = json!({ "kind": "unknown" });
    let baseline = resolve_current_key(&genesis, std::slice::from_ref(&junk), &ctx);
    assert!(baseline.result.is_ok());
    assert_eq!(
        baseline.diagnostics,
        [Diagnostic {
            source: "rotation".into(),
            index: 0,
            reason: Reason::BadRecord,
        }]
    );

    let candidate = json!({});
    for kind in [
        " Owner-Rotate ",
        "owner\u{200b}-rotate",
        "owner\u{2011}rotate",
        "\u{ff4f}wner-rotate",
        "owner-rotate\0",
        "unknown\u{00e9}",
        "unknown\x7f",
    ] {
        let rotations = [junk.clone(), json!({ "kind": kind })];
        let out = resolve_current_key(&genesis, &rotations, &ctx);
        assert!(matches!(out.result, Err(Reason::MixedMode)), "{kind:?}");
        assert_eq!(
            out.diagnostics,
            [Diagnostic {
                source: "rotation".into(),
                index: 1,
                reason: Reason::MixedMode,
            }],
            "{kind:?}"
        );
        assert!(matches!(
            check_rotation_publish(&candidate, &[], &genesis, &rotations, &ctx),
            Err(Reason::MixedMode)
        ));
        assert!(matches!(
            check_rotation_draft(&candidate, &[], &genesis, &rotations, &ctx),
            Err(Reason::MixedMode)
        ));
    }
}
