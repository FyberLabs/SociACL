use serde_json::{json, Value};
use sociacl_ids::{parse_principal_id, resolve_network_history, NetworkContext};

#[test]
fn shared_network_genesis_and_recovery_vectors() {
    let vectors: Value =
        serde_json::from_str(include_str!("../../../vectors/ids/network-history.json")).unwrap();
    let founder = parse_principal_id(vectors["founderKey"].as_str().unwrap()).unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let genesis = case["genesis"].as_str().unwrap();
        let mut head_name = genesis;
        let mut entries = vec![];
        for admission in case["entries"].as_array().unwrap() {
            head_name = admission["row"].as_str().unwrap();
            entries.push(
                json!({"record": vectors["rows"][head_name], "recordedAt": admission["recordedAt"],
                "adminSigner": admission["adminSigner"]}),
            );
        }
        let ctx = NetworkContext {
            principal: vectors["principal"].as_str().unwrap(),
            founder_key: &founder,
            now: case["now"].as_u64().unwrap(),
            anchor: case["headSeq"].as_u64().zip(case["headId"].as_str()),
        };
        let result = resolve_network_history(&vectors["rows"][genesis], &entries, &ctx);
        if case["reject"] == true {
            assert!(result.is_err(), "{}", case["name"]);
        } else {
            let state = serde_json::to_value(result.unwrap()).unwrap();
            assert_eq!(state["rootKey"], case["rootKey"], "{}", case["name"]);
            assert_eq!(state["recovery"]["status"], case["status"]);
            assert_eq!(state["headId"], vectors["ids"][head_name]);
            if !case["policyKind"].is_null() {
                assert_eq!(state["policy"]["kind"], case["policyKind"]);
            }
        }
    }
}
