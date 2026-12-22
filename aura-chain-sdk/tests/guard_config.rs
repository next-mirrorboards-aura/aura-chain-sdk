//! Skrót jawnej konfiguracji strażnika na wektorach `testdata/cell/guard-config.json`
//! z niezależnego generatora `testdata/gen/guard_config.py`.

use aura_chain_sdk::cell::guard_config::GuardConfig;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[allow(dead_code)]
    about: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    variables: Vec<(String, String)>,
    hash: String,
}

#[test]
fn the_hash_of_the_configuration_of_the_guard_is_that_of_the_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/cell/guard-config.json"
    );
    let vectors: Vectors = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert!(!vectors.cases.is_empty());
    for case in vectors.cases {
        let hash = GuardConfig::from_pairs(case.variables).hash();
        assert_eq!(hex::encode(hash), case.hash, "{}", case.name);
    }
}
