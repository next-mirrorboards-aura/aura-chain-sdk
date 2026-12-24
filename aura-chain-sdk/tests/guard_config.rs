//! Skrót jawnej konfiguracji strażnika na wektorach `testdata/cell/guard-config.json`
//! z niezależnego generatora `testdata/gen/guard_config.py`.

use aura_chain_sdk::cell::guard_config::{GuardConfig, NotInTheHash, OUTSIDE_THE_HASH};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[allow(dead_code)]
    about: String,
    outside: Vec<Outside>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Outside {
    name: String,
    why: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    variables: Vec<(String, String)>,
    hash: Option<String>,
    refused: Option<String>,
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
        let got = GuardConfig::from_pairs(case.variables).map(|config| hex::encode(config.hash()));
        let want = match (case.hash, case.refused) {
            (Some(hash), None) => Ok(hash),
            (None, Some(name)) => Err(NotInTheHash(name)),
            _ => panic!("{}: a case has a hash or a refused name", case.name),
        };
        assert_eq!(got, want, "{}", case.name);
    }

    let outside: Vec<_> = vectors
        .outside
        .iter()
        .map(|variable| (variable.name.as_str(), variable.why.as_str()))
        .collect();
    assert_eq!(outside, OUTSIDE_THE_HASH);
    assert!(OUTSIDE_THE_HASH.is_sorted());
}
