//! Skrót jawnej konfiguracji strażnika na wektorach `testdata/cell/guard-config.json`
//! z niezależnego generatora `testdata/gen/guard_config.py`.

use aura_chain_sdk::cell::guard_config::{GuardConfig, GuardOf, NotInTheHash};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[allow(dead_code)]
    about: String,
    outside: Of<Vec<Outside>>,
    cases: Vec<Case>,
}

/// Coś dla strażnika komórki i dla strażnika wspólnej usługi.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Of<T> {
    cell: T,
    shared: T,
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
    cell: Outcome,
    shared: Outcome,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Outcome {
    Hash(String),
    Refused(String),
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
        for (guard, want) in [(GuardOf::Cell, case.cell), (GuardOf::Shared, case.shared)] {
            let got = GuardConfig::from_pairs(guard, case.variables.iter().cloned())
                .map(|config| hex::encode(config.hash()));
            let want = match want {
                Outcome::Hash(hash) => Ok(hash),
                Outcome::Refused(name) => Err(NotInTheHash(name)),
            };
            assert_eq!(got, want, "{} of {guard:?}", case.name);
        }
    }

    for (guard, outside) in [
        (GuardOf::Cell, vectors.outside.cell),
        (GuardOf::Shared, vectors.outside.shared),
    ] {
        let outside: Vec<_> = outside
            .iter()
            .map(|variable| (variable.name.as_str(), variable.why.as_str()))
            .collect();
        assert_eq!(outside, guard.outside());
        assert!(guard.outside().is_sorted());
    }
}
