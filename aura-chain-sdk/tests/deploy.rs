//! Postać kanoniczna pól zasobu na wektorach `testdata/deploy/canonical.json`, wspólnych z Go.

use aura_chain_sdk::deploy::{CanonicalError, canonical};
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    name: String,
    input: String,
    canonical: Option<String>,
    number: Option<String>,
}

#[test]
fn the_fields_are_written_as_the_vectors_say() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/deploy/canonical.json"
    );
    let vectors: Vectors = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert!(vectors.vectors.len() > 10);
    for vector in vectors.vectors {
        let value: serde_json::Value = serde_json::from_str(&vector.input).unwrap();
        let got = canonical(&value);
        match (vector.canonical, vector.number) {
            (Some(want), None) => {
                assert_eq!(got.as_deref(), Ok(want.as_str()), "{}", vector.name);
                // Postać kanoniczna jest punktem stałym.
                let again: serde_json::Value = serde_json::from_str(&want).unwrap();
                assert_eq!(
                    canonical(&again).as_deref(),
                    Ok(want.as_str()),
                    "{}",
                    vector.name
                );
            }
            (None, Some(pointer)) => {
                assert_eq!(got, Err(CanonicalError::Number(pointer)), "{}", vector.name);
            }
            _ => panic!("{}: a vector has one of canonical and number", vector.name),
        }
    }
}
