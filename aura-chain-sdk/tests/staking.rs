//! Okres zaufania z parametrów staking aury z dowodem (FW-299) na wspólnych wektorach
//! `testdata/light/staking.json` (prawdziwe dowody magazynu aury, zapisane przez
//! `go test ./aura/light -run TestStakingVectors -update`).

use std::time::Duration;

use aura_chain_sdk::light::{STAKING_PARAMS_KEY, STAKING_STORE, TrustPeriod, UnbondingError};
use mirrorboards_chain_sdk::proof::{Op, Proven};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[allow(dead_code)]
    description: String,
    store: String,
    key: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    root: String,
    ops: Vec<VectorOp>,
    value: Option<String>,
    period: Option<Period>,
    error: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorOp {
    #[serde(rename = "type")]
    kind: String,
    key: String,
    data: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Period {
    seconds: u64,
    nanos: u32,
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).unwrap()
}

#[test]
fn the_trust_period_comes_from_the_proven_staking_params_of_the_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/light/staking.json"
    );
    let vectors: Vectors = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(vectors.store, STAKING_STORE);
    assert_eq!(unhex(&vectors.key), STAKING_PARAMS_KEY);

    let mut errors = Vec::new();
    for case in &vectors.cases {
        let proven = Proven {
            value: case.value.as_deref().map(unhex).unwrap_or_default(),
            ops: case
                .ops
                .iter()
                .map(|op| Op {
                    kind: op.kind.clone(),
                    key: unhex(&op.key),
                    data: unhex(&op.data),
                })
                .collect(),
        };
        let result = TrustPeriod::proven(&unhex(&case.root), &proven);
        match (&case.period, &case.error, result) {
            (Some(period), None, Ok(proven)) => assert_eq!(
                proven.duration(),
                Duration::new(period.seconds, period.nanos),
                "{}",
                case.name
            ),
            (None, Some(error), Err(refused)) => {
                let kind = match refused {
                    UnbondingError::Proof(_) => "proof",
                    UnbondingError::Absent => "absent",
                    UnbondingError::Undecodable => "undecodable",
                    UnbondingError::Invalid { .. } => "invalid",
                };
                assert_eq!(kind, error, "{}", case.name);
                errors.push(kind);
            }
            (_, _, other) => panic!("{}: {other:?}", case.name),
        }
    }
    errors.sort_unstable();
    errors.dedup();
    assert_eq!(errors, ["absent", "invalid", "proof", "undecodable"]);
}
