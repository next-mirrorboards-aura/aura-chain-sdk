//! Opłata transakcji aury na wektorach `testdata/fee/vectors.json`, które Go sprawdza
//! z `cosmossdk.io/math` tak, jak liczy ante węzła.

use aura_chain_sdk::fee;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    description: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    gas_price_atto: String,
    gas_limit: String,
    fee: Option<String>,
}

fn vectors() -> Vectors {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/fee/vectors.json");
    let data = std::fs::read(path).expect("wektory opłaty");
    let vectors: Vectors =
        serde_json::from_slice(&data).expect("wektory opłaty w ścisłym kształcie");
    assert!(!vectors.cases.is_empty(), "wektory opłaty są puste");
    assert!(!vectors.description.is_empty(), "wektory opłaty bez opisu");
    vectors
}

#[test]
fn the_price_follows_the_vectors() {
    for case in vectors().cases {
        let price: u128 = case.gas_price_atto.parse().unwrap();
        let gas: u64 = case.gas_limit.parse().unwrap();
        let want = case.fee.map(|fee| fee.parse::<u128>().unwrap());
        assert_eq!(fee::price(price, gas), want, "{}", case.name);
    }
}

#[test]
fn the_vectors_cover_the_edges() {
    let cases = vectors().cases;
    let has = |check: &dyn Fn(&Case) -> bool| cases.iter().any(check);
    let largest_gas = i64::MAX.to_string();
    let largest_fee = u128::MAX.to_string();

    assert!(has(&|case| case.gas_price_atto == "0"));
    assert!(has(&|case| case.gas_limit == "0"));
    assert!(has(
        &|case| case.gas_limit == largest_gas && case.fee.is_some()
    ));
    assert!(has(
        &|case| case.fee.as_deref() == Some(largest_fee.as_str())
    ));
    assert!(has(
        &|case| case.fee.is_none() && case.gas_limit.parse::<u64>().unwrap() <= i64::MAX as u64
    ));
    assert!(has(
        &|case| case.gas_limit.parse::<u64>().unwrap() > i64::MAX as u64
    ));
}
