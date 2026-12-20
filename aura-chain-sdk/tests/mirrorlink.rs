//! Dowody bieżącego korzenia mirrorlink na wspólnych wektorach `testdata/mirrorlink/proofs.json`
//! (prawdziwe dowody magazynu aury, zapisane przez `go test -run TestProofVectors -update`
//! w `aura/mirrorlink/v1`).

use aura_chain_sdk::mirrorlink::{self, CurrentRootError};
use mirrorboards_chain_sdk::proof::Proven;
use mirrorboards_chain_sdk::proof::{self, Op};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[allow(dead_code)]
    description: String,
    store: String,
    key: String,
    record: Record,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    client_id: String,
    chain_id: String,
    max_age_seconds: u64,
    revision_number: u64,
    revision_height: u64,
    timestamp: u64,
    root: String,
    bytes: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    #[allow(dead_code)]
    height: i64,
    root: String,
    ops: Vec<VectorOp>,
    value: Option<String>,
    valid: bool,
    reason: Option<String>,
    #[serde(default)]
    undecodable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorOp {
    #[serde(rename = "type")]
    kind: String,
    key: String,
    data: String,
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).expect("hex w wektorach")
}

fn vectors() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/mirrorlink/proofs.json"
    );
    let data = std::fs::read(path).expect("wektory dowodów bieżącego korzenia");
    serde_json::from_slice(&data).expect("wektory w ścisłym kształcie")
}

#[test]
fn the_proofs_of_the_current_root_follow_the_vectors() {
    let vectors = vectors();
    assert_eq!(vectors.store, mirrorlink::STORE_KEY);
    assert_eq!(unhex(&vectors.key), mirrorlink::current_root_key());
    assert!(!vectors.cases.is_empty());

    for case in &vectors.cases {
        let ops: Vec<Op> = case
            .ops
            .iter()
            .map(|op| Op {
                kind: op.kind.clone(),
                key: unhex(&op.key),
                data: unhex(&op.data),
            })
            .collect();
        let root = unhex(&case.root);
        let key = mirrorlink::current_root_key();

        let result = match &case.value {
            Some(value) => {
                proof::verify_membership(&root, mirrorlink::STORE_KEY, &ops, &key, &unhex(value))
            }
            None => proof::verify_non_membership(&root, mirrorlink::STORE_KEY, &ops, &key),
        };

        assert_eq!(
            result.is_ok(),
            case.valid,
            "{}: {:?}",
            case.name,
            result.err()
        );
        assert_eq!(
            result.err().map(|invalid| invalid.reason.as_str()),
            case.reason.as_deref(),
            "{}: the reason of the refusal",
            case.name
        );

        // Czytelnik rekordu: ten sam dowód daje rekord, brak rekordu albo odmowę.
        let proven = Proven {
            value: case.value.as_deref().map(unhex).unwrap_or_default(),
            ops: ops.clone(),
        };
        match (mirrorlink::current_root(&root, &proven), case.valid) {
            (Ok(record), true) => {
                assert!(
                    !case.undecodable,
                    "{}: a record from bytes that are not one",
                    case.name
                );
                assert_eq!(record.is_some(), case.value.is_some(), "{}", case.name);
            }
            (Err(CurrentRootError::Undecodable), true) => {
                assert!(case.undecodable, "{}", case.name)
            }
            (Err(CurrentRootError::Proof(invalid)), false) => {
                assert_eq!(
                    Some(invalid.reason.as_str()),
                    case.reason.as_deref(),
                    "{}",
                    case.name
                )
            }
            (other, valid) => panic!("{}: {other:?} with valid {valid}", case.name),
        }
    }
}

#[test]
fn the_current_root_decodes_to_the_fields_of_the_go_sdk() {
    let record = vectors().record;
    let decoded = mirrorlink::decode_current_root(&unhex(&record.bytes)).expect("a record");
    let root = decoded.root.as_option().expect("a root");

    assert_eq!(decoded.client_id, record.client_id);
    assert_eq!(decoded.chain_id, record.chain_id);
    assert_eq!(decoded.max_age_seconds, record.max_age_seconds);
    assert_eq!(root.revision_number, record.revision_number);
    assert_eq!(root.revision_height, record.revision_height);
    assert_eq!(root.timestamp, record.timestamp);
    assert_eq!(root.root, unhex(&record.root));

    assert!(mirrorlink::decode_current_root(&[0xff]).is_none());
}

#[derive(Deserialize)]
struct Readers {
    max_clock_drift_nanos: u64,
}

/// Rust ma tę samą stałą dryfu co klient w Go (FW-71: jedna reguła, wektor pilnuje kopii).
#[test]
fn the_clock_drift_is_the_drift_of_the_go_client() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/mirrorlink/readers.json"
    );
    let readers: Readers =
        serde_json::from_slice(&std::fs::read(path).expect("stany aury")).expect("stany aury");
    assert_eq!(
        u128::from(readers.max_clock_drift_nanos),
        mirrorlink::MAX_CLOCK_DRIFT.as_nanos()
    );
}

/// Koniec życia to najwcześniejszy czas nagłówka + limit; granice przechodzą, a nanosekunda
/// dalej już nie, dla każdego nagłówka.
#[test]
fn a_root_lives_until_its_earliest_header_passes_the_age_limit() {
    use mirrorlink::{Aged, Stale, expires};

    let second = 1_000_000_000_i128;
    let drift = i128::try_from(mirrorlink::MAX_CLOCK_DRIFT.as_nanos()).unwrap();
    let now = 1_800_000_000 * second;
    let aged = |chain, height, time| Aged {
        chain,
        height,
        time,
    };

    assert_eq!(
        expires(
            now,
            60,
            &[
                aged("aura", 2, now - 50 * second),
                aged("Mirrorboards", 10, now - 5 * second)
            ]
        ),
        Ok(now + 10 * second)
    );
    assert_eq!(
        expires(
            now,
            60,
            &[
                aged("aura", 2, now - 5 * second),
                aged("Mirrorboards", 10, now - 50 * second)
            ]
        ),
        Ok(now + 10 * second)
    );
    assert_eq!(
        expires(now, 60, &[aged("aura", 2, now - 60 * second)]),
        Ok(now)
    );
    assert_eq!(
        expires(now, 60, &[aged("aura", 2, now + drift)]),
        Ok(now + drift + 60 * second)
    );

    for (header, stale) in [
        (
            aged("aura", 2, now - 60 * second - 1),
            Stale::Old {
                chain: "aura".to_owned(),
                height: 2,
            },
        ),
        (
            aged("Mirrorboards", 10, now + drift + 1),
            Stale::Future {
                chain: "Mirrorboards".to_owned(),
                height: 10,
            },
        ),
    ] {
        assert_eq!(
            expires(now, 60, &[aged("aura", 3, now), header]),
            Err(stale.clone())
        );
        assert_eq!(
            expires(now, 60, &[header, aged("aura", 3, now)]),
            Err(stale)
        );
    }
}
