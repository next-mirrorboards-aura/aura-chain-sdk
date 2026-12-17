use aura_chain_sdk::catalog;
use aura_chain_sdk::proto::aura::catalog::v1::{Entry, MsgPublishRequest};
use buffa::Message;
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    max_descriptor_set_bytes: usize,
    max_entries_per_page: u64,
    entries: Vec<EntryCase>,
}

#[derive(Deserialize)]
struct EntryCase {
    name: String,
    r#type: String,
    error: String,
}

fn vectors() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/catalog/vectors.json"
    );
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[test]
fn the_limits_match_the_vectors() {
    let vectors = vectors();

    assert_eq!(
        catalog::MAX_DESCRIPTOR_SET_BYTES,
        vectors.max_descriptor_set_bytes
    );
    assert_eq!(catalog::MAX_ENTRIES_PER_PAGE, vectors.max_entries_per_page);
}

#[test]
fn the_type_rule_matches_the_vectors() {
    let entries = vectors().entries;
    assert!(entries.iter().any(|case| case.error == "invalid_type"));

    for case in entries {
        assert_eq!(
            catalog::is_type(&case.r#type),
            case.error != "invalid_type",
            "{}",
            case.name
        );
    }
}

#[test]
fn a_publication_and_an_entry_keep_their_bytes() {
    let publish = MsgPublishRequest {
        signer: "akash1publisher".to_owned(),
        r#type: "xboards.echo.v1.Echo".to_owned(),
        descriptor_set: vec![1, 2, 3],
        ..Default::default()
    };
    let decoded = MsgPublishRequest::decode_from_slice(&publish.encode_to_vec()).unwrap();
    assert_eq!(decoded, publish);

    let entry = Entry {
        r#type: publish.r#type.clone(),
        version: 1,
        publisher: publish.signer.clone(),
        descriptor_set: publish.descriptor_set.clone(),
        ..Default::default()
    };
    assert_eq!(
        Entry::decode_from_slice(&entry.encode_to_vec()).unwrap(),
        entry
    );
}
