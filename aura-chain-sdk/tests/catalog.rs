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

/// Odpowiedź z największym wpisem, który przyjmuje katalog, mieści się w
/// [`CATALOG_MESSAGE_LIMIT`]; treść największej polityki z dowodem mieści się w nim także.
#[test]
fn the_largest_catalog_entry_fits_in_the_catalog_message_limit() {
    use aura_chain_sdk::chain::{CATALOG_MESSAGE_LIMIT, CONTENT_MESSAGE_LIMIT};
    use aura_chain_sdk::proto::aura::catalog::v1::{Entry, QueryLatestResponse};
    use buffa::Message as _;
    let answer = QueryLatestResponse {
        entry: Entry {
            r#type: "a".repeat(mirrorboards_chain_sdk::services::MAX_TYPE_LENGTH),
            version: u64::MAX,
            publisher: format!("aura1{}", "q".repeat(85)),
            descriptor_set: vec![0xff; aura_chain_sdk::catalog::MAX_DESCRIPTOR_SET_BYTES],
            ..Default::default()
        }
        .into(),
        ..Default::default()
    };
    let size = answer.encode_to_vec().len();
    assert!(size <= CATALOG_MESSAGE_LIMIT, "{size} bytes");
    const { assert!(CONTENT_MESSAGE_LIMIT <= CATALOG_MESSAGE_LIMIT) };
}
