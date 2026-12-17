use aura_chain_sdk::catalog;
use aura_chain_sdk::proto::aura::catalog::v1::{Entry, MsgPublishRequest};
use buffa::Message;
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    max_descriptor_set_bytes: usize,
}

#[test]
fn the_limit_matches_the_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/catalog/vectors.json"
    );
    let vectors: Vectors = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();

    assert_eq!(
        catalog::MAX_DESCRIPTOR_SET_BYTES,
        vectors.max_descriptor_set_bytes
    );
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
