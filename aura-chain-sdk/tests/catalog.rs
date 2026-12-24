use aura_chain_sdk::catalog;
use aura_chain_sdk::proto::aura::catalog::v1::{Entry, MsgPublishRequest};
use buffa::Message;
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    max_descriptor_set_bytes: usize,
    max_entries_per_page: u64,
    max_bindings_per_page: u64,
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
    assert_eq!(
        catalog::MAX_BINDINGS_PER_PAGE,
        vectors.max_bindings_per_page
    );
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

/// Odpowiedź z dowodem największego wpisu, który przyjmuje katalog (wartość i operacje dowodu
/// z wektorów, klucz najdłuższego typu, pola odpowiedzi ABCI), mieści się w
/// [`CATALOG_MESSAGE_LIMIT`], a limit nie jest dużo większy; treść największej polityki z dowodem
/// mieści się w nim także.
#[test]
fn the_proof_of_the_largest_catalog_entry_fits_in_the_catalog_message_limit() {
    use aura_chain_sdk::chain::{CATALOG_MESSAGE_LIMIT, CONTENT_MESSAGE_LIMIT};
    let largest = proof_vectors().largest;
    assert!(largest.value_bytes > aura_chain_sdk::catalog::MAX_DESCRIPTOR_SET_BYTES);
    let key = catalog::entry_key(
        &"a".repeat(mirrorboards_chain_sdk::services::MAX_TYPE_LENGTH),
        u64::MAX,
    );
    // Klucz w odpowiedzi i w dowodzie; pola odpowiedzi, długości i głębsze drzewo w zapasie.
    let size = largest.value_bytes + largest.proof_bytes + 2 * key.len() + 4 * 1024;
    assert!(size <= CATALOG_MESSAGE_LIMIT, "{size} bytes");
    assert!(CATALOG_MESSAGE_LIMIT - size < 16 * 1024, "{size} bytes");
    const { assert!(CONTENT_MESSAGE_LIMIT <= CATALOG_MESSAGE_LIMIT) };
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofVectors {
    #[allow(dead_code)]
    description: String,
    store: String,
    largest: Largest,
    cases: Vec<ProofCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Largest {
    value_bytes: usize,
    proof_bytes: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofCase {
    name: String,
    kind: String,
    r#type: String,
    version: Option<u64>,
    key: String,
    root: String,
    ops: Vec<VectorOp>,
    value: Option<String>,
    error: Option<String>,
    /// Powód odmowy dowodu (`proof::Reason`), tylko przy `error` = `proof`.
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorOp {
    #[serde(rename = "type")]
    kind: String,
    key: String,
    data: String,
}

fn proof_vectors() -> ProofVectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/catalog/proofs.json"
    );
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// Najnowsza wersja typu i wpis z dowodem na wektorach `testdata/catalog/proofs.json`
/// (kolekcje keepera katalogu, `go test ./aura/catalog/v1 -run TestProofVectors -args
/// -update-proofs`): klucze są te same co w Go, brak typu dowiedziony to `None`, a podmieniona
/// wersja, dowód starszego wpisu, wpis innego typu pod kluczem i bajty, które nie są wpisem,
/// odpadają.
#[test]
fn the_latest_entry_of_a_type_comes_from_its_proofs_in_the_vectors() {
    use catalog::CatalogError;
    use mirrorboards_chain_sdk::proof::{Op, Proven};

    let vectors = proof_vectors();
    assert_eq!(vectors.store, catalog::STORE_KEY);
    assert!(vectors.cases.len() >= 10);
    for case in vectors.cases {
        let name = &case.name;
        let unhex = |text: &str| hex::decode(text).unwrap();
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
        let root = unhex(&case.root);
        let (key, result) = match case.kind.as_str() {
            "latest" => (
                catalog::latest_key(&case.r#type),
                catalog::proven_latest(&root, &case.r#type, &proven)
                    .map(|version| version.map(|version| version.to_be_bytes().to_vec())),
            ),
            "entry" => {
                let version = case.version.unwrap();
                (
                    catalog::entry_key(&case.r#type, version),
                    catalog::proven_entry(&root, &case.r#type, version, &proven)
                        .map(|entry| entry.map(|entry| entry.encode_to_vec())),
                )
            }
            other => panic!("{name}: the kind {other}"),
        };
        assert_eq!(key, unhex(&case.key), "{name}");
        assert_eq!(
            case.reason.is_some(),
            case.error.as_deref() == Some("proof"),
            "{name}: a reason goes only with a refused proof"
        );
        match case.error.as_deref() {
            None => assert_eq!(result, Ok(case.value.as_deref().map(unhex)), "{name}"),
            Some(error) => {
                let matches = match error {
                    "proof" => matches!(
                        &result,
                        Err(CatalogError::Proof(invalid))
                            if Some(invalid.reason.as_str()) == case.reason.as_deref()
                    ),
                    "undecodable" => result == Err(CatalogError::Undecodable),
                    "entry" => result == Err(CatalogError::Entry),
                    other => panic!("{name}: the error {other}"),
                };
                assert!(matches, "{name}: {result:?}");
            }
        }
    }
}
