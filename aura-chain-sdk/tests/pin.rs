//! Treść i podpis przypięcia oraz klucze i wartości przypięć katalogu na wspólnych wektorach
//! `testdata/catalog/pin.json` (FW-71).

use aura_chain_sdk::catalog::{self, CatalogError};
use aura_chain_sdk::proto::aura::catalog::v1::Pin;
use aura_chain_testing::stores::Stores;
use buffa::Message as _;

#[derive(serde::Deserialize)]
struct Vectors {
    domain: String,
    private_key: String,
    key: String,
    fields: Fields,
    content: String,
    sign_bytes: String,
    signature: String,
    unpin: ContentVector,
    store_key: String,
    pins: Vec<Stored>,
    gas: Gas,
    codes: Codes,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Codes {
    codespace: String,
    stale_identity_proof: u32,
    sequence: u32,
    policy_admin: u32,
    not_tx_signer: u32,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Gas {
    adjustment: f64,
    max: String,
    limits: Vec<Limit>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Limit {
    simulated: String,
    limit: String,
    refused: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ContentVector {
    fields: Fields,
    content: String,
    sign_bytes: String,
    signature: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields {
    aura_chain_id: String,
    mirrorboards_chain_id: String,
    service: String,
    policy: String,
    sequence: String,
    expires_at: String,
    admin: String,
    sender: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    service: String,
    key: String,
    policy: String,
    sequence: String,
    mirrorboards_chain_id: String,
    client_id: String,
    identity_key: String,
    min_identity_height: String,
    value: String,
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).expect("hex w wektorach")
}

fn vectors() -> Vectors {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/catalog/pin.json");
    serde_json::from_slice(&std::fs::read(path).expect("wektory przypięć")).expect("wektory")
}

#[test]
fn the_codes_of_pin_refusals_follow_the_vectors() {
    let codes = vectors().codes;
    assert_eq!(codes.codespace, catalog::CODESPACE);
    assert_eq!(codes.stale_identity_proof, catalog::STALE_IDENTITY_PROOF);
    assert_eq!(codes.sequence, catalog::SEQUENCE);
    assert_eq!(codes.policy_admin, catalog::POLICY_ADMIN);
    assert_eq!(codes.not_tx_signer, catalog::NOT_TX_SIGNER);
}

#[test]
fn the_gas_limit_of_a_pin_follows_the_vectors() {
    let gas = vectors().gas;
    let (numerator, denominator) = catalog::PIN_GAS_ADJUSTMENT;
    assert_eq!(gas.adjustment, numerator as f64 / denominator as f64);
    assert_eq!(gas.max.parse::<u64>().unwrap(), catalog::PIN_MAX_GAS);
    for case in &gas.limits {
        let simulated: u64 = case.simulated.parse().unwrap();
        let wanted = (!case.refused).then(|| case.limit.parse::<u64>().unwrap());
        assert_eq!(catalog::pin_gas_limit(simulated), wanted, "{simulated}");
    }
}

#[test]
fn the_content_and_its_signature_follow_the_vectors() {
    let vectors = vectors();
    assert_eq!(vectors.domain, catalog::PIN_DOMAIN);

    // Treść z `catalog::pin_content`, którą budują `x service pin` i testy, które przypinają.
    let encoded = |fields: &Fields| {
        catalog::pin_content(
            &fields.aura_chain_id,
            &fields.mirrorboards_chain_id,
            fields.service.parse().unwrap(),
            fields.policy.parse().unwrap(),
            fields.sequence.parse().unwrap(),
            fields.expires_at.parse().unwrap(),
            &fields.admin,
            &fields.sender,
        )
    };
    let fields = &vectors.fields;
    let content = encoded(fields);

    // Odpięcie: pusty admin nie wchodzi do bajtów, jak w Go.
    let unpin = &vectors.unpin;
    assert_eq!(
        (unpin.fields.policy.as_str(), unpin.fields.admin.as_str()),
        ("0", "")
    );
    let unpin_content = encoded(&unpin.fields);
    assert_eq!(unpin_content, unhex(&unpin.content));
    assert_eq!(
        catalog::pin_sign_bytes(&unpin_content),
        unhex(&unpin.sign_bytes)
    );
    assert_eq!(
        catalog::sign_pin(&unpin_content, &unhex(&vectors.private_key))
            .expect("a key")
            .to_vec(),
        unhex(&unpin.signature)
    );
    assert_eq!(
        aura_chain_sdk::account::of_key(&unhex(&vectors.key)).unwrap(),
        fields.admin,
        "the admin of the vectors is the aura account of their key"
    );
    assert_eq!(content, unhex(&vectors.content));
    assert_eq!(
        catalog::pin_sign_bytes(&content),
        unhex(&vectors.sign_bytes)
    );

    let signature = catalog::sign_pin(&content, &unhex(&vectors.private_key)).expect("a key");
    assert_eq!(signature.to_vec(), unhex(&vectors.signature));

    let key = unhex(&vectors.private_key);
    assert_eq!(
        catalog::sign_pin(&content, &key[1..]),
        Err(catalog::NotAPrivateKey)
    );
    assert_eq!(
        catalog::sign_pin(&content, &[0; 32]),
        Err(catalog::NotAPrivateKey)
    );
}

#[test]
fn the_pins_follow_the_vectors() {
    let vectors = vectors();
    assert_eq!(vectors.store_key, catalog::STORE_KEY);
    assert!(!vectors.pins.is_empty());

    for vector in &vectors.pins {
        let service: u64 = vector.service.parse().unwrap();
        assert_eq!(
            catalog::pin_key(service).to_vec(),
            unhex(&vector.key),
            "{service}"
        );

        let pin = catalog::decode_pin(&unhex(&vector.value)).expect("a pin");
        assert_eq!(
            pin.policy,
            vector.policy.parse::<u64>().unwrap(),
            "{service}"
        );
        assert_eq!(
            pin.sequence,
            vector.sequence.parse::<u64>().unwrap(),
            "{service}"
        );
        assert_eq!(
            pin.mirrorboards_chain_id, vector.mirrorboards_chain_id,
            "{service}"
        );
        assert_eq!(pin.client_id, vector.client_id, "{service}");
        assert_eq!(pin.key, unhex(&vector.identity_key), "{service}");
        assert_eq!(
            pin.min_identity_height,
            vector.min_identity_height.parse::<u64>().unwrap(),
            "{service}"
        );
    }

    assert!(catalog::decode_pin(&[0xff]).is_none());
}

/// Wiadomość przypięcia niesie konto, usługę, treść, podpis i dowód tożsamości bez zmian,
/// z typem `MsgPinPolicyRequest`.
#[test]
fn the_pin_message_carries_the_content_the_signature_and_the_proof() {
    use aura_chain_sdk::catalog::ServiceProof;
    use aura_chain_sdk::proto::aura::catalog::v1::MsgPinPolicyRequest;
    use buffa::Message as _;
    use mirrorboards_chain_sdk::proof::Op;
    use mirrorboards_chain_sdk::proof::Proven;

    let proof = ServiceProof {
        identity_height: 41,
        proven: Proven {
            value: vec![1, 2, 3],
            ops: vec![
                Op {
                    kind: "ics23:iavl".to_owned(),
                    key: vec![4],
                    data: vec![5, 6],
                },
                Op {
                    kind: "ics23:simple".to_owned(),
                    key: b"identity".to_vec(),
                    data: vec![7],
                },
            ],
        },
    };
    let message = catalog::pin_message("akash1signer", 9, &[8, 9], &[0x5a; 64], proof);
    assert_eq!(message.type_url, "/aura.catalog.v1.MsgPinPolicyRequest");
    let decoded = MsgPinPolicyRequest::decode_from_slice(&message.value).unwrap();
    assert_eq!(decoded.signer, "akash1signer");
    assert_eq!(decoded.service, 9);
    assert_eq!(decoded.content, vec![8, 9]);
    assert_eq!(decoded.signature, vec![0x5a; 64]);
    assert_eq!(decoded.identity, vec![1, 2, 3]);
    assert_eq!(decoded.identity_height, 41);
    let ops: Vec<_> = decoded
        .proof
        .iter()
        .map(|op| (op.r#type.as_str(), op.key.clone(), op.data.clone()))
        .collect();
    assert_eq!(
        ops,
        vec![
            ("ics23:iavl", vec![4], vec![5, 6]),
            ("ics23:simple", b"identity".to_vec(), vec![7]),
        ]
    );
}

/// Every pin and unpin the chain takes has a counter from 1: an entry without one is no pin.
#[test]
fn a_proven_pin_without_a_counter_is_refused() {
    let read = |sequence| {
        let pin = Pin {
            policy: 3,
            sequence,
            ..Default::default()
        };
        let mut stores = Stores::of([catalog::STORE_KEY]);
        stores
            .store(catalog::STORE_KEY)
            .insert(catalog::pin_key(7).to_vec(), pin.encode_to_vec());
        let proven = stores.proven(catalog::STORE_KEY, &catalog::pin_key(7));
        catalog::proven_pin(&stores.root(), 7, &proven)
    };
    assert_eq!(read(1).unwrap().unwrap().policy, 3);
    assert!(matches!(read(0), Err(CatalogError::Undecodable)));
}
