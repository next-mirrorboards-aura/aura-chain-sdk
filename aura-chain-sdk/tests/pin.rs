//! Treść i podpis przypięcia oraz klucze i wartości przypięć katalogu na wspólnych wektorach
//! `testdata/catalog/pin.json` (FW-71).

use aura_chain_sdk::catalog;

#[derive(serde::Deserialize)]
struct Vectors {
    domain: String,
    private_key: String,
    fields: Fields,
    content: String,
    sign_bytes: String,
    signature: String,
    store_key: String,
    pins: Vec<Stored>,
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
fn the_content_and_its_signature_follow_the_vectors() {
    use buffa::Message;

    let vectors = vectors();
    assert_eq!(vectors.domain, catalog::PIN_DOMAIN);

    let fields = &vectors.fields;
    let content = catalog::PinContent {
        aura_chain_id: fields.aura_chain_id.clone(),
        mirrorboards_chain_id: fields.mirrorboards_chain_id.clone(),
        service: fields.service.parse().unwrap(),
        policy: fields.policy.parse().unwrap(),
        sequence: fields.sequence.parse().unwrap(),
        expires_at: fields.expires_at.parse().unwrap(),
        ..Default::default()
    }
    .encode_to_vec();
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
    }

    assert!(catalog::decode_pin(&[0xff]).is_none());
}
