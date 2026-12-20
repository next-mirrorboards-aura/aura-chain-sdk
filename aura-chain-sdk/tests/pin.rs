//! Treść i podpis przypięcia oraz klucze i wartości przypięć katalogu na wspólnych wektorach
//! `testdata/catalog/pin.json` (FW-71).

use aura_chain_sdk::catalog;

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
    pin_sequence: u32,
    policy_admin: u32,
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
    assert_eq!(codes.pin_sequence, catalog::PIN_SEQUENCE);
    assert_eq!(codes.policy_admin, catalog::POLICY_ADMIN);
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
    use buffa::Message;

    let vectors = vectors();
    assert_eq!(vectors.domain, catalog::PIN_DOMAIN);

    let encoded = |fields: &Fields| {
        catalog::PinContent {
            aura_chain_id: fields.aura_chain_id.clone(),
            mirrorboards_chain_id: fields.mirrorboards_chain_id.clone(),
            service: fields.service.parse().unwrap(),
            policy: fields.policy.parse().unwrap(),
            sequence: fields.sequence.parse().unwrap(),
            expires_at: fields.expires_at.parse().unwrap(),
            admin: fields.admin.clone(),
            ..Default::default()
        }
        .encode_to_vec()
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
