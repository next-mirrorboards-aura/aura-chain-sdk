//! Klucze i głowy modułu polityk na wspólnych wektorach `testdata/policy/keys.json` (FW-71).

use aura_chain_sdk::policy;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Keys {
    #[allow(dead_code)]
    description: String,
    store_key: String,
    heads_prefix: u8,
    heads: Vec<Head>,
    undecodable: Vec<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    id: String,
    key: String,
    admin: String,
    owner: String,
    version: String,
    hash: String,
    value: String,
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).expect("hex w wektorach")
}

fn keys() -> Keys {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/policy/keys.json");
    let data = std::fs::read(path).expect("wektory kluczy polityk");
    serde_json::from_slice(&data).expect("wektory w ścisłym kształcie")
}

#[test]
fn the_heads_follow_the_vectors() {
    let keys = keys();
    assert_eq!(keys.store_key, policy::STORE_KEY);
    assert_eq!(keys.heads_prefix, policy::HEADS_PREFIX);
    assert!(!keys.heads.is_empty());

    for vector in &keys.heads {
        let id: u64 = vector.id.parse().unwrap();
        assert_eq!(policy::head_key(id).to_vec(), unhex(&vector.key), "{id}");

        let head = policy::decode_head(&unhex(&vector.value)).expect("a head");
        assert_eq!(head.admin, vector.admin, "{id}");
        assert_eq!(head.owner, vector.owner.parse::<u64>().unwrap(), "{id}");
        assert_eq!(head.version, vector.version.parse::<u64>().unwrap(), "{id}");
        assert_eq!(head.hash, unhex(&vector.hash), "{id}");
    }

    for bad in &keys.undecodable {
        assert!(policy::decode_head(&unhex(bad)).is_none(), "{bad}");
    }
}
