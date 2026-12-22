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
    contents_prefix: u8,
    contents: Vec<Content>,
    undecodable: Vec<String>,
    max_policies_per_admin: usize,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Content {
    id: String,
    key: String,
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
fn the_content_keys_follow_the_vectors() {
    let keys = keys();
    assert_eq!(keys.contents_prefix, policy::CONTENTS_PREFIX);
    assert!(!keys.contents.is_empty());
    for vector in &keys.contents {
        let id: u64 = vector.id.parse().unwrap();
        assert_eq!(policy::content_key(id).to_vec(), unhex(&vector.key), "{id}");
    }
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
    assert_eq!(policy::MAX_POLICIES_PER_ADMIN, keys.max_policies_per_admin);
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Proofs {
    #[allow(dead_code)]
    description: String,
    largest: Largest,
    cases: Vec<ProofCase>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Largest {
    value_bytes: usize,
    proof_bytes: usize,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofCase {
    name: String,
    kind: String,
    store: String,
    key: String,
    #[allow(dead_code)]
    height: i64,
    root: String,
    ops: Vec<ProofOp>,
    value: Option<String>,
    valid: bool,
    reason: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofOp {
    #[serde(rename = "type")]
    kind: String,
    key: String,
    data: String,
}

/// Ten sam przypadek czytelnikami z dowodem: przyjmują dokładnie to, co weryfikator, a treść tylko
/// ze skrótem z głowy.
fn read(case: &ProofCase, root: &[u8], ops: Vec<mirrorboards_chain_sdk::proof::Op>) {
    use aura_chain_sdk::catalog::{self, CatalogError};
    use aura_chain_sdk::policy::PolicyError;
    use mirrorboards_chain_sdk::proof::Proven;
    use sha2::{Digest as _, Sha256};

    let name = &case.name;
    let id = u64::from_be_bytes(unhex(&case.key)[1..].try_into().unwrap());
    let value = case.value.as_deref().map(unhex);
    let proven = Proven {
        value: value.clone().unwrap_or_default(),
        ops,
    };
    match case.kind.as_str() {
        "pin" => {
            let read = catalog::proven_pin(root, id, &proven);
            if case.valid {
                let expected = value.map(|value| catalog::decode_pin(&value).unwrap());
                assert_eq!(read, Ok(expected), "{name}");
            } else {
                assert!(matches!(read, Err(CatalogError::Proof(_))), "{name}");
            }
        }
        "head" => {
            let read = policy::proven_head(root, id, &proven);
            if case.valid {
                let expected = value.map(|value| policy::decode_head(&value).unwrap());
                assert_eq!(read, Ok(expected), "{name}");
            } else {
                assert!(matches!(read, Err(PolicyError::Proof(_))), "{name}");
            }
        }
        _ => {
            let value = value.expect("a content of the vectors is there");
            let mut head = policy::PolicyHead {
                version: 1,
                hash: Sha256::digest(&value).to_vec(),
                ..Default::default()
            };
            let read = policy::proven_content(root, id, &head, &proven);
            if !case.valid {
                assert!(matches!(read, Err(PolicyError::Proof(_))), "{name}");
                return;
            }
            assert_eq!(read, Ok(value), "{name}");
            // Treść, której głowa nie nazywa: inny skrót albo głowa bez treści.
            head.hash[0] ^= 1;
            for (version, hash) in [(1, head.hash.clone()), (0, Vec::new())] {
                head.version = version;
                head.hash = hash;
                assert_eq!(
                    policy::proven_content(root, id, &head, &proven),
                    Err(PolicyError::AnotherContent),
                    "{name}"
                );
            }
        }
    }
}

/// Prawdziwe dowody przypięcia, głowy i treści polityki (`testdata/policy/proofs.json`, KP3):
/// weryfikator Mirrorboards przyjmuje i odrzuca je jak Go, klucze to klucze SDK, a dowiedzione
/// wartości czytają czytelnicy SDK.
#[test]
fn the_proofs_of_the_gate_follow_the_vectors() {
    use aura_chain_sdk::catalog;
    use mirrorboards_chain_sdk::proof::{self, Op};

    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/policy/proofs.json"
    );
    let vectors: Proofs =
        serde_json::from_slice(&std::fs::read(path).expect("wektory dowodów polityk"))
            .expect("wektory w ścisłym kształcie");
    assert!(vectors.cases.iter().any(|case| case.valid));
    assert!(vectors.cases.iter().any(|case| !case.valid));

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
        let (root, key) = (unhex(&case.root), unhex(&case.key));
        let result = match &case.value {
            Some(value) => proof::verify_membership(&root, &case.store, &ops, &key, &unhex(value)),
            None => proof::verify_non_membership(&root, &case.store, &ops, &key),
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
        read(case, &root, ops);
        if !case.valid {
            continue;
        }

        let value = case.value.as_deref().map(unhex);
        match case.kind.as_str() {
            "pin" => {
                assert_eq!(case.store, catalog::STORE_KEY, "{}", case.name);
                let id = u64::from_be_bytes(key[1..].try_into().unwrap());
                assert_eq!(key, catalog::pin_key(id), "{}", case.name);
                if let Some(value) = value {
                    let pin = catalog::decode_pin(&value).expect("a proven pin");
                    assert!(pin.sequence > 0, "{}", case.name);
                }
            }
            "head" => {
                assert_eq!(case.store, policy::STORE_KEY, "{}", case.name);
                let id = u64::from_be_bytes(key[1..].try_into().unwrap());
                assert_eq!(key, policy::head_key(id), "{}", case.name);
                if let Some(value) = value {
                    let head = policy::decode_head(&value).expect("a proven head");
                    assert!(head.version > 0, "{}", case.name);
                }
            }
            "content" => {
                assert_eq!(case.store, policy::STORE_KEY, "{}", case.name);
                let id = u64::from_be_bytes(key[1..].try_into().unwrap());
                assert_eq!(key, policy::content_key(id), "{}", case.name);
            }
            other => panic!("{}: a case of kind {other}", case.name),
        }
    }

    // Największa treść: jej wartość ma tyle bajtów, co w wektorach, a dowód niesie ją drugi raz.
    let largest = vectors
        .cases
        .iter()
        .filter(|case| case.valid && case.kind == "content")
        .filter_map(|case| {
            case.value
                .as_deref()
                .map(|value| (unhex(value).len(), case))
        })
        .max_by_key(|(length, _)| *length)
        .expect("a proven content");
    assert_eq!(largest.0, vectors.largest.value_bytes);
    let proof_bytes: usize = largest
        .1
        .ops
        .iter()
        .map(|op| op.kind.len() + unhex(&op.key).len() + unhex(&op.data).len())
        .sum();
    assert_eq!(proof_bytes, vectors.largest.proof_bytes);
    assert!(proof_bytes > vectors.largest.value_bytes);
}

#[test]
fn the_gas_limit_of_a_policy_transaction_is_half_again_its_simulation() {
    assert_eq!(policy::gas_limit(0), None);
    assert_eq!(policy::gas_limit(1), Some(2));
    assert_eq!(policy::gas_limit(100_001), Some(150_002));
    // ⌈3 333 333 × 1,5⌉ = 5 000 000 to jeszcze limit; o jeden gaz więcej już nie.
    assert_eq!(policy::MAX_GAS, 5_000_000);
    assert_eq!(policy::gas_limit(3_333_333), Some(5_000_000));
    assert_eq!(policy::gas_limit(3_333_334), None);
    assert_eq!(policy::gas_limit(u64::MAX), None);
}

#[test]
fn the_messages_of_the_module_carry_their_fields() {
    use aura_chain_sdk::proto::aura::policy::v1::{
        MsgAcceptPolicyAdminRequest, MsgCreatePolicyRequest, MsgOfferPolicyAdminRequest,
        MsgWritePolicyRequest,
    };
    use mirrorboards_chain_sdk::tx;

    let create = policy::create_message("akash1me", 7);
    assert_eq!(create.type_url, "/aura.policy.v1.MsgCreatePolicyRequest");
    let create = tx::response::<MsgCreatePolicyRequest>(&create).unwrap();
    assert_eq!((create.signer.as_str(), create.owner), ("akash1me", 7));

    let write = policy::write_message("akash1me", 3, 2, vec![1, 2]);
    assert_eq!(write.type_url, "/aura.policy.v1.MsgWritePolicyRequest");
    let write = tx::response::<MsgWritePolicyRequest>(&write).unwrap();
    assert_eq!(
        (
            write.signer.as_str(),
            write.id,
            write.expected_version,
            write.policy
        ),
        ("akash1me", 3, 2, vec![1, 2])
    );

    let offer = policy::offer_message("akash1me", 3, "akash1next");
    assert_eq!(offer.type_url, "/aura.policy.v1.MsgOfferPolicyAdminRequest");
    let offer = tx::response::<MsgOfferPolicyAdminRequest>(&offer).unwrap();
    assert_eq!(
        (offer.signer.as_str(), offer.id, offer.new_admin.as_str()),
        ("akash1me", 3, "akash1next")
    );

    let accept = policy::accept_message("akash1next", 3, 4);
    assert_eq!(
        accept.type_url,
        "/aura.policy.v1.MsgAcceptPolicyAdminRequest"
    );
    let accept = tx::response::<MsgAcceptPolicyAdminRequest>(&accept).unwrap();
    assert_eq!(
        (accept.signer.as_str(), accept.id, accept.expected_version),
        ("akash1next", 3, 4)
    );
}
