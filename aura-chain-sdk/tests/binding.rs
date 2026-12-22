//! Treść, podpis, klucz i dowody wiązania usługi z najmem na wspólnych wektorach
//! `testdata/catalog/binding.json` (FW-71, FW-316).

use aura_chain_sdk::binding::{
    self, Binding, BindingError, ManifestService, NotServing, Scope, Target,
};
use aura_chain_sdk::catalog;
use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::proto::aura::catalog::v1::{BindingContent, MsgBindLeaseRequest};
use buffa::Message;
use mirrorboards_chain_sdk::proof::{Op, Proven};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[serde(rename = "description")]
    _description: String,
    domain: String,
    private_key: String,
    key: String,
    bind: ContentVector,
    revoke: ContentVector,
    store_key: String,
    codes: Codes,
    proofs: Vec<ProofCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Codes {
    stale_identity_proof: u32,
    sequence: u32,
    lease_owner: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContentVector {
    fields: Fields,
    content: String,
    sign_bytes: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields {
    aura_chain_id: String,
    mirrorboards_chain_id: String,
    service: String,
    lease: String,
    manifest_service: String,
    guard_config_hash: String,
    sequence: String,
    expires_at: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofCase {
    name: String,
    service: String,
    key: String,
    root: String,
    ops: Vec<ProofOp>,
    value: Option<String>,
    stored: Option<Stored>,
    #[serde(default)]
    error: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofOp {
    r#type: String,
    key: String,
    data: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    lease: String,
    manifest_service: String,
    guard_config_hash: String,
    sequence: String,
    mirrorboards_chain_id: String,
    #[serde(rename = "client_id")]
    _client_id: String,
    key: String,
    #[serde(rename = "min_identity_height")]
    _min_identity_height: String,
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).expect("hex in the vectors")
}

fn vectors() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/catalog/binding.json"
    );
    serde_json::from_slice(&std::fs::read(path).expect("the vectors")).expect("the vectors")
}

fn target(lease: &str, manifest_service: &str, guard_config_hash: &str) -> Option<Target> {
    (!lease.is_empty()).then(|| Target {
        lease: Lease::parse(lease).expect("a lease"),
        manifest_service: ManifestService::parse(manifest_service).expect("a manifest service"),
        guard_config_hash: unhex(guard_config_hash).try_into().expect("32 bytes"),
    })
}

fn read(case: &ProofCase) -> Result<Option<Binding>, BindingError> {
    let proven = Proven {
        value: case.value.as_deref().map(unhex).unwrap_or_default(),
        ops: case
            .ops
            .iter()
            .map(|op| Op {
                kind: op.r#type.clone(),
                key: unhex(&op.key),
                data: unhex(&op.data),
            })
            .collect(),
    };
    binding::proven(&unhex(&case.root), case.service.parse().unwrap(), &proven)
}

#[test]
fn the_content_and_its_signature_follow_the_vectors() {
    let vectors = vectors();
    assert_eq!(vectors.domain, binding::DOMAIN);

    for vector in [&vectors.bind, &vectors.revoke] {
        let fields = &vector.fields;
        let target = target(
            &fields.lease,
            &fields.manifest_service,
            &fields.guard_config_hash,
        );
        let content = binding::content(
            Scope {
                aura_chain_id: &fields.aura_chain_id,
                mirrorboards_chain_id: &fields.mirrorboards_chain_id,
                service: fields.service.parse().unwrap(),
                accepted: fields.sequence.parse().unwrap(),
                expires_at: fields.expires_at.parse().unwrap(),
            },
            target.as_ref(),
        );
        assert_eq!(content, unhex(&vector.content));
        assert_eq!(
            [binding::DOMAIN.as_bytes(), &content].concat(),
            unhex(&vector.sign_bytes)
        );
        assert_eq!(
            binding::sign(&content, &unhex(&vectors.private_key))
                .expect("a key")
                .to_vec(),
            unhex(&vector.signature)
        );
    }
    assert!(vectors.revoke.fields.lease.is_empty());
    assert!(binding::sign(&[], &[1; 31]).is_err());
}

#[test]
fn the_message_carries_the_content_the_signature_and_the_proof() {
    let content = BindingContent {
        service: 12,
        ..Default::default()
    }
    .encode_to_vec();
    let proof = catalog::ServiceProof {
        identity_height: 41,
        proven: Proven {
            value: vec![7],
            ops: vec![Op {
                kind: "ics23:iavl".to_owned(),
                key: vec![1],
                data: vec![2],
            }],
        },
    };
    let any = binding::message("akash1owner", 12, &content, &[3; 64], proof);
    assert_eq!(any.type_url, "/aura.catalog.v1.MsgBindLeaseRequest");
    let message = MsgBindLeaseRequest::decode_from_slice(&any.value).unwrap();
    assert_eq!(
        (message.signer.as_str(), message.service, message.content),
        ("akash1owner", 12, content)
    );
    assert_eq!(message.signature, [3; 64]);
    assert_eq!((message.identity, message.identity_height), (vec![7], 41));
    let [op] = message.proof.as_slice() else {
        panic!("{} operations", message.proof.len());
    };
    assert_eq!(
        (op.r#type.as_str(), op.key.as_slice(), op.data.as_slice()),
        ("ics23:iavl", [1].as_slice(), [2].as_slice())
    );
}

#[test]
fn the_proofs_follow_the_vectors() {
    let vectors = vectors();
    assert_eq!(vectors.store_key, catalog::STORE_KEY);

    let (mut bound, mut revoked, mut absent, mut refused) = (0, 0, 0, 0);
    for case in &vectors.proofs {
        let service: u64 = case.service.parse().unwrap();
        assert_eq!(
            binding::key(service).to_vec(),
            unhex(&case.key),
            "{}",
            case.name
        );
        match (case.error.as_str(), read(case)) {
            ("", Ok(Some(read))) => {
                let stored = case.stored.as_ref().expect("the stored fields");
                assert_eq!(read.sequence().to_string(), stored.sequence);
                let key = unhex(&stored.key);
                let serving = read.serving(&stored.mirrorboards_chain_id, &key);
                match target(
                    &stored.lease,
                    &stored.manifest_service,
                    &stored.guard_config_hash,
                ) {
                    Some(target) => {
                        bound += 1;
                        let serving = serving.expect("a serving lease");
                        assert_eq!((serving.service(), serving.target()), (service, &target));
                        assert_eq!(serving.sequence(), read.sequence());
                    }
                    None => {
                        revoked += 1;
                        assert_eq!(serving, Err(NotServing::Revoked), "{}", case.name);
                    }
                }
            }
            ("", Ok(None)) => {
                absent += 1;
                assert!(
                    case.value.is_none() && case.stored.is_none(),
                    "{}",
                    case.name
                );
            }
            ("proof", Err(BindingError::Proof(_)))
            | ("undecodable", Err(BindingError::Undecodable)) => refused += 1,
            (error, got) => panic!("{}: {got:?}, want {error:?}", case.name),
        }
    }
    assert_eq!((bound, revoked, absent, refused), (1, 1, 1, 14));
}

/// Wiązanie obsługuje usługę tylko pod łańcuchem i kluczem, które wołający widzi teraz; oba
/// sprawdzenia idą przed odwołaniem.
#[test]
fn a_binding_serves_only_under_the_current_chain_and_key() {
    let vectors = vectors();
    let key = unhex(&vectors.key);
    let mut other = key.clone();
    other[32] ^= 1;
    for case in vectors.proofs.iter().filter(|case| case.stored.is_some()) {
        let binding = read(case).unwrap().unwrap();
        // Najem z wiązania widać także wtedy, gdy nie obsługuje usługi.
        let stored = case.stored.as_ref().unwrap();
        let lease = binding.target().map(|target| target.lease.to_string());
        assert_eq!(lease.unwrap_or_default(), stored.lease);
        assert_eq!(
            binding.serving("mirrorboards-2", &key),
            Err(NotServing::AnotherChain)
        );
        for wrong in [other.as_slice(), &key[..32], &[]] {
            assert_eq!(
                binding.serving("mirrorboards-localnet", wrong),
                Err(NotServing::AnotherKey)
            );
        }
    }
}

/// Ta sama reguła nazwy co `catalogv1.CheckBinding` (`TestABindingNamesAWholeLeaseOrNothing`).
#[test]
fn a_manifest_service_is_a_dns_label_that_starts_with_a_letter() {
    let longest = "a".repeat(binding::MAX_MANIFEST_SERVICE_BYTES);
    for good in ["a", "a-1", "a--b", longest.as_str()] {
        assert_eq!(ManifestService::parse(good).unwrap().as_str(), good);
    }
    let over = format!("{longest}a");
    for bad in [
        "",
        "Service",
        "a.b",
        "service\n",
        "1a",
        "-a",
        "a-",
        "a b",
        "ą",
        &over,
    ] {
        assert!(ManifestService::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn the_codes_of_binding_refusals_follow_the_vectors() {
    let codes = vectors().codes;
    assert_eq!(codes.stale_identity_proof, catalog::STALE_IDENTITY_PROOF);
    assert_eq!(codes.sequence, catalog::SEQUENCE);
    assert_eq!(codes.lease_owner, binding::LEASE_OWNER);
}
