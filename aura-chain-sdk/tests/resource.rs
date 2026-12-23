//! Treść, podpis, klucze i dowody rejestru zasobów na wspólnych wektorach
//! `testdata/resource/vectors.json` (FW-71, FW-326).

use aura_chain_sdk::catalog;
use aura_chain_sdk::proto::aura::resource::v1::MsgWriteRequest;
use aura_chain_sdk::resource::{
    self, Content, Entry, Life, NotCurrent, Refusal, Resource, ResourceError, Scope, State,
};
use buffa::Message;
use mirrorboards_chain_sdk::proof::{Op, Proven};
use serde::Deserialize;

const CHAIN: &str = "mirrorboards-localnet";
const CLIENT: &str = "07-tendermint-0";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[serde(rename = "description")]
    _description: String,
    domain: String,
    private_key: String,
    key: String,
    writes: Vec<Write>,
    store_key: String,
    codes: std::collections::BTreeMap<String, u32>,
    resources: Vec<Proof>,
    owners: Vec<Proof>,
    fields: Vec<Refused>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryVector {
    owner: String,
    payer: String,
    r#type: String,
    service: String,
    state: String,
    delete_from: String,
    description_version: String,
    description_hash: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Write {
    name: String,
    aura_chain_id: String,
    mirrorboards_chain_id: String,
    id: String,
    entry: EntryVector,
    sequence: String,
    expires_at: String,
    sender: String,
    content: String,
    sign_bytes: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Refused {
    name: String,
    content: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    name: String,
    number: String,
    key: String,
    root: String,
    ops: Vec<ProofOp>,
    value: Option<String>,
    resource: Option<StoredResource>,
    owner: Option<StoredOwner>,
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
struct StoredResource {
    entry: EntryVector,
    sequence: String,
    mirrorboards_chain_id: String,
    client_id: String,
    key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredOwner {
    sequence: String,
    created: String,
    #[serde(rename = "mirrorboards_chain_id")]
    _mirrorboards_chain_id: String,
    #[serde(rename = "min_identity_height")]
    _min_identity_height: String,
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).expect("hex in the vectors")
}

fn number(text: &str) -> u64 {
    text.parse().expect("a number in the vectors")
}

fn vectors() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/resource/vectors.json"
    );
    serde_json::from_slice(&std::fs::read(path).expect("the vectors")).expect("the vectors")
}

impl EntryVector {
    fn entry(&self) -> Entry {
        assert_eq!(self.owner, self.payer);
        Entry {
            owner: number(&self.owner),
            r#type: self.r#type.clone(),
            service: number(&self.service),
            state: match self.state.as_str() {
                "open" => State::Open,
                "closed" => State::Closed {
                    delete_from: number(&self.delete_from),
                },
                other => panic!("state {other}"),
            },
            description_version: number(&self.description_version),
            description_hash: unhex(&self.description_hash).try_into().unwrap(),
        }
    }
}

impl Proof {
    fn proven(&self) -> Proven {
        Proven {
            value: self.value.as_deref().map(unhex).unwrap_or_default(),
            ops: self
                .ops
                .iter()
                .map(|op| Op {
                    kind: op.r#type.clone(),
                    key: unhex(&op.key),
                    data: unhex(&op.data),
                })
                .collect(),
        }
    }

    fn resource(&self) -> Result<Option<Resource>, ResourceError> {
        resource::proven(&unhex(&self.root), number(&self.number), &self.proven())
    }
}

#[test]
fn the_contents_and_their_signatures_follow_the_vectors() {
    let vectors = vectors();
    assert_eq!(vectors.domain, resource::DOMAIN);
    assert!(!vectors.writes.is_empty());
    for write in &vectors.writes {
        let (entry, id) = (write.entry.entry(), number(&write.id));
        let id = (id != 0).then_some(id);
        let scope = Scope {
            aura_chain_id: &write.aura_chain_id,
            mirrorboards_chain_id: &write.mirrorboards_chain_id,
            id,
            accepted: number(&write.sequence),
            expires_at: number(&write.expires_at),
            sender: &write.sender,
        };
        let content = resource::content(scope, &entry);
        assert_eq!(content, unhex(&write.content), "{}", write.name);
        assert_eq!(
            [resource::DOMAIN.as_bytes(), &content].concat(),
            unhex(&write.sign_bytes)
        );
        assert_eq!(
            resource::sign(&content, &unhex(&vectors.private_key))
                .expect("a key")
                .to_vec(),
            unhex(&write.signature)
        );
        assert_eq!(
            Content::read(&content),
            Some(Content {
                aura_chain_id: write.aura_chain_id.clone(),
                mirrorboards_chain_id: write.mirrorboards_chain_id.clone(),
                id,
                entry,
                accepted: number(&write.sequence),
                expires_at: number(&write.expires_at),
                sender: write.sender.clone(),
            })
        );
        // Pole, którego treść nie ma, i pole zapisane drugi raz.
        for more in [&[0x78, 1][..], &[0x20, 10][..]] {
            assert_eq!(Content::read(&[&content[..], more].concat()), None);
        }
    }
    assert!(!vectors.fields.is_empty());
    for refused in &vectors.fields {
        assert_eq!(
            Content::read(&unhex(&refused.content)),
            None,
            "{}",
            refused.name
        );
    }
}

#[test]
fn the_message_carries_the_content_the_signature_and_the_proof() {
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
    let any = resource::message("akash1anyone", 10, &[5], &[3; 64], proof);
    assert_eq!(any.type_url, "/aura.resource.v1.MsgWriteRequest");
    let message = MsgWriteRequest::decode_from_slice(&any.value).unwrap();
    assert_eq!(
        (message.signer.as_str(), message.owner, message.content),
        ("akash1anyone", 10, vec![5])
    );
    assert_eq!(message.signature, [3; 64]);
    assert_eq!((message.identity, message.identity_height), (vec![7], 41));
    assert_eq!(message.proof.len(), 1);
}

#[test]
fn the_proofs_of_resources_follow_the_vectors() {
    let vectors = vectors();
    assert_eq!(vectors.store_key, resource::STORE_KEY);
    let (mut read, mut absent, mut refused) = (0, 0, 0);
    for case in &vectors.resources {
        let id = number(&case.number);
        assert_eq!(resource::key(id).to_vec(), unhex(&case.key));
        match (case.error.as_str(), case.resource()) {
            ("", Ok(Some(resource))) => {
                read += 1;
                let stored = case.resource.as_ref().expect("the stored fields");
                assert_eq!(
                    (
                        stored.mirrorboards_chain_id.as_str(),
                        stored.client_id.as_str()
                    ),
                    (CHAIN, CLIENT)
                );
                assert_eq!(resource.id(), id);
                assert_eq!(resource.entry(), &stored.entry.entry(), "{}", case.name);
                assert_eq!(resource.sequence(), number(&stored.sequence));
                assert_eq!(resource.key(), unhex(&stored.key));
                assert_eq!(stored.key, vectors.key);
            }
            ("", Ok(None)) => {
                absent += 1;
                assert!(case.value.is_none() && case.resource.is_none());
            }
            ("proof", Err(ResourceError::Proof(_)))
            | ("undecodable", Err(ResourceError::Undecodable)) => refused += 1,
            (error, got) => panic!("{}: {got:?}, want {error:?}", case.name),
        }
    }
    assert_eq!((read, absent, refused), (3, 1, 12));
}

#[test]
fn the_proofs_of_owners_follow_the_vectors() {
    let (mut read, mut absent, mut refused) = (0, 0, 0);
    for case in &vectors().owners {
        let owner = number(&case.number);
        assert_eq!(resource::owner_key(owner).to_vec(), unhex(&case.key));
        match (
            case.error.as_str(),
            resource::proven_owner(&unhex(&case.root), owner, &case.proven()),
        ) {
            ("", Ok(Some(got))) => {
                read += 1;
                let stored = case.owner.as_ref().expect("the stored fields");
                assert_eq!(
                    (got.sequence, got.created),
                    (number(&stored.sequence), number(&stored.created))
                );
            }
            ("", Ok(None)) => absent += 1,
            ("proof", Err(ResourceError::Proof(_)))
            | ("undecodable", Err(ResourceError::Undecodable)) => refused += 1,
            (error, got) => panic!("{}: {got:?}, want {error:?}", case.name),
        }
    }
    assert_eq!((read, absent, refused), (1, 1, 5));
}

/// Parametry są pod samym przedrostkiem, mają dowód obecności i jedną postać bajtów.
#[test]
fn the_params_are_read_only_with_a_proof_of_their_one_form() {
    use aura_chain_sdk::proto::aura::resource::v1::Params as Stored;
    use aura_chain_testing::stores::Stores;

    let proven = |bytes: Option<Vec<u8>>| {
        let mut stores = Stores::of([resource::STORE_KEY, "other"]);
        stores.store("other").insert(vec![1], vec![1]);
        if let Some(bytes) = bytes {
            stores
                .store(resource::STORE_KEY)
                .insert(resource::params_key().to_vec(), bytes);
        }
        stores
            .store(resource::STORE_KEY)
            .insert(resource::key(1).to_vec(), vec![1]);
        let proven = stores.proven(resource::STORE_KEY, &resource::params_key());
        resource::proven_params(&stores.root(), &proven)
    };
    let stored = Stored {
        max_per_owner: 100,
        retention_seconds: 604_800,
        ..Default::default()
    };
    assert_eq!(
        proven(Some(stored.encode_to_vec())),
        Ok(resource::Params {
            max_per_owner: 100,
            retention_seconds: 604_800,
        })
    );
    assert_eq!(proven(None), Err(ResourceError::Undecodable));
    // Pole nieznane i liczba w dłuższej postaci to nie te bajty, które zapisuje łańcuch.
    let mut unknown = stored.encode_to_vec();
    unknown.extend([0x18, 1]);
    assert_eq!(proven(Some(unknown)), Err(ResourceError::Undecodable));
    assert_eq!(
        proven(Some(vec![0x08, 0xe4, 0x80, 0x00])),
        Err(ResourceError::Undecodable)
    );
    // Dowód innego AppHashu nie dowodzi niczego.
    let mut stores = Stores::of([resource::STORE_KEY]);
    stores
        .store(resource::STORE_KEY)
        .insert(resource::params_key().to_vec(), stored.encode_to_vec());
    let proof = stores.proven(resource::STORE_KEY, &resource::params_key());
    assert!(matches!(
        resource::proven_params(&[7; 32], &proof),
        Err(ResourceError::Proof(_))
    ));
}

/// Kasować wolno dopiero wtedy, gdy czas nagłówka doszedł do `delete_from`, i tylko z wpisu
/// dzisiejszego łańcucha i klienta.
#[test]
fn a_closed_resource_is_deleted_only_once_the_header_reaches_its_time() {
    let vectors = vectors();
    let of = |name: &str| {
        let case = vectors.resources.iter().find(|case| case.name == name);
        case.unwrap().resource().unwrap().unwrap()
    };
    let (open, closed) = (of("an open resource"), of("a closed resource"));
    let State::Closed { delete_from } = closed.entry().state else {
        panic!("{closed:?}");
    };

    assert_eq!(open.life(CHAIN, CLIENT, u64::MAX), Ok(Life::Open));
    for (time, life) in [
        (0, Life::Closed { delete_from }),
        (delete_from - 1, Life::Closed { delete_from }),
        (delete_from, Life::Deleted),
        (u64::MAX, Life::Deleted),
    ] {
        assert_eq!(closed.life(CHAIN, CLIENT, time), Ok(life), "{time}");
    }
    for resource in [&open, &closed] {
        assert_eq!(
            resource.life("mirrorboards-2", CLIENT, u64::MAX),
            Err(NotCurrent::AnotherChain)
        );
        assert_eq!(
            resource.life(CHAIN, "07-tendermint-1", u64::MAX),
            Err(NotCurrent::AnotherClient)
        );
    }
}

#[test]
fn the_codes_of_refusals_follow_the_vectors() {
    let codes = vectors().codes;
    let refusals = [
        ("not_found", Refusal::NotFound),
        ("disabled", Refusal::Disabled),
        ("owner_not_top_level", Refusal::OwnerNotTopLevel),
        ("too_many", Refusal::TooMany),
        ("fields", Refusal::Fields),
        ("not_owner", Refusal::NotOwner),
        ("fixed", Refusal::Fixed),
        ("description_version", Refusal::DescriptionVersion),
        ("state", Refusal::State),
        ("unchanged", Refusal::Unchanged),
        ("deleted", Refusal::Deleted),
    ];
    assert_eq!(codes.len(), refusals.len());
    for (name, refusal) in refusals {
        assert_eq!(Refusal::of(codes[name]), Some(refusal), "{name}");
    }
    for code in [0, 1, 2, 14] {
        assert_eq!(Refusal::of(code), None);
    }
}
