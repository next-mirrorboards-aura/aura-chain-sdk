//! Format zapisu schowka XS3 (`xs3`): wektory `testdata/xs3/sign.json` z niezależnego generatora
//! `testdata/gen/xs3.py` (podpisane bajty, podpisy, bajty kanoniczne, odwołania, skróty części
//! i odmowy czytelnika), każda odmowa kształtu z próbą dodatnią, zasięg podpisu (schowek, epoka,
//! chain-id) i wybór klucza zapisu z opisu według epoki.

#![cfg(feature = "keys")]

use aura_chain_sdk::chain_id;
use aura_chain_sdk::keys::{Seed, WriteKey};
use aura_chain_sdk::proto::aura::xs3::format::v1 as pb;
use aura_chain_sdk::resource::description::Key;
use aura_chain_sdk::xs3::{
    self, MANIFEST_BYTES, MAX_SIZE, PART_BYTES, SEALED_BYTES, XS3_NAME_ENTRY_DOMAIN,
    XS3_VERSION_DOMAIN, Xs3Error,
};
use buffa::Message as _;
use serde::Deserialize;

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/xs3/sign.json");

const DERIVE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/keys/derive.json");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[allow(dead_code)]
    description: String,
    aura_chain_id: String,
    bucket: u64,
    epochs: Vec<Epoch>,
    versions: Vec<Signed<VersionFields>>,
    name_entries: Vec<Signed<NameEntryFields>>,
    parts: Vec<Parts>,
    refused: Vec<Refused>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Epoch {
    epoch: u64,
    seed: String,
    write_key: String,
    write_public: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed<F> {
    name: String,
    fields: F,
    signed: String,
    signature: String,
    bytes: String,
    #[serde(rename = "ref")]
    reference: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VersionFields {
    format: u32,
    suite: u32,
    bucket: u64,
    id: String,
    version: u64,
    epoch: u64,
    description_version: u64,
    previous: String,
    salt: String,
    size: u64,
    parts: u32,
    parts_digest: String,
    manifest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NameEntryFields {
    format: u32,
    suite: u32,
    bucket: u64,
    id: String,
    epoch: u64,
    tag: String,
    nonce: String,
    sealed: String,
    revision: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Parts {
    digests: Vec<String>,
    digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Refused {
    name: String,
    kind: String,
    bytes: String,
    code: String,
    /// Schowek, o który prosi czytelnik, gdy inny niż schowek wektorów.
    #[serde(default)]
    bucket: Option<u64>,
}

fn vectors() -> Vectors {
    let data = std::fs::read(PATH).expect("wektory formatu XS3");
    serde_json::from_slice(&data).expect("wektory formatu XS3 w ścisłym kształcie")
}

fn hex(text: &str) -> Vec<u8> {
    hex::decode(text).unwrap()
}

fn bytes32(text: &str) -> [u8; 32] {
    hex(text).try_into().unwrap()
}

fn version_body(fields: &VersionFields) -> pb::VersionBody {
    pb::VersionBody {
        format: fields.format,
        suite: fields.suite,
        id: hex(&fields.id),
        version: fields.version,
        description_version: fields.description_version,
        previous: hex(&fields.previous),
        salt: hex(&fields.salt),
        size: fields.size,
        parts: fields.parts,
        parts_digest: hex(&fields.parts_digest),
        manifest: hex(&fields.manifest),
        ..Default::default()
    }
}

fn name_entry_body(fields: &NameEntryFields) -> pb::NameEntryBody {
    pb::NameEntryBody {
        format: fields.format,
        suite: fields.suite,
        id: hex(&fields.id),
        tag: hex(&fields.tag),
        nonce: hex(&fields.nonce),
        sealed: hex(&fields.sealed),
        revision: fields.revision,
        ..Default::default()
    }
}

/// Klucz zasobu z kluczami zapisu wszystkich epok wektorów.
fn resource_key(vectors: &Vectors) -> Key {
    let last = vectors.epochs.last().unwrap();
    Key {
        version: last.epoch,
        public_key: Seed::copy_of(&bytes32(&last.seed)).public_key(&vectors.aura_chain_id),
        write_keys: vectors
            .epochs
            .iter()
            .map(|epoch| bytes32(&epoch.write_public))
            .collect(),
    }
}

fn write_key(vectors: &Vectors, epoch: u64) -> WriteKey {
    WriteKey::of(&bytes32(
        &vectors.epochs[usize::try_from(epoch - 1).unwrap()].write_key,
    ))
}

#[test]
fn the_write_keys_of_the_vectors_derive_from_their_seeds() {
    let vectors = vectors();
    for (epoch, case) in (1..).zip(&vectors.epochs) {
        assert_eq!(case.epoch, epoch);
        let key = Seed::copy_of(&bytes32(&case.seed)).write_key(&vectors.aura_chain_id);
        assert_eq!(hex::encode(key.expose()), case.write_key);
        assert_eq!(hex::encode(key.public()), case.write_public);
    }
    // Ziarno epoki 1 jest pierwszym ziarnem `testdata/keys/derive.json`, z tym samym kluczem zapisu.
    let derive: serde_json::Value =
        serde_json::from_slice(&std::fs::read(DERIVE).unwrap()).unwrap();
    let first = &derive["derive"][0];
    assert_eq!(first["seed"], vectors.epochs[0].seed.as_str());
    assert_eq!(first["aura_chain_id"], vectors.aura_chain_id.as_str());
    assert_eq!(first["write_key"], vectors.epochs[0].write_key.as_str());
}

#[test]
fn the_versions_of_the_vectors_sign_decode_and_verify() {
    let vectors = vectors();
    let chain = vectors.aura_chain_id.as_str();
    let key = resource_key(&vectors);
    assert_eq!(vectors.versions.len(), 3);
    for case in &vectors.versions {
        let body = version_body(&case.fields);
        xs3::check_body_version(&body).unwrap();
        let mut version = pb::Version::from_body(&body, case.fields.bucket, case.fields.epoch);
        let signed =
            xs3::sign_version(&write_key(&vectors, case.fields.epoch), chain, &mut version)
                .unwrap_or_else(|error| panic!("{}: {error}", case.name));
        assert_eq!(hex::encode(&signed), case.signed, "{}", case.name);
        assert_eq!(
            hex::encode(&version.signature),
            case.signature,
            "{}",
            case.name
        );
        assert_eq!(
            hex::encode(version.encode_to_vec()),
            case.bytes,
            "{}",
            case.name
        );

        let bytes = hex(&case.bytes);
        let decoded = xs3::decode_version(&bytes).unwrap();
        assert_eq!(decoded, version, "{}", case.name);
        assert_eq!(
            xs3::signed_bytes_version(chain, &decoded).unwrap(),
            signed,
            "{}",
            case.name
        );
        xs3::verify_version(chain, &key, case.fields.bucket, &decoded).unwrap();
        assert_eq!(
            Some(hex::encode(xs3::version_ref(&bytes))),
            case.reference,
            "{}",
            case.name
        );
    }
    // Druga wersja wskazuje pierwszą jej odwołaniem.
    assert_eq!(
        vectors.versions[1].fields.previous,
        vectors.versions[0].reference.clone().unwrap()
    );
}

#[test]
fn the_name_entries_of_the_vectors_sign_decode_and_verify() {
    let vectors = vectors();
    let chain = vectors.aura_chain_id.as_str();
    let key = resource_key(&vectors);
    let numbers: Vec<u64> = vectors
        .name_entries
        .iter()
        .map(|case| case.fields.revision)
        .collect();
    assert_eq!(numbers, [1, u64::MAX]);
    for case in &vectors.name_entries {
        assert!(case.reference.is_none());
        let body = name_entry_body(&case.fields);
        xs3::check_body_name_entry(&body).unwrap();
        let mut entry = pb::NameEntry::from_body(&body, case.fields.bucket, case.fields.epoch);
        let signed =
            xs3::sign_name_entry(&write_key(&vectors, case.fields.epoch), chain, &mut entry)
                .unwrap();
        assert_eq!(hex::encode(&signed), case.signed, "{}", case.name);
        assert_eq!(
            hex::encode(&entry.signature),
            case.signature,
            "{}",
            case.name
        );
        assert_eq!(
            hex::encode(entry.encode_to_vec()),
            case.bytes,
            "{}",
            case.name
        );
        let decoded = xs3::decode_name_entry(&hex(&case.bytes)).unwrap();
        assert_eq!(decoded, entry);
        assert_eq!(
            xs3::signed_bytes_name_entry(chain, &decoded).unwrap(),
            signed
        );
        xs3::verify_name_entry(chain, &key, case.fields.bucket, &decoded).unwrap();
    }
}

#[test]
fn the_digests_of_the_parts_are_those_of_the_vectors() {
    let vectors = vectors();
    let counts: Vec<usize> = vectors
        .parts
        .iter()
        .map(|case| case.digests.len())
        .collect();
    assert_eq!(counts, [1, 3]);
    for case in &vectors.parts {
        let digests: Vec<[u8; 32]> = case.digests.iter().map(|digest| bytes32(digest)).collect();
        assert_eq!(
            hex::encode(xs3::parts_digest(&digests).unwrap()),
            case.digest
        );
    }
    assert_eq!(xs3::parts_digest(&[]), Err(Xs3Error::VersionParts));
}

#[test]
fn the_refused_bytes_of_the_vectors_have_their_refusals() {
    let vectors = vectors();
    let chain = vectors.aura_chain_id.as_str();
    let key = resource_key(&vectors);
    let mut codes = std::collections::BTreeSet::new();
    for case in &vectors.refused {
        let bytes = hex(&case.bytes);
        let bucket = case.bucket.unwrap_or(vectors.bucket);
        let refusal = match case.kind.as_str() {
            "version" => xs3::decode_version(&bytes)
                .and_then(|version| xs3::verify_version(chain, &key, bucket, &version)),
            "name_entry" => xs3::decode_name_entry(&bytes)
                .and_then(|entry| xs3::verify_name_entry(chain, &key, bucket, &entry)),
            kind => panic!("{}: a kind {kind}", case.name),
        }
        .expect_err(&case.name);
        assert_eq!(refusal.code(), case.code, "{}: {refusal}", case.name);
        codes.insert(case.code.as_str());
    }
    assert_eq!(
        codes.into_iter().collect::<Vec<_>>(),
        [
            "name_entry",
            "non_canonical",
            "too_large",
            "unknown_field",
            "unknown_format",
            "unknown_suite",
            "version_parts",
            "version_place",
            "version_shape",
            "version_signature",
        ]
    );
}

/// Największe kształty z 64-bajtowym podpisem mieszczą się w `xs3::MAX_VERSION_BYTES`: wersja
/// z każdą liczbą na krawędzi varintu (wektor) i taki sam wpis nazwy. Dopóki to prawda, limit
/// w `check_*` jest nieosiągalny; pole, które go przekroczy, ożywi limit i ten test to pokaże.
#[test]
fn the_largest_shapes_fit_under_the_limit() {
    let vectors = vectors();
    let edges = hex(&vectors.versions[2].bytes);
    assert_eq!(xs3::decode_version(&edges).unwrap().bucket, u64::MAX);
    assert!(edges.len() <= xs3::MAX_VERSION_BYTES, "{}", edges.len());
    let mut largest = entry(16);
    largest.bucket = u64::MAX;
    largest.revision = u64::MAX;
    largest.signature = vec![9; 64];
    xs3::check_name_entry(&largest).unwrap();
    let size = largest.encode_to_vec().len();
    assert!(size <= xs3::MAX_VERSION_BYTES, "{size}");
}

// Przypadki z kodu: wersja i wpis nazwy w kształcie, każda odmowa kształtu z próbą dodatnią.

const CHAIN: &str = "aura-localnet";

/// Schowek wiadomości testów jednostkowych.
const BUCKET: u64 = 7;

fn seed(epoch: u8) -> Seed {
    Seed::copy_of(&[epoch; 32])
}

fn key_of(epochs: u8) -> Key {
    Key {
        version: u64::from(epochs),
        public_key: seed(epochs).public_key(CHAIN),
        write_keys: (1..=epochs)
            .map(|epoch| *seed(epoch).write_key(CHAIN).public())
            .collect(),
    }
}

fn version(number: u64, epoch: u64) -> pb::Version {
    pb::Version {
        format: 1,
        suite: 1,
        bucket: BUCKET,
        id: vec![1; 32],
        version: number,
        epoch,
        description_version: 1,
        previous: if number == 1 { Vec::new() } else { vec![2; 32] },
        salt: vec![3; 32],
        size: 0,
        parts: 1,
        parts_digest: vec![4; 32],
        manifest: vec![5; MANIFEST_BYTES],
        ..Default::default()
    }
}

fn entry(epoch: u64) -> pb::NameEntry {
    pb::NameEntry {
        format: 1,
        suite: 1,
        bucket: BUCKET,
        id: vec![1; 32],
        epoch,
        tag: vec![6; 32],
        nonce: vec![7; 12],
        sealed: vec![8; SEALED_BYTES],
        revision: 1,
        ..Default::default()
    }
}

/// Pola nieznane: pole 15 z wartością 1, jak po luźnym dekodowaniu.
fn unknown() -> buffa::UnknownFields {
    let fields = pb::Version::decode_from_slice(&[0x78, 0x01])
        .unwrap()
        .__buffa_unknown_fields;
    assert!(!fields.is_empty());
    fields
}

type VersionChange = fn(&mut pb::Version);

#[test]
fn each_refusal_of_the_shape_of_a_version_has_its_name() {
    let refused: &[(&str, VersionChange, Xs3Error)] = &[
        (
            "unknown field",
            |v| v.__buffa_unknown_fields = unknown(),
            Xs3Error::UnknownField,
        ),
        ("format 0", |v| v.format = 0, Xs3Error::UnknownFormat),
        ("format 2", |v| v.format = 2, Xs3Error::UnknownFormat),
        ("suite 0", |v| v.suite = 0, Xs3Error::UnknownSuite),
        ("suite 2", |v| v.suite = 2, Xs3Error::UnknownSuite),
        (
            "bucket 0",
            |v| v.bucket = 0,
            Xs3Error::VersionShape("bucket"),
        ),
        ("id 31", |v| v.id.truncate(31), Xs3Error::VersionShape("id")),
        ("id 33", |v| v.id.push(0), Xs3Error::VersionShape("id")),
        (
            "version 0",
            |v| v.version = 0,
            Xs3Error::VersionShape("version"),
        ),
        ("epoch 0", |v| v.epoch = 0, Xs3Error::VersionShape("epoch")),
        (
            "epoch 17",
            |v| v.epoch = 17,
            Xs3Error::VersionShape("epoch"),
        ),
        (
            "description version 0",
            |v| v.description_version = 0,
            Xs3Error::VersionShape("description_version"),
        ),
        (
            "previous at version 1",
            |v| v.previous = vec![2; 32],
            Xs3Error::VersionShape("previous"),
        ),
        (
            "no previous at version 2",
            |v| {
                v.version = 2;
                v.previous.clear();
            },
            Xs3Error::VersionShape("previous"),
        ),
        (
            "previous 31",
            |v| {
                v.version = 2;
                v.previous = vec![2; 31];
            },
            Xs3Error::VersionShape("previous"),
        ),
        (
            "previous 33",
            |v| {
                v.version = 2;
                v.previous = vec![2; 33];
            },
            Xs3Error::VersionShape("previous"),
        ),
        (
            "salt 31",
            |v| v.salt = vec![3; 31],
            Xs3Error::VersionShape("salt"),
        ),
        (
            "size 2^40 + 1",
            |v| {
                v.size = MAX_SIZE + 1;
                v.parts = 1_118_482;
            },
            Xs3Error::VersionShape("size"),
        ),
        ("parts 0", |v| v.parts = 0, Xs3Error::VersionParts),
        (
            "parts 2 of an empty file",
            |v| v.parts = 2,
            Xs3Error::VersionParts,
        ),
        (
            "parts 1 of P + 1",
            |v| v.size = PART_BYTES + 1,
            Xs3Error::VersionParts,
        ),
        (
            "parts 3 of 2 P",
            |v| {
                v.size = 2 * PART_BYTES;
                v.parts = 3;
            },
            Xs3Error::VersionParts,
        ),
        (
            "parts digest 31",
            |v| v.parts_digest = vec![4; 31],
            Xs3Error::VersionShape("parts_digest"),
        ),
        (
            "manifest 303",
            |v| v.manifest.truncate(303),
            Xs3Error::VersionShape("manifest"),
        ),
        (
            "manifest 305",
            |v| v.manifest.push(0),
            Xs3Error::VersionShape("manifest"),
        ),
        (
            "signature 63",
            |v| v.signature = vec![9; 63],
            Xs3Error::VersionShape("signature"),
        ),
        (
            "signature 65",
            |v| v.signature = vec![9; 65],
            Xs3Error::VersionShape("signature"),
        ),
    ];
    for (name, change, error) in refused {
        let mut refused = version(1, 1);
        change(&mut refused);
        assert_eq!(xs3::check_version(&refused).as_ref(), Err(error), "{name}");
        let unchanged = refused.clone();
        assert_eq!(
            xs3::sign_version(&seed(1).write_key(CHAIN), CHAIN, &mut refused).as_ref(),
            Err(error),
            "{name}"
        );
        assert_eq!(
            refused, unchanged,
            "{name}: a refused version stays as it was"
        );
    }

    let accepted: &[(&str, VersionChange)] = &[
        ("an empty file", |_| {}),
        ("epoch 16", |v| v.epoch = 16),
        ("version 2 with a previous", |v| {
            v.version = 2;
            v.previous = vec![2; 32];
        }),
        ("the largest numbers", |v| {
            v.bucket = u64::MAX;
            v.version = u64::MAX;
            v.previous = vec![2; 32];
            v.description_version = u64::MAX;
        }),
        ("P bytes in 1 part", |v| v.size = PART_BYTES),
        ("P + 1 bytes in 2 parts", |v| {
            v.size = PART_BYTES + 1;
            v.parts = 2;
        }),
        ("2^40 bytes", |v| {
            v.size = MAX_SIZE;
            v.parts = 1_118_482;
        }),
        ("a signature of 64 bytes", |v| v.signature = vec![9; 64]),
    ];
    for (name, change) in accepted {
        let mut accepted = version(1, 1);
        change(&mut accepted);
        xs3::check_version(&accepted).unwrap_or_else(|error| panic!("{name}: {error}"));
    }
}

type EntryChange = fn(&mut pb::NameEntry);

#[test]
fn each_refusal_of_the_shape_of_a_name_entry_has_its_name() {
    let refused: &[(&str, EntryChange, Xs3Error)] = &[
        (
            "unknown field",
            |e| e.__buffa_unknown_fields = unknown(),
            Xs3Error::UnknownField,
        ),
        ("format 2", |e| e.format = 2, Xs3Error::UnknownFormat),
        ("suite 2", |e| e.suite = 2, Xs3Error::UnknownSuite),
        ("bucket 0", |e| e.bucket = 0, Xs3Error::NameEntry("bucket")),
        ("id 31", |e| e.id = vec![1; 31], Xs3Error::NameEntry("id")),
        ("epoch 0", |e| e.epoch = 0, Xs3Error::NameEntry("epoch")),
        ("epoch 17", |e| e.epoch = 17, Xs3Error::NameEntry("epoch")),
        (
            "tag 31",
            |e| e.tag = vec![6; 31],
            Xs3Error::NameEntry("tag"),
        ),
        (
            "tag 33",
            |e| e.tag = vec![6; 33],
            Xs3Error::NameEntry("tag"),
        ),
        (
            "nonce 11",
            |e| e.nonce = vec![7; 11],
            Xs3Error::NameEntry("nonce"),
        ),
        (
            "nonce 13",
            |e| e.nonce = vec![7; 13],
            Xs3Error::NameEntry("nonce"),
        ),
        (
            "sealed 335",
            |e| e.sealed = vec![8; 335],
            Xs3Error::NameEntry("sealed"),
        ),
        (
            "sealed 337",
            |e| e.sealed = vec![8; 337],
            Xs3Error::NameEntry("sealed"),
        ),
        (
            "revision 0",
            |e| e.revision = 0,
            Xs3Error::NameEntry("revision"),
        ),
        (
            "signature 63",
            |e| e.signature = vec![9; 63],
            Xs3Error::NameEntry("signature"),
        ),
    ];
    for (name, change, error) in refused {
        let mut refused = entry(1);
        change(&mut refused);
        assert_eq!(
            xs3::check_name_entry(&refused).as_ref(),
            Err(error),
            "{name}"
        );
        let unchanged = refused.clone();
        assert_eq!(
            xs3::sign_name_entry(&seed(1).write_key(CHAIN), CHAIN, &mut refused).as_ref(),
            Err(error),
            "{name}"
        );
        assert_eq!(refused, unchanged, "{name}");
    }
    let accepted: &[(&str, EntryChange)] = &[
        ("an entry", |_| {}),
        ("epoch 16", |e| e.epoch = 16),
        ("the largest bucket", |e| e.bucket = u64::MAX),
        ("the largest number", |e| e.revision = u64::MAX),
        ("a signature of 64 bytes", |e| e.signature = vec![9; 64]),
    ];
    for (name, change) in accepted {
        let mut accepted = entry(1);
        change(&mut accepted);
        xs3::check_name_entry(&accepted).unwrap_or_else(|error| panic!("{name}: {error}"));
    }
}

/// Wpis pliku z [`entry`] w epoce `epoch` o numerze `revision`.
fn numbered(epoch: u64, revision: u64) -> pb::NameEntry {
    pb::NameEntry {
        revision,
        ..entry(epoch)
    }
}

#[test]
fn the_first_entry_of_a_file_has_the_number_1() {
    xs3::check_name_successor(None, &numbered(2, 1)).unwrap();
    for revision in [0, 2, u64::MAX] {
        assert_eq!(
            xs3::check_name_successor(None, &numbered(2, revision)),
            Err(Xs3Error::NameRevision { current: 0 }),
            "{revision}"
        );
    }
}

#[test]
fn an_entry_has_the_next_number_in_every_epoch() {
    let current = numbered(2, 4);
    for epoch in [2, 3, 16] {
        xs3::check_name_successor(Some(&current), &numbered(epoch, 5)).unwrap();
        for revision in [0, 1, 3, 4, 6, u64::MAX] {
            let refused = xs3::check_name_successor(Some(&current), &numbered(epoch, revision));
            assert_eq!(
                refused,
                Err(Xs3Error::NameRevision { current: 4 }),
                "{epoch} {revision}"
            );
            assert_eq!(refused.unwrap_err().code(), "name_revision");
        }
    }
}

#[test]
fn nothing_follows_the_largest_number() {
    let last = numbered(2, u64::MAX);
    let refused = Err(Xs3Error::NameRevision { current: u64::MAX });
    for revision in [0, 1, u64::MAX] {
        assert_eq!(
            xs3::check_name_successor(Some(&last), &numbered(3, revision)),
            refused,
            "{revision}"
        );
    }
    assert_eq!(xs3::next_name_revision(u64::MAX), refused.map(|()| 0));
    assert_eq!(xs3::next_name_revision(u64::MAX - 1), Ok(u64::MAX));
    let before = numbered(2, u64::MAX - 1);
    xs3::check_name_successor(Some(&before), &last).unwrap();
}

#[test]
fn an_entry_follows_only_an_entry_of_its_bucket_file_and_no_later_epoch() {
    let current = numbered(2, 4);
    let changes: [(EntryChange, &str); 3] = [
        (|e| e.bucket += 1, "bucket"),
        (|e| e.id = vec![2; 32], "id"),
        (|e| e.epoch = 1, "epoch"),
    ];
    for (change, field) in changes {
        let mut next = numbered(2, 5);
        change(&mut next);
        assert_eq!(
            xs3::check_name_successor(Some(&current), &next),
            Err(Xs3Error::NameEntry(field))
        );
    }
}

#[test]
fn the_number_of_parts_follows_the_size() {
    assert_eq!(xs3::parts(0), Some(1));
    assert_eq!(xs3::parts(1), Some(1));
    assert_eq!(xs3::parts(PART_BYTES), Some(1));
    assert_eq!(xs3::parts(PART_BYTES + 1), Some(2));
    assert_eq!(xs3::parts(MAX_SIZE), Some(1_118_482));
    assert_eq!(xs3::parts(MAX_SIZE + 1), None);
    assert_eq!(xs3::parts(u64::MAX), None);
}

#[test]
fn the_signature_covers_the_bucket_the_epoch_and_the_aura_chain_id() {
    let key = key_of(3);
    let mut signed = version(2, 2);
    xs3::sign_version(&seed(2).write_key(CHAIN), CHAIN, &mut signed).unwrap();
    xs3::verify_version(CHAIN, &key, BUCKET, &signed).unwrap();

    // Inny schowek: odmowa przed podpisem, a pod schowkiem z wiadomości podpis nie przechodzi.
    let mut other = signed.clone();
    other.bucket = 8;
    assert_eq!(
        xs3::verify_version(CHAIN, &key, BUCKET, &other),
        Err(Xs3Error::VersionPlace)
    );
    assert_eq!(
        xs3::verify_version(CHAIN, &key, 8, &other),
        Err(Xs3Error::VersionSignature)
    );
    assert_eq!(
        xs3::verify_version(CHAIN, &key, 8, &signed),
        Err(Xs3Error::VersionPlace)
    );
    let mut other = signed.clone();
    other.epoch = 3;
    assert_eq!(
        xs3::verify_version(CHAIN, &key, BUCKET, &other),
        Err(Xs3Error::VersionSignature)
    );
    let mut other = signed.clone();
    other.epoch = 1;
    assert_eq!(
        xs3::verify_version(CHAIN, &key, BUCKET, &other),
        Err(Xs3Error::VersionSignature)
    );
    assert_eq!(
        xs3::verify_version("aura-1", &key, BUCKET, &signed),
        Err(Xs3Error::VersionSignature)
    );
    let mut other = signed.clone();
    other.signature[0] ^= 1;
    assert_eq!(
        xs3::verify_version(CHAIN, &key, BUCKET, &other),
        Err(Xs3Error::VersionSignature)
    );

    // Każde pole pod podpisem: zmiana bajtu, który podpis obejmuje, psuje podpis.
    let mut other = signed.clone();
    other.manifest[0] ^= 1;
    assert_eq!(
        xs3::verify_version(CHAIN, &key, BUCKET, &other),
        Err(Xs3Error::VersionSignature)
    );

    let mut signed = entry(2);
    xs3::sign_name_entry(&seed(2).write_key(CHAIN), CHAIN, &mut signed).unwrap();
    xs3::verify_name_entry(CHAIN, &key, BUCKET, &signed).unwrap();
    let signature = Err(Xs3Error::NameEntry("signature"));
    let mut other = signed.clone();
    other.bucket = 8;
    assert_eq!(
        xs3::verify_name_entry(CHAIN, &key, BUCKET, &other),
        Err(Xs3Error::NameEntry("bucket"))
    );
    assert_eq!(xs3::verify_name_entry(CHAIN, &key, 8, &other), signature);
    let mut other = signed.clone();
    other.epoch = 3;
    assert_eq!(
        xs3::verify_name_entry(CHAIN, &key, BUCKET, &other),
        signature
    );
    assert_eq!(
        xs3::verify_name_entry("aura-1", &key, BUCKET, &signed),
        signature
    );
    let mut other = signed.clone();
    other.sealed[0] ^= 1;
    assert_eq!(
        xs3::verify_name_entry(CHAIN, &key, BUCKET, &other),
        signature
    );
    let mut other = signed.clone();
    other.revision = 2;
    assert_eq!(
        xs3::verify_name_entry(CHAIN, &key, BUCKET, &other),
        signature
    );
}

#[test]
fn verify_takes_the_write_key_of_the_epoch_from_the_description() {
    let mut signed = version(2, 2);
    xs3::sign_version(&seed(2).write_key(CHAIN), CHAIN, &mut signed).unwrap();
    let mut entry = entry(2);
    xs3::sign_name_entry(&seed(2).write_key(CHAIN), CHAIN, &mut entry).unwrap();

    // Klucz z dwiema epokami i z szesnastoma: vk_2 z tego samego miejsca listy.
    for epochs in [2, 16] {
        xs3::verify_version(CHAIN, &key_of(epochs), BUCKET, &signed).unwrap();
        xs3::verify_name_entry(CHAIN, &key_of(epochs), BUCKET, &entry).unwrap();
    }
    // Epoka powyżej wersji klucza: klucza zapisu nie ma.
    let key = key_of(1);
    assert_eq!(
        xs3::verify_version(CHAIN, &key, BUCKET, &signed),
        Err(Xs3Error::VersionSignature)
    );
    assert_eq!(
        xs3::verify_name_entry(CHAIN, &key, BUCKET, &entry),
        Err(Xs3Error::NameEntry("signature"))
    );
    // Klucz złożony ręcznie z listą dłuższą niż `version`: epoka 2 nadal bez klucza.
    let mut longer = key_of(3);
    longer.version = 1;
    assert_eq!(
        xs3::verify_version(CHAIN, &longer, BUCKET, &signed),
        Err(Xs3Error::VersionSignature)
    );
    assert_eq!(
        xs3::verify_name_entry(CHAIN, &longer, BUCKET, &entry),
        Err(Xs3Error::NameEntry("signature"))
    );
    // Inny klucz zapisu na miejscu epoki 2: odmowa, choć vk_2 stoi na innym miejscu listy.
    let mut key = key_of(3);
    key.write_keys.swap(1, 2);
    assert_eq!(
        xs3::verify_version(CHAIN, &key, BUCKET, &signed),
        Err(Xs3Error::VersionSignature)
    );
    assert_eq!(
        xs3::verify_name_entry(CHAIN, &key, BUCKET, &entry),
        Err(Xs3Error::NameEntry("signature"))
    );
    // Podpis kluczem epoki 2 pod wersją epoki 1 nie przechodzi.
    let mut wrong = version(2, 1);
    xs3::sign_version(&seed(2).write_key(CHAIN), CHAIN, &mut wrong).unwrap();
    assert_eq!(
        xs3::verify_version(CHAIN, &key_of(3), BUCKET, &wrong),
        Err(Xs3Error::VersionSignature)
    );
    // Wersja z kształtem poza formatem nie przechodzi, nawet z dobrym podpisem.
    let mut shaped = signed.clone();
    shaped.suite = 2;
    assert_eq!(
        xs3::verify_version(CHAIN, &key_of(3), BUCKET, &shaped),
        Err(Xs3Error::UnknownSuite)
    );
    let mut shaped = entry.clone();
    shaped.nonce.pop();
    assert_eq!(
        xs3::verify_name_entry(CHAIN, &key_of(3), BUCKET, &shaped),
        Err(Xs3Error::NameEntry("nonce"))
    );
    // Bez podpisu.
    let mut unsigned = signed.clone();
    unsigned.signature.clear();
    assert_eq!(
        xs3::verify_version(CHAIN, &key_of(3), BUCKET, &unsigned),
        Err(Xs3Error::VersionSignature)
    );
}

#[test]
fn the_signed_bytes_are_the_domain_the_chain_id_and_the_message_without_its_signature() {
    let mut signed = version(1, 1);
    let bytes = xs3::sign_version(&seed(1).write_key(CHAIN), CHAIN, &mut signed).unwrap();
    let mut unsigned = signed.clone();
    unsigned.signature.clear();
    let expected = [
        XS3_VERSION_DOMAIN,
        CHAIN.as_bytes(),
        b"\0",
        &unsigned.encode_to_vec(),
    ]
    .concat();
    assert_eq!(bytes, expected);
    assert_eq!(xs3::signed_bytes_version(CHAIN, &signed).unwrap(), expected);
    assert_eq!(
        xs3::signed_bytes_version(CHAIN, &unsigned).unwrap(),
        expected
    );
    assert_eq!(&bytes[..XS3_VERSION_DOMAIN.len()], b"aura/xs3/version/v1\0");

    let mut signed = entry(1);
    let bytes = xs3::sign_name_entry(&seed(1).write_key(CHAIN), CHAIN, &mut signed).unwrap();
    let mut unsigned = signed.clone();
    unsigned.signature.clear();
    let expected = [
        XS3_NAME_ENTRY_DOMAIN,
        CHAIN.as_bytes(),
        b"\0",
        &unsigned.encode_to_vec(),
    ]
    .concat();
    assert_eq!(bytes, expected);
    assert_eq!(
        &bytes[..XS3_NAME_ENTRY_DOMAIN.len()],
        b"aura/xs3/name-entry/v1\0"
    );

    // Żadna domena formatu nie jest przedrostkiem innej.
    let domains = [
        XS3_VERSION_DOMAIN,
        XS3_NAME_ENTRY_DOMAIN,
        xs3::VERSION_REF_DOMAIN,
        xs3::PARTS_DOMAIN,
    ];
    for (index, first) in domains.iter().enumerate() {
        for second in &domains[index + 1..] {
            assert!(!first.starts_with(second) && !second.starts_with(first));
        }
    }
}

#[test]
fn a_chain_id_out_of_its_syntax_is_refused() {
    let key = seed(1).write_key(CHAIN);
    let longest = "a".repeat(chain_id::MAX_CHAIN_ID_BYTES);
    let too_long = "a".repeat(chain_id::MAX_CHAIN_ID_BYTES + 1);
    for chain in [
        "",
        "\0",
        "aura\0localnet",
        "Aura-localnet",
        "aura_localnet",
        "aura.localnet",
        "aura localnet",
        "aura-łódź",
        too_long.as_str(),
    ] {
        let mut signed = version(1, 1);
        assert_eq!(
            xs3::sign_version(&key, chain, &mut signed),
            Err(Xs3Error::ChainId)
        );
        assert!(signed.signature.is_empty());
        assert_eq!(
            xs3::signed_bytes_version(chain, &signed),
            Err(Xs3Error::ChainId)
        );
        let mut entry = entry(1);
        assert_eq!(
            xs3::sign_name_entry(&key, chain, &mut entry),
            Err(Xs3Error::ChainId)
        );
        assert_eq!(
            xs3::signed_bytes_name_entry(chain, &entry),
            Err(Xs3Error::ChainId)
        );
    }
    for chain in ["a", "0", "-", "aura-1", "aura-localnet", longest.as_str()] {
        let mut signed = version(1, 1);
        xs3::sign_version(&seed(1).write_key(chain), chain, &mut signed).unwrap();
        assert!(xs3::signed_bytes_version(chain, &signed).is_ok());
    }
    let mut signed = version(1, 1);
    xs3::sign_version(&key, CHAIN, &mut signed).unwrap();
    assert_eq!(
        xs3::verify_version("", &key_of(1), BUCKET, &signed),
        Err(Xs3Error::ChainId)
    );
    let mut entry = entry(1);
    xs3::sign_name_entry(&key, CHAIN, &mut entry).unwrap();
    assert_eq!(
        xs3::verify_name_entry("Aura-1", &key_of(1), BUCKET, &entry),
        Err(Xs3Error::ChainId)
    );
}

#[test]
fn from_body_copies_the_fields_and_leaves_the_signature_empty() {
    let body = pb::VersionBody {
        format: 1,
        suite: 2,
        id: vec![1; 32],
        version: 3,
        description_version: 4,
        previous: vec![5; 32],
        salt: vec![6; 32],
        size: 7,
        parts: 8,
        parts_digest: vec![9; 32],
        manifest: vec![10; 304],
        ..Default::default()
    };
    let version = pb::Version::from_body(&body, 11, 12);
    assert_eq!(
        version,
        pb::Version {
            format: 1,
            suite: 2,
            bucket: 11,
            id: vec![1; 32],
            version: 3,
            epoch: 12,
            description_version: 4,
            previous: vec![5; 32],
            salt: vec![6; 32],
            size: 7,
            parts: 8,
            parts_digest: vec![9; 32],
            manifest: vec![10; 304],
            ..Default::default()
        }
    );
    assert!(version.signature.is_empty());

    let body = pb::NameEntryBody {
        format: 1,
        suite: 2,
        id: vec![1; 32],
        tag: vec![3; 32],
        nonce: vec![4; 12],
        sealed: vec![5; 336],
        revision: 8,
        ..Default::default()
    };
    let entry = pb::NameEntry::from_body(&body, 6, 7);
    assert_eq!(
        entry,
        pb::NameEntry {
            format: 1,
            suite: 2,
            bucket: 6,
            id: vec![1; 32],
            epoch: 7,
            tag: vec![3; 32],
            nonce: vec![4; 12],
            sealed: vec![5; 336],
            revision: 8,
            ..Default::default()
        }
    );
    assert!(entry.signature.is_empty());
}

#[test]
fn a_body_with_the_fields_of_the_signer_or_an_unknown_field_is_refused() {
    let body = pb::Version::from_body(
        &pb::VersionBody {
            format: 1,
            ..Default::default()
        },
        0,
        0,
    );
    // Ciało wersji z polem 3 (schowek), 6 (epoka), 14 (podpis) albo innym nieznanym: luźny dekoder
    // żądania zachowuje je jako nieznane, a sprawdzenie ciała i ścisły dekoder odmawiają.
    for extra in [
        vec![0x18, 0x07],
        vec![0x30, 0x01],
        [vec![0x72, 64], vec![0; 64]].concat(),
        vec![0x78, 0x01],
    ] {
        let bytes = [body.encode_to_vec(), extra.clone()].concat();
        let loose = pb::VersionBody::decode_from_slice(&bytes).unwrap();
        assert_eq!(
            xs3::check_body_version(&loose),
            Err(Xs3Error::UnknownField),
            "{extra:?}"
        );
        assert_eq!(
            xs3::decode_body_version(&bytes),
            Err(Xs3Error::UnknownField),
            "{extra:?}"
        );
        // Pole nieznane ciała nie przechodzi do wersji.
        assert!(
            pb::Version::from_body(&loose, 7, 1)
                .__buffa_unknown_fields
                .is_empty()
        );
    }
    for extra in [
        vec![0x18, 0x07],
        vec![0x28, 0x01],
        [vec![0x52, 64], vec![0; 64]].concat(),
    ] {
        let bytes = [vec![0x08, 0x01], extra.clone()].concat();
        let loose = pb::NameEntryBody::decode_from_slice(&bytes).unwrap();
        assert_eq!(
            xs3::check_body_name_entry(&loose),
            Err(Xs3Error::UnknownField),
            "{extra:?}"
        );
        assert_eq!(
            xs3::decode_body_name_entry(&bytes),
            Err(Xs3Error::UnknownField),
            "{extra:?}"
        );
        assert!(
            pb::NameEntry::from_body(&loose, 7, 1)
                .__buffa_unknown_fields
                .is_empty()
        );
    }

    // Ciało w kształcie przechodzi; ciało bez formatu, z niekanonicznym zapisem albo za długie nie.
    let body = pb::VersionBody {
        format: 1,
        suite: 1,
        id: vec![1; 32],
        ..Default::default()
    };
    let bytes = body.encode_to_vec();
    xs3::check_body_version(&body).unwrap();
    assert_eq!(xs3::decode_body_version(&bytes).unwrap(), body);
    assert_eq!(
        xs3::decode_body_version(&bytes[2..]),
        Err(Xs3Error::UnknownFormat)
    );
    assert_eq!(
        xs3::decode_body_version(&[0x08, 0x02]),
        Err(Xs3Error::UnknownFormat)
    );
    assert_eq!(
        xs3::decode_body_version(&[&bytes[..], &[0x28, 0x00]].concat()),
        Err(Xs3Error::NonCanonical)
    );
    assert_eq!(
        xs3::decode_body_version(&[&bytes[..], &[0x72, 0x00]].concat()),
        Err(Xs3Error::UnknownField)
    );
    let long = [&bytes[..], &[0x7a, 0x80, 0x08], &[0; 1024]].concat();
    assert_eq!(xs3::decode_body_version(&long), Err(Xs3Error::TooLarge));
    let entry = pb::NameEntryBody {
        format: 1,
        tag: vec![1; 32],
        ..Default::default()
    };
    xs3::check_body_name_entry(&entry).unwrap();
    assert_eq!(
        xs3::decode_body_name_entry(&entry.encode_to_vec()).unwrap(),
        entry
    );
}

#[test]
fn decode_reads_the_format_before_anything_else() {
    let mut signed = version(1, 1);
    xs3::sign_version(&seed(1).write_key(CHAIN), CHAIN, &mut signed).unwrap();
    let bytes = signed.encode_to_vec();
    assert_eq!(xs3::decode_version(&bytes).unwrap(), signed);

    // Nieczytelny początek to nieznany format, a nie pole nieznane ani zły protobuf.
    for start in [
        &[][..],
        &[0x08],
        &[0x08, 0x80],
        &[0x08, 0x02],
        &[0x08, 0x00],
        &[0x10, 0x01],
        &[
            0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
        ],
    ] {
        let refused = [start, &bytes[2..]].concat();
        assert_eq!(
            xs3::decode_version(&refused),
            Err(Xs3Error::UnknownFormat),
            "{start:?}"
        );
        assert_eq!(
            xs3::decode_name_entry(&refused),
            Err(Xs3Error::UnknownFormat),
            "{start:?}"
        );
    }
    // Format 1 zapisany niekanonicznie: przechodzi odczyt formatu i odpada jako niekanoniczny.
    let refused = [&[0x08, 0x81, 0x00][..], &bytes[2..]].concat();
    assert_eq!(xs3::decode_version(&refused), Err(Xs3Error::NonCanonical));
    // Uszkodzony protobuf za polem formatu.
    let refused = [&bytes[..], &[0x22, 0x05]].concat();
    assert!(matches!(
        xs3::decode_version(&refused),
        Err(Xs3Error::Malformed(_))
    ));
    assert_eq!(
        Xs3Error::Malformed(buffa::DecodeError::UnexpectedEof).code(),
        "malformed"
    );

    // Granica długości: 1024 bajty przechodzą do dekodera, 1025 nie.
    let padding = |total: usize| {
        let length = total - bytes.len() - 3;
        assert!((128..16384).contains(&length));
        let mut out = bytes.clone();
        out.extend_from_slice(&[
            0x7a,
            u8::try_from(length & 0x7f).unwrap() | 0x80,
            u8::try_from(length >> 7).unwrap(),
        ]);
        out.resize(total, 0);
        out
    };
    let at_limit = padding(1024);
    assert_eq!(at_limit.len(), 1024);
    assert_eq!(xs3::decode_version(&at_limit), Err(Xs3Error::UnknownField));
    assert_eq!(xs3::decode_version(&padding(1025)), Err(Xs3Error::TooLarge));

    // Wpis nazwy bez podpisu.
    let mut unsigned = entry(1);
    assert_eq!(
        xs3::decode_name_entry(&unsigned.encode_to_vec()),
        Err(Xs3Error::NameEntry("signature"))
    );
    xs3::sign_name_entry(&seed(1).write_key(CHAIN), CHAIN, &mut unsigned).unwrap();
    assert_eq!(
        xs3::decode_name_entry(&unsigned.encode_to_vec()).unwrap(),
        unsigned
    );
}

#[test]
fn the_reference_of_a_version_is_its_digest_under_its_domain() {
    use sha2::{Digest, Sha256};
    let mut signed = version(1, 1);
    xs3::sign_version(&seed(1).write_key(CHAIN), CHAIN, &mut signed).unwrap();
    let bytes = signed.encode_to_vec();
    let expected: [u8; 32] = Sha256::new()
        .chain_update(b"aura/xs3/version-ref/v1")
        .chain_update(&bytes)
        .finalize()
        .into();
    assert_eq!(xs3::version_ref(&bytes), expected);
}

#[test]
fn the_codes_of_the_refusals() {
    let codes = [
        (Xs3Error::TooLarge, "too_large"),
        (Xs3Error::UnknownFormat, "unknown_format"),
        (Xs3Error::UnknownSuite, "unknown_suite"),
        (Xs3Error::UnknownField, "unknown_field"),
        (Xs3Error::NonCanonical, "non_canonical"),
        (Xs3Error::ChainId, "chain_id"),
        (Xs3Error::VersionShape("id"), "version_shape"),
        (Xs3Error::VersionParts, "version_parts"),
        (Xs3Error::VersionSignature, "version_signature"),
        (Xs3Error::NameEntry("tag"), "name_entry"),
    ];
    for (error, code) in codes {
        assert_eq!(error.code(), code);
    }
}

#[test]
fn decode_checks_the_shape_before_the_signature() {
    // Podpisany, ale poza kształtem: dekoder odmawia sam, bez sprawdzania podpisu.
    let mut wrong = version(2, 1);
    wrong.previous = vec![2; 31];
    wrong.signature = vec![9; 64];
    assert_eq!(
        xs3::decode_version(&wrong.encode_to_vec()),
        Err(Xs3Error::VersionShape("previous"))
    );
    let mut wrong = entry(1);
    wrong.tag = vec![6; 31];
    wrong.signature = vec![9; 64];
    assert_eq!(
        xs3::decode_name_entry(&wrong.encode_to_vec()),
        Err(Xs3Error::NameEntry("tag"))
    );
    // W kształcie, ale bez podpisu: dekoder odmawia sam.
    assert_eq!(
        xs3::decode_version(&version(1, 1).encode_to_vec()),
        Err(Xs3Error::VersionSignature)
    );
}
