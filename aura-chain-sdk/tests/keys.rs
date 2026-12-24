//! Klucze zasobów (`keys`): wyprowadzenia z ziarna i klucze publiczne z zewnątrz na wektorach
//! `testdata/keys/derive.json` z niezależnego generatora, zawinięty klucz wersji pliku i koperta
//! sekretu dla usługi kluczy, ze złotym wektorem `testdata/keys/envelope.json`, który pisze ten test
//! (`AURA_KEYS_UPDATE_VECTOR=1 cargo test -p aura-chain-sdk --features keys --test keys`), a sprawdza
//! go też `testdata/gen/keys_envelope.py`, napisany z samego opisu formatu bez kodu Rust.

#![cfg(feature = "keys")]

use aura_chain_sdk::keys::{
    self, ENVELOPE_FORMAT, ENVELOPE_SEAL, ENVELOPE_SIGN, EnvelopeHeader, Holder, Key32, KeysError,
    OpenSecret, Sealed, Seed, SeedRef, WrapPlace, WriteKey,
};
use hpke::rand_core::{RngCore, SeedableRng};
use k256::ecdsa::signature::Signer as _;
use k256::ecdsa::{Signature, SigningKey};
use mirrorboards_chain_sdk::envelope::{self, EnvelopeError, Header, Suite, cbor};
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const CHAIN: &str = "aura-localnet";

/// Wiadomość, którą generator wektorów podpisuje kluczem zapisu.
const WRITE_MESSAGE: &[u8] = b"aura xs3 write key vector";

/// Pola formatu koperty.
type Fields = Vec<(u64, cbor::Value)>;

fn sdk(path: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(path)
}

fn bytes32(text: &str) -> [u8; 32] {
    hex::decode(text).unwrap().try_into().unwrap()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Derived {
    #[allow(dead_code)]
    description: String,
    derive: Vec<DeriveCase>,
    public_keys: Vec<PublicCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeriveCase {
    seed: String,
    aura_chain_id: String,
    open_key: String,
    public_key: String,
    write_key: String,
    write_public: String,
    write_signature: String,
    buckets: Vec<BucketCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BucketCase {
    bucket: u64,
    names_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicCase {
    name: String,
    key: String,
    accepted: bool,
}

fn derived() -> Derived {
    let data = std::fs::read(sdk("testdata/keys/derive.json")).expect("wektory kluczy zasobu");
    serde_json::from_slice(&data).expect("wektory kluczy zasobu w ścisłym kształcie")
}

#[test]
fn the_keys_of_a_seed_are_the_ones_of_the_generator() {
    let derived = derived();
    assert!(!derived.derive.is_empty());
    for case in &derived.derive {
        let seed = Seed::copy_of(&bytes32(&case.seed));
        let open = seed.open_secret(&case.aura_chain_id);
        assert_eq!(hex::encode(*open.expose().expose()), case.open_key);
        assert_eq!(hex::encode(open.public()), case.public_key);
        assert_eq!(
            hex::encode(seed.public_key(&case.aura_chain_id)),
            case.public_key
        );
        let write = seed.write_key(&case.aura_chain_id);
        assert_eq!(hex::encode(write.expose()), case.write_key);
        assert_eq!(hex::encode(write.public()), case.write_public);
        assert_eq!(hex::encode(write.sign(WRITE_MESSAGE)), case.write_signature);
        let again = WriteKey::of(write.expose());
        assert_eq!(again.public(), write.public());
        for bucket in &case.buckets {
            let names = seed.names_key(&case.aura_chain_id, bucket.bucket);
            assert_eq!(hex::encode(names.expose()), bucket.names_key);
        }
    }
}

/// `w_e` jednej epoki nie zależy od numeru schowka (opis nowego zasobu niesie `vk_1` przed
/// numerem), ale zależy od chain-id aury; `K_n` zależy od obu.
#[test]
fn the_write_key_follows_the_chain_and_not_the_bucket() {
    let derived = derived();
    for case in &derived.derive {
        let others = derived
            .derive
            .iter()
            .filter(|other| other.seed == case.seed && other.aura_chain_id != case.aura_chain_id);
        let mut compared = false;
        for other in others {
            compared = true;
            assert_ne!(other.write_public, case.write_public);
            assert_ne!(other.public_key, case.public_key);
            for (one, two) in case.buckets.iter().zip(&other.buckets) {
                assert_eq!(one.bucket, two.bucket);
                assert_ne!(one.names_key, two.names_key);
            }
        }
        assert!(compared, "each seed is derived on at least two chains");
        let names: std::collections::BTreeSet<_> = case
            .buckets
            .iter()
            .map(|bucket| &bucket.names_key)
            .collect();
        assert_eq!(names.len(), case.buckets.len());
    }
}

#[test]
fn a_public_key_from_outside_is_taken_as_the_generator_says() {
    let derived = derived();
    assert!(derived.public_keys.iter().any(|case| case.accepted));
    assert!(derived.public_keys.iter().any(|case| !case.accepted));
    for case in &derived.public_keys {
        let key = hex::decode(&case.key).unwrap();
        let got = keys::x25519_public(&key);
        if case.accepted {
            assert_eq!(got.map(Vec::from), Ok(key), "{}", case.name);
        } else {
            assert_eq!(got, Err(KeysError::PublicKey), "{}", case.name);
        }
    }
}

#[test]
fn the_vectors_of_the_keys_come_from_the_generator() {
    let status = std::process::Command::new("python3")
        .args(["-B", "testdata/gen/keys.py", "--check"])
        .current_dir(sdk(""))
        .status()
        .expect("python3 uruchamia generator wektorów");
    assert!(
        status.success(),
        "testdata/keys/derive.json różni się od generatora"
    );
}

#[test]
fn the_golden_vector_holds_for_a_checker_written_from_the_format_alone() {
    let status = std::process::Command::new("python3")
        .args(["-B", "testdata/gen/keys_envelope.py", "--check"])
        .current_dir(sdk(""))
        .status()
        .expect("python3 uruchamia sprawdzacz wektora");
    assert!(
        status.success(),
        "testdata/keys/envelope.json nie przechodzi niezależnego sprawdzacza"
    );
}

/// Ziarno pożyczone z cudzej pamięci daje te same klucze co ziarno na stercie.
#[test]
fn a_lent_seed_gives_the_same_keys() {
    let bytes = [7; 32];
    let (owned, lent) = (Seed::copy_of(&bytes), SeedRef::of(&bytes));
    assert_eq!(lent.expose(), owned.expose());
    assert_eq!(lent.public_key(CHAIN), owned.public_key(CHAIN));
    assert_eq!(
        lent.open_secret(CHAIN).expose().expose(),
        owned.open_secret(CHAIN).expose().expose()
    );
    assert_eq!(
        lent.names_key(CHAIN, 3).expose(),
        owned.names_key(CHAIN, 3).expose()
    );
    assert_eq!(
        lent.write_key(CHAIN).expose(),
        owned.write_key(CHAIN).expose()
    );
    let write = owned.write_key(CHAIN);
    let shown = format!("{write:?}");
    assert!(!shown.contains(&hex::encode(write.expose())), "{shown}");
    assert!(shown.contains(&hex::encode(write.public())), "{shown}");
    assert_eq!(format!("{lent:?}"), "SeedRef(..)");
}

#[test]
fn every_key_of_a_seed_differs_by_its_domain_its_chain_and_its_bucket() {
    // `w_e` nie ma numeru schowka (`the_write_key_follows_the_chain_and_not_the_bucket`).
    let seed = Seed::copy_of(&[7; 32]);
    let other = Seed::copy_of(&[8; 32]);
    let all = [
        *seed.open_secret(CHAIN).expose().expose(),
        *seed.names_key(CHAIN, 1).expose(),
        *seed.write_key(CHAIN).expose(),
        *seed.write_key("aura-1").expose(),
        *seed.names_key(CHAIN, 2).expose(),
        *seed.names_key("aura-1", 1).expose(),
        *seed.open_secret("aura-1").expose().expose(),
        *other.names_key(CHAIN, 1).expose(),
    ];
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            assert_ne!(a, b);
        }
    }
}

/// Bajty otwartego klucza wersji: klucze nie mają `PartialEq`, żeby nikt nie porównał sekretów
/// w czasie zależnym od danych.
fn opened(result: Result<Key32, KeysError>) -> Result<[u8; 32], KeysError> {
    result.map(|key| *key.expose())
}

fn place(epoch: u64) -> WrapPlace<'static> {
    WrapPlace {
        aura_chain_id: CHAIN,
        bucket: 12,
        file: [5; 32],
        version: 3,
        epoch,
    }
}

#[test]
fn a_wrapped_key_opens_only_with_its_epoch_and_its_place() {
    let mut rng = ChaCha20Rng::from_seed([1; 32]);
    let seed = Seed::generate(&mut rng);
    let secret = seed.open_secret(CHAIN);
    let key = Key32::copy_of(&[9; 32]);
    let wrapped = keys::wrap_file_key(secret.public(), &place(2), &key, &mut rng).unwrap();
    assert_eq!(wrapped.len(), keys::WRAPPED_BYTES);
    assert_eq!(
        opened(keys::open_file_key(&secret, &place(2), &wrapped)),
        Ok(*key.expose())
    );

    let changed = [
        WrapPlace {
            aura_chain_id: "aura-1",
            ..place(2)
        },
        WrapPlace {
            bucket: 13,
            ..place(2)
        },
        WrapPlace {
            file: [6; 32],
            ..place(2)
        },
        WrapPlace {
            version: 4,
            ..place(2)
        },
        place(3),
    ];
    for other in &changed {
        assert_eq!(
            opened(keys::open_file_key(&secret, other, &wrapped)),
            Err(KeysError::Wrapped),
            "{other:?}"
        );
    }
    let another = Seed::generate(&mut rng).open_secret(CHAIN);
    assert_eq!(
        opened(keys::open_file_key(&another, &place(2), &wrapped)),
        Err(KeysError::Wrapped)
    );
    let mut flipped = wrapped;
    flipped[40] ^= 1;
    assert_eq!(
        opened(keys::open_file_key(&secret, &place(2), &flipped)),
        Err(KeysError::Wrapped)
    );
    assert_eq!(
        opened(keys::open_file_key(&secret, &place(2), &wrapped[..79])),
        Err(KeysError::WrappedSize(79))
    );
}

#[test]
fn a_wrap_place_without_a_chain_or_with_bucket_version_or_epoch_0_is_refused() {
    let mut rng = ChaCha20Rng::from_seed([8; 32]);
    let secret = Seed::generate(&mut rng).open_secret(CHAIN);
    let key = Key32::copy_of(&[9; 32]);
    let wrapped = keys::wrap_file_key(secret.public(), &place(1), &key, &mut rng).unwrap();
    for (other, field) in [
        (
            WrapPlace {
                aura_chain_id: "",
                ..place(1)
            },
            "chain",
        ),
        (
            WrapPlace {
                bucket: 0,
                ..place(1)
            },
            "bucket",
        ),
        (
            WrapPlace {
                version: 0,
                ..place(1)
            },
            "version",
        ),
        (place(0), "epoch"),
    ] {
        assert_eq!(
            keys::wrap_file_key(secret.public(), &other, &key, &mut rng),
            Err(KeysError::Field(field))
        );
        assert_eq!(
            opened(keys::open_file_key(&secret, &other, &wrapped)),
            Err(KeysError::Field(field))
        );
    }
}

#[test]
fn a_key_is_not_wrapped_to_a_public_key_of_small_order() {
    let mut rng = ChaCha20Rng::from_seed([2; 32]);
    let key = Key32::copy_of(&[9; 32]);
    assert_eq!(
        keys::wrap_file_key(&[0; 32], &place(1), &key, &mut rng),
        Err(KeysError::PublicKey)
    );
}

/// Usługa kluczy: odbiorca kopert.
struct Recipient {
    private: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

fn recipient(byte: u8) -> Recipient {
    let private = Zeroizing::new([byte; 32]);
    let public = *OpenSecret::of(&private).public();
    Recipient { private, public }
}

fn identity(byte: u8) -> SigningKey {
    SigningKey::from_slice(&[byte; 32]).unwrap()
}

fn public_of(key: &SigningKey) -> Vec<u8> {
    key.verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .to_vec()
}

/// Kotwica zasobu w wektorach: `pk_e` epoki 1 z ziarna 0x11.., na aurze `CHAIN`.
fn anchor() -> [u8; 32] {
    Seed::copy_of(&[0x11; 32]).public_key(CHAIN)
}

fn seed_header(seed: &Seed, recipient: &Recipient) -> EnvelopeHeader {
    EnvelopeHeader {
        aura_chain_id: CHAIN.to_owned(),
        mirrorboards_chain_id: "mirrorboards-localnet".to_owned(),
        organization: 41,
        epoch: 2,
        sealed: Sealed::ResourceSeed {
            public_key: seed.public_key(CHAIN),
            anchor: anchor(),
            resource: 21,
        },
        recipient: 77,
        recipient_key: recipient.public,
        created_at: 1_766_400_000,
    }
}

fn service_header(service: &SigningKey, recipient: &Recipient, holder: Holder) -> EnvelopeHeader {
    EnvelopeHeader {
        sealed: Sealed::ServiceSigning {
            service: 52,
            holder,
            public_key: public_of(service).try_into().unwrap(),
        },
        epoch: 3,
        ..seed_header(&Seed::copy_of(&[0; 32]), recipient)
    }
}

fn sign(message: &[u8], key: &SigningKey) -> [u8; 64] {
    let signature: Signature = key.sign(message);
    signature.to_bytes().into()
}

fn sealed_seed(rng: &mut ChaCha20Rng) -> (Seed, Recipient, SigningKey, Vec<u8>) {
    let seed = Seed::generate(rng);
    let recipient = recipient(3);
    let organization = identity(4);
    let unsigned = keys::seal_envelope(
        seed_header(&seed, &recipient),
        &Zeroizing::new(*seed.expose()),
        rng,
    )
    .unwrap();
    let bytes = unsigned.with_signature(&sign(&unsigned.signed_message(), &organization));
    (seed, recipient, organization, bytes)
}

#[test]
fn a_seed_goes_through_an_envelope_to_the_key_service() {
    let mut rng = ChaCha20Rng::from_seed([3; 32]);
    let (seed, recipient, organization, bytes) = sealed_seed(&mut rng);
    let read = keys::read_envelope(&bytes).unwrap();
    assert_eq!(read.header(), &seed_header(&seed, &recipient));
    let verified = read.verify(&public_of(&organization)).unwrap();
    let opened = verified.open(&recipient.private).unwrap();
    assert_eq!(opened.expose(), seed.expose());
}

#[test]
fn a_signing_key_of_a_service_goes_through_an_envelope_for_a_lease_and_for_a_place() {
    let mut rng = ChaCha20Rng::from_seed([4; 32]);
    let recipient = recipient(3);
    let organization = identity(4);
    let service = identity(5);
    for holder in [
        Holder::Lease("akash1owner/1/1/1/akash1provider".to_owned()),
        Holder::Place("provider-a/echo".to_owned()),
    ] {
        let header = service_header(&service, &recipient, holder);
        let secret = Zeroizing::new(<[u8; 32]>::from(service.to_bytes()));
        let unsigned = keys::seal_envelope(header.clone(), &secret, &mut rng).unwrap();
        let bytes = unsigned.with_signature(&sign(&unsigned.signed_message(), &organization));
        let opened = keys::read_envelope(&bytes)
            .unwrap()
            .verify(&public_of(&organization))
            .unwrap();
        assert_eq!(opened.header(), &header);
        assert_eq!(opened.open(&recipient.private).unwrap().expose(), &*secret);
    }
}

#[test]
fn a_secret_that_does_not_give_the_public_key_is_not_sealed() {
    let mut rng = ChaCha20Rng::from_seed([5; 32]);
    let seed = Seed::generate(&mut rng);
    let recipient = recipient(3);
    let other = Zeroizing::new([8; 32]);
    assert_eq!(
        keys::seal_envelope(seed_header(&seed, &recipient), &other, &mut rng),
        Err(KeysError::SecretPublicKey)
    );
    let service = identity(5);
    let header = service_header(&service, &recipient, Holder::Place("p".to_owned()));
    assert_eq!(
        keys::seal_envelope(header, &Zeroizing::new([6; 32]), &mut rng),
        Err(KeysError::SecretPublicKey)
    );
}

#[test]
fn a_header_that_does_not_fit_its_kind_is_not_sealed() {
    let mut rng = ChaCha20Rng::from_seed([6; 32]);
    let seed = Seed::generate(&mut rng);
    let recipient = recipient(3);
    let secret = Zeroizing::new(*seed.expose());
    let base = seed_header(&seed, &recipient);
    let cases: Vec<(EnvelopeHeader, &str)> = vec![
        (
            EnvelopeHeader {
                organization: 0,
                ..base.clone()
            },
            "organization",
        ),
        (
            EnvelopeHeader {
                recipient: 0,
                ..base.clone()
            },
            "recipient",
        ),
        (
            EnvelopeHeader {
                epoch: 0,
                ..base.clone()
            },
            "epoch",
        ),
        (
            EnvelopeHeader {
                recipient_key: [0; 32],
                ..base.clone()
            },
            "recipient key",
        ),
        (
            EnvelopeHeader {
                aura_chain_id: String::new(),
                ..base.clone()
            },
            "chain",
        ),
        (
            EnvelopeHeader {
                mirrorboards_chain_id: String::new(),
                ..base.clone()
            },
            "chain",
        ),
        (
            EnvelopeHeader {
                aura_chain_id: "a".repeat(4096),
                sealed: Sealed::ResourceSeed {
                    public_key: seed.public_key(&"a".repeat(4096)),
                    anchor: anchor(),
                    resource: 21,
                },
                ..base.clone()
            },
            "size",
        ),
    ];
    for (header, field) in cases {
        assert_eq!(
            keys::seal_envelope(header, &secret, &mut rng),
            Err(KeysError::Field(field))
        );
    }
    let service = identity(5);
    let key = Zeroizing::new(<[u8; 32]>::from(service.to_bytes()));
    for (holder, field) in [
        (Holder::Lease(String::new()), "lease"),
        (Holder::Place(String::new()), "place"),
    ] {
        assert_eq!(
            keys::seal_envelope(service_header(&service, &recipient, holder), &key, &mut rng),
            Err(KeysError::Field(field))
        );
    }
    let place = Holder::Place("provider-a/echo".to_owned());
    let base = service_header(&service, &recipient, place.clone());
    let public_key = public_of(&service).try_into().unwrap();
    for (header, field) in [
        (
            EnvelopeHeader {
                epoch: 0,
                ..base.clone()
            },
            "epoch",
        ),
        (
            EnvelopeHeader {
                sealed: Sealed::ServiceSigning {
                    service: 0,
                    holder: place,
                    public_key,
                },
                ..base.clone()
            },
            "subject",
        ),
        (
            EnvelopeHeader {
                sealed: Sealed::ServiceSigning {
                    service: 52,
                    holder: Holder::Place("p".repeat(4096)),
                    public_key,
                },
                ..base
            },
            "size",
        ),
    ] {
        assert_eq!(
            keys::seal_envelope(header, &key, &mut rng),
            Err(KeysError::Field(field))
        );
    }
}

/// Koperta z polami zmienionymi przez `change`, podpisana na nowo kluczem `key`.
fn resigned(
    bytes: &[u8],
    key: &SigningKey,
    header: Option<Header>,
    change: impl FnOnce(&mut Fields),
) -> Vec<u8> {
    let opened = envelope::decode(ENVELOPE_FORMAT, bytes).unwrap();
    let header = header.unwrap_or(opened.header);
    let mut fields: Vec<_> = opened
        .fields()
        .iter()
        .filter(|(k, _)| *k != 18)
        .cloned()
        .collect();
    change(&mut fields);
    let format = envelope::Format {
        suites: &[Suite::One, Suite::Two],
        ..ENVELOPE_FORMAT
    };
    let unsigned = envelope::encode(format, header, fields.clone());
    let signature = sign(&[ENVELOPE_SIGN, &unsigned].concat(), key);
    fields.push((18, cbor::bytes(&signature)));
    fields.sort_by_key(|(key, _)| *key);
    envelope::encode(format, header, fields)
}

fn set(fields: &mut [(u64, cbor::Value)], key: u64, value: cbor::Value) {
    fields.iter_mut().find(|(k, _)| *k == key).unwrap().1 = value;
}

#[test]
fn every_refusal_of_an_envelope_has_its_name() {
    let mut rng = ChaCha20Rng::from_seed([7; 32]);
    let (_, recipient, organization, bytes) = sealed_seed(&mut rng);
    let read = |bytes: &[u8]| keys::read_envelope(bytes).map(|_| ());
    let opened = |bytes: &[u8]| {
        keys::read_envelope(bytes)?
            .verify(&public_of(&organization))?
            .open(&recipient.private)
            .map(|_| ())
    };

    assert_eq!(
        read(&vec![0; ENVELOPE_FORMAT.most_bytes + 1]),
        Err(KeysError::Envelope(EnvelopeError::TooLarge))
    );
    let suite_one = resigned(
        &bytes,
        &organization,
        Some(Header {
            suite: Suite::One,
            epoch: 2,
        }),
        |_| {},
    );
    assert_eq!(
        read(&suite_one),
        Err(KeysError::Envelope(EnvelopeError::SuiteNotOfFormat(1)))
    );
    let unknown = resigned(&bytes, &organization, None, |f| f.push((19, cbor::uint(0))));
    assert_eq!(
        read(&unknown),
        Err(KeysError::Envelope(EnvelopeError::Malformed))
    );

    let field = |change: &dyn Fn(&mut Fields)| read(&resigned(&bytes, &organization, None, change));
    assert_eq!(
        field(&|f| set(f, 7, cbor::uint(3))),
        Err(KeysError::Field("kind"))
    );
    assert_eq!(
        field(&|f| set(f, 12, cbor::bytes(&[0; 32]))),
        Err(KeysError::Field("anchor"))
    );
    assert_eq!(
        field(&|f| set(f, 12, cbor::bytes(&[9; 31]))),
        Err(KeysError::Field("anchor"))
    );
    // W epoce 2 kotwica nie może być kluczem tej epoki.
    let own = |f: &mut Fields| {
        let key = f.iter().find(|(k, _)| *k == 11).unwrap().1.clone();
        set(f, 12, key);
    };
    assert_eq!(field(&own), Err(KeysError::Field("anchor")));
    // Numer zasobu (pole 8) to część koperty pod podpisem.
    let numbered = resigned(&bytes, &organization, None, |f| set(f, 8, cbor::uint(22)));
    let read_back = keys::read_envelope(&numbered).unwrap();
    assert!(matches!(
        read_back.header().sealed,
        Sealed::ResourceSeed { resource: 22, .. }
    ));
    assert_eq!(
        field(&|f| set(f, 9, cbor::text("akash1owner/1/1/1/akash1provider"))),
        Err(KeysError::Field("resource seed"))
    );
    assert_eq!(
        field(&|f| set(f, 11, cbor::bytes(&[0; 32]))),
        Err(KeysError::Field("public key"))
    );
    assert_eq!(
        field(&|f| set(f, 11, cbor::bytes(&[9; 33]))),
        Err(KeysError::Field("public key"))
    );
    assert_eq!(
        field(&|f| set(f, 17, cbor::bytes(&[0; 47]))),
        Err(KeysError::Field("ciphertext"))
    );
    assert_eq!(
        field(&|f| set(f, 7, cbor::uint(2))),
        Err(KeysError::Field("anchor"))
    );
    assert_eq!(
        field(&|f| {
            set(f, 7, cbor::uint(2));
            set(f, 12, cbor::bytes(&[]));
        }),
        Err(KeysError::Field("holder"))
    );
    assert_eq!(
        field(&|f| set(f, 10, cbor::text("provider-a/echo"))),
        Err(KeysError::Field("resource seed"))
    );
    assert_eq!(
        field(&|f| set(f, 6, cbor::uint(0))),
        Err(KeysError::Field("organization"))
    );
    assert_eq!(
        field(&|f| set(f, 13, cbor::uint(0))),
        Err(KeysError::Field("recipient"))
    );
    assert_eq!(
        field(&|f| set(f, 5, cbor::text(""))),
        Err(KeysError::Field("chain"))
    );
    assert_eq!(
        field(&|f| set(f, 14, cbor::bytes(&[0; 32]))),
        Err(KeysError::Field("recipient key"))
    );
    let epoch_0 = resigned(
        &bytes,
        &organization,
        Some(Header {
            suite: Suite::Two,
            epoch: 0,
        }),
        |_| {},
    );
    assert_eq!(read(&epoch_0), Err(KeysError::Field("epoch")));

    // Podpis: inny klucz, inna treść, wysokie s.
    assert_eq!(
        keys::read_envelope(&bytes)
            .unwrap()
            .verify(&public_of(&identity(9)))
            .map(|_| ()),
        Err(KeysError::Signature)
    );
    let stranger = resigned(&bytes, &identity(9), None, |_| {});
    assert_eq!(opened(&stranger), Err(KeysError::Signature));
    let mut tampered = envelope::decode(ENVELOPE_FORMAT, &bytes)
        .unwrap()
        .fields()
        .to_vec();
    set(&mut tampered, 15, cbor::uint(1));
    let tampered = envelope::encode(
        ENVELOPE_FORMAT,
        Header {
            suite: Suite::Two,
            epoch: 2,
        },
        tampered,
    );
    assert_eq!(opened(&tampered), Err(KeysError::Signature));
    let high_s = {
        let mut fields = envelope::decode(ENVELOPE_FORMAT, &bytes)
            .unwrap()
            .fields()
            .to_vec();
        let signature =
            Signature::from_slice(cbor::as_bytes(&fields.last().unwrap().1).unwrap()).unwrap();
        let (r, s) = signature.split_scalars();
        let high = Signature::from_scalars(r, -*s).unwrap();
        assert!(high.normalize_s().is_some());
        fields.last_mut().unwrap().1 = cbor::bytes(&high.to_bytes());
        envelope::encode(
            ENVELOPE_FORMAT,
            Header {
                suite: Suite::Two,
                epoch: 2,
            },
            fields,
        )
    };
    assert_eq!(opened(&high_s), Err(KeysError::Signature));

    // Odbiorca i szyfrogram po podpisie.
    let verified = keys::read_envelope(&bytes)
        .unwrap()
        .verify(&public_of(&organization))
        .unwrap();
    assert_eq!(
        verified.open(&Zeroizing::new([4; 32])).map(|_| ()),
        Err(KeysError::Recipient)
    );
    let flipped = resigned(&bytes, &organization, None, |f| {
        let mut sealed = cbor::as_bytes(&f.iter().find(|(k, _)| *k == 17).unwrap().1)
            .unwrap()
            .to_vec();
        sealed[0] ^= 1;
        set(f, 17, cbor::bytes(&sealed));
    });
    assert_eq!(opened(&flipped), Err(KeysError::Opens));
    let moved = resigned(&bytes, &organization, None, |f| set(f, 15, cbor::uint(1)));
    assert_eq!(opened(&moved), Err(KeysError::Opens));
}

#[test]
fn an_envelope_of_a_signing_key_with_a_public_key_off_the_curve_is_refused() {
    let mut rng = ChaCha20Rng::from_seed([10; 32]);
    let recipient = recipient(3);
    let organization = identity(4);
    let service = identity(5);
    let header = service_header(
        &service,
        &recipient,
        Holder::Place("provider-a/echo".to_owned()),
    );
    let secret = Zeroizing::new(<[u8; 32]>::from(service.to_bytes()));
    let unsigned = keys::seal_envelope(header, &secret, &mut rng).unwrap();
    let bytes = unsigned.with_signature(&sign(&unsigned.signed_message(), &organization));
    // x = 5 nie leży na krzywej (5³ + 7 nie jest resztą kwadratową).
    let mut off_curve = [0; 33];
    off_curve[0] = 0x02;
    off_curve[32] = 5;
    for public_key in [off_curve, [0x04; 33], [0x00; 33]] {
        let changed = resigned(&bytes, &organization, None, |f| {
            set(f, 11, cbor::bytes(&public_key));
        });
        assert_eq!(
            keys::read_envelope(&changed).map(|_| ()),
            Err(KeysError::Field("public key")),
            "{:02x}",
            public_key[0]
        );
    }
}

#[test]
fn a_signed_envelope_whose_secret_does_not_give_its_public_key_does_not_open() {
    let mut rng = ChaCha20Rng::from_seed([9; 32]);
    let (_, recipient, organization, bytes) = sealed_seed(&mut rng);
    // Organizacja podpisuje kopertę z innym sekretem pod tym samym `pk_e`: szyfrogram jest dobry,
    // podpis też, tylko sekret nie daje klucza z nagłówka.
    use hpke::{Deserializable as _, Serializable as _};
    let swapped = resigned(&bytes, &organization, None, |f| {
        f.retain(|(key, _)| *key < 16);
        let aad = envelope::encode(
            ENVELOPE_FORMAT,
            Header {
                suite: Suite::Two,
                epoch: 2,
            },
            f.clone(),
        );
        let public =
            <hpke::kem::X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(&recipient.public)
                .unwrap();
        let (enc, sealed) = hpke::single_shot_seal::<
            hpke::aead::AesGcm256,
            hpke::kdf::HkdfSha256,
            hpke::kem::X25519HkdfSha256,
            _,
        >(
            &hpke::OpModeS::Base,
            &public,
            ENVELOPE_SEAL,
            &[8; 32],
            &aad,
            &mut rng,
        )
        .unwrap();
        f.push((16, cbor::bytes(&enc.to_bytes())));
        f.push((17, cbor::bytes(&sealed)));
    });
    let verified = keys::read_envelope(&swapped)
        .unwrap()
        .verify(&public_of(&organization))
        .unwrap();
    assert_eq!(
        verified.open(&recipient.private).map(|_| ()),
        Err(KeysError::SecretPublicKey)
    );
}

#[test]
fn the_debug_of_a_key_shows_no_secret() {
    let seed = Seed::copy_of(&[0xab; 32]);
    let open = seed.open_secret(CHAIN);
    let names = seed.names_key(CHAIN, 1);
    let texts = [
        format!("{seed:?}"),
        format!("{open:?}"),
        format!("{names:?}"),
    ];
    let secrets = [
        hex::encode(seed.expose()),
        hex::encode(*open.expose().expose()),
        hex::encode(names.expose()),
    ];
    for text in &texts {
        for secret in &secrets {
            assert!(!text.contains(secret.as_str()), "{text}");
        }
        assert!(
            !text.contains("ab, ab") && !text.contains("171, 171"),
            "{text}"
        );
    }
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
struct EnvelopeVector {
    description: String,
    rng_seed: String,
    anchor_seed: String,
    recipient_private: String,
    organization_private: String,
    seed: String,
    file_key: String,
    wrapped: String,
    envelope: String,
}

const VECTOR_DESCRIPTION: &str = "Golden vectors of the keys of a resource: a seed of one epoch and \
the HPKE ephemeral keys come from ChaCha20 (rand_chacha 0.9) seeded with rng_seed, in this order: \
the seed, the wrap of file_key (chain aura-localnet, bucket 12, file 05.., version 3, epoch 2), the \
envelope of the seed for the key service (recipient 77, organization 41, epoch 2, resource 21, \
anchor = pk_e of anchor_seed on aura-localnet, created at 1766400000), signed by organization_private (RFC 6979). The aura-chain-sdk test keys writes this \
file (AURA_KEYS_UPDATE_VECTOR=1) and checks it byte for byte.";

#[test]
fn the_wrap_and_the_envelope_are_the_bytes_of_the_vector() {
    let rng_seed = [0x42; 32];
    let mut rng = ChaCha20Rng::from_seed(rng_seed);
    let seed = Seed::generate(&mut rng);
    let file_key = Key32::copy_of(&[0x33; 32]);
    let wrapped =
        keys::wrap_file_key(&seed.public_key(CHAIN), &place(2), &file_key, &mut rng).unwrap();
    let recipient = recipient(3);
    let organization = identity(4);
    let unsigned = keys::seal_envelope(
        seed_header(&seed, &recipient),
        &Zeroizing::new(*seed.expose()),
        &mut rng,
    )
    .unwrap();
    let envelope = unsigned.with_signature(&sign(&unsigned.signed_message(), &organization));
    let vector = EnvelopeVector {
        description: VECTOR_DESCRIPTION.to_owned(),
        rng_seed: hex::encode(rng_seed),
        anchor_seed: hex::encode([0x11; 32]),
        recipient_private: hex::encode(*recipient.private),
        organization_private: hex::encode(organization.to_bytes()),
        seed: hex::encode(seed.expose()),
        file_key: hex::encode(file_key.expose()),
        wrapped: hex::encode(wrapped),
        envelope: hex::encode(&envelope),
    };
    let path = sdk("testdata/keys/envelope.json");
    if std::env::var_os("AURA_KEYS_UPDATE_VECTOR").is_some() {
        std::fs::write(&path, serde_json::to_string_pretty(&vector).unwrap() + "\n").unwrap();
    }
    let stored: EnvelopeVector =
        serde_json::from_slice(&std::fs::read(&path).expect("złoty wektor kluczy")).unwrap();
    assert_eq!(stored, vector, "kod daje inne bajty niż złoty wektor");

    // Odbiorca otwiera bajty z pliku, nie z pamięci testu.
    let secret = Seed::copy_of(&bytes32(&stored.seed)).open_secret(CHAIN);
    let opened =
        keys::open_file_key(&secret, &place(2), &hex::decode(&stored.wrapped).unwrap()).unwrap();
    assert_eq!(hex::encode(opened.expose()), stored.file_key);
    let opened = keys::read_envelope(&hex::decode(&stored.envelope).unwrap())
        .unwrap()
        .verify(&public_of(&organization))
        .unwrap()
        .open(&Zeroizing::new(bytes32(&stored.recipient_private)))
        .unwrap();
    assert_eq!(hex::encode(opened.expose()), stored.seed);
}

#[test]
fn a_generated_seed_takes_its_bytes_from_the_source() {
    let mut a = ChaCha20Rng::from_seed([8; 32]);
    let mut b = ChaCha20Rng::from_seed([8; 32]);
    let seed = Seed::generate(&mut a);
    let mut expected = [0; 32];
    b.fill_bytes(&mut expected);
    assert_eq!(seed.expose(), &expected);
}

/// Typy z katalogu, których klucze dotyczą, mają poprawną postać typu.
#[test]
fn the_types_of_the_keys_are_types_of_the_catalog() {
    for r#type in [
        aura_chain_sdk::keys::BUCKET_TYPE,
        aura_chain_sdk::keys::KEY_SERVICE_TYPE,
    ] {
        assert!(aura_chain_sdk::catalog::is_type(r#type), "{type}");
    }
}
