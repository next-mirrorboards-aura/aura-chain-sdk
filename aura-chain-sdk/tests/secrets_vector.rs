//! Złoty wektor pakietu sekretów w `testdata/secrets/package.json`: pakiet z ziarnistego ChaCha20,
//! bajt w bajt. Komórka i nadawca (później usługa kluczy) chodzą w różnych wersjach, więc każda
//! zmiana formatu, nawet przypadkowa, musi się pokazać jako zmiana tego pliku. Plik pisze ten test
//! (`AURA_SECRETS_UPDATE_VECTOR=1 cargo test -p aura-chain-sdk --test secrets_vector`), a każdy
//! inny przebieg sprawdza, że daje dokładnie te bajty i że komórka je otwiera.

use aura_chain_sdk::binding::{self, ManifestService, Serving};
use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::cell::quote::{DEV_MAGIC, Isolation, LOCALNET_CHAIN_ID, Quote};
use aura_chain_sdk::cell::report_data::{self, Service};
use aura_chain_sdk::proto::aura::catalog::v1 as proto;
use aura_chain_sdk::secrets::{self, Cell, HpkeSecret, Offer, Recipient, Secrets, Terms};
use aura_chain_sdk::sender_key::SenderKey;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use buffa::Message as _;
use ed25519_consensus::SigningKey;
use hpke::rand_core::{RngCore, SeedableRng};
use mirrorboards_chain_sdk::envelope::Suite;
use rand_chacha::ChaCha20Rng;
use serde::Serialize;
use zeroize::Zeroizing;

/// Usługa manifestu, dla której nadawca pieczętuje.
fn echo() -> ManifestService {
    ManifestService::parse("echo").unwrap()
}

/// Wiązanie usługi na najem `lease`, usługę manifestu `echo` i skrót konfiguracji `config`, jak je
/// zapisuje łańcuch, przeczytane bez dowodu i podpisane bieżącym kluczem tożsamości.
fn serving(lease: &str, config: [u8; 32]) -> Serving {
    serving_for(lease, "echo", config)
}

fn serving_for(lease: &str, manifest_service: &str, config: [u8; 32]) -> Serving {
    let entry = proto::Binding {
        lease: lease.to_owned(),
        manifest_service: manifest_service.to_owned(),
        guard_config_hash: config.to_vec(),
        sequence: 1,
        mirrorboards_chain_id: "mirrorboards-localnet".to_owned(),
        key: vec![2; 33],
        ..Default::default()
    }
    .encode_to_vec();
    binding::unproven(12, &entry)
        .unwrap()
        .serving("mirrorboards-localnet", &[2; 33])
        .unwrap()
}

const FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../testdata/secrets/package.json"
);

const LEASE: &str = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/1/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f";
const SERVICE: &str = "mania/echo";
const CELL_SEED: [u8; 32] = [1; 32];
const SEAL_SEED: [u8; 32] = [2; 32];
const SENDER_SEED: [u8; 32] = [9; 32];
const NONCE: [u8; 64] = [3; 64];
const TERMS: Terms = Terms {
    epoch: 7,
    issued_at: 1_766_300_000,
    min_height: 42,
    config: [4; 32],
};
const SECRETS: [(&str, &[u8]); 2] = [
    ("api-token", b"not-a-real-token"),
    ("state-key", &[0x5a; 32]),
];

const DESCRIPTION: &str = "Golden vector of the secrets package of a cell (FW-208, FW-209 suite 1, \
FW-304). The cell key is DeriveKeyPair(cell_ikm) of DHKEM(X25519, HKDF-SHA256) (RFC 9180) and the \
ephemeral key of the sender DeriveKeyPair(ephemeral_ikm); each ikm is the first 32 bytes of \
ChaCha20 (rand_chacha 0.9) from its seed. HPKE Base mode, HKDF-SHA256, AES-256-GCM; the sender \
signs with Ed25519 from sender_seed. The report is a dev report of the localnet (DEV\\0 and \
report_data of the secrets domain). The aura-chain-sdk test secrets_vector writes this file \
(AURA_SECRETS_UPDATE_VECTOR=1) and checks it byte for byte.";

fn first_32(seed: [u8; 32]) -> [u8; 32] {
    let mut ikm = [0; 32];
    ChaCha20Rng::from_seed(seed).fill_bytes(&mut ikm);
    ikm
}

/// Wektor w ustalonej kolejności pól: kolejność kluczy `serde_json::Value` zależy od cechy
/// `preserve_order`, którą graf workspace'u włącza albo nie, zależnie od tego, co się buduje.
#[derive(Serialize)]
struct Vector {
    description: &'static str,
    lease: &'static str,
    service: &'static str,
    chain_id: &'static str,
    cell_seed: String,
    cell_ikm: String,
    cell_hpke_key: String,
    nonce: String,
    report: String,
    epoch: u64,
    issued_at: u64,
    min_height: u64,
    config: String,
    sender_seed: String,
    sender_key: String,
    seal_seed: String,
    ephemeral_ikm: String,
    secrets: Vec<Secret>,
    package: String,
}

#[derive(Serialize)]
struct Secret {
    name: &'static str,
    value: String,
}

fn vector() -> Vector {
    let lease = Lease::parse(LEASE).unwrap();
    let service = Service::parse(SERVICE).unwrap();
    let hpke = HpkeSecret::generate(&mut ChaCha20Rng::from_seed(CELL_SEED));
    let public = *hpke.public();
    let sender = SigningKey::from(SENDER_SEED);

    let data = report_data::secrets_data(&lease, &service, Suite::One, &public, &NONCE);
    let offer = Offer {
        quote: Quote {
            report: STANDARD.encode([&DEV_MAGIC[..], &data[..]].concat()),
            cert_chain: String::new(),
            tee_platform: "dev".to_owned(),
            auxblob: String::new(),
            tls_bound: false,
        },
        hpke_key: public,
    };
    let mut all = Secrets::new();
    for (name, value) in SECRETS {
        all.insert(name, Zeroizing::new(value.to_vec())).unwrap();
    }
    let cell = Cell {
        lease: &lease,
        service: &service,
        isolation: Isolation::Tee,
        chain_id: LOCALNET_CHAIN_ID,
    };
    let package = secrets::seal_for_cell(
        &cell,
        &echo(),
        &serving(LEASE, TERMS.config),
        &NONCE,
        &offer,
        &TERMS,
        &all,
        &sender,
        &mut ChaCha20Rng::from_seed(SEAL_SEED),
    )
    .unwrap();

    // Komórka otwiera dokładnie te bajty.
    let recipient = Recipient {
        lease: &lease,
        service: &service,
        epoch: TERMS.epoch,
        config: TERMS.config,
        sender: SenderKey::from_bytes(sender.verification_key().to_bytes()).unwrap(),
    };
    let delivered = secrets::open_in_cell(&package, &recipient, hpke).unwrap();
    assert_eq!(delivered.secrets, all);

    Vector {
        description: DESCRIPTION,
        lease: LEASE,
        service: SERVICE,
        chain_id: LOCALNET_CHAIN_ID,
        cell_seed: hex::encode(CELL_SEED),
        cell_ikm: hex::encode(first_32(CELL_SEED)),
        cell_hpke_key: hex::encode(public),
        nonce: hex::encode(NONCE),
        report: offer.quote.report,
        epoch: TERMS.epoch,
        issued_at: TERMS.issued_at,
        min_height: TERMS.min_height,
        config: hex::encode(TERMS.config),
        sender_seed: hex::encode(SENDER_SEED),
        sender_key: hex::encode(sender.verification_key().to_bytes()),
        seal_seed: hex::encode(SEAL_SEED),
        ephemeral_ikm: hex::encode(first_32(SEAL_SEED)),
        secrets: SECRETS
            .iter()
            .map(|(name, value)| Secret {
                name,
                value: hex::encode(value),
            })
            .collect(),
        package: hex::encode(&package),
    }
}

#[test]
fn the_package_of_the_golden_vector_holds_byte_for_byte() {
    let text = serde_json::to_string_pretty(&vector()).unwrap() + "\n";
    if std::env::var_os("AURA_SECRETS_UPDATE_VECTOR").is_some() {
        std::fs::write(FILE, &text).unwrap();
    }
    let file = std::fs::read_to_string(FILE).unwrap();
    assert!(
        file == text,
        "the package is not the golden vector: a change of the format of the secrets package \
         needs a new vector on purpose (AURA_SECRETS_UPDATE_VECTOR=1)"
    );
}

/// Klucz nadawcy podpisuje też żądania do bramy (Go, `aura/cell/v1alpha1`). Plik tych wektorów trzyma
/// wszystkie jego znaczniki; test Go sprawdza, że żaden nie jest początkiem innego.
#[test]
fn the_tag_of_a_package_is_one_of_the_tags_of_the_sender() {
    let file: serde_json::Value =
        serde_json::from_str(include_str!("../../testdata/cell/sender-request.json")).unwrap();
    let package = std::str::from_utf8(secrets::PACKAGE_TAG).unwrap();
    assert!(file["tags"].as_array().unwrap().contains(&package.into()));
}
