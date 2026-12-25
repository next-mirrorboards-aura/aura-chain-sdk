//! Pakiet sekretów komórki: nadawca pieczętuje po sprawdzeniu raportu, komórka otwiera tylko
//! własny pakiet i każdą odmowę nazywa.

use aura_chain_sdk::binding::{self, ManifestService, Serving};
use aura_chain_sdk::cell::connector::CONNECTOR_SECRET;
use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::cell::quote::{
    DEV_MAGIC, Isolation, LOCALNET_CHAIN_ID, NONE_MAGIC, Quote, QuoteError,
};
use aura_chain_sdk::cell::report_data::{self, Service};
use aura_chain_sdk::checkpoint::{self, CHECKPOINT_SECRET};
use aura_chain_sdk::proto::aura::catalog::v1 as proto;
use buffa::Message as _;
use std::cell::RefCell;

use aura_chain_sdk::secrets::{
    self, Cell, Delivered, FORMAT, HpkeSecret, MOST_SECRETS, MOST_VALUE_BYTES, Offer, OpenError,
    OpenedFor, PACKAGE_TAG, Recipient, STATE_KEY_SECRET, SealError, Secrets, Terms, held_proof,
    verify_held,
};
use aura_chain_sdk::sender_key::SenderKey;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_consensus::SigningKey;
use hpke::rand_core::{CryptoRng, RngCore};
use mirrorboards_chain_sdk::envelope::{self, EnvelopeError, Suite, cbor};
use sha2::{Digest, Sha256};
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

/// Wiązanie usługi z miejscem poza najmem u providera najmu [`LEASE`], poza tym jak [`serving`].
fn serving_at_a_place() -> Serving {
    let provider = LEASE.rsplit('/').next().unwrap();
    let entry = proto::Binding {
        place: format!("{provider}/echo"),
        address: "echo.provider.example:8443".to_owned(),
        guard_config_hash: CONFIG.to_vec(),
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

/// Deterministyczne źródło tylko dla testów: SHA-256 ziarna i licznika.
struct TestRng(u64);

impl RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }
    fn fill_bytes(&mut self, destination: &mut [u8]) {
        for chunk in destination.chunks_mut(32) {
            self.0 += 1;
            let block = Sha256::digest(self.0.to_le_bytes());
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }
}

impl CryptoRng for TestRng {}

const LEASE: &str = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/1/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f";
const OTHER_LEASE: &str = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/2/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f";
const NONCE: [u8; 64] = [3; 64];
const CONFIG: [u8; 32] = [4; 32];
const TERMS: Terms = Terms {
    epoch: 7,
    issued_at: 1_766_300_000,
    min_height: 42,
    config: CONFIG,
};

struct World {
    lease: Lease,
    service: Service,
    /// Klucz HPKE komórki: odmowa go oddaje, przyjęty pakiet zużywa.
    hpke: RefCell<Option<HpkeSecret>>,
    public: [u8; 32],
    sender: SigningKey,
    rng: TestRng,
}

impl World {
    /// Otwiera `bytes` kluczem komórki jak aura-cell: odmowa zostawia klucz, przyjęcie go zużywa.
    fn open(&self, bytes: &[u8]) -> Result<Delivered, OpenError> {
        let hpke = self
            .hpke
            .borrow_mut()
            .take()
            .expect("the key of the cell is spent");
        secrets::open_in_cell(bytes, &recipient(self), hpke).map_err(|refused| {
            *self.hpke.borrow_mut() = Some(refused.hpke);
            refused.error
        })
    }
}

fn world() -> World {
    let mut rng = TestRng(0);
    let hpke = HpkeSecret::generate(&mut rng);
    World {
        lease: Lease::parse(LEASE).unwrap(),
        service: Service::parse("mania/echo").unwrap(),
        public: *hpke.public(),
        hpke: RefCell::new(Some(hpke)),
        sender: SigningKey::from([9; 32]),
        rng,
    }
}

fn state_key() -> Secrets {
    let mut secrets = Secrets::new();
    secrets
        .insert("state-key", Zeroizing::new(vec![0x5a; 32]))
        .unwrap();
    secrets
}

/// Raport komórki w domenie sekretów, jak go da aura-cell na `platform`.
fn offer(world: &World, platform: &str, magic: &[u8]) -> Offer {
    let data = report_data::secrets_data(
        &world.lease,
        &world.service,
        Suite::One,
        &world.public,
        &NONCE,
    );
    Offer {
        quote: Quote {
            report: STANDARD.encode([magic, &data[..]].concat()),
            cert_chain: String::new(),
            tee_platform: platform.to_owned(),
            auxblob: String::new(),
            tls_bound: false,
        },
        hpke_key: world.public,
    }
}

fn cell(world: &World, isolation: Isolation) -> Cell<'_> {
    Cell {
        lease: &world.lease,
        service: &world.service,
        isolation,
        chain_id: LOCALNET_CHAIN_ID,
    }
}

fn seal(world: &mut World) -> Vec<u8> {
    seal_secrets(world, &state_key())
}

fn seal_secrets(world: &mut World, secrets: &Secrets) -> Vec<u8> {
    let offer = offer(world, "dev", &DEV_MAGIC);
    let cell = Cell {
        lease: &world.lease,
        service: &world.service,
        isolation: Isolation::Tee,
        chain_id: LOCALNET_CHAIN_ID,
    };
    secrets::seal_for_cell(
        &cell,
        &echo(),
        &serving(LEASE, CONFIG),
        &NONCE,
        &offer,
        &TERMS,
        secrets,
        &world.sender,
        &mut world.rng,
    )
    .unwrap()
}

fn recipient(world: &World) -> Recipient<'_> {
    Recipient {
        lease: &world.lease,
        service: &world.service,
        epoch: TERMS.epoch,
        config: CONFIG,
        sender: SenderKey::from_bytes(world.sender.verification_key().to_bytes()).unwrap(),
    }
}

/// Największe sekrety, jakie przyjmuje [`Secrets`]: najwięcej nazw najdłuższych etykiet i cała
/// suma wartości, mieszczą się w pakiecie i otwierają.
#[test]
fn the_largest_secrets_fit_one_package() {
    let mut world = world();
    let mut largest = Secrets::new();
    let each = MOST_VALUE_BYTES / MOST_SECRETS;
    for i in 0..MOST_SECRETS {
        let name = format!("s{i:0>31}");
        largest
            .insert(&name, Zeroizing::new(vec![0x33; each]))
            .unwrap();
    }
    let package = seal_secrets(&mut world, &largest);
    assert!(package.len() <= FORMAT.most_bytes);
    assert_eq!(world.open(&package).unwrap().secrets, largest);
}

#[test]
fn a_cell_opens_the_package_sealed_for_its_report() {
    let mut world = world();
    let package = seal(&mut world);
    let delivered = world.open(&package).unwrap();
    assert_eq!(delivered.secrets, state_key());
    // Warunki pakietu i odbiorca, dla którego komórka go otworzyła: ten z jej raportu.
    assert_eq!(delivered.terms, TERMS);
    assert_eq!(
        delivered.opened_for,
        OpenedFor {
            lease: world.lease.clone(),
            service: world.service.clone(),
            sender: SenderKey::from_bytes(world.sender.verification_key().to_bytes()).unwrap(),
        }
    );

    // Wartość sekretu nie stoi w pakiecie jawnie.
    assert!(!package.windows(32).any(|w| w == [0x5a; 32]));
}

#[test]
fn a_plain_lease_takes_a_none_report_and_a_tee_lease_does_not() {
    let world = world();
    let none = offer(&world, "none", &NONE_MAGIC);
    let plain = cell(&world, Isolation::Plain);
    let package = secrets::seal_for_cell(
        &plain,
        &echo(),
        &serving(LEASE, CONFIG),
        &NONCE,
        &none,
        &TERMS,
        &state_key(),
        &world.sender,
        &mut TestRng(1),
    )
    .unwrap();
    assert!(world.open(&package).is_ok());

    let tee = cell(&world, Isolation::Tee);
    assert!(matches!(
        secrets::seal_for_cell(
            &tee,
            &echo(),
            &serving(LEASE, CONFIG),
            &NONCE,
            &none,
            &TERMS,
            &state_key(),
            &world.sender,
            &mut TestRng(4)
        ),
        Err(SealError::Quote(QuoteError::Isolation { .. }))
    ));
}

#[test]
fn a_sender_seals_nothing_for_a_report_it_did_not_ask_for() {
    let world = world();
    let tee = Cell {
        lease: &world.lease,
        service: &world.service,
        isolation: Isolation::Tee,
        chain_id: LOCALNET_CHAIN_ID,
    };
    let good = offer(&world, "dev", &DEV_MAGIC);
    let mut rng = TestRng(2);
    let mut try_seal = |offer: &Offer, nonce: &[u8; 64], cell: &Cell<'_>| {
        secrets::seal_for_cell(
            cell,
            &echo(),
            &serving(&cell.lease.to_string(), CONFIG),
            nonce,
            offer,
            &TERMS,
            &state_key(),
            &world.sender,
            &mut rng,
        )
    };

    // Inny nonce, inny klucz niż w raporcie, inny najem, inna usługa, inny łańcuch.
    assert_eq!(
        try_seal(&good, &[4; 64], &tee),
        Err(SealError::Quote(QuoteError::ReportData))
    );
    let swapped = Offer {
        hpke_key: [1; 32],
        ..good.clone()
    };
    assert_eq!(
        try_seal(&swapped, &NONCE, &tee),
        Err(SealError::Quote(QuoteError::ReportData))
    );
    let other = Lease::parse(OTHER_LEASE).unwrap();
    let echo2 = Service::parse("mania/echo2").unwrap();
    assert_eq!(
        try_seal(
            &good,
            &NONCE,
            &Cell {
                lease: &other,
                ..tee
            }
        ),
        Err(SealError::Quote(QuoteError::ReportData))
    );
    assert_eq!(
        try_seal(
            &good,
            &NONCE,
            &Cell {
                service: &echo2,
                ..tee
            }
        ),
        Err(SealError::Quote(QuoteError::ReportData))
    );
    assert!(matches!(
        try_seal(
            &good,
            &NONCE,
            &Cell {
                chain_id: "aura-1",
                ..tee
            }
        ),
        Err(SealError::Quote(QuoteError::DevOffLocalnet(_)))
    ));

    // SNP i TDX: raportu sprzętowego nikt jeszcze nie sprawdza, więc odmowa, zanim cokolwiek się
    // zaszyfruje (H4).
    for platform in ["snp", "tdx"] {
        let hardware = offer(&world, platform, b"");
        assert!(matches!(
            try_seal(&hardware, &NONCE, &tee),
            Err(SealError::Quote(QuoteError::Unsupported(_)))
        ));
    }

    let none = Secrets::new();
    let mut rng = TestRng(3);
    assert_eq!(
        secrets::seal_for_cell(
            &tee,
            &echo(),
            &serving(LEASE, CONFIG),
            &NONCE,
            &good,
            &TERMS,
            &none,
            &world.sender,
            &mut rng
        ),
        Err(SealError::Empty)
    );
}

/// Pakiet z polami `edit` i podpisem nadawcy `signer` nad tym, co wyszło.
fn resigned(
    package: &[u8],
    signer: &SigningKey,
    edit: impl FnOnce(&mut Vec<(u64, cbor::Value)>),
    header: Option<envelope::Header>,
) -> Vec<u8> {
    let opened = envelope::decode(FORMAT, package).unwrap();
    let header = header.unwrap_or(opened.header);
    let mut fields: Vec<_> = opened
        .fields()
        .iter()
        .filter(|(k, _)| *k != 13)
        .cloned()
        .collect();
    edit(&mut fields);
    let unsigned = envelope::encode(FORMAT, header, fields.clone());
    let signature = signer.sign(&[PACKAGE_TAG, &unsigned].concat());
    fields.push((13, cbor::bytes(&signature.to_bytes())));
    fields.sort_by_key(|(k, _)| *k);
    envelope::encode(FORMAT, header, fields)
}

fn set(key: u64, value: cbor::Value) -> impl FnOnce(&mut Vec<(u64, cbor::Value)>) {
    move |fields| {
        fields.iter_mut().find(|(k, _)| *k == key).unwrap().1 = value;
    }
}

#[test]
fn every_refusal_of_the_cell_has_its_name() {
    let mut world = world();
    let package = seal(&mut world);
    let recipient = recipient(&world);
    let open = |bytes: &[u8]| world.open(bytes);

    // Rozmiar i nagłówek, zanim cokolwiek innego.
    assert_eq!(
        open(&vec![0; FORMAT.most_bytes + 1]),
        Err(OpenError::Envelope(EnvelopeError::TooLarge))
    );
    let mut unknown = package.clone();
    unknown[4] = 0x03; // klucz 2 (zestaw) ma wartość 1 w bajcie 4: 0xad 0x01 0x01 0x02 0x01
    assert_eq!(unknown[3], 0x02);
    assert_eq!(
        open(&unknown),
        Err(OpenError::Envelope(EnvelopeError::UnknownSuite(3)))
    );
    // Zestaw 2 jest w rejestrze, ale ma podpis secp256k1, a pakiet podpisuje nadawca Ed25519.
    unknown[4] = 0x02;
    assert_eq!(
        open(&unknown),
        Err(OpenError::Envelope(EnvelopeError::SuiteNotOfFormat(2)))
    );
    let stale = resigned(
        &package,
        &world.sender,
        |_| {},
        Some(envelope::Header {
            suite: Suite::One,
            epoch: 6,
        }),
    );
    assert_eq!(open(&stale), Err(OpenError::Epoch { got: 6, want: 7 }));

    // Nadawca: obcy klucz, zły podpis, podpis z innej domeny.
    let stranger = SigningKey::from([8; 32]);
    let foreign = resigned(
        &package,
        &stranger,
        set(10, cbor::bytes(&stranger.verification_key().to_bytes())),
        None,
    );
    assert_eq!(open(&foreign), Err(OpenError::Sender));
    let forged = resigned(&package, &stranger, |_| {}, None);
    assert_eq!(open(&forged), Err(OpenError::Signature));
    let mut other_domain = envelope::decode(FORMAT, &package)
        .unwrap()
        .fields()
        .to_vec();
    other_domain.retain(|(k, _)| *k != 13);
    let unsigned = envelope::encode(
        FORMAT,
        envelope::Header {
            suite: Suite::One,
            epoch: 7,
        },
        other_domain.clone(),
    );
    other_domain.push((13, cbor::bytes(&world.sender.sign(&unsigned).to_bytes())));
    assert_eq!(
        open(&envelope::encode(
            FORMAT,
            envelope::Header {
                suite: Suite::One,
                epoch: 7
            },
            other_domain
        )),
        Err(OpenError::Signature)
    );

    // Odbiorca: każdy z nich nazwany, choć nadawca podpisał prawdziwie.
    assert_eq!(
        open(&resigned(
            &package,
            &world.sender,
            set(4, cbor::text(OTHER_LEASE)),
            None
        )),
        Err(OpenError::Recipient("lease"))
    );
    assert_eq!(
        open(&resigned(
            &package,
            &world.sender,
            set(5, cbor::text("mania/echo2")),
            None
        )),
        Err(OpenError::Recipient("service"))
    );
    assert_eq!(
        open(&resigned(
            &package,
            &world.sender,
            set(6, cbor::bytes(&[1; 32])),
            None
        )),
        Err(OpenError::Recipient("key"))
    );
    assert_eq!(
        open(&resigned(
            &package,
            &world.sender,
            set(9, cbor::bytes(&[5; 32])),
            None
        )),
        Err(OpenError::Recipient("guard configuration"))
    );

    // Zmienione pole AAD przy dobrym podpisie: szyfrogram się nie otwiera.
    assert_eq!(
        open(&resigned(
            &package,
            &world.sender,
            set(7, cbor::uint(1)),
            None
        )),
        Err(OpenError::Decrypt)
    );
    assert_eq!(
        open(&resigned(
            &package,
            &world.sender,
            set(8, cbor::uint(0)),
            None
        )),
        Err(OpenError::Decrypt)
    );

    // Komórka z nowym kluczem (restart) nie otwiera starego pakietu.
    let restarted =
        secrets::open_in_cell(&package, &recipient, HpkeSecret::generate(&mut TestRng(99)))
            .unwrap_err();
    assert_eq!(restarted.error, OpenError::Recipient("key"));

    // Nieznane pole i brak pola.
    assert_eq!(
        open(&resigned(
            &package,
            &world.sender,
            |f| f.push((14, cbor::uint(0))),
            None
        )),
        Err(OpenError::Envelope(EnvelopeError::Malformed))
    );
    assert_eq!(
        open(&resigned(
            &package,
            &world.sender,
            |f| f.retain(|(k, _)| *k != 8),
            None
        )),
        Err(OpenError::Envelope(EnvelopeError::Malformed))
    );
}

/// Przyjęty pakiet zużywa klucz: ten sam pakiet drugi raz trafia już na nowy klucz komórki.
#[test]
fn an_accepted_package_spends_the_key_of_the_cell() {
    let mut world = world();
    let package = seal(&mut world);
    assert!(world.open(&package).is_ok());
    assert!(
        world.hpke.borrow().is_none(),
        "the key outlived its package"
    );

    let fresh = HpkeSecret::generate(&mut TestRng(7));
    let again = secrets::open_in_cell(&package, &recipient(&world), fresh).unwrap_err();
    assert_eq!(again.error, OpenError::Recipient("key"));
}

/// Dowód trzymania klucza stanu: HMAC-SHA256 z wektora policzonego osobno (Python `hmac`),
/// a inny klucz stanu, inny klucz HPKE albo zmieniony bajt nie przechodzą.
#[test]
fn the_held_proof_binds_the_state_key_and_the_hpke_key_of_the_delivery() {
    let state: [u8; 32] = std::array::from_fn(|i| i as u8);
    let hpke = [0x5e; 32];
    let proof = held_proof(&state, &hpke);
    let hex: String = proof.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "e61870ec1e75bd7b7199582a143b8fac03b9ecba55e509d8d55a161c253e2ca6"
    );
    assert!(verify_held(&state, &hpke, &proof));
    let mut other = state;
    other[0] ^= 1;
    assert!(!verify_held(&other, &hpke, &proof));
    assert!(!verify_held(&state, &[0x5f; 32], &proof));
    let mut bent = proof;
    bent[31] ^= 1;
    assert!(!verify_held(&state, &hpke, &bent));
}

/// Klucz stanu wychodzi z pakietu tylko jako jedyny sekret `state-key` o 32 bajtach; odmowa
/// i `Debug` podają nazwy i warunki, nigdy wartości.
#[test]
fn the_state_key_is_the_only_secret_of_its_package() {
    let delivered = |pairs: &[(&str, &[u8])]| {
        let mut secrets = Secrets::new();
        for (name, value) in pairs {
            secrets
                .insert(name, Zeroizing::new(value.to_vec()))
                .unwrap();
        }
        Delivered {
            secrets,
            terms: TERMS,
            opened_for: OpenedFor {
                lease: Lease::parse(LEASE).unwrap(),
                service: Service::parse("mania/echo").unwrap(),
                sender: SenderKey::from_bytes(
                    SigningKey::from([9; 32]).verification_key().to_bytes(),
                )
                .unwrap(),
            },
        }
    };
    let checkpoint = checkpoint::Delivered {
        height: 70,
        hash: [7; 32],
        operator_signature: None,
    };
    let point = checkpoint.encode();
    let point = point.as_slice();
    let cell = delivered(&[(STATE_KEY_SECRET, &[0x5e; 32]), (CHECKPOINT_SECRET, point)])
        .for_cell(false)
        .unwrap();
    assert!(cell.connector.is_none());
    let key = cell.guard;
    assert_eq!(**key.key, [0x5e; 32]);
    assert_eq!(key.checkpoint, checkpoint);
    assert_eq!(key.terms, TERMS);
    assert_eq!(key.opened_for.service.as_str(), "mania/echo");
    // Klucz to bajty 0x5e: ani jako liczby (`94, 94`), ani szesnastkowo (`5e5e`).
    let shown = format!("{key:?}");
    assert!(
        !shown.contains("94, 94") && !shown.contains("5e5e"),
        "{shown}"
    );

    for (pairs, names) in [
        (
            vec![(STATE_KEY_SECRET, &[0x5e; 32][..])],
            vec![STATE_KEY_SECRET],
        ),
        (vec![(CHECKPOINT_SECRET, point)], vec![CHECKPOINT_SECRET]),
        (
            vec![
                (STATE_KEY_SECRET, &[0x5e; 32][..]),
                (CHECKPOINT_SECRET, &point[1..]),
            ],
            vec![CHECKPOINT_SECRET, STATE_KEY_SECRET],
        ),
        (
            vec![
                (STATE_KEY_SECRET, &[0x5e; 31][..]),
                (CHECKPOINT_SECRET, point),
            ],
            vec![CHECKPOINT_SECRET, STATE_KEY_SECRET],
        ),
        (
            vec![
                (STATE_KEY_SECRET, &[0x5e; 33][..]),
                (CHECKPOINT_SECRET, point),
            ],
            vec![CHECKPOINT_SECRET, STATE_KEY_SECRET],
        ),
        (
            vec![("other", &[0x5e; 32][..]), (CHECKPOINT_SECRET, point)],
            vec![CHECKPOINT_SECRET, "other"],
        ),
        (
            vec![
                (STATE_KEY_SECRET, &[0x5e; 32][..]),
                (CHECKPOINT_SECRET, point),
                ("other", &[0x5e; 32][..]),
            ],
            vec![CHECKPOINT_SECRET, "other", STATE_KEY_SECRET],
        ),
    ] {
        for connector in [false, true] {
            let refused = delivered(&pairs).for_cell(connector).unwrap_err();
            assert_eq!(refused.names, names);
            assert_eq!(refused.connector, connector);
            let shown = refused.to_string();
            assert!(!shown.contains("94") && !shown.contains("5e"), "{shown}");
        }
    }

    // Sekret łącznika jest w pakiecie wtedy i tylko wtedy, gdy komórka ma łącznik (FW-338).
    let two = [
        (STATE_KEY_SECRET, &[0x5e; 32][..]),
        (CHECKPOINT_SECRET, point),
    ];
    let three = [&two[..], &[(CONNECTOR_SECRET, &[0x5e; 40][..])]].concat();
    let cell = delivered(&three).for_cell(true).unwrap();
    assert_eq!(**cell.connector.as_ref().unwrap(), [0x5e; 40]);
    assert_eq!(**cell.guard.key, [0x5e; 32]);
    let shown = format!("{cell:?}");
    assert!(
        !shown.contains("94, 94") && !shown.contains("5e5e"),
        "{shown}"
    );
    assert!(delivered(&three).for_cell(false).is_err());
    assert!(delivered(&two).for_cell(true).is_err());
    let four = [&three[..], &[("other", &[1][..])]].concat();
    assert!(delivered(&four).for_cell(true).is_err());
}

/// Nadawca pieczętuje tylko dla najmu, usługi manifestu i konfiguracji strażnika z wiązania usługi
/// (FW-316): każde z nich inne w wiązaniu to odmowa przed raportem, choć raport jest dobry.
#[test]
fn a_sender_seals_only_for_the_lease_service_and_configuration_of_the_binding() {
    let world = world();
    let tee = cell(&world, Isolation::Tee);
    let good = offer(&world, "dev", &DEV_MAGIC);
    let seal = |binding: &Serving, manifest_service: &ManifestService| {
        secrets::seal_for_cell(
            &tee,
            manifest_service,
            binding,
            &NONCE,
            &good,
            &TERMS,
            &state_key(),
            &world.sender,
            &mut TestRng(5),
        )
    };

    assert!(seal(&serving(LEASE, CONFIG), &echo()).is_ok());
    for (name, binding, manifest_service) in [
        ("another lease", serving(OTHER_LEASE, CONFIG), echo()),
        (
            "another manifest service",
            serving_for(LEASE, "web", CONFIG),
            echo(),
        ),
        ("another configuration", serving(LEASE, [5; 32]), echo()),
        ("a place outside a lease", serving_at_a_place(), echo()),
        (
            "the delivery for another manifest service",
            serving(LEASE, CONFIG),
            ManifestService::parse("web").unwrap(),
        ),
    ] {
        assert_eq!(
            seal(&binding, &manifest_service),
            Err(SealError::Binding),
            "{name}"
        );
    }
}
