//! Pakiet sekretów komórki (FW-205, FW-206, FW-208, FW-304, FW-306, FW-309): jedyna droga, którą
//! sekret usługi trafia do komórki. Nadawca pieczętuje go funkcją [`seal_for_cell`] dopiero po
//! sprawdzeniu raportu, który wiąże klucz HPKE komórki z najmem, usługą i jego nonce; komórka
//! otwiera go funkcją [`open_in_cell`] kluczem, którego nikt poza nią nie zna.
//!
//! Pakiet to koperta FW-208 ([`mirrorboards_chain_sdk::envelope`], format [`FORMAT`]) z polami:
//!
//! | klucz | pole | typ |
//! |---|---|---|
//! | 4 | najem (`owner/dseq/gseq/oseq/provider`) | napis |
//! | 5 | usługa (nazwa FW-101) | napis |
//! | 6 | klucz HPKE odbiorcy (X25519) | 32 bajty |
//! | 7 | czas podpisu (sekundy uniksowe) | liczba |
//! | 8 | najmniejsza wysokość aury, którą strażnik musi zaufać | liczba |
//! | 9 | SHA-256 jawnej konfiguracji strażnika | 32 bajty |
//! | 10 | klucz podpisu nadawcy (Ed25519) | 32 bajty |
//! | 11 | `enc` HPKE | 32 bajty |
//! | 12 | szyfrogram HPKE | bajty |
//! | 13 | podpis nadawcy (Ed25519) | 64 bajty |
//!
//! - HPKE w trybie Base zestawu 1 (FW-209): `info` = [`PACKAGE_TAG`] ‖ najem ‖ u8 len(usługa) ‖
//!   usługa, AAD = kodowanie koperty z polami 4–10, więc szyfrogram otwiera się tylko z tym
//!   nagłówkiem i tymi polami.
//! - Podpis nadawcy obejmuje [`PACKAGE_TAG`] ‖ kodowanie koperty z polami 4–12: nagłówek, każde
//!   pole i szyfrogram. Weryfikacja według ZIP-215 (`ed25519-consensus`).
//! - Komórka sprawdza po kolei: rozmiar, nagłówek (wersja, zestaw, epoka), nadawcę i podpis,
//!   odbiorcę (najem, usługa, własny klucz HPKE, konfiguracja), a dopiero potem odszyfrowuje.
//!   Każda odmowa ma nazwę ([`OpenError`]).
//! - Treść to deterministyczny CBOR: tablica par `[nazwa, wartość]` w ściśle rosnącej kolejności
//!   nazw (etykiety FW-101), najwyżej [`MOST_SECRETS`] par po najwyżej [`MOST_SECRET_BYTES`]
//!   bajtów, razem najwyżej [`MOST_VALUE_BYTES`], więc każde dozwolone sekrety mieszczą się
//!   w kopercie. Koduje ją i czyta ten moduł, bez ciborium, w buforach od razu właściwej
//!   wielkości, żeby wartość nie trafiła do kopii, których nikt nie czyści; każda kopia wartości
//!   jest w [`Zeroizing`].
//!
//! Czas i wysokość sprawdza strażnik (FW-309), nie ten moduł: [`open_in_cell`] je podaje.
//! Klucz HPKE otwiera najwyżej jeden pakiet: [`open_in_cell`] go zabiera i oddaje tylko z odmową,
//! więc powtórka przyjętego pakietu trafia na nowy klucz. Pakiet nie ma nic jednorazowego poza
//! tym kluczem; jego skrótu ani podpisu (ZIP-215 dopuszcza inne kodowania tego samego podpisu)
//! nie wolno używać jako znacznika przeciw powtórkom.
//!
//! Klucz nadawcy podpisuje dwie rzeczy, każdą z własnym znacznikiem na początku: pakiety
//! ([`PACKAGE_TAG`]) i żądania do bramy providera (`SenderRequestTag` w Go, `aura/cell/v1alpha1`).
//! Żaden znacznik nie jest początkiem innego, więc podpis jednej treści nigdy nie jest podpisem
//! drugiej; pełną listę trzyma `testdata/cell/sender-request.json`. Izolację najmu i łańcuch ([`Cell`]) nadawca bierze ze stanu
//! sprawdzonego lekkim klientem; aura-seal na localnecie dostaje je w argumentach.

use std::collections::BTreeMap;
use std::fmt;

use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_consensus::{Signature, SigningKey, VerificationKey};
use hmac::{Hmac, Mac as _};
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::rand_core::{CryptoRng, RngCore};
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use mirrorboards_chain_sdk::envelope::{self, EnvelopeError, Format, Header, Suite, cbor};
use mirrorboards_chain_sdk::names;
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::binding::{ManifestService, Serving};
use crate::cell::connector::CONNECTOR_SECRET;
use crate::cell::lease::Lease;
use crate::cell::quote::{self, Isolation, Quote, QuoteError};
use crate::cell::report_data::{self, HPKE_KEY_BYTES, Service};
use crate::checkpoint::{self, CHECKPOINT_SECRET};

/// Znacznik podpisu nadawcy i `info` HPKE pakietu.
pub const PACKAGE_TAG: &[u8] = b"aura-cell/v1/secrets-package";

/// Źródło losowości systemu (`getrandom`) dla kluczy HPKE i pieczętowania: nadawca i komórka.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemRandom;

impl RngCore for SystemRandom {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, destination: &mut [u8]) {
        getrandom::fill(destination).expect("the randomness of the system");
    }
}

impl CryptoRng for SystemRandom {}

/// Nazwa sekretu pakietu z kluczem stanu strażnika (FW-302), dokładnie [`STATE_KEY_BYTES`] bajtów
/// ([`Delivered::for_cell`]).
pub const STATE_KEY_SECRET: &str = "state-key";

/// Długość klucza stanu strażnika.
pub const STATE_KEY_BYTES: usize = 32;

/// Znacznik dowodu, że strażnik trzyma klucz stanu ([`held_proof`]).
pub const HELD_TAG: &[u8] = b"aura-cell/v1/held";

/// Największy pakiet (`MostPackageBytes` w Go): tyle przenosi brama providera i czyta komórka. Mieści każde
/// dozwolone sekrety, więc także [`MOST_VALUE_BYTES`] wartości z nazwami i polami koperty.
pub const MOST_PACKAGE_BYTES: usize = 48 * 1024;

/// Format koperty pakietu: wersja 1, najwyżej [`MOST_PACKAGE_BYTES`], tylko zestaw 1 (podpis nadawcy Ed25519).
pub const FORMAT: Format = Format {
    version: 1,
    most_bytes: MOST_PACKAGE_BYTES,
    suites: &[Suite::One],
};

/// Najwięcej sekretów w jednym pakiecie.
pub const MOST_SECRETS: usize = 32;

/// Najdłuższa wartość jednego sekretu. Mieści największą część łącznika: klucze 32 zasobów po 16 epok
/// ([`crate::cell::connector::CONNECTOR_SECRET`]).
pub const MOST_SECRET_BYTES: usize = 32 * 1024;

/// Najwięcej bajtów wartości wszystkich sekretów jednego pakietu: z nazwami i nagłówkami treść
/// ma najwyżej 42 KiB, a pakiet z polami i znacznikiem AEAD mieści się w [`MOST_PACKAGE_BYTES`].
pub const MOST_VALUE_BYTES: usize = 40 * 1024;

const LEASE: u64 = 4;
const SERVICE: u64 = 5;
const RECIPIENT: u64 = 6;
const ISSUED_AT: u64 = 7;
const MIN_HEIGHT: u64 = 8;
const CONFIG: u64 = 9;
const SENDER: u64 = 10;
const ENC: u64 = 11;
const SEALED: u64 = 12;
const SIGNATURE: u64 = 13;

type Kem = X25519HkdfSha256;

/// Sekret, który nie może trafić do pakietu.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SecretsError {
    #[error("{0:?} is not the name of a secret (a label of FW-101)")]
    Name(String),
    #[error("the secret {0} is empty or longer than {MOST_SECRET_BYTES} bytes")]
    Size(String),
    #[error("the secret {0} is there already")]
    Repeated(String),
    #[error("more than {MOST_SECRETS} secrets")]
    TooMany,
    #[error("the secrets hold more than {MOST_VALUE_BYTES} bytes")]
    TooLarge,
}

/// Sekrety usługi: nazwa (etykieta FW-101) → wartość. Wartości czyszczą się przy zwolnieniu
/// i nigdy nie trafiają do `Debug`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secrets(BTreeMap<String, Zeroizing<Vec<u8>>>);

impl Secrets {
    /// Brak sekretów.
    pub fn new() -> Self {
        Self::default()
    }

    /// Dodaje sekret `name` o wartości `value`.
    pub fn insert(&mut self, name: &str, value: Zeroizing<Vec<u8>>) -> Result<(), SecretsError> {
        if !names::is_label(name) {
            return Err(SecretsError::Name(name.to_owned()));
        }
        if value.is_empty() || value.len() > MOST_SECRET_BYTES {
            return Err(SecretsError::Size(name.to_owned()));
        }
        if self.0.contains_key(name) {
            return Err(SecretsError::Repeated(name.to_owned()));
        }
        if self.0.len() == MOST_SECRETS {
            return Err(SecretsError::TooMany);
        }
        if self.value_bytes() + value.len() > MOST_VALUE_BYTES {
            return Err(SecretsError::TooLarge);
        }

        self.0.insert(name.to_owned(), value);
        Ok(())
    }

    /// Wartość sekretu `name`.
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.0.get(name).map(|value| value.as_slice())
    }

    /// Nazwy sekretów rosnąco.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// Liczba sekretów.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Czy nie ma żadnego sekretu.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Bajty wartości wszystkich sekretów.
    fn value_bytes(&self) -> usize {
        self.0.values().map(|value| value.len()).sum()
    }

    /// Treść pakietu: tablica par `[nazwa, wartość]` rosnąco po nazwie, w buforze od razu
    /// dokładnej wielkości, więc żadna realokacja nie zostawia kopii wartości.
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let length = head_bytes(self.0.len() as u64)
            + self
                .0
                .iter()
                .map(|(name, value)| {
                    head_bytes(2)
                        + head_bytes(name.len() as u64)
                        + name.len()
                        + head_bytes(value.len() as u64)
                        + value.len()
                })
                .sum::<usize>();
        let mut out = Zeroizing::new(Vec::with_capacity(length));
        head(&mut out, 4, self.0.len() as u64);
        for (name, value) in &self.0 {
            head(&mut out, 4, 2);
            head(&mut out, 3, name.len() as u64);
            out.extend_from_slice(name.as_bytes());
            head(&mut out, 2, value.len() as u64);
            out.extend_from_slice(value);
        }
        assert_eq!(
            out.len(),
            length,
            "the content has the length counted for it"
        );
        out
    }

    /// Sekrety z treści pakietu; każde odstępstwo od [`Secrets::encode`] to `None`.
    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader { bytes, at: 0 };
        let count = reader.head(4)?;
        if count > MOST_SECRETS as u64 {
            return None;
        }

        let mut secrets = Self::new();
        let mut last: Option<&str> = None;
        for _ in 0..count {
            if reader.head(4)? != 2 {
                return None;
            }
            let name = std::str::from_utf8(reader.take(3)?).ok()?;
            if last.is_some_and(|last| last >= name) {
                return None;
            }
            let value = Zeroizing::new(reader.take(2)?.to_vec());
            secrets.insert(name, value).ok()?;
            last = Some(name);
        }

        (reader.at == bytes.len()).then_some(secrets)
    }
}

impl fmt::Debug for Secrets {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_set()
            .entries(self.0.keys())
            .finish_non_exhaustive()
    }
}

/// Bajty nagłówka CBOR z argumentem `argument` w najkrótszej formie.
fn head_bytes(argument: u64) -> usize {
    match argument {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// Nagłówek CBOR typu `major` z argumentem `argument` w najkrótszej formie.
fn head(out: &mut Vec<u8>, major: u8, argument: u64) {
    let major = major << 5;
    match argument {
        0..=23 => out.push(major | argument as u8),
        24..=0xff => out.extend_from_slice(&[major | 24, argument as u8]),
        0x100..=0xffff => {
            out.push(major | 25);
            out.extend_from_slice(&(argument as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 26);
            out.extend_from_slice(&(argument as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 27);
            out.extend_from_slice(&argument.to_be_bytes());
        }
    }
}

/// Czytnik treści pakietu: tylko nagłówki w najkrótszej formie.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    /// Argument nagłówka typu `major` albo `None`, gdy to inny typ, nagłówek nie jest najkrótszy
    /// albo bajtów brakuje.
    fn head(&mut self, major: u8) -> Option<u64> {
        let first = *self.bytes.get(self.at)?;
        if first >> 5 != major {
            return None;
        }
        self.at += 1;

        let (argument, least) = match first & 0x1f {
            minor @ 0..=23 => return Some(u64::from(minor)),
            24 => (u64::from(*self.bytes.get(self.at)?), 24),
            25 => (u64::from(u16::from_be_bytes(self.array()?)), 0x100),
            26 => (u64::from(u32::from_be_bytes(self.array()?)), 0x1_0000),
            27 => (u64::from_be_bytes(self.array()?), 0x1_0000_0000),
            _ => return None,
        };
        if first & 0x1f == 24 {
            self.at += 1;
        }

        (argument >= least).then_some(argument)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let end = self.at.checked_add(N)?;
        let field = self.bytes.get(self.at..end)?.try_into().ok()?;
        self.at = end;
        Some(field)
    }

    /// Ciąg typu `major` (2 bajty, 3 napis) z długością przed nim.
    fn take(&mut self, major: u8) -> Option<&'a [u8]> {
        let length = usize::try_from(self.head(major)?).ok()?;
        let end = self.at.checked_add(length)?;
        let field = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(field)
    }
}

/// Para HPKE komórki: nowa na każdy start i po każdym przyjętym pakiecie.
pub struct HpkeSecret {
    private: <Kem as hpke::Kem>::PrivateKey,
    public: [u8; HPKE_KEY_BYTES],
}

impl HpkeSecret {
    /// Nowa para z `rng`.
    pub fn generate<R: CryptoRng + RngCore>(rng: &mut R) -> Self {
        let (private, public) = Kem::gen_keypair(rng);
        Self {
            private,
            public: public.to_bytes().into(),
        }
    }

    /// Klucz publiczny, który komórka wiąże z raportem.
    pub fn public(&self) -> &[u8; HPKE_KEY_BYTES] {
        &self.public
    }
}

impl fmt::Debug for HpkeSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HpkeSecret")
            .field("public", &hex::encode(self.public))
            .finish_non_exhaustive()
    }
}

/// Komórka, dla której nadawca pieczętuje: najem i usługa, o które pyta, izolacja najmu z jego
/// zamówienia na łańcuchu i łańcuch, który podaje węzeł nadawcy.
#[derive(Debug, Clone, Copy)]
pub struct Cell<'a> {
    pub lease: &'a Lease,
    pub service: &'a Service,
    pub isolation: Isolation,
    pub chain_id: &'a str,
}

/// Odpowiedź komórki na `POST /quote` w domenie sekretów: raport i klucz HPKE, który raport ma
/// wiązać.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub quote: Quote,
    pub hpke_key: [u8; HPKE_KEY_BYTES],
}

/// Warunki pakietu: epoka klucza (FW-208), czas podpisu i najmniejsza wysokość aury (FW-309)
/// oraz skrót jawnej konfiguracji strażnika, którą nadawca zna (FW-306,
/// [`crate::cell::guard_config::GuardConfig::hash`]). `issued_at` to dokładna chwila podpisu
/// w sekundach Unix, bez zaokrąglenia w dół: strażnik toleruje zegar komórki opóźniony o 120 s,
/// a od przyjęcia nie schodzi zegarem poniżej tej chwili, więc po restarcie nie wchodzi
/// w obsługę przed końcem poprzedniego procesu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Terms {
    pub epoch: u64,
    pub issued_at: u64,
    pub min_height: u64,
    pub config: [u8; 32],
}

/// Powód, dla którego nadawca nie pieczętuje.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SealError {
    #[error("the report of the cell: {0}")]
    Quote(#[from] QuoteError),
    #[error(
        "the binding of the service names another place, lease, manifest service or guard configuration"
    )]
    Binding,
    #[error("there are no secrets to seal")]
    Empty,
    #[error("HPKE: {0}")]
    Hpke(String),
}

/// Pieczętuje `secrets` dla komórki `cell` usługi manifestu `manifest_service`, która na żądanie
/// z `nonce` dała `offer`, z warunkami `terms`, podpisane kluczem `sender`. Najpierw sprawdza, że
/// wiązanie usługi `binding` wskazuje ten najem, tę usługę manifestu i ten skrót konfiguracji
/// strażnika (FW-316), potem raport ([`quote::verify`] z `report_data` domeny sekretów, które liczy
/// sam; raportu sprzętowego jeszcze nie przyjmuje), a dopiero potem szyfruje.
#[allow(clippy::too_many_arguments)]
pub fn seal_for_cell<R: CryptoRng + RngCore>(
    cell: &Cell<'_>,
    manifest_service: &ManifestService,
    binding: &Serving,
    nonce: &[u8; 64],
    offer: &Offer,
    terms: &Terms,
    secrets: &Secrets,
    sender: &SigningKey,
    rng: &mut R,
) -> Result<Vec<u8>, SealError> {
    let target = binding.target();
    // Pakiet idzie tylko do komórki na najmie: usługa w miejscu poza najmem nie ma raportu.
    let named = target.at.leased().is_some_and(|leased| {
        leased.lease == *cell.lease && leased.manifest_service == *manifest_service
    });
    if !named || target.guard_config_hash != terms.config {
        return Err(SealError::Binding);
    }
    let want =
        report_data::secrets_data(cell.lease, cell.service, Suite::One, &offer.hpke_key, nonce);
    quote::verify(&offer.quote, cell.chain_id, cell.isolation, &want)?;
    if secrets.is_empty() {
        return Err(SealError::Empty);
    }

    seal_content(cell, offer, terms, &secrets.encode(), sender, rng)
}

/// Pakiet z treścią `plaintext` dla komórki `cell` i jej oferty `offer`, bez żadnego
/// sprawdzenia: woła go tylko [`seal_for_cell`] po sprawdzeniach (i testy treści).
fn seal_content<R: CryptoRng + RngCore>(
    cell: &Cell<'_>,
    offer: &Offer,
    terms: &Terms,
    plaintext: &[u8],
    sender: &SigningKey,
    rng: &mut R,
) -> Result<Vec<u8>, SealError> {
    let header = Header {
        suite: Suite::One,
        epoch: terms.epoch,
    };
    let bound = vec![
        (LEASE, cbor::text(&cell.lease.to_string())),
        (SERVICE, cbor::text(cell.service.as_str())),
        (RECIPIENT, cbor::bytes(&offer.hpke_key)),
        (ISSUED_AT, cbor::uint(terms.issued_at)),
        (MIN_HEIGHT, cbor::uint(terms.min_height)),
        (CONFIG, cbor::bytes(&terms.config)),
        (SENDER, cbor::bytes(&sender.verification_key().to_bytes())),
    ];
    let aad = envelope::encode(FORMAT, header, bound.clone());

    let recipient = <Kem as hpke::Kem>::PublicKey::from_bytes(&offer.hpke_key)
        .map_err(|error| SealError::Hpke(error.to_string()))?;
    let (enc, sealed) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, Kem, R>(
        &OpModeS::Base,
        &recipient,
        &info(cell.lease, cell.service),
        plaintext,
        &aad,
        rng,
    )
    .map_err(|error| SealError::Hpke(error.to_string()))?;

    let mut fields = bound;
    fields.push((ENC, cbor::bytes(&enc.to_bytes())));
    fields.push((SEALED, cbor::bytes(&sealed)));
    let signature = sender.sign(&signed(&envelope::encode(FORMAT, header, fields.clone())));
    fields.push((SIGNATURE, cbor::bytes(&signature.to_bytes())));

    let package = envelope::encode(FORMAT, header, fields);
    // Limity sekretów ([`MOST_SECRETS`], [`MOST_VALUE_BYTES`], etykiety FW-101) mieszczą każdy
    // pakiet w formacie; test największych sekretów to sprawdza.
    assert!(
        package.len() <= FORMAT.most_bytes,
        "the limits of the secrets keep a package within its format"
    );

    Ok(package)
}

/// Klucz nadawcy, którego komórka przyjmuje: punkt krzywej spoza małego podgrupowania.
/// Weryfikacja ZIP-215 przyjmuje klucz małego rzędu, a z nim podpis każdego, więc taki klucz
/// w konfiguracji komórki otworzyłby ją dla wszystkich.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SenderKey(VerificationKey);

/// Bajty, które nie są kluczem nadawcy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SenderKeyError {
    #[error("the sender key is not a point of the curve in its one encoding")]
    NotAPoint,
    #[error("the sender key is of small order, which would take the signature of anyone")]
    SmallOrder,
}

impl SenderKey {
    /// Klucz nadawcy z 32 bajtów Ed25519: punkt w jedynym zapisie (bez y ≥ p i bez -0, jak
    /// `isSenderKey` w Go), spoza małej podgrupy.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, SenderKeyError> {
        let point = CompressedEdwardsY(bytes)
            .decompress()
            .filter(|point| point.compress().0 == bytes)
            .ok_or(SenderKeyError::NotAPoint)?;
        if point.is_small_order() {
            return Err(SenderKeyError::SmallOrder);
        }
        VerificationKey::try_from(bytes)
            .map(Self)
            .map_err(|_| SenderKeyError::NotAPoint)
    }

    /// Bajty klucza.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// Czy `signature` to podpis tego klucza pod `message` (ZIP-215).
    pub(crate) fn verifies(&self, signature: &Signature, message: &[u8]) -> bool {
        self.0.verify(signature, message).is_ok()
    }
}

/// Komórka, która otwiera: jej najem i usługa, bieżąca epoka, skrót jej jawnej konfiguracji
/// strażnika ([`crate::cell::guard_config::GuardConfig::hash`]) i jedyny nadawca, którego przyjmuje (z danych mierzonych; dev i none: z jawnej
/// konfiguracji).
#[derive(Debug)]
pub struct Recipient<'a> {
    pub lease: &'a Lease,
    pub service: &'a Service,
    pub epoch: u64,
    pub config: [u8; 32],
    pub sender: SenderKey,
}

/// Otwarty pakiet: sekrety, warunki pakietu (czas i wysokość sprawdza strażnik, FW-309; epoka
/// i skrót konfiguracji są te z odbiorcy) i odbiorca, dla którego komórka go otworzyła.
#[derive(Debug, PartialEq, Eq)]
pub struct Delivered {
    pub secrets: Secrets,
    pub terms: Terms,
    pub opened_for: OpenedFor,
}

/// Odbiorca, dla którego komórka otworzyła pakiet: najem, usługa i nadawca. Strażnik porównuje
/// go razem z epoką i skrótem z [`Terms`] z własną konfiguracją, więc klucz stanu z pakietu dla
/// innej komórki, usługi albo konfiguracji nie przejdzie, nawet gdy otwierający pomyli odbiorcę
/// (M1 przeglądu kodu K17 S4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedFor {
    pub lease: Lease,
    pub service: Service,
    pub sender: SenderKey,
}

impl Delivered {
    /// Sekrety komórki z pakietu: dla strażnika klucz stanu ([`STATE_KEY_SECRET`] o [`STATE_KEY_BYTES`]
    /// bajtach) i punkt kontrolny ([`CHECKPOINT_SECRET`]) z warunkami pakietu i odbiorcą, a dla łącznika
    /// [`CONNECTOR_SECRET`]. Pakiet niesie dokładnie te sekrety; łącznika tylko wtedy, gdy komórka go ma
    /// (`connector`, FW-338). Treść łącznika sprawdza [`crate::cell::connector::ConnectorKeys`].
    ///
    /// # Errors
    ///
    /// [`WrongSecrets`] z nazwami sekretów, nigdy z wartościami.
    pub fn for_cell(self, connector: bool) -> Result<CellSecrets, WrongSecrets> {
        let wrong = || WrongSecrets {
            names: self.secrets.names().map(str::to_owned).collect(),
            connector,
        };
        let part = self
            .secrets
            .get(CONNECTOR_SECRET)
            .map(|bytes| Zeroizing::new(bytes.to_vec()));
        if self.secrets.len() != 2 + usize::from(connector) || part.is_some() != connector {
            return Err(wrong());
        }
        let key = self
            .secrets
            .get(STATE_KEY_SECRET)
            .filter(|bytes| bytes.len() == STATE_KEY_BYTES)
            .map(|bytes| {
                // Wprost na stertę, bez kopii na stosie.
                let mut key = Box::new(Zeroizing::new([0; STATE_KEY_BYTES]));
                key.copy_from_slice(bytes);
                key
            })
            .ok_or_else(wrong)?;
        let checkpoint = self
            .secrets
            .get(CHECKPOINT_SECRET)
            .and_then(checkpoint::Delivered::decode)
            .ok_or_else(wrong)?;
        Ok(CellSecrets {
            guard: DeliveredKey {
                key,
                checkpoint,
                terms: self.terms,
                opened_for: self.opened_for,
            },
            connector: part,
        })
    }
}

/// Sekrety komórki, każdy dla swojego kontenera. `Debug` nie pokazuje wartości.
pub struct CellSecrets {
    /// Dla strażnika.
    pub guard: DeliveredKey,
    /// Dla łącznika, gdy komórka go ma: bajty `ConnectorSecrets`.
    pub connector: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for CellSecrets {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CellSecrets")
            .field("guard", &self.guard)
            .field("connector", &self.connector.is_some())
            .finish()
    }
}

/// Klucz stanu strażnika i punkt kontrolny z otwartego pakietu, warunki pakietu i odbiorca. `Debug` nie pokazuje
/// klucza, a porównania klucza nie ma (nie byłoby w stałym czasie).
pub struct DeliveredKey {
    /// Klucz stanu, na stercie.
    pub key: Box<Zeroizing<[u8; STATE_KEY_BYTES]>>,
    /// Świeży punkt kontrolny aury (FW-332).
    pub checkpoint: checkpoint::Delivered,
    /// Warunki pakietu.
    pub terms: Terms,
    /// Odbiorca, dla którego komórka otworzyła pakiet.
    pub opened_for: OpenedFor,
}

impl fmt::Debug for DeliveredKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeliveredKey")
            .field("checkpoint", &self.checkpoint)
            .field("terms", &self.terms)
            .field("opened_for", &self.opened_for)
            .finish_non_exhaustive()
    }
}

/// Trzeci sekret komórki w opisie [`WrongSecrets`].
fn third(connector: &bool) -> &'static str {
    if *connector {
        "and those of the connector"
    } else {
        "and none for a connector"
    }
}

/// Pakiet nie niesie dokładnie sekretów tej komórki w ich postaci ([`Delivered::for_cell`]).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "the package must hold exactly the secrets {STATE_KEY_SECRET} of {STATE_KEY_BYTES} bytes and {CHECKPOINT_SECRET}, a checkpoint in its one form, {}; it holds {names:?}",
    third(.connector)
)]
pub struct WrongSecrets {
    /// Nazwy sekretów pakietu.
    pub names: Vec<String>,
    /// Czy komórka ma łącznik, więc i jego sekret.
    pub connector: bool,
}

/// Powód, dla którego komórka nie otwiera pakietu.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OpenError {
    #[error("the package: {0}")]
    Envelope(#[from] EnvelopeError),
    #[error("the package is of key epoch {got}, not the current {want}")]
    Epoch { got: u64, want: u64 },
    #[error("the package is not from the sender this cell takes")]
    Sender,
    #[error("the signature of the package does not verify")]
    Signature,
    #[error("the package is for another {0}")]
    Recipient(&'static str),
    #[error("the package does not open with the key of this cell")]
    Decrypt,
    #[error("the content of the package is not secrets")]
    Content,
}

/// Odmowa z kluczem HPKE, który odmowa nie zużyła.
#[derive(Debug, Error)]
#[error("{error}")]
pub struct Refused {
    pub error: OpenError,
    pub hpke: HpkeSecret,
}

/// Pakiet nie niesie nonce raportu: nonce jest nadawcy i komórka go nie zna, a wiąże tylko raport
/// z kluczem HPKE. Przed powtórką chroni jednorazowy klucz, zużywany tu przy przyjęciu. Przed
/// starym pakietem chroni termin klucza: komórka (`aura-cell serve`) wymienia klucz po kilku
/// minutach także bez przyjęcia, więc pakiet przetrzymany dłużej trafia na klucz, którego już nie
/// ma. Strażnik sprawdza do tego czas podpisu i najmniejszą wysokość aury (FW-309).
///
/// Otwiera pakiet `bytes` dla komórki `recipient` jej kluczem `hpke` w kolejności z opisu
/// modułu. Przyjęty pakiet zużywa klucz; odmowa go oddaje.
pub fn open_in_cell(
    bytes: &[u8],
    recipient: &Recipient<'_>,
    hpke: HpkeSecret,
) -> Result<Delivered, Refused> {
    match open(bytes, recipient, &hpke) {
        Ok(delivered) => Ok(delivered),
        Err(error) => Err(Refused { error, hpke }),
    }
}

/// Dowód, że komórka trzyma klucz stanu `state_key`, w odpowiedzi na pakiet z kluczem HPKE
/// `hpke_public`: HMAC-SHA256(klucz stanu, [`HELD_TAG`] ‖ klucz HPKE). Strażnik podaje go przy
/// przyjęciu i przy „już mam klucz”, a nadawca sprawdza swoim kluczem stanu
/// ([`verify_held`]): sama odpowiedź „przyjęty” od komórki, którą ktoś karmi własnym kluczem,
/// niczego nie dowodzi (przegląd planu K17 S4, M5). Klucz HPKE wiąże dowód z tą dostawą.
pub fn held_proof(
    state_key: &[u8; STATE_KEY_BYTES],
    hpke_public: &[u8; HPKE_KEY_BYTES],
) -> [u8; 32] {
    held_mac(state_key, hpke_public)
        .finalize()
        .into_bytes()
        .into()
}

/// Czy `proof` to [`held_proof`] klucza stanu `state_key` dla klucza HPKE `hpke_public`;
/// porównanie w stałym czasie. Dowód wiąże klucz HPKE oferty, nie pakiet: stary dowód pasuje
/// tylko do starej oferty, a przed jej powtórką chroni świeży nonce nadawcy w `report_data`.
/// Wewnętrzny stan HMAC (`hmac` 0.12, klucz po ipad/opad) nie jest czyszczony, jak w pliku stanu
/// strażnika.
pub fn verify_held(
    state_key: &[u8; STATE_KEY_BYTES],
    hpke_public: &[u8; HPKE_KEY_BYTES],
    proof: &[u8; 32],
) -> bool {
    held_mac(state_key, hpke_public).verify_slice(proof).is_ok()
}

fn held_mac(state_key: &[u8; STATE_KEY_BYTES], hpke_public: &[u8; HPKE_KEY_BYTES]) -> Hmac<Sha256> {
    let mut mac =
        <Hmac<Sha256>>::new_from_slice(state_key).expect("HMAC takes a key of any length");
    mac.update(HELD_TAG);
    mac.update(hpke_public);
    mac
}

fn open(
    bytes: &[u8],
    recipient: &Recipient<'_>,
    hpke: &HpkeSecret,
) -> Result<Delivered, OpenError> {
    let opened = envelope::decode(FORMAT, bytes)?.only(&[
        LEASE, SERVICE, RECIPIENT, ISSUED_AT, MIN_HEIGHT, CONFIG, SENDER, ENC, SEALED, SIGNATURE,
    ])?;
    let header = opened.header;
    if header.epoch != recipient.epoch {
        return Err(OpenError::Epoch {
            got: header.epoch,
            want: recipient.epoch,
        });
    }

    let lease = cbor::as_text(opened.required(LEASE)?)?;
    let service = cbor::as_text(opened.required(SERVICE)?)?;
    let key: [u8; HPKE_KEY_BYTES] = cbor::as_array(opened.required(RECIPIENT)?)?;
    let issued_at = cbor::as_uint(opened.required(ISSUED_AT)?)?;
    let min_height = cbor::as_uint(opened.required(MIN_HEIGHT)?)?;
    let config: [u8; 32] = cbor::as_array(opened.required(CONFIG)?)?;
    let sender: [u8; 32] = cbor::as_array(opened.required(SENDER)?)?;
    let enc: [u8; 32] = cbor::as_array(opened.required(ENC)?)?;
    let sealed = cbor::as_bytes(opened.required(SEALED)?)?;
    let signature: [u8; 64] = cbor::as_array(opened.required(SIGNATURE)?)?;

    if sender != recipient.sender.to_bytes() {
        return Err(OpenError::Sender);
    }
    let unsigned: Vec<_> = opened
        .fields()
        .iter()
        .filter(|(key, _)| *key != SIGNATURE)
        .cloned()
        .collect();
    let unsigned = signed(&envelope::encode(FORMAT, header, unsigned));
    if !recipient
        .sender
        .verifies(&Signature::from(signature), &unsigned)
    {
        return Err(OpenError::Signature);
    }

    if lease != recipient.lease.to_string() {
        return Err(OpenError::Recipient("lease"));
    }
    if service != recipient.service.as_str() {
        return Err(OpenError::Recipient("service"));
    }
    if &key != hpke.public() {
        return Err(OpenError::Recipient("key"));
    }
    if config != recipient.config {
        return Err(OpenError::Recipient("guard configuration"));
    }

    let bound: Vec<_> = opened
        .fields()
        .iter()
        .filter(|(key, _)| *key <= SENDER)
        .cloned()
        .collect();
    let aad = envelope::encode(FORMAT, header, bound);
    let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(&enc).map_err(|_| OpenError::Decrypt)?;
    let plaintext = Zeroizing::new(
        hpke::single_shot_open::<AesGcm256, HkdfSha256, Kem>(
            &OpModeR::Base,
            &hpke.private,
            &enc,
            &info(recipient.lease, recipient.service),
            sealed,
            &aad,
        )
        .map_err(|_| OpenError::Decrypt)?,
    );

    let secrets = Secrets::decode(&plaintext).ok_or(OpenError::Content)?;
    if secrets.is_empty() {
        return Err(OpenError::Content);
    }

    Ok(Delivered {
        secrets,
        terms: Terms {
            epoch: recipient.epoch,
            issued_at,
            min_height,
            config: recipient.config,
        },
        opened_for: OpenedFor {
            lease: recipient.lease.clone(),
            service: recipient.service.clone(),
            sender: recipient.sender,
        },
    })
}

/// `info` HPKE: [`PACKAGE_TAG`] ‖ najem ‖ u8 len(usługa) ‖ usługa.
fn info(lease: &Lease, service: &Service) -> Vec<u8> {
    let name = service.as_str().as_bytes();
    let mut out = PACKAGE_TAG.to_vec();
    out.extend_from_slice(&lease.encode());
    out.push(u8::try_from(name.len()).expect("a name of at most 65 bytes"));
    out.extend_from_slice(name);
    out
}

/// Bajty podpisu nadawcy: [`PACKAGE_TAG`] ‖ kodowanie koperty bez podpisu.
fn signed(unsigned: &[u8]) -> Vec<u8> {
    [PACKAGE_TAG, unsigned].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secrets(pairs: &[(&str, &[u8])]) -> Secrets {
        let mut out = Secrets::new();
        for (name, value) in pairs {
            out.insert(name, Zeroizing::new(value.to_vec())).unwrap();
        }
        out
    }

    #[test]
    fn the_content_reads_back_only_in_its_own_form() {
        let one = secrets(&[("state-key", &[1; 32]), ("a", &[2; 300])]);
        let bytes = one.encode();
        assert_eq!(Secrets::decode(&bytes), Some(one));

        // Nazwy w złej kolejności, powtórzone, bajt na końcu, dłuższy nagłówek.
        let pair = |name: &[u8], value: &[u8]| {
            let mut out = vec![0x82];
            head(&mut out, 3, name.len() as u64);
            out.extend_from_slice(name);
            head(&mut out, 2, value.len() as u64);
            out.extend_from_slice(value);
            out
        };
        let both = |a: Vec<u8>, b: Vec<u8>| [vec![0x82], a, b].concat();
        assert!(Secrets::decode(&both(pair(b"b", b"x"), pair(b"a", b"x"))).is_none());
        assert!(Secrets::decode(&both(pair(b"a", b"x"), pair(b"a", b"x"))).is_none());
        assert!(Secrets::decode(&[&secrets(&[("a", b"x")]).encode()[..], &[0]].concat()).is_none());
        assert!(Secrets::decode(&[0x81, 0x82, 0x61, b'a', 0x58, 1, b'x']).is_none());
        assert!(Secrets::decode(&[0x81, 0x82, 0x61, b'A', 0x41, b'x']).is_none());
        assert!(Secrets::decode(&[0x81, 0x82, 0x61, b'a', 0x40]).is_none());
        // Para z trzema elementami, nazwa jako bajty, wartość jako tekst, mapa zamiast tablicy.
        assert!(
            Secrets::decode(&[
                0x82, 0x83, 0x61, b'a', 0x41, b'x', 0x82, 0x61, b'b', 0x41, b'y'
            ])
            .is_none()
        );
        assert!(Secrets::decode(&[0x81, 0x82, 0x41, b'a', 0x41, b'x']).is_none());
        assert!(Secrets::decode(&[0x81, 0x82, 0x61, b'a', 0x61, b'x']).is_none());
        assert!(Secrets::decode(&[0xa1, 0x61, b'a', 0x41, b'x']).is_none());
        assert!(Secrets::decode(&[0x80]).is_some_and(|s| s.is_empty()));
        assert!(Secrets::decode(&[]).is_none());
    }

    #[test]
    fn the_limits_of_the_secrets_hold() {
        let mut many = Secrets::new();
        for i in 0..MOST_SECRETS {
            many.insert(&format!("s{i}"), Zeroizing::new(vec![1]))
                .unwrap();
        }
        assert_eq!(
            many.insert("over", Zeroizing::new(vec![1])),
            Err(SecretsError::TooMany)
        );
        let mut one = Secrets::new();
        assert!(
            one.insert("big", Zeroizing::new(vec![1; MOST_SECRET_BYTES]))
                .is_ok()
        );
        assert_eq!(
            one.insert("bigger", Zeroizing::new(vec![1; MOST_SECRET_BYTES + 1])),
            Err(SecretsError::Size("bigger".to_owned()))
        );
        assert_eq!(
            one.insert("big", Zeroizing::new(vec![1])),
            Err(SecretsError::Repeated("big".to_owned()))
        );
        assert!(matches!(
            one.insert("Big", Zeroizing::new(vec![1])),
            Err(SecretsError::Name(_))
        ));

        let mut full = Secrets::new();
        let rest = MOST_VALUE_BYTES - MOST_SECRET_BYTES;
        for (name, length) in [("most", MOST_SECRET_BYTES), ("rest", rest)] {
            full.insert(name, Zeroizing::new(vec![1; length])).unwrap();
        }
        assert_eq!(
            full.insert("one-more", Zeroizing::new(vec![1])),
            Err(SecretsError::TooLarge)
        );
    }

    /// Źródło tylko dla testów.
    struct Counter(u8);

    impl RngCore for Counter {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }
        fn next_u64(&mut self) -> u64 {
            let mut bytes = [0; 8];
            self.fill_bytes(&mut bytes);
            u64::from_le_bytes(bytes)
        }
        fn fill_bytes(&mut self, destination: &mut [u8]) {
            for byte in destination {
                self.0 = self.0.wrapping_mul(29).wrapping_add(11);
                *byte = self.0;
            }
        }
    }

    impl CryptoRng for Counter {}

    /// Podpisany i zaszyfrowany pakiet z treścią, która nie jest sekretami, komórka odrzuca jako
    /// treść i oddaje klucz.
    #[test]
    fn a_signed_package_whose_content_is_not_secrets_is_refused_as_content() {
        let lease = Lease::parse(
            "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/1/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f",
        )
        .unwrap();
        let service = Service::parse("mania/echo").unwrap();
        let sender = SigningKey::from([9; 32]);
        let terms = Terms {
            epoch: 1,
            issued_at: 2,
            min_height: 3,
            config: [4; 32],
        };
        let recipient = Recipient {
            lease: &lease,
            service: &service,
            epoch: 1,
            config: [4; 32],
            sender: SenderKey::from_bytes(sender.verification_key().to_bytes()).unwrap(),
        };
        let cell = Cell {
            lease: &lease,
            service: &service,
            isolation: Isolation::Tee,
            chain_id: "aura-localnet",
        };

        for content in [&[0x80][..], &[0x81, 0x00], b"", &[0xa0]] {
            let hpke = HpkeSecret::generate(&mut Counter(1));
            let offer = Offer {
                quote: Quote {
                    report: String::new(),
                    cert_chain: String::new(),
                    tee_platform: "dev".to_owned(),
                    auxblob: String::new(),
                    tls_bound: false,
                },
                hpke_key: *hpke.public(),
            };
            let package =
                seal_content(&cell, &offer, &terms, content, &sender, &mut Counter(2)).unwrap();
            let refused = open_in_cell(&package, &recipient, hpke).unwrap_err();
            assert_eq!(refused.error, OpenError::Content, "{content:?}");
            assert_eq!(refused.hpke.public(), &offer.hpke_key);
        }
    }

    #[test]
    fn a_sender_key_of_small_order_is_refused() {
        // Punkt neutralny i punkt rzędu 2 (y = -1); kodowania niekanoniczne (y = p + 1, czyli
        // punkt neutralny, i -0) i bajty, które nie są punktem, to nie punkt w jedynym zapisie.
        let mut minus_one = [0xff; 32];
        minus_one[0] = 0xec;
        minus_one[31] = 0x7f;
        let mut identity = [0; 32];
        identity[0] = 1;
        let mut noncanonical_identity = [0xff; 32];
        noncanonical_identity[0] = 0xee;
        noncanonical_identity[31] = 0x7f;
        for small in [identity, minus_one] {
            assert_eq!(
                SenderKey::from_bytes(small),
                Err(SenderKeyError::SmallOrder),
                "{small:?}"
            );
        }
        let mut not_a_point = [0; 32];
        not_a_point[0] = 2;
        let mut minus_zero = identity;
        minus_zero[31] = 0x80;
        // y = p + 3: the point with y = 3 is of a large order, written a second way.
        let mut noncanonical_large = [0xff; 32];
        noncanonical_large[0] = 0xf0;
        noncanonical_large[31] = 0x7f;
        for not_one in [
            not_a_point,
            noncanonical_identity,
            minus_zero,
            noncanonical_large,
        ] {
            assert_eq!(
                SenderKey::from_bytes(not_one),
                Err(SenderKeyError::NotAPoint),
                "{not_one:?}"
            );
        }
        let good = SigningKey::from([9; 32]).verification_key().to_bytes();
        assert_eq!(
            SenderKey::from_bytes(good).map(|key| key.to_bytes()),
            Ok(good)
        );
    }

    #[test]
    fn the_content_is_written_into_a_buffer_of_its_exact_size() {
        let mut all = Secrets::new();
        for i in 0..4 {
            all.insert(&format!("s{i}"), Zeroizing::new(vec![7; 300 * i + 1]))
                .unwrap();
        }
        let content = all.encode();
        assert_eq!(content.capacity(), content.len());
    }

    #[test]
    fn the_values_never_show_in_debug() {
        let shown = format!("{:?}", secrets(&[("token", b"hunter2-secret-value")]));
        assert!(shown.contains("token"));
        assert!(!shown.contains("hunter2"));
    }
}
