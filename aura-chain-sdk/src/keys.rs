//! Klucze zasobów: ziarno epoki klucza zasobu i wszystko, co z niego wynika, zawinięty
//! klucz jednej wersji pliku oraz koperta, w której ziarno albo klucz podpisu usługi trafia do usługi
//! kluczy. Ten sam kod mają skarbiec, usługa kluczy i łącznik komórki.
//!
//! **Ziarno epoki** `s_e` (32 losowe bajty, [`Seed`]) daje przez HKDF-SHA256 (bez soli, ikm `s_e`):
//!
//! | klucz | `info` |
//! |---|---|
//! | `sk_e` (X25519, [`OpenSecret`]), `pk_e` = jego klucz publiczny | [`OPEN_DOMAIN`] ‖ 0x00 ‖ chain-id aury |
//! | `K_n^e`, klucz nazw schowka | [`NAMES_DOMAIN`] ‖ 0x00 ‖ chain-id aury ‖ schowek (numer jego zasobu, u64 BE) |
//! | ziarno Ed25519 klucza zapisu `w_e` ([`WriteKey`]), `vk_e` = jego klucz publiczny | [`WRITE_DOMAIN`] ‖ 0x00 ‖ chain-id aury |
//!
//! `w_e` podpisuje wersje plików schowka (zestaw 1 FW-209: Ed25519, sprawdzany według ZIP-215).
//! Ma go tylko rola do zapisu i tylko w bieżącej epoce; `vk_e` każdej epoki jest jawne, w opisie
//! zasobu (`Key.write_keys`), więc podpis sprawdzi każdy, kto ma opis ze skrótem z wpisu.
//! `w_e`, jak `pk_e`, nie zależy od numeru zasobu: opis nowego zasobu niesie `vk_1`, zanim numer
//! powstanie. Numer schowka wiąże z podpisem pole podpisanej wiadomości, nie klucz.
//!
//! Domena kończy się bajtem 0x00 (jak `info` w formacie skarbca), chain-id go nie ma, a po chain-id idzie
//! najwyżej pole stałej długości, więc różne wejścia dają różne `info`. Napisy domen kluczy różnią się od
//! przedrostków, pod którymi biblioteka zasobu liczy HMAC tymi kluczami.
//!
//! **Zawinięty klucz wersji pliku** ([`wrap_file_key`], [`open_file_key`]): HPKE w trybie Base
//! zestawu 1 do `pk_e`, `info` [`WRAP_INFO`], AAD = chain-id aury ‖ schowek ‖ `id` pliku (32 bajty) ‖
//! wersja ‖ epoka (liczby u64 BE). Zawinięcie ma [`WRAPPED_BYTES`] bajtów: `enc` i szyfrogram.
//! Miejsce zawinięcia ma niepusty chain-id, schowek, wersję i epokę od 1.
//!
//! **Koperta sekretu** ([`seal_envelope`], [`read_envelope`]) to koperta FW-208
//! ([`mirrorboards_chain_sdk::envelope`], format [`ENVELOPE_FORMAT`], tylko zestaw 2) z polami:
//!
//! | klucz | pole | typ |
//! |---|---|---|
//! | 4 | chain-id aury | napis |
//! | 5 | chain-id Mirrorboards | napis |
//! | 6 | organizacja, której klucz tożsamości podpisuje | liczba |
//! | 7 | rodzaj sekretu (1 ziarno, 2 klucz podpisu usługi) | liczba |
//! | 8 | numer zasobu przy ziarnie (0, gdy skarbiec go jeszcze nie zna); usługa przy kluczu podpisu | liczba |
//! | 9 | najem usługi; pusty przy ziarnie i przy miejscu | napis |
//! | 10 | miejsce usługi; puste przy ziarnie i przy najmie | napis |
//! | 11 | klucz publiczny sekretu: `pk_e` (32 bajty) albo klucz podpisu (33 bajty) | bajty |
//! | 12 | kotwica zasobu przy ziarnie: `pk_e` jego epoki 1 (32 bajty, przy epoce 1 równa polu 11); pusta przy kluczu podpisu | bajty |
//! | 13 | odbiorca: numer tożsamości usługi kluczy | liczba |
//! | 14 | klucz X25519 odbiorcy | 32 bajty |
//! | 15 | czas utworzenia (sekundy uniksowe) | liczba |
//! | 16 | `enc` HPKE | 32 bajty |
//! | 17 | szyfrogram sekretu | 48 bajtów |
//! | 18 | podpis secp256k1 (r ‖ s, niskie s) | 64 bajty |
//!
//! Epoka nagłówka to epoka ziarna albo licznik wiązania, z którym powstał klucz podpisu. HPKE
//! zestawu 1 z `info` [`ENVELOPE_SEAL`] szyfruje 32 bajty sekretu z AAD = kodowanie mapy koperty
//! z samymi kluczami 1–15 (nagłówek i pola 4–15). Podpis ECDSA jest nad SHA-256([`ENVELOPE_SIGN`] ‖
//! kodowanie mapy z samymi kluczami 1–17), więc obejmuje nagłówek, każde pole i szyfrogram. Czytelnik sprawdza rozmiar, nagłówek, kształt pól i ich zgodność
//! z rodzajem, potem podpis kluczem, który poda, a dopiero potem odszyfrowuje; otwarty sekret musi
//! dawać klucz publiczny z pola 11. Każda odmowa ma nazwę ([`KeysError`]). Nadawca nie zapieczętuje
//! koperty, której czytelnik by nie przeczytał: za długa to odmowa `size`.
//!
//! Czego moduł nie sprawdza, bo nie zna stanu łańcucha: że odbiorca (pole 12) to usługa kluczy
//! czytelnika, a chain-id to jego aura i jego łańcuch Mirrorboards; że klucz organizacji podany do
//! [`ReadEnvelope::verify`] pochodzi z łańcucha dla organizacji z nagłówka; że `pk_e` to klucz tej
//! epoki w opisie zasobu na łańcuchu; że epoka nie cofa się względem koperty, którą czytelnik już ma
//! (powtórka starszej koperty); ani czasu utworzenia. To robi wołający.
//!
//! Każda kopia sekretu jest w [`Zeroizing`] albo w kluczu, który czyści się przy zwolnieniu.

use std::fmt;

use curve25519_dalek::montgomery::MontgomeryPoint;
use hkdf::Hkdf;
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::rand_core::{CryptoRng, RngCore};
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use k256::ecdsa::signature::Verifier as _;
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use mirrorboards_chain_sdk::envelope::{self, EnvelopeError, Format, Header, Suite, cbor};
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

type Kem = X25519HkdfSha256;

/// Długość ziarna, klucza nazw, klucza znacznika wersji, klucza wersji pliku i klucza X25519.
pub const KEY_BYTES: usize = 32;

/// Długość klucza publicznego secp256k1 w kopercie (SEC 1, skompresowany).
pub const SIGNING_PUBLIC_BYTES: usize = 33;

/// Długość zawiniętego klucza wersji pliku: `enc` (32) i szyfrogram (32 + 16).
pub const WRAPPED_BYTES: usize = 80;

/// Domena klucza do otwierania epoki (`sk_e`), z bajtem 0x00 na końcu.
pub const OPEN_DOMAIN: &[u8] = b"aura/resource/open-key/v1\0";

/// Typ zasobu, którego klucze nazw i zapisu ([`Seed::names_key`], [`Seed::write_key`])
/// i zawinięte klucze wersji plików są kluczami: schowek XS3.
pub const BUCKET_TYPE: &str = "aura.xs3.v1.Bucket";

/// Typ usługi kluczy w katalogu. Skarbiec wysyła koperty tylko usłudze kluczy, którą osoba
/// ustawiła dla aury hasłem; ten typ to drugi warunek, przeciw pomyłce, nie przeciw podstawieniu:
/// typ w katalogu może sobie wpisać każdy.
pub const KEY_SERVICE_TYPE: &str = "aura.kbs.v1.KeyService";

/// Domena klucza nazw schowka XS3 (`K_n^e`), z bajtem 0x00 na końcu.
pub const NAMES_DOMAIN: &[u8] = b"aura/xs3/names-key/v1\0";

/// Domena klucza zapisu XS3 (`w_e`), z bajtem 0x00 na końcu.
pub const WRITE_DOMAIN: &[u8] = b"aura/xs3/write-key/v1\0";

/// `info` HPKE zawiniętego klucza wersji pliku.
pub const WRAP_INFO: &[u8] = b"aura/xs3/wrap/v1";

/// `info` HPKE koperty.
pub const ENVELOPE_SEAL: &[u8] = b"aura/keys/envelope/seal/v1";

/// Znacznik na początku treści, którą podpisuje klucz tożsamości organizacji.
pub const ENVELOPE_SIGN: &[u8] = b"aura/keys/envelope/sign/v1";

/// Format koperty sekretu: wersja 1, najwyżej 4 KiB, tylko zestaw 2.
pub const ENVELOPE_FORMAT: Format = Format {
    version: 1,
    most_bytes: 4096,
    suites: &[Suite::Two],
};

const AURA_CHAIN: u64 = 4;
const MIRRORBOARDS_CHAIN: u64 = 5;
const ORGANIZATION: u64 = 6;
const KIND: u64 = 7;
const SUBJECT: u64 = 8;
const LEASE: u64 = 9;
const PLACE: u64 = 10;
const PUBLIC_KEY: u64 = 11;
const ANCHOR: u64 = 12;
const RECIPIENT: u64 = 13;
const RECIPIENT_KEY: u64 = 14;
const CREATED_AT: u64 = 15;
const ENC: u64 = 16;
const CIPHERTEXT: u64 = 17;
const SIGNATURE: u64 = 18;

/// Odmowa z nazwą.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KeysError {
    #[error("the key is not a canonical X25519 public key of the curve outside its small subgroup")]
    PublicKey,
    #[error("the wrapped key does not open with this key and these bindings")]
    Wrapped,
    #[error("the wrapped key has {0} bytes, not {WRAPPED_BYTES}")]
    WrappedSize(usize),
    #[error("the envelope: {0}")]
    Envelope(#[from] EnvelopeError),
    #[error("the field {0} of the envelope does not fit its kind of secret")]
    Field(&'static str),
    #[error("the signature is not the one of the organization over the envelope")]
    Signature,
    #[error("the envelope is not for this recipient key")]
    Recipient,
    #[error("the envelope does not open with the key of the recipient")]
    Opens,
    #[error("the secret of the envelope does not give its public key")]
    SecretPublicKey,
}

/// 32 bajty klucza symetrycznego (klucz nazw, klucz znacznika wersji, klucz wersji pliku);
/// czyszczone przy zwolnieniu, bez treści w `Debug`.
pub struct Key32(Box<Zeroizing<[u8; KEY_BYTES]>>);

impl Key32 {
    /// Klucz z kopią bajtów `bytes`, zapisaną wprost na stercie.
    pub fn copy_of(bytes: &[u8; KEY_BYTES]) -> Self {
        let mut key = Self::zero();
        key.0.copy_from_slice(bytes);
        key
    }

    /// Bajty klucza.
    pub fn expose(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }

    /// Klucz z samych zer na stercie, do wypełnienia w miejscu.
    fn zero() -> Self {
        Self(Box::new(Zeroizing::new([0; KEY_BYTES])))
    }
}

impl fmt::Debug for Key32 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Key32(..)")
    }
}

/// Ziarno jednej epoki klucza zasobu. Bajty leżą na stercie, więc przeniesienie ziarna nie
/// zostawia ich kopii na stosie; czyszczone przy zwolnieniu. Ziarna nie da się sklonować:
/// każda kopia to jawne [`Seed::copy_of`]. Ziarno, które leży już w pamięci wołającego (arena
/// skarbca), daje klucze bez kopii przez [`SeedRef`].
pub struct Seed(Box<Zeroizing<[u8; KEY_BYTES]>>);

impl Seed {
    /// Nowe ziarno z `rng`.
    pub fn generate<R: CryptoRng + RngCore>(rng: &mut R) -> Self {
        let mut seed = Self(Box::new(Zeroizing::new([0; KEY_BYTES])));
        rng.fill_bytes(&mut seed.0[..]);
        seed
    }

    /// Ziarno z kopią bajtów `bytes` (otwarta koperta), zapisaną wprost na stercie.
    pub fn copy_of(bytes: &[u8; KEY_BYTES]) -> Self {
        let mut seed = Self(Box::new(Zeroizing::new([0; KEY_BYTES])));
        seed.0.copy_from_slice(bytes);
        seed
    }

    /// Bajty ziarna; wychodzą tylko do koperty i do rekordu skarbca.
    pub fn expose(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }

    /// Ziarno jako pożyczone bajty, z tymi samymi kluczami.
    pub fn lent(&self) -> SeedRef<'_> {
        SeedRef(&self.0)
    }

    /// Klucz do otwierania tej epoki na aurze `aura_chain_id`.
    pub fn open_secret(&self, aura_chain_id: &str) -> OpenSecret {
        self.lent().open_secret(aura_chain_id)
    }

    /// `pk_e`: klucz publiczny do otwierania tej epoki na aurze `aura_chain_id`.
    pub fn public_key(&self, aura_chain_id: &str) -> [u8; KEY_BYTES] {
        self.lent().public_key(aura_chain_id)
    }

    /// `K_n^e`: klucz nazw schowka `bucket` na aurze `aura_chain_id`.
    pub fn names_key(&self, aura_chain_id: &str, bucket: u64) -> Key32 {
        self.lent().names_key(aura_chain_id, bucket)
    }

    /// `w_e`: klucz zapisu tej epoki na aurze `aura_chain_id`.
    pub fn write_key(&self, aura_chain_id: &str) -> WriteKey {
        self.lent().write_key(aura_chain_id)
    }
}

impl fmt::Debug for Seed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Seed(..)")
    }
}

/// Ziarno pożyczone z pamięci, której pilnuje wołający (otwarty rekord w arenie skarbca): klucze
/// wychodzą wprost z tych bajtów, bez ich kopii.
#[derive(Clone, Copy)]
pub struct SeedRef<'a>(&'a [u8; KEY_BYTES]);

impl<'a> SeedRef<'a> {
    /// Ziarno w bajtach `bytes`.
    pub fn of(bytes: &'a [u8; KEY_BYTES]) -> Self {
        Self(bytes)
    }

    /// Bajty ziarna; wychodzą tylko do koperty.
    pub fn expose(self) -> &'a [u8; KEY_BYTES] {
        self.0
    }

    /// Klucz do otwierania tej epoki na aurze `aura_chain_id`.
    pub fn open_secret(self, aura_chain_id: &str) -> OpenSecret {
        burned(|| {
            let private = self.expand(&[OPEN_DOMAIN, aura_chain_id.as_bytes()]);
            OpenSecret::build(private.expose())
        })
    }

    /// `pk_e`: klucz publiczny do otwierania tej epoki na aurze `aura_chain_id`.
    pub fn public_key(self, aura_chain_id: &str) -> [u8; KEY_BYTES] {
        self.open_secret(aura_chain_id).public
    }

    /// `K_n^e`: klucz nazw schowka `bucket` na aurze `aura_chain_id`.
    pub fn names_key(self, aura_chain_id: &str, bucket: u64) -> Key32 {
        burned(|| {
            self.expand(&[
                NAMES_DOMAIN,
                aura_chain_id.as_bytes(),
                &bucket.to_be_bytes(),
            ])
        })
    }

    /// `w_e`: klucz zapisu tej epoki na aurze `aura_chain_id`.
    pub fn write_key(self, aura_chain_id: &str) -> WriteKey {
        burned(|| {
            let seed = self.expand(&[WRITE_DOMAIN, aura_chain_id.as_bytes()]);
            WriteKey::build(seed)
        })
    }

    /// HKDF-SHA256 z ziarnem jako IKM, wprost do klucza na stercie. Stan HMAC (PRK, wart tyle co
    /// ziarno) zostaje w ramce stosu, bo `hkdf` i `sha2` go nie czyszczą: wołający czyści ją przez
    /// [`burned`].
    fn expand(self, info: &[&[u8]]) -> Key32 {
        let mut out = Key32::zero();
        Hkdf::<Sha256>::new(None, &self.0[..])
            .expand_multi_info(info, &mut out.0[..])
            .expect("HKDF-SHA256 gives 32 bytes");
        out
    }
}

impl fmt::Debug for SeedRef<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SeedRef(..)")
    }
}

/// `w_e`: klucz zapisu schowka (Ed25519) z jego kluczem publicznym `vk_e`. Ziarno Ed25519 leży na
/// stercie i czyści się przy zwolnieniu; `Debug` go nie pokazuje.
pub struct WriteKey {
    seed: Key32,
    public: [u8; KEY_BYTES],
}

impl WriteKey {
    /// Klucz zapisu z 32 bajtów ziarna Ed25519, np. z pakietu łącznika.
    pub fn of(seed: &[u8; KEY_BYTES]) -> Self {
        burned(|| Self::build(Key32::copy_of(seed)))
    }

    /// [`WriteKey::of`] w ramce, którą wołający czyści: klucz Ed25519 rozwija się na stosie.
    fn build(seed: Key32) -> Self {
        let mut signing = ed25519_consensus::SigningKey::from(*seed.expose());
        let public = signing.verification_key().to_bytes();
        zeroize::Zeroize::zeroize(&mut signing);
        Self { seed, public }
    }

    /// Bajty ziarna Ed25519; wychodzą tylko do roli do zapisu.
    pub fn expose(&self) -> &[u8; KEY_BYTES] {
        self.seed.expose()
    }

    /// `vk_e`: klucz publiczny, ten z opisu zasobu.
    pub fn public(&self) -> &[u8; KEY_BYTES] {
        &self.public
    }

    /// Podpis Ed25519 bajtów `message`.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        burned(|| {
            let mut signing = ed25519_consensus::SigningKey::from(*self.seed.expose());
            let signature = signing.sign(message).to_bytes();
            zeroize::Zeroize::zeroize(&mut signing);
            signature
        })
    }
}

impl fmt::Debug for WriteKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WriteKey")
            .field("public", &hex_of(&self.public))
            .finish_non_exhaustive()
    }
}

/// Bajty szesnastkowo, do `Debug` kluczy publicznych.
fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Ile bajtów stosu pod wołającym czyści [`burned`]: z zapasem ponad ramki `hkdf`, `sha2`
/// i `hpke`, które wyprowadzają i otwierają klucze.
const STACK_BURN: usize = 32 * 1024;

/// Wynik `work` wykonanego w osobnej ramce, po którym ta sama część stosu jest wyzerowana: stan
/// HMAC (PRK) i kopie kluczy, których `hkdf`, `sha2` i `hpke` same nie czyszczą, nie zostają
/// w pamięci wątku, która może trafić do swapu. Rejestrów (także SIMD) nie czyści. Wynik wraca
/// przez ramkę wołającego, więc sekret w wyniku ma leżeć na stercie ([`Key32`]). Wołają go też
/// skarbce, które otwierają ziarno kluczem z HKDF.
pub fn burned<R>(work: impl FnOnce() -> R) -> R {
    let result = beneath(work);
    burn_stack();
    result
}

/// `work` w ramce pod wołającym: nie wchodzi w jego ramkę, więc [`burn_stack`] ją przykryje.
#[inline(never)]
fn beneath<R>(work: impl FnOnce() -> R) -> R {
    work()
}

/// Zeruje [`STACK_BURN`] bajtów stosu pod wołającym zapisami, których kompilator nie pominie.
#[inline(never)]
fn burn_stack() {
    let mut area = [0u8; STACK_BURN];
    zeroize::Zeroize::zeroize(&mut area[..]);
    std::hint::black_box(&area);
}

/// Klucz X25519 do otwierania jednej epoki zasobu (`sk_e`) z jego kluczem publicznym. Klucz
/// prywatny leży na stercie.
pub struct OpenSecret {
    private: Box<<Kem as hpke::Kem>::PrivateKey>,
    public: [u8; KEY_BYTES],
}

impl OpenSecret {
    /// Klucz z bajtów `bytes` (wyprowadzonych z ziarna albo z pakietu łącznika).
    pub fn of(bytes: &[u8; KEY_BYTES]) -> Self {
        burned(|| Self::build(bytes))
    }

    /// Klucz z bajtów `bytes`; kopie klucza prywatnego, które `hpke` zostawia na stosie, czyści
    /// wołający przez [`burned`].
    fn build(bytes: &[u8; KEY_BYTES]) -> Self {
        let private = Box::new(
            <Kem as hpke::Kem>::PrivateKey::from_bytes(bytes)
                .expect("X25519 takes any 32 bytes as a private key"),
        );
        let public = <Kem as hpke::Kem>::sk_to_pk(&private).to_bytes().into();
        Self { private, public }
    }

    /// Bajty klucza prywatnego, do pakietu łącznika.
    pub fn expose(&self) -> Key32 {
        burned(|| {
            let mut out = Key32::zero();
            out.0.copy_from_slice(&self.private.to_bytes());
            out
        })
    }

    /// Klucz publiczny (`pk_e`).
    pub fn public(&self) -> &[u8; KEY_BYTES] {
        &self.public
    }
}

impl fmt::Debug for OpenSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenSecret")
            .field("public", &hex::encode(self.public))
            .finish_non_exhaustive()
    }
}

/// Klucz publiczny X25519 z bajtów z zewnątrz (opis zasobu, wiązanie usługi kluczy): 32 bajty
/// w zapisie kanonicznym (współrzędna `u` mniejsza od 2^255 − 19), punkt krzywej, nie skrętu, poza
/// podgrupą małego rzędu.
pub fn x25519_public(bytes: &[u8]) -> Result<[u8; KEY_BYTES], KeysError> {
    let bytes: [u8; KEY_BYTES] = bytes.try_into().map_err(|_| KeysError::PublicKey)?;
    if !canonical(&bytes) {
        return Err(KeysError::PublicKey);
    }
    match MontgomeryPoint(bytes).to_edwards(0) {
        Some(point) if !point.is_small_order() => Ok(bytes),
        _ => Err(KeysError::PublicKey),
    }
}

/// Czy `u` (little-endian) jest mniejsze od p = 2^255 − 19.
fn canonical(u: &[u8; KEY_BYTES]) -> bool {
    if u[31] & 0x80 != 0 {
        return false;
    }
    // u ≥ p tylko wtedy, gdy u[31] = 0x7f, u[1..31] = 0xff i u[0] ≥ 0xed.
    !(u[31] == 0x7f && u[1..31].iter().all(|b| *b == 0xff) && u[0] >= 0xed)
}

/// Gdzie leży zawinięty klucz wersji pliku: AAD zawinięcia.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrapPlace<'a> {
    pub aura_chain_id: &'a str,
    pub bucket: u64,
    pub file: [u8; KEY_BYTES],
    pub version: u64,
    pub epoch: u64,
}

impl WrapPlace<'_> {
    fn check(&self) -> Result<(), KeysError> {
        if self.aura_chain_id.is_empty() {
            return Err(KeysError::Field("chain"));
        }
        if self.bucket == 0 {
            return Err(KeysError::Field("bucket"));
        }
        if self.version == 0 {
            return Err(KeysError::Field("version"));
        }
        if self.epoch == 0 {
            return Err(KeysError::Field("epoch"));
        }
        Ok(())
    }

    fn aad(&self) -> Vec<u8> {
        [
            self.aura_chain_id.as_bytes(),
            &self.bucket.to_be_bytes(),
            &self.file,
            &self.version.to_be_bytes(),
            &self.epoch.to_be_bytes(),
        ]
        .concat()
    }
}

/// Zawija klucz wersji pliku `key` do `pk_e` epoki `place.epoch`.
pub fn wrap_file_key<R: CryptoRng + RngCore>(
    public_key: &[u8; KEY_BYTES],
    place: &WrapPlace<'_>,
    key: &Key32,
    rng: &mut R,
) -> Result<[u8; WRAPPED_BYTES], KeysError> {
    burned(|| wrap_file_key_in(public_key, place, key, rng))
}

/// [`wrap_file_key`] w ramce, którą wołający czyści: klucz efemeryczny HPKE otwiera zawinięcie.
fn wrap_file_key_in<R: CryptoRng + RngCore>(
    public_key: &[u8; KEY_BYTES],
    place: &WrapPlace<'_>,
    key: &Key32,
    rng: &mut R,
) -> Result<[u8; WRAPPED_BYTES], KeysError> {
    place.check()?;
    let recipient = <Kem as hpke::Kem>::PublicKey::from_bytes(&x25519_public(public_key)?)
        .map_err(|_| KeysError::PublicKey)?;
    let (enc, sealed) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, Kem, R>(
        &OpModeS::Base,
        &recipient,
        WRAP_INFO,
        key.expose(),
        &place.aad(),
        rng,
    )
    .map_err(|_| KeysError::PublicKey)?;
    let mut wrapped = [0; WRAPPED_BYTES];
    wrapped[..KEY_BYTES].copy_from_slice(&enc.to_bytes());
    wrapped[KEY_BYTES..].copy_from_slice(&sealed);
    Ok(wrapped)
}

/// Otwiera zawinięty klucz wersji pliku kluczem epoki `secret`.
pub fn open_file_key(
    secret: &OpenSecret,
    place: &WrapPlace<'_>,
    wrapped: &[u8],
) -> Result<Key32, KeysError> {
    burned(|| open_file_key_in(secret, place, wrapped))
}

/// [`open_file_key`] w ramce, którą wołający czyści.
fn open_file_key_in(
    secret: &OpenSecret,
    place: &WrapPlace<'_>,
    wrapped: &[u8],
) -> Result<Key32, KeysError> {
    place.check()?;
    if wrapped.len() != WRAPPED_BYTES {
        return Err(KeysError::WrappedSize(wrapped.len()));
    }
    let (enc, sealed) = wrapped.split_at(KEY_BYTES);
    let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(enc).map_err(|_| KeysError::Wrapped)?;
    let key = Zeroizing::new(
        hpke::single_shot_open::<AesGcm256, HkdfSha256, Kem>(
            &OpModeR::Base,
            &secret.private,
            &enc,
            WRAP_INFO,
            sealed,
            &place.aad(),
        )
        .map_err(|_| KeysError::Wrapped)?,
    );
    if key.len() != KEY_BYTES {
        return Err(KeysError::Wrapped);
    }
    let mut out = Key32::zero();
    out.0.copy_from_slice(&key);
    Ok(out)
}

/// Kto trzyma klucz podpisu usługi: najem albo miejsce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holder {
    /// Najem `owner/dseq/gseq/oseq/provider`.
    Lease(String),
    /// Miejsce usługi.
    Place(String),
}

/// Sekret koperty z jego kluczem publicznym.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sealed {
    /// Ziarno epoki zasobu; `public_key` = `pk_e` tej epoki, `anchor` = `pk_e` epoki 1 (kotwica
    /// zasobu), `resource` = numer zasobu albo 0, gdy skarbiec go jeszcze nie zna.
    ResourceSeed {
        public_key: [u8; KEY_BYTES],
        anchor: [u8; KEY_BYTES],
        resource: u64,
    },
    /// Klucz podpisu usługi `service` trzymany przez `holder`.
    ServiceSigning {
        service: u64,
        holder: Holder,
        public_key: [u8; SIGNING_PUBLIC_BYTES],
    },
}

/// Jawna część koperty: pola 4–15 i epoka nagłówka.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeHeader {
    pub aura_chain_id: String,
    pub mirrorboards_chain_id: String,
    pub organization: u64,
    pub epoch: u64,
    pub sealed: Sealed,
    pub recipient: u64,
    pub recipient_key: [u8; KEY_BYTES],
    pub created_at: u64,
}

impl EnvelopeHeader {
    fn fields(&self) -> Vec<(u64, cbor::Value)> {
        type Parts<'a> = (u64, u64, &'a str, &'a str, &'a [u8], &'a [u8]);
        let (kind, subject, lease, place, public_key, anchor): Parts<'_> = match &self.sealed {
            Sealed::ResourceSeed {
                public_key,
                anchor,
                resource,
            } => (1, *resource, "", "", public_key, anchor),
            Sealed::ServiceSigning {
                service,
                holder,
                public_key,
            } => match holder {
                Holder::Lease(lease) => (2, *service, lease, "", public_key, &[]),
                Holder::Place(place) => (2, *service, "", place, public_key, &[]),
            },
        };
        vec![
            (AURA_CHAIN, cbor::text(&self.aura_chain_id)),
            (MIRRORBOARDS_CHAIN, cbor::text(&self.mirrorboards_chain_id)),
            (ORGANIZATION, cbor::uint(self.organization)),
            (KIND, cbor::uint(kind)),
            (SUBJECT, cbor::uint(subject)),
            (LEASE, cbor::text(lease)),
            (PLACE, cbor::text(place)),
            (PUBLIC_KEY, cbor::bytes(public_key)),
            (ANCHOR, cbor::bytes(anchor)),
            (RECIPIENT, cbor::uint(self.recipient)),
            (RECIPIENT_KEY, cbor::bytes(&self.recipient_key)),
            (CREATED_AT, cbor::uint(self.created_at)),
        ]
    }

    fn envelope_header(&self) -> Header {
        Header {
            suite: Suite::Two,
            epoch: self.epoch,
        }
    }

    /// Sprawdza zgodność pól z rodzajem sekretu, tak jak czytelnik.
    fn check(&self) -> Result<(), KeysError> {
        x25519_public(&self.recipient_key).map_err(|_| KeysError::Field("recipient key"))?;
        if self.organization == 0 {
            return Err(KeysError::Field("organization"));
        }
        if self.recipient == 0 {
            return Err(KeysError::Field("recipient"));
        }
        if self.aura_chain_id.is_empty() || self.mirrorboards_chain_id.is_empty() {
            return Err(KeysError::Field("chain"));
        }
        // Epoka ziarna i licznik wiązania liczą się od 1.
        if self.epoch == 0 {
            return Err(KeysError::Field("epoch"));
        }
        match &self.sealed {
            Sealed::ResourceSeed {
                public_key, anchor, ..
            } => {
                x25519_public(public_key).map_err(|_| KeysError::Field("public key"))?;
                x25519_public(anchor).map_err(|_| KeysError::Field("anchor"))?;
                // Kotwica to `pk_e` epoki 1: równa kluczowi tylko w epoce 1.
                if (self.epoch == 1) != (anchor == public_key) {
                    return Err(KeysError::Field("anchor"));
                }
            }
            Sealed::ServiceSigning {
                service,
                holder,
                public_key,
            } => {
                signing_public(public_key).ok_or(KeysError::Field("public key"))?;
                if *service == 0 {
                    return Err(KeysError::Field("subject"));
                }
                match holder {
                    Holder::Lease(lease) if lease.is_empty() => {
                        return Err(KeysError::Field("lease"));
                    }
                    Holder::Place(place) if place.is_empty() => {
                        return Err(KeysError::Field("place"));
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

/// Skompresowany klucz publiczny secp256k1: 33 bajty, punkt krzywej. Przy 33 bajtach SEC 1 bierze
/// tylko postać skompresowaną, z przedrostkiem 0x02 albo 0x03.
fn signing_public(bytes: &[u8]) -> Option<VerifyingKey> {
    if bytes.len() != SIGNING_PUBLIC_BYTES {
        return None;
    }
    VerifyingKey::from_sec1_bytes(bytes).ok()
}

/// Koperta przed podpisem: zaszyfrowany sekret i bajty do podpisu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedEnvelope {
    header: EnvelopeHeader,
    enc: [u8; KEY_BYTES],
    ciphertext: Vec<u8>,
}

impl UnsignedEnvelope {
    /// Jawna część koperty.
    pub fn header(&self) -> &EnvelopeHeader {
        &self.header
    }

    /// Treść, którą podpisuje klucz tożsamości organizacji: [`ENVELOPE_SIGN`] ‖ kodowanie koperty
    /// z polami 4–16. Podpis to ECDSA secp256k1 nad SHA-256 tej treści, z niskim s.
    pub fn signed_message(&self) -> Vec<u8> {
        [ENVELOPE_SIGN, &self.encode(None)].concat()
    }

    /// Koperta z podpisem `signature` (64 bajty r ‖ s). Podpisu nie sprawdza: robi to czytelnik.
    pub fn with_signature(&self, signature: &[u8; 64]) -> Vec<u8> {
        self.encode(Some(signature))
    }

    fn encode(&self, signature: Option<&[u8; 64]>) -> Vec<u8> {
        let mut fields = self.header.fields();
        fields.push((ENC, cbor::bytes(&self.enc)));
        fields.push((CIPHERTEXT, cbor::bytes(&self.ciphertext)));
        if let Some(signature) = signature {
            fields.push((SIGNATURE, cbor::bytes(signature)));
        }
        envelope::encode(ENVELOPE_FORMAT, self.header.envelope_header(), fields)
    }
}

/// Szyfruje sekret `secret` (ziarno albo klucz prywatny secp256k1) do usługi kluczy z nagłówka.
/// Sprawdza, że nagłówek jest poprawny, a sekret daje klucz publiczny z nagłówka.
pub fn seal_envelope<R: CryptoRng + RngCore>(
    header: EnvelopeHeader,
    secret: &Zeroizing<[u8; KEY_BYTES]>,
    rng: &mut R,
) -> Result<UnsignedEnvelope, KeysError> {
    burned(|| seal_envelope_in(header, secret, rng))
}

/// [`seal_envelope`] w ramce, którą wołający czyści: klucz efemeryczny HPKE otwiera kopertę.
fn seal_envelope_in<R: CryptoRng + RngCore>(
    header: EnvelopeHeader,
    secret: &Zeroizing<[u8; KEY_BYTES]>,
    rng: &mut R,
) -> Result<UnsignedEnvelope, KeysError> {
    header.check()?;
    if !gives_public_key(&header, secret) {
        return Err(KeysError::SecretPublicKey);
    }
    let recipient = <Kem as hpke::Kem>::PublicKey::from_bytes(&header.recipient_key)
        .map_err(|_| KeysError::Field("recipient key"))?;
    let aad = envelope::encode(ENVELOPE_FORMAT, header.envelope_header(), header.fields());
    let (enc, ciphertext) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, Kem, R>(
        &OpModeS::Base,
        &recipient,
        ENVELOPE_SEAL,
        secret.as_ref(),
        &aad,
        rng,
    )
    .map_err(|_| KeysError::Field("recipient key"))?;
    let unsigned = UnsignedEnvelope {
        header,
        enc: enc.to_bytes().into(),
        ciphertext,
    };
    // Podpis ma stałą długość, więc koperta z dowolnym podpisem ma rozmiar koperty podpisanej.
    if unsigned.encode(Some(&[0; 64])).len() > ENVELOPE_FORMAT.most_bytes {
        return Err(KeysError::Field("size"));
    }
    Ok(unsigned)
}

fn gives_public_key(header: &EnvelopeHeader, secret: &Zeroizing<[u8; KEY_BYTES]>) -> bool {
    match &header.sealed {
        Sealed::ResourceSeed { public_key, .. } => {
            SeedRef::of(secret).public_key(&header.aura_chain_id) == *public_key
        }
        Sealed::ServiceSigning { public_key, .. } => SigningKey::from_slice(secret.as_ref())
            .is_ok_and(|key| {
                key.verifying_key().to_encoded_point(true).as_bytes() == public_key.as_slice()
            }),
    }
}

/// Przeczytana koperta: nagłówek sprawdzony z rodzajem, podpis jeszcze nie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadEnvelope {
    unsigned: UnsignedEnvelope,
    signature: [u8; 64],
}

/// Czyta kopertę z `bytes`: rozmiar, nagłówek FW-208 (wersja, zestaw 2), pola i ich zgodność z rodzajem.
pub fn read_envelope(bytes: &[u8]) -> Result<ReadEnvelope, KeysError> {
    let opened = envelope::decode(ENVELOPE_FORMAT, bytes)?.only(&[
        AURA_CHAIN,
        MIRRORBOARDS_CHAIN,
        ORGANIZATION,
        KIND,
        SUBJECT,
        LEASE,
        PLACE,
        PUBLIC_KEY,
        ANCHOR,
        RECIPIENT,
        RECIPIENT_KEY,
        CREATED_AT,
        ENC,
        CIPHERTEXT,
        SIGNATURE,
    ])?;
    let text =
        |key| -> Result<String, KeysError> { Ok(cbor::as_text(opened.required(key)?)?.to_owned()) };
    let uint = |key| -> Result<u64, KeysError> { Ok(cbor::as_uint(opened.required(key)?)?) };
    let kind = uint(KIND)?;
    let subject = uint(SUBJECT)?;
    let lease = text(LEASE)?;
    let place = text(PLACE)?;
    let public_key = cbor::as_bytes(opened.required(PUBLIC_KEY)?)?;
    let anchor = cbor::as_bytes(opened.required(ANCHOR)?)?;
    let sealed = match kind {
        1 => {
            if !lease.is_empty() || !place.is_empty() {
                return Err(KeysError::Field("resource seed"));
            }
            Sealed::ResourceSeed {
                public_key: public_key
                    .try_into()
                    .map_err(|_| KeysError::Field("public key"))?,
                anchor: anchor.try_into().map_err(|_| KeysError::Field("anchor"))?,
                resource: subject,
            }
        }
        2 if !anchor.is_empty() => return Err(KeysError::Field("anchor")),
        2 => {
            let holder = match (lease.is_empty(), place.is_empty()) {
                (false, true) => Holder::Lease(lease),
                (true, false) => Holder::Place(place),
                _ => return Err(KeysError::Field("holder")),
            };
            Sealed::ServiceSigning {
                service: subject,
                holder,
                public_key: public_key
                    .try_into()
                    .map_err(|_| KeysError::Field("public key"))?,
            }
        }
        _ => return Err(KeysError::Field("kind")),
    };
    let header = EnvelopeHeader {
        aura_chain_id: text(AURA_CHAIN)?,
        mirrorboards_chain_id: text(MIRRORBOARDS_CHAIN)?,
        organization: uint(ORGANIZATION)?,
        epoch: opened.header.epoch,
        sealed,
        recipient: uint(RECIPIENT)?,
        recipient_key: cbor::as_array(opened.required(RECIPIENT_KEY)?)?,
        created_at: uint(CREATED_AT)?,
    };
    header.check()?;
    let ciphertext = cbor::as_bytes(opened.required(CIPHERTEXT)?)?;
    if ciphertext.len() != KEY_BYTES + 16 {
        return Err(KeysError::Field("ciphertext"));
    }
    Ok(ReadEnvelope {
        unsigned: UnsignedEnvelope {
            header,
            enc: cbor::as_array(opened.required(ENC)?)?,
            ciphertext: ciphertext.to_vec(),
        },
        signature: cbor::as_array(opened.required(SIGNATURE)?)?,
    })
}

impl ReadEnvelope {
    /// Jawna część koperty.
    pub fn header(&self) -> &EnvelopeHeader {
        &self.unsigned.header
    }

    /// Sprawdza podpis kluczem tożsamości `organization_key` (33 bajty), który czytelnik wziął
    /// z łańcucha dla organizacji z nagłówka. Wysokie s to odmowa.
    pub fn verify(self, organization_key: &[u8]) -> Result<VerifiedEnvelope, KeysError> {
        let key = signing_public(organization_key).ok_or(KeysError::Signature)?;
        let signature = Signature::from_slice(&self.signature).map_err(|_| KeysError::Signature)?;
        key.verify(&self.unsigned.signed_message(), &signature)
            .map_err(|_| KeysError::Signature)?;
        Ok(VerifiedEnvelope(self.unsigned))
    }
}

/// Koperta z podpisem sprawdzonym kluczem organizacji.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEnvelope(UnsignedEnvelope);

impl VerifiedEnvelope {
    /// Jawna część koperty.
    pub fn header(&self) -> &EnvelopeHeader {
        &self.0.header
    }

    /// Otwiera sekret kluczem odbiorcy `recipient` (prywatny X25519 usługi kluczy) i sprawdza, że
    /// daje klucz publiczny z nagłówka.
    pub fn open(&self, recipient: &Zeroizing<[u8; KEY_BYTES]>) -> Result<Key32, KeysError> {
        burned(|| self.open_in(recipient))
    }

    /// [`VerifiedEnvelope::open`] w ramce, którą wołający czyści.
    fn open_in(&self, recipient: &Zeroizing<[u8; KEY_BYTES]>) -> Result<Key32, KeysError> {
        let header = &self.0.header;
        let private = <Kem as hpke::Kem>::PrivateKey::from_bytes(recipient.as_ref())
            .map_err(|_| KeysError::Recipient)?;
        let public: [u8; KEY_BYTES] = <Kem as hpke::Kem>::sk_to_pk(&private).to_bytes().into();
        if public != header.recipient_key {
            return Err(KeysError::Recipient);
        }
        let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(&self.0.enc)
            .map_err(|_| KeysError::Opens)?;
        let aad = envelope::encode(ENVELOPE_FORMAT, header.envelope_header(), header.fields());
        let secret = Zeroizing::new(
            hpke::single_shot_open::<AesGcm256, HkdfSha256, Kem>(
                &OpModeR::Base,
                &private,
                &enc,
                ENVELOPE_SEAL,
                &self.0.ciphertext,
                &aad,
            )
            .map_err(|_| KeysError::Opens)?,
        );
        if secret.len() != KEY_BYTES {
            return Err(KeysError::Opens);
        }
        let mut out = Zeroizing::new([0; KEY_BYTES]);
        out.copy_from_slice(&secret);
        let secret = out;
        if !gives_public_key(header, &secret) {
            return Err(KeysError::SecretPublicKey);
        }
        Ok(Key32::copy_of(&secret))
    }
}
