//! Format zapisu schowka XS3 (`aura.xs3.format.v1`, format 1, zestaw 1 z FW-209): kształt jawnej wersji
//! pliku ([`pb::Version`]) i wpisu nazwy ([`pb::NameEntry`]), bajty, które podpisuje klucz zapisu
//! epoki `w_e` ([`WriteKey`]), podpis, jego sprawdzenie kluczem `vk_e` z opisu zasobu, odwołanie
//! do wersji i skrót listy części. Jedna droga dla demona skarbca i łącznika komórki, którzy
//! podpisują, oraz dla każdego, kto czyta.
//!
//! | co | bajty |
//! |---|---|
//! | podpis wersji | Ed25519(`w_e`, [`XS3_VERSION_DOMAIN`] ‖ chain-id aury ‖ 0x00 ‖ kanoniczne bajty pól 1–13) |
//! | podpis wpisu nazwy | Ed25519(`w_e`, [`XS3_NAME_ENTRY_DOMAIN`] ‖ chain-id aury ‖ 0x00 ‖ kanoniczne bajty pól 1–9) |
//! | odwołanie do wersji | SHA-256([`VERSION_REF_DOMAIN`] ‖ kanoniczne bajty `Version` z podpisem) |
//! | skrót części | SHA-256([`PARTS_DOMAIN`] ‖ n u32 BE ‖ skróty n części) |
//!
//! Domeny podpisów kończą się bajtem 0x00, chain-id ma składnię [`is_chain_id`] (więc nie ma 0x00
//! i nie jest pusty), a po nim idzie 0x00
//! i bajty zaczynające się od pola `format`, więc różne wejścia dają różne podpisywane bajty.
//! Domeny odwołania i części nie mają 0x00 na końcu: po nich idą bajty jednej wiadomości albo pole
//! stałej długości. Żadna domena nie jest przedrostkiem innej.
//!
//! Podpis obejmuje schowek (`bucket`), epokę (`epoch`) i chain-id aury, więc podpis jednego schowka,
//! jednej epoki albo jednej aury nie przechodzi w innych, choć klucz zapisu nie zależy od numeru
//! schowka. Sprawdzający wybiera `vk_e` sam, z opisu zasobu według pola `epoch`, i podaje schowek,
//! o który prosił: wiadomość innego schowka to odmowa, zanim liczy się podpis ([`verify_version`]).
//! Dwa schowki z jednym ziarnem mają ten sam `vk_e`, więc bez tego porównania podpis jednego
//! przeszedłby pod drugim.
//!
//! Czego moduł nie sprawdza, bo nie zna stanu ani żądania: że `id` i `version` są tymi, o które
//! czytelnik prosił; że `format` jest formatem schowka z opisu; że `size` mieści się
//! w `BucketSpec.max_bytes`; łańcucha `previous`, granic epok, `description_version` wobec opisu,
//! manifestu ani części. To robi biblioteka schowka.

use buffa::{DecodeError, DecodeOptions, Message};
use sha2::{Digest, Sha256};

use crate::chain_id::{MAX_CHAIN_ID_BYTES, is_chain_id};
use crate::keys::WriteKey;
use crate::proto::aura::xs3::format::v1 as pb;
use crate::resource::description::{Key, MAX_KEY_VERSION};

/// Format schowka, który zna ten moduł.
pub const FORMAT: u32 = 1;

/// Zestaw z rejestru FW-209, jedyny w formacie 1.
pub const SUITE: u32 = 1;

/// Domena podpisu wersji pliku, z bajtem 0x00 na końcu.
pub const XS3_VERSION_DOMAIN: &[u8] = b"aura/xs3/version/v1\0";

/// Domena podpisu wpisu nazwy, z bajtem 0x00 na końcu.
pub const XS3_NAME_ENTRY_DOMAIN: &[u8] = b"aura/xs3/name-entry/v1\0";

/// Domena odwołania do wersji ([`version_ref`]).
pub const VERSION_REF_DOMAIN: &[u8] = b"aura/xs3/version-ref/v1";

/// Domena skrótu listy części ([`parts_digest`]).
pub const PARTS_DOMAIN: &[u8] = b"aura/xs3/parts/v1";

/// Bajty treści w jednej części (960 KiB); ostatnia część może mieć mniej.
pub const PART_BYTES: u64 = 983_040;

/// Najwięcej kanonicznych bajtów wersji, wpisu nazwy i ich ciał, z podpisem.
pub const MAX_VERSION_BYTES: usize = 1024;

/// Najwięcej bajtów treści jednej wersji.
pub const MAX_SIZE: u64 = 1 << 40;

/// Długość szyfrogramu manifestu.
pub const MANIFEST_BYTES: usize = 304;

/// Długość szyfrogramu rekordu nazwy.
pub const SEALED_BYTES: usize = 336;

/// Długość identyfikatora pliku.
pub const ID_BYTES: usize = 32;

/// Długość soli wysłania.
pub const SALT_BYTES: usize = 32;

/// Długość skrótu: odwołania (`previous`) i skrótu części (`parts_digest`).
pub const DIGEST_BYTES: usize = 32;

/// Długość nonce rekordu nazwy.
pub const NONCE_BYTES: usize = 12;

/// Długość znacznika nazwy.
pub const TAG_BYTES: usize = 32;

/// Długość podpisu Ed25519.
pub const SIGNATURE_BYTES: usize = 64;

/// Bajt klucza pola `format` (pole 1, varint): pierwszy bajt kanonicznej wiadomości.
const FORMAT_TAG: u8 = 0x08;

/// Bajty pola `signature` z 64 bajtami podpisu: klucz, długość i podpis.
const SIGNATURE_FIELD_BYTES: usize = 2 + SIGNATURE_BYTES;

/// Odmowa formatu. [`Xs3Error::code`] to nazwa odmowy, wspólna dla wszystkich czytelników.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Xs3Error {
    /// Więcej niż [`MAX_VERSION_BYTES`] bajtów, przed dekodowaniem albo z podpisem.
    #[error("the message has more than {MAX_VERSION_BYTES} bytes")]
    TooLarge,
    /// Format inny niż [`FORMAT`] albo brak pola `format` na początku.
    #[error("the message is not of the format {FORMAT}")]
    UnknownFormat,
    /// Zestaw inny niż [`SUITE`].
    #[error("the message is not of the suite {SUITE}")]
    UnknownSuite,
    /// Pole nieznane formatowi albo pole znane z innym typem zapisu.
    #[error("the message has a field its format does not know")]
    UnknownField,
    /// Bajty, które nie są wiadomością protobuf.
    #[error("the message is not a protobuf message: {0}")]
    Malformed(DecodeError),
    /// Inne bajty niż postać kanoniczna tej samej wiadomości.
    #[error("the message is not in its canonical form")]
    NonCanonical,
    /// Chain-id aury poza składnią [`is_chain_id`].
    #[error("the aura chain-id is not 1 to {MAX_CHAIN_ID_BYTES} characters a-z, 0-9 and -")]
    ChainId,
    /// Pole wersji poza swoim kształtem; nazwa pola.
    #[error("the field {0} of the version is out of its shape")]
    VersionShape(&'static str),
    /// Liczba części inna niż max(1, ⌈size / [`PART_BYTES`]⌉), albo lista części bez części.
    #[error("the number of parts is not the one of the size")]
    VersionParts,
    /// Wersja innego schowka niż ten, o który prosi sprawdzający.
    #[error("the version is of another bucket than the one asked for")]
    VersionPlace,
    /// Wersja bez podpisu, z epoką bez klucza zapisu w opisie albo z podpisem, który nie przechodzi.
    #[error("the version has no valid signature of the write key of its epoch")]
    VersionSignature,
    /// Pole wpisu nazwy poza swoim kształtem albo podpis (`signature`), który nie przechodzi.
    #[error("the field {0} of the name entry is out of its shape or does not verify")]
    NameEntry(&'static str),
    /// Numer wpisu nazwy inny niż następny po numerze bieżącego wpisu tego pliku.
    #[error("the name entry does not have the next number after {current}")]
    NameRevision {
        /// Numer bieżącego wpisu; 0, gdy pliku nie ma. Po `u64::MAX` nie ma następnego.
        current: u64,
    },
}

impl Xs3Error {
    /// Nazwa odmowy.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::UnknownFormat => "unknown_format",
            Self::UnknownSuite => "unknown_suite",
            Self::UnknownField => "unknown_field",
            Self::Malformed(_) => "malformed",
            Self::NonCanonical => "non_canonical",
            Self::ChainId => "chain_id",
            Self::VersionShape(_) => "version_shape",
            Self::VersionParts => "version_parts",
            Self::VersionPlace => "version_place",
            Self::VersionSignature => "version_signature",
            Self::NameEntry(_) => "name_entry",
            Self::NameRevision { .. } => "name_revision",
        }
    }
}

impl pb::Version {
    /// Wersja z ciała `body` ze schowkiem `bucket` i epoką `epoch`: pola przepisane jeden do
    /// jednego, `signature` puste. Pól nieznanych ciała nie przenosi; odmawia ich
    /// [`check_body_version`].
    pub fn from_body(body: &pb::VersionBody, bucket: u64, epoch: u64) -> Self {
        Self {
            format: body.format,
            suite: body.suite,
            bucket,
            id: body.id.clone(),
            version: body.version,
            epoch,
            description_version: body.description_version,
            previous: body.previous.clone(),
            salt: body.salt.clone(),
            size: body.size,
            parts: body.parts,
            parts_digest: body.parts_digest.clone(),
            manifest: body.manifest.clone(),
            ..Default::default()
        }
    }
}

impl pb::NameEntry {
    /// Wpis nazwy z ciała `body` ze schowkiem `bucket` i epoką `epoch`: pola przepisane jeden do
    /// jednego, `signature` puste. Pól nieznanych ciała nie przenosi; odmawia ich
    /// [`check_body_name_entry`].
    pub fn from_body(body: &pb::NameEntryBody, bucket: u64, epoch: u64) -> Self {
        Self {
            format: body.format,
            suite: body.suite,
            bucket,
            id: body.id.clone(),
            epoch,
            tag: body.tag.clone(),
            nonce: body.nonce.clone(),
            sealed: body.sealed.clone(),
            revision: body.revision,
            ..Default::default()
        }
    }
}

/// Odmawia ciała wersji z polami nieznanymi (także 3, 6 i 14, które wpisuje podpisujący), gdy
/// ciało przyszło już zdekodowane w żądaniu. Kształtu nie sprawdza: to robi [`check_version`] po
/// [`pb::Version::from_body`].
pub fn check_body_version(body: &pb::VersionBody) -> Result<(), Xs3Error> {
    known(&body.__buffa_unknown_fields)
}

/// Odmawia ciała wpisu nazwy z polami nieznanymi (także 3, 5 i 10), jak [`check_body_version`].
pub fn check_body_name_entry(body: &pb::NameEntryBody) -> Result<(), Xs3Error> {
    known(&body.__buffa_unknown_fields)
}

/// Ciało wersji z bajtów: długość, format, ścisłe dekodowanie i postać kanoniczna, jak
/// [`decode_version`]. Kształtu nie sprawdza.
pub fn decode_body_version(bytes: &[u8]) -> Result<pb::VersionBody, Xs3Error> {
    strict(bytes)
}

/// Ciało wpisu nazwy z bajtów, jak [`decode_body_version`].
pub fn decode_body_name_entry(bytes: &[u8]) -> Result<pb::NameEntryBody, Xs3Error> {
    strict(bytes)
}

/// Kształt wersji, wspólny dla podpisującego (przed podpisem) i czytelnika (po dekodowaniu):
/// format i zestaw znane, schowek od 1, `id` 32 bajty, wersja od 1, epoka od 1 do
/// [`MAX_KEY_VERSION`], `description_version` od 1, `previous` puste dokładnie przy wersji 1,
/// inaczej 32 bajty, sól 32 bajty, `size` najwyżej [`MAX_SIZE`], `parts` = max(1, ⌈size /
/// [`PART_BYTES`]⌉), `parts_digest` 32 bajty, manifest [`MANIFEST_BYTES`], podpis pusty albo
/// 64 bajty, bez pól nieznanych, a kanoniczne bajty z 64-bajtowym podpisem najwyżej
/// [`MAX_VERSION_BYTES`].
pub fn check_version(version: &pb::Version) -> Result<(), Xs3Error> {
    known(&version.__buffa_unknown_fields)?;
    registered(version.format, version.suite)?;
    let shape = Xs3Error::VersionShape;
    if version.bucket == 0 {
        return Err(shape("bucket"));
    }
    if version.id.len() != ID_BYTES {
        return Err(shape("id"));
    }
    if version.version == 0 {
        return Err(shape("version"));
    }
    if !epoch(version.epoch) {
        return Err(shape("epoch"));
    }
    if version.description_version == 0 {
        return Err(shape("description_version"));
    }
    let previous = if version.version == 1 {
        0
    } else {
        DIGEST_BYTES
    };
    if version.previous.len() != previous {
        return Err(shape("previous"));
    }
    if version.salt.len() != SALT_BYTES {
        return Err(shape("salt"));
    }
    if version.size > MAX_SIZE {
        return Err(shape("size"));
    }
    if parts(version.size) != Some(version.parts) {
        return Err(Xs3Error::VersionParts);
    }
    if version.parts_digest.len() != DIGEST_BYTES {
        return Err(shape("parts_digest"));
    }
    if version.manifest.len() != MANIFEST_BYTES {
        return Err(shape("manifest"));
    }
    if !signature(&version.signature) {
        return Err(shape("signature"));
    }
    signed_size(version, &version.signature)
}

/// Kształt wpisu nazwy, wspólny jak [`check_version`]: format i zestaw znane, schowek od 1, `id`
/// 32 bajty, epoka od 1 do [`MAX_KEY_VERSION`], znacznik 32 bajty, nonce 12, szyfrogram rekordu
/// [`SEALED_BYTES`], numer od 1, podpis pusty albo 64 bajty, bez pól nieznanych, a kanoniczne
/// bajty z 64-bajtowym podpisem najwyżej [`MAX_VERSION_BYTES`].
pub fn check_name_entry(entry: &pb::NameEntry) -> Result<(), Xs3Error> {
    known(&entry.__buffa_unknown_fields)?;
    registered(entry.format, entry.suite)?;
    let shape = Xs3Error::NameEntry;
    if entry.bucket == 0 {
        return Err(shape("bucket"));
    }
    if entry.id.len() != ID_BYTES {
        return Err(shape("id"));
    }
    if !epoch(entry.epoch) {
        return Err(shape("epoch"));
    }
    if entry.tag.len() != TAG_BYTES {
        return Err(shape("tag"));
    }
    if entry.nonce.len() != NONCE_BYTES {
        return Err(shape("nonce"));
    }
    if entry.sealed.len() != SEALED_BYTES {
        return Err(shape("sealed"));
    }
    if entry.revision == 0 {
        return Err(shape("revision"));
    }
    if !signature(&entry.signature) {
        return Err(shape("signature"));
    }
    signed_size(entry, &entry.signature)
}

/// Numer wpisu nazwy, który staje po wpisie o numerze `current` (0, gdy plik nie ma wpisu).
pub fn next_name_revision(current: u64) -> Result<u64, Xs3Error> {
    current
        .checked_add(1)
        .ok_or(Xs3Error::NameRevision { current })
}

/// Czy wpis `next` staje po `current`, bieżącym wpisie pliku (`None`, gdy go nie ma): ten sam
/// schowek i plik, epoka nie niższa i numer z [`next_name_revision`]. Licznik jest jeden na plik
/// przez wszystkie epoki. Kształtu ani podpisu żadnego z wpisów nie sprawdza.
pub fn check_name_successor(
    current: Option<&pb::NameEntry>,
    next: &pb::NameEntry,
) -> Result<(), Xs3Error> {
    let mut number = 0;
    if let Some(current) = current {
        if next.bucket != current.bucket {
            return Err(Xs3Error::NameEntry("bucket"));
        }
        if next.id != current.id {
            return Err(Xs3Error::NameEntry("id"));
        }
        if next.epoch < current.epoch {
            return Err(Xs3Error::NameEntry("epoch"));
        }
        number = current.revision;
    }
    if next.revision != next_name_revision(number)? {
        return Err(Xs3Error::NameRevision { current: number });
    }
    Ok(())
}

/// Bajty, które podpisuje klucz zapisu: [`XS3_VERSION_DOMAIN`] ‖ chain-id aury ‖ 0x00 ‖
/// kanoniczne bajty wersji bez pola `signature`. Kształtu nie sprawdza.
pub fn signed_bytes_version(
    aura_chain_id: &str,
    version: &pb::Version,
) -> Result<Vec<u8>, Xs3Error> {
    let unsigned = pb::Version {
        signature: Vec::new(),
        ..version.clone()
    };
    signed_bytes(XS3_VERSION_DOMAIN, aura_chain_id, &unsigned)
}

/// Bajty, które podpisuje klucz zapisu: [`XS3_NAME_ENTRY_DOMAIN`] ‖ chain-id aury ‖ 0x00 ‖
/// kanoniczne bajty wpisu bez pola `signature`. Kształtu nie sprawdza.
pub fn signed_bytes_name_entry(
    aura_chain_id: &str,
    entry: &pb::NameEntry,
) -> Result<Vec<u8>, Xs3Error> {
    let unsigned = pb::NameEntry {
        signature: Vec::new(),
        ..entry.clone()
    };
    signed_bytes(XS3_NAME_ENTRY_DOMAIN, aura_chain_id, &unsigned)
}

/// Podpisuje wersję kluczem `key` na aurze `aura_chain_id`: sprawdza kształt ([`check_version`]),
/// liczy podpisywane bajty i wpisuje podpis w `signature` (nadpisuje poprzedni). Zwraca podpisane
/// bajty. Przy odmowie wersja zostaje bez zmian.
pub fn sign_version(
    key: &WriteKey,
    aura_chain_id: &str,
    version: &mut pb::Version,
) -> Result<Vec<u8>, Xs3Error> {
    check_version(version)?;
    let bytes = signed_bytes_version(aura_chain_id, version)?;
    version.signature = key.sign(&bytes).to_vec();
    Ok(bytes)
}

/// Podpisuje wpis nazwy, jak [`sign_version`].
pub fn sign_name_entry(
    key: &WriteKey,
    aura_chain_id: &str,
    entry: &mut pb::NameEntry,
) -> Result<Vec<u8>, Xs3Error> {
    check_name_entry(entry)?;
    let bytes = signed_bytes_name_entry(aura_chain_id, entry)?;
    entry.signature = key.sign(&bytes).to_vec();
    Ok(bytes)
}

/// Wersja z bajtów z zewnątrz: najwyżej [`MAX_VERSION_BYTES`] bajtów przed dekodowaniem, format
/// z pierwszego pola przed pełnym dekodowaniem ([`Xs3Error::UnknownFormat`], nigdy
/// [`Xs3Error::UnknownField`]), ścisłe dekodowanie, ponowne kodowanie równe wejściu, kształt
/// ([`check_version`]) i podpis 64 bajty. Podpisu nie sprawdza: to [`verify_version`].
pub fn decode_version(bytes: &[u8]) -> Result<pb::Version, Xs3Error> {
    let version: pb::Version = strict(bytes)?;
    check_version(&version)?;
    if version.signature.is_empty() {
        return Err(Xs3Error::VersionSignature);
    }
    Ok(version)
}

/// Wpis nazwy z bajtów z zewnątrz, jak [`decode_version`].
pub fn decode_name_entry(bytes: &[u8]) -> Result<pb::NameEntry, Xs3Error> {
    let entry: pb::NameEntry = strict(bytes)?;
    check_name_entry(&entry)?;
    if entry.signature.is_empty() {
        return Err(Xs3Error::NameEntry("signature"));
    }
    Ok(entry)
}

/// Sprawdza wersję schowka `bucket`: kształt ([`check_version`]), schowek wersji równy `bucket`
/// ([`Xs3Error::VersionPlace`]) i podpis kluczem zapisu epoki `version.epoch` z klucza zasobu
/// `key` (opisu ze skrótem z wpisu) na aurze `aura_chain_id`, według ZIP-215. Epoka powyżej
/// `key.version` nie ma klucza i daje odmowę. Wołający nie podaje klucza zapisu.
pub fn verify_version(
    aura_chain_id: &str,
    key: &Key,
    bucket: u64,
    version: &pb::Version,
) -> Result<(), Xs3Error> {
    check_version(version)?;
    if version.bucket != bucket {
        return Err(Xs3Error::VersionPlace);
    }
    let bytes = signed_bytes_version(aura_chain_id, version)?;
    verify(key, version.epoch, &bytes, &version.signature).ok_or(Xs3Error::VersionSignature)
}

/// Sprawdza wpis nazwy schowka `bucket`, jak [`verify_version`]; wpis innego schowka to
/// [`Xs3Error::NameEntry`] z polem `bucket`.
pub fn verify_name_entry(
    aura_chain_id: &str,
    key: &Key,
    bucket: u64,
    entry: &pb::NameEntry,
) -> Result<(), Xs3Error> {
    check_name_entry(entry)?;
    if entry.bucket != bucket {
        return Err(Xs3Error::NameEntry("bucket"));
    }
    let bytes = signed_bytes_name_entry(aura_chain_id, entry)?;
    verify(key, entry.epoch, &bytes, &entry.signature).ok_or(Xs3Error::NameEntry("signature"))
}

/// Odwołanie do wersji: SHA-256([`VERSION_REF_DOMAIN`] ‖ `bytes`), gdzie `bytes` to kanoniczne
/// bajty wersji z podpisem.
pub fn version_ref(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(VERSION_REF_DOMAIN);
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Liczba części wersji o `size` bajtach: max(1, ⌈size / [`PART_BYTES`]⌉); `None` ponad
/// [`MAX_SIZE`].
pub fn parts(size: u64) -> Option<u32> {
    if size > MAX_SIZE {
        return None;
    }
    u32::try_from(size.div_ceil(PART_BYTES).max(1)).ok()
}

/// Skrót listy części: SHA-256([`PARTS_DOMAIN`] ‖ n u32 BE ‖ skróty szyfrogramów części po kolei).
/// Bez części albo ponad `u32::MAX` części: [`Xs3Error::VersionParts`].
pub fn parts_digest(digests: &[[u8; 32]]) -> Result<[u8; 32], Xs3Error> {
    let count = u32::try_from(digests.len()).map_err(|_| Xs3Error::VersionParts)?;
    if count == 0 {
        return Err(Xs3Error::VersionParts);
    }
    let mut hasher = Sha256::new();
    hasher.update(PARTS_DOMAIN);
    hasher.update(count.to_be_bytes());
    for digest in digests {
        hasher.update(digest);
    }
    Ok(hasher.finalize().into())
}

/// Pola nieznane to odmowa.
fn known(fields: &buffa::UnknownFields) -> Result<(), Xs3Error> {
    if fields.is_empty() {
        Ok(())
    } else {
        Err(Xs3Error::UnknownField)
    }
}

/// Format i zestaw z rejestru.
fn registered(format: u32, suite: u32) -> Result<(), Xs3Error> {
    if format != FORMAT {
        return Err(Xs3Error::UnknownFormat);
    }
    if suite != SUITE {
        return Err(Xs3Error::UnknownSuite);
    }
    Ok(())
}

/// Epoka od 1 do [`MAX_KEY_VERSION`].
fn epoch(epoch: u64) -> bool {
    (1..=MAX_KEY_VERSION).contains(&epoch)
}

/// Podpis pusty albo 64 bajty.
fn signature(signature: &[u8]) -> bool {
    signature.is_empty() || signature.len() == SIGNATURE_BYTES
}

/// Kanoniczne bajty `message` z 64-bajtowym podpisem mieszczą się w [`MAX_VERSION_BYTES`]; pole
/// podpisu (puste albo 64 bajty) wlicza się, jakby miało 64 bajty.
///
/// Dziś to obrona na zapas: przy pełnym kształcie największa wersja ma ok. 559 B, a wpis nazwy ok.
/// 515 B (pola stałej długości, varinty `u64::MAX`, `size` 2^40), więc tej odmowy nie da się
/// osiągnąć, a jej mutanty są równoważne. Test wektora krawędzi pilnuje zapasu: pole, które go
/// przekroczy, ożywi ten limit.
fn signed_size(message: &impl Message, signature: &[u8]) -> Result<(), Xs3Error> {
    let mut size = message.encoded_len() as usize;
    if signature.is_empty() {
        size += SIGNATURE_FIELD_BYTES;
    }
    if size > MAX_VERSION_BYTES {
        return Err(Xs3Error::TooLarge);
    }
    Ok(())
}

/// `domain` ‖ chain-id ‖ 0x00 ‖ kanoniczne bajty `message`.
fn signed_bytes(
    domain: &[u8],
    aura_chain_id: &str,
    message: &impl Message,
) -> Result<Vec<u8>, Xs3Error> {
    if !is_chain_id(aura_chain_id) {
        return Err(Xs3Error::ChainId);
    }
    let mut bytes = Vec::with_capacity(domain.len() + aura_chain_id.len() + 1 + 1024);
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(aura_chain_id.as_bytes());
    bytes.push(0);
    message.encode(&mut bytes);
    Ok(bytes)
}

/// Podpis `signature` bajtów `bytes` kluczem zapisu epoki `epoch` z `key`, według ZIP-215.
fn verify(key: &Key, epoch: u64, bytes: &[u8], signature: &[u8]) -> Option<()> {
    let public = key.write_key(epoch)?;
    let signature: [u8; SIGNATURE_BYTES] = signature.try_into().ok()?;
    let public = ed25519_consensus::VerificationKey::try_from(*public).ok()?;
    public
        .verify(&ed25519_consensus::Signature::from(signature), bytes)
        .ok()
}

/// Wiadomość formatu z bajtów z zewnątrz: najwyżej [`MAX_VERSION_BYTES`], pole `format` pierwsze
/// i równe [`FORMAT`], potem ścisłe dekodowanie bez pól nieznanych (pole znane z innym typem
/// zapisu to też pole nieznane, jak w protobuf-go) i ponowne kodowanie równe wejściu.
fn strict<M: Message>(bytes: &[u8]) -> Result<M, Xs3Error> {
    if bytes.len() > MAX_VERSION_BYTES {
        return Err(Xs3Error::TooLarge);
    }
    if first_format(bytes) != Some(u64::from(FORMAT)) {
        return Err(Xs3Error::UnknownFormat);
    }
    let message = DecodeOptions::new()
        .with_recursion_limit(0)
        .with_unknown_field_limit(0)
        .decode_from_slice::<M>(bytes)
        .map_err(|error| match error {
            DecodeError::UnknownFieldLimitExceeded | DecodeError::WireTypeMismatch { .. } => {
                Xs3Error::UnknownField
            }
            error => Xs3Error::Malformed(error),
        })?;
    if message.encode_to_vec() != bytes {
        return Err(Xs3Error::NonCanonical);
    }
    Ok(message)
}

/// Wartość pola `format`, gdy bajty zaczynają się od niego; `None`, gdy zaczynają się od czego
/// innego albo gdy varint jest ucięty lub dłuższy niż 10 bajtów: takiego formatu nie da się
/// odczytać, więc to też nieznany format.
fn first_format(bytes: &[u8]) -> Option<u64> {
    let (&tag, rest) = bytes.split_first()?;
    if tag != FORMAT_TAG {
        return None;
    }
    let mut value = 0u64;
    for (index, &byte) in rest.iter().take(10).enumerate() {
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}
