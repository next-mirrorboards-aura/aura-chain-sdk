//! Opis zasobu wspólnej usługi (`aura.resource.v1.Description`, FW-326): jedyny dekoder dla kitu,
//! demona skarbca, usługi kluczy i `x`.
//!
//! Opis trzyma usługa, a wpis zasobu na łańcuchu ma jego skrót ([`Description::digest`]). Każdy, kto
//! czyta role, nazwę albo klucz, bierze je z opisu, którego skrót zgadza się ze skrótem z wpisu
//! przeczytanego z dowodem. Dekoder przyjmuje tylko postać kanoniczną (pola w kolejności numerów,
//! bez powtórzeń, bez wartości domyślnych, najkrótsze liczby, bez pól nieznanych), więc jeden opis
//! ma jeden skrót.
//!
//! Dekoder sprawdza kształt opisu. Zgodność z typem z katalogu (role zadeklarowane, klucz tylko
//! przy typie z kluczem) sprawdza [`Description::fits`], a pola typu (`spec`) dekoder typu.

use buffa::{DecodeError, DecodeOptions, Message};
use curve25519_dalek::edwards::CompressedEdwardsY;
use sha2::{Digest, Sha256};

use crate::proto::aura::resource::v1 as pb;

/// Domena skrótu opisu: SHA-256(domena || kanoniczne bajty).
pub const DOMAIN: &str = "aura/resource/description/v1";

/// Najwięcej bajtów opisu.
pub const MAX_DESCRIPTION_BYTES: usize = 4096;

/// Najwięcej ról w opisie.
pub const MAX_ROLES: usize = 16;

/// Najwięcej członków we wszystkich rolach opisu razem.
pub const MAX_MEMBERS: usize = 256;

/// Najdłuższa nazwa zasobu w znakach.
pub const MAX_NAME_LENGTH: usize = 63;

/// Najdłuższa nazwa roli w znakach.
pub const MAX_ROLE_LENGTH: usize = 32;

/// Długość soli w bajtach.
pub const SALT_BYTES: usize = 32;

/// Długość klucza publicznego X25519 w bajtach.
pub const PUBLIC_KEY_BYTES: usize = 32;

/// Długość klucza sprawdzania podpisów zapisu (Ed25519) w bajtach.
pub const WRITE_KEY_BYTES: usize = 32;

/// Najwyższa epoka klucza: granica wymian do czasu przewijania zawinięć.
pub const MAX_KEY_VERSION: u64 = 16;

/// Role wbudowane, których opis nie nadaje: każdy wpuszczony dzwoniący i właściciel z wpisu.
pub const BUILT_IN_ROLES: [&str; 2] = ["anyone", "owner"];

/// Głębokość schematu: `Description` → `Role` albo `Key`, jak w `aura-policy`. Głębiej schodzą
/// tylko grupy w polach nieznanych, a te dekoder odrzuca, zanim w nie zejdzie.
const RECURSION_LIMIT: u32 = 1;

/// Pamięć elementów list, jaką może zająć dekodowanie. Element zajmuje na wejściu co najmniej
/// 1 bajt (członek roli) albo 2 (rola albo klucz zapisu: tag i długość), a w pamięci 8 (członek),
/// `size_of::<Vec<u8>>()` (klucz zapisu, 24 B) albo `size_of::<Role>()` (rola, poniżej 128 B),
/// więc 4096 bajtów to najwyżej 2048 ról × 128 B = 256 KiB. Granica 512 KiB leży nad tym: żadne
/// wejście w granicy rozmiaru jej nie przekracza, `memory` nie zachodzi, a dekoder w innym
/// języku daje na każdym wejściu ten sam kod, jak w `aura-policy` (FW-71). Zostaje jako
/// zabezpieczenie, gdyby zmieniły się typy.
const ELEMENT_MEMORY_LIMIT: usize = 512 << 10;

/// Opis zasobu po sprawdzeniu kształtu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Description {
    name: String,
    roles: Vec<Role>,
    key: Option<Key>,
    salt: [u8; SALT_BYTES],
    spec: Vec<u8>,
    catalog_version: u64,
    digest: [u8; 32],
}

/// Rola w zasobie i tożsamości, które ją mają.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    /// Nazwa roli zadeklarowana przy typie.
    pub name: String,
    /// Numery tożsamości, ściśle rosnąco, bez zera, co najmniej jeden.
    pub members: Vec<u64>,
}

/// Klucz zasobu: bieżąca epoka z kluczem publicznym i klucze zapisu wszystkich epok.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// Epoka, od 1 do [`MAX_KEY_VERSION`].
    pub version: u64,
    /// Klucz publiczny X25519 bieżącej epoki.
    pub public_key: [u8; PUBLIC_KEY_BYTES],
    /// Klucze sprawdzania podpisów zapisu (Ed25519) epok od 1 do `version`: indeks = epoka − 1.
    pub write_keys: Vec<[u8; WRITE_KEY_BYTES]>,
}

impl Key {
    /// Klucz zapisu epoki `epoch`; `None` poza epokami od 1 do `version`.
    pub fn write_key(&self, epoch: u64) -> Option<&[u8; WRITE_KEY_BYTES]> {
        if epoch > self.version {
            return None;
        }
        let index = usize::try_from(epoch.checked_sub(1)?).ok()?;
        self.write_keys.get(index)
    }

    /// Czy ten klucz może następować po kluczu `previous` w kolejnej wersji opisu: w tej samej
    /// epoce cały klucz jest ten sam, a w wyższej klucze zapisu `previous` są przedrostkiem tych
    /// kluczy. Inaczej ten, kto składa opis, podmieniłby stary klucz zapisu i podpisał nim
    /// podrobioną starą wersję albo w tej samej epoce podmieniłby klucz publiczny i odczytał to,
    /// co ktoś do niego zaszyfruje. Sprawdzają to strony bez ziarna; skarbiec liczy klucze z ziarna.
    pub fn continues(&self, previous: &Key) -> bool {
        match self.version.cmp(&previous.version) {
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => self == previous,
            std::cmp::Ordering::Greater => self.write_keys.starts_with(&previous.write_keys),
        }
    }
}

/// Odmowa opisu. [`DescriptionError::code`] to nazwa odmowy, wspólna dla wszystkich czytelników.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DescriptionError {
    /// Więcej niż [`MAX_DESCRIPTION_BYTES`] bajtów.
    #[error("the description has more than {MAX_DESCRIPTION_BYTES} bytes")]
    TooLarge,
    /// Pole nieznane formatowi `v1` albo pole znane z innym typem zapisu.
    #[error("the description has a field the format v1 does not know")]
    UnknownField,
    /// Elementy powtarzane zajęłyby za dużo pamięci.
    #[error("the description takes too much memory to read")]
    Memory,
    /// Bajty, które nie są wiadomością protobuf.
    #[error("the description is not a protobuf message: {0}")]
    Malformed(DecodeError),
    /// Inne bajty niż postać kanoniczna tego samego opisu.
    #[error("the description is not in its canonical form")]
    NonCanonical,
    /// Nazwa zasobu poza `[a-z0-9-]{1,63}` albo z myślnikiem na brzegu.
    #[error(
        "the name of the resource is not 1 to 63 characters [a-z0-9-] without a hyphen at either end"
    )]
    Name,
    /// Więcej niż [`MAX_ROLES`] ról.
    #[error("the description has more than {MAX_ROLES} roles")]
    RolesCount,
    /// Role nie są ściśle rosnąco po nazwie.
    #[error("the roles are not in strictly ascending order of their names")]
    RolesOrder,
    /// Nazwa roli poza `[a-z][a-z0-9-]{0,31}`.
    #[error("the role {0:?} is not 1 to 32 characters [a-z0-9-] starting with a letter")]
    RoleName(String),
    /// Rola wbudowana w opisie.
    #[error("the role {0} is built in and no description gives it")]
    RoleReserved(String),
    /// Rola bez członków.
    #[error("the role {0} has no members")]
    RoleEmpty(String),
    /// Członkowie roli nie są ściśle rosnąco albo jest wśród nich zero.
    #[error("the members of the role {0} are not nonzero numbers in strictly ascending order")]
    MembersOrder(String),
    /// Więcej niż [`MAX_MEMBERS`] członków razem.
    #[error("the roles have more than {MAX_MEMBERS} members together")]
    MembersCount,
    /// Klucz z epoką zero albo wyższą niż [`MAX_KEY_VERSION`].
    #[error("the key has the version 0 or a version above {MAX_KEY_VERSION}")]
    KeyVersion,
    /// Klucz publiczny innej długości niż 32 bajty.
    #[error("the public key of the resource does not have {PUBLIC_KEY_BYTES} bytes")]
    KeyPublic,
    /// Liczba kluczy zapisu inna niż epoka klucza.
    #[error("the key of version {0} has not one write key for each of its epochs")]
    KeyWriteKeys(u64),
    /// Klucz zapisu epoki, który nie jest kanonicznym punktem Ed25519 rzędu pierwszego
    /// o 32 bajtach.
    #[error("the write key of epoch {0} is not a canonical Ed25519 point of prime order")]
    KeyWriteKey(u64),
    /// Zasób przenaszalny; dziś żaden nie jest.
    #[error("the resource is transferable, and no resource is yet")]
    Transferable,
    /// Sól innej długości niż 32 bajty.
    #[error("the salt does not have {SALT_BYTES} bytes")]
    Salt,
    /// Wersja katalogu zero albo brak wersji.
    #[error("the description names no version of the catalog")]
    CatalogVersion,
    /// Rola, której typ nie deklaruje.
    #[error("the type does not declare the role {0}")]
    RoleUndeclared(String),
    /// Klucz przy typie bez klucza albo brak klucza przy typie z kluczem.
    #[error("the type {} a key, and the description {}", if .0.keyed() { "has" } else { "has no" }, if .0.keyed() { "has none" } else { "has one" })]
    KeyKind(KeyHolder),
}

/// Kto trzyma klucz zasobu typu, jak go deklaruje wpis katalogu typu. Opis ma klucz (z kluczami
/// zapisu każdej epoki) dokładnie przy [`KeyHolder::Cell`] i [`KeyHolder::Service`]; komórka
/// dostaje klucze zasobu tylko przy [`KeyHolder::Cell`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyHolder {
    /// Zasób bez klucza.
    None,
    /// Klucz dostaje komórka usługi z rolą w opisie.
    Cell,
    /// Klucz dostaje usługa zasobu, nigdy komórka.
    Service,
}

impl KeyHolder {
    /// Czy opis zasobu tego typu ma klucz.
    pub fn keyed(self) -> bool {
        match self {
            Self::None => false,
            Self::Cell | Self::Service => true,
        }
    }
}

impl DescriptionError {
    /// Nazwa odmowy.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::UnknownField => "unknown_field",
            Self::Memory => "memory",
            Self::Malformed(_) => "malformed",
            Self::NonCanonical => "non_canonical",
            Self::Name => "name",
            Self::RolesCount => "roles_count",
            Self::RolesOrder => "roles_order",
            Self::RoleName(_) => "role_name",
            Self::RoleReserved(_) => "role_reserved",
            Self::RoleEmpty(_) => "role_empty",
            Self::MembersOrder(_) => "members_order",
            Self::MembersCount => "members_count",
            Self::KeyVersion => "key_version",
            Self::KeyPublic => "key_public",
            Self::KeyWriteKeys(_) => "key_write_keys",
            Self::KeyWriteKey(_) => "key_write_key",
            Self::Transferable => "transferable",
            Self::Salt => "salt",
            Self::CatalogVersion => "catalog_version",
            Self::RoleUndeclared(_) => "role_undeclared",
            Self::KeyKind(_) => "key_kind",
        }
    }
}

impl Description {
    /// Czyta opis z bajtów `aura.resource.v1.Description` i sprawdza jego kształt.
    pub fn decode(bytes: &[u8]) -> Result<Self, DescriptionError> {
        if bytes.len() > MAX_DESCRIPTION_BYTES {
            return Err(DescriptionError::TooLarge);
        }
        let message = DecodeOptions::new()
            .with_recursion_limit(RECURSION_LIMIT)
            .with_element_memory_limit(ELEMENT_MEMORY_LIMIT)
            .with_unknown_field_limit(0)
            .decode_from_slice::<pb::Description>(bytes)
            .map_err(|error| match error {
                // Pole znane z innym typem zapisu protobuf-go czyta jako pole nieznane; tak samo tu,
                // jak w `aura-policy`.
                DecodeError::UnknownFieldLimitExceeded | DecodeError::WireTypeMismatch { .. } => {
                    DescriptionError::UnknownField
                }
                DecodeError::ElementMemoryLimitExceeded => DescriptionError::Memory,
                error => DescriptionError::Malformed(error),
            })?;
        // Postać kanoniczna to dokładnie to, co daje zakodowanie wiadomości. Klucz obecny, ale pusty,
        // koduje się z powrotem tak samo, więc odpada osobno niżej (`key_version`).
        if message.encode_to_vec() != bytes {
            return Err(DescriptionError::NonCanonical);
        }
        Self::from_proto(&message, digest(bytes))
    }

    fn from_proto(message: &pb::Description, digest: [u8; 32]) -> Result<Self, DescriptionError> {
        if !is_name(&message.name) {
            return Err(DescriptionError::Name);
        }
        if message.roles.len() > MAX_ROLES {
            return Err(DescriptionError::RolesCount);
        }
        let mut roles: Vec<Role> = Vec::with_capacity(message.roles.len());
        let mut members = 0usize;
        for role in &message.roles {
            let name = role.name.clone();
            if !is_role(&name) {
                return Err(DescriptionError::RoleName(name));
            }
            if BUILT_IN_ROLES.contains(&name.as_str()) {
                return Err(DescriptionError::RoleReserved(name));
            }
            if roles.last().is_some_and(|last| last.name >= name) {
                return Err(DescriptionError::RolesOrder);
            }
            if role.members.is_empty() {
                return Err(DescriptionError::RoleEmpty(name));
            }
            if role.members[0] == 0 || role.members.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err(DescriptionError::MembersOrder(name));
            }
            members += role.members.len();
            if members > MAX_MEMBERS {
                return Err(DescriptionError::MembersCount);
            }
            roles.push(Role {
                name,
                members: role.members.clone(),
            });
        }
        let key = match message.key.as_option() {
            None => None,
            Some(key) => {
                if key.version == 0 || key.version > MAX_KEY_VERSION {
                    return Err(DescriptionError::KeyVersion);
                }
                let public_key = key
                    .public_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| DescriptionError::KeyPublic)?;
                if key.write_keys.len() as u64 != key.version {
                    return Err(DescriptionError::KeyWriteKeys(key.version));
                }
                let write_keys = key
                    .write_keys
                    .iter()
                    .zip(1..)
                    .map(|(bytes, epoch)| {
                        write_key(bytes).ok_or(DescriptionError::KeyWriteKey(epoch))
                    })
                    .collect::<Result<_, _>>()?;
                Some(Key {
                    version: key.version,
                    public_key,
                    write_keys,
                })
            }
        };
        if message.transferable {
            return Err(DescriptionError::Transferable);
        }
        let salt = message
            .salt
            .as_slice()
            .try_into()
            .map_err(|_| DescriptionError::Salt)?;
        if message.catalog_version == 0 {
            return Err(DescriptionError::CatalogVersion);
        }
        Ok(Self {
            name: message.name.clone(),
            roles,
            key,
            salt,
            spec: message.spec.clone(),
            catalog_version: message.catalog_version,
            digest,
        })
    }

    /// Kanoniczne bajty opisu z części, które przeszły już ten sam kształt co [`Description::decode`].
    pub fn encode(
        name: &str,
        roles: &[Role],
        key: Option<&Key>,
        salt: [u8; SALT_BYTES],
        spec: &[u8],
        catalog_version: u64,
    ) -> Result<Vec<u8>, DescriptionError> {
        let message = pb::Description {
            name: name.to_owned(),
            roles: roles
                .iter()
                .map(|role| pb::Role {
                    name: role.name.clone(),
                    members: role.members.clone(),
                    ..Default::default()
                })
                .collect(),
            key: key
                .map(|key| pb::Key {
                    version: key.version,
                    public_key: key.public_key.to_vec(),
                    write_keys: key.write_keys.iter().map(|bytes| bytes.to_vec()).collect(),
                    ..Default::default()
                })
                .into(),
            salt: salt.to_vec(),
            spec: spec.to_vec(),
            catalog_version,
            ..Default::default()
        };
        let bytes = message.encode_to_vec();
        Self::decode(&bytes)?;
        Ok(bytes)
    }

    /// Sprawdza opis względem typu z katalogu: role tylko z `declared` i klucz dokładnie wtedy, gdy
    /// typ go ma (`holder`, [`KeyHolder::keyed`]).
    pub fn fits(&self, declared: &[&str], holder: KeyHolder) -> Result<(), DescriptionError> {
        if let Some(role) = self
            .roles
            .iter()
            .find(|role| !declared.contains(&role.name.as_str()))
        {
            return Err(DescriptionError::RoleUndeclared(role.name.clone()));
        }
        if self.key.is_some() != holder.keyed() {
            return Err(DescriptionError::KeyKind(holder));
        }
        Ok(())
    }

    /// Nazwa zasobu.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Role, ściśle rosnąco po nazwie.
    pub fn roles(&self) -> &[Role] {
        &self.roles
    }

    /// Czy tożsamość `number` ma rolę `role`. Role wbudowane nigdy tu nie przechodzą: `owner` bierze
    /// się z wpisu, nie z opisu.
    pub fn has(&self, number: u64, role: &str) -> bool {
        self.roles
            .iter()
            .find(|candidate| candidate.name == role)
            .is_some_and(|found| found.members.binary_search(&number).is_ok())
    }

    /// Czy tożsamość `number` ma w opisie jakąkolwiek rolę.
    pub fn has_any(&self, number: u64) -> bool {
        self.roles
            .iter()
            .any(|role| role.members.binary_search(&number).is_ok())
    }

    /// Klucz zasobu, jeśli typ go ma.
    pub fn key(&self) -> Option<&Key> {
        self.key.as_ref()
    }

    /// Sól opisu.
    pub fn salt(&self) -> &[u8; SALT_BYTES] {
        &self.salt
    }

    /// Kanoniczne bajty pól typu.
    pub fn spec(&self) -> &[u8] {
        &self.spec
    }

    /// Wersja wpisu katalogu typu, na której opis powstał.
    pub fn catalog_version(&self) -> u64 {
        self.catalog_version
    }

    /// Skrót opisu, który stoi we wpisie zasobu.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

/// SHA-256([`DOMAIN`] || `bytes`).
pub fn digest(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN.as_bytes());
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Klucz zapisu z bajtów: 32 bajty, kanoniczny zapis punktu Ed25519, punkt rzędu pierwszego
/// (bez składowej skrętu, więc i bez punktów małego rzędu). Klucz z ziarna epoki zawsze taki
/// jest, a przy innym podpis według ZIP-215 nie wiązałby piszącego. Zapis niekanoniczny mają
/// tylko punkty z `y` poniżej 19 albo z `x` = 0, a żaden z nich nie jest rzędu pierwszego, więc
/// porównanie z ponownym zapisem to druga zapora obok rzędu, nie jedyna.
fn write_key(bytes: &[u8]) -> Option<[u8; WRITE_KEY_BYTES]> {
    let bytes: [u8; WRITE_KEY_BYTES] = bytes.try_into().ok()?;
    let point = CompressedEdwardsY(bytes).decompress()?;
    (point.compress().to_bytes() == bytes && !point.is_small_order() && point.is_torsion_free())
        .then_some(bytes)
}

/// Nazwa zasobu: `[a-z0-9-]{1,63}` bez myślnika na brzegu.
#[must_use]
pub fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LENGTH
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// Nazwa roli: `[a-z][a-z0-9-]{0,31}`, bez `-` na końcu i bez `--`; ta sama reguła co
/// `aura_policy::is_role`, więc każdą rolę zasobu da się nazwać w polityce. Role wbudowane
/// ([`BUILT_IN_ROLES`]) też mają tę postać; ich odmawia osobno opis i kit.
pub fn is_role(name: &str) -> bool {
    name.len() <= MAX_ROLE_LENGTH
        && name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !name.ends_with('-')
        && !name.contains("--")
}
