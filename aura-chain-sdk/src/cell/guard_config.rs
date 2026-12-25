//! Jawna konfiguracja strażnika komórki (FW-306): zmienne kopert
//! `aura_guard`, `aura_connector`, `korea_server` i `korea_caller`, które komórka podaje strażnikowi
//! i łącznikowi, i ich skrót.
//!
//! Skrót wiąże pakiet sekretów (`secrets::Terms::config`): nadawca pieczętuje sekrety tylko dla
//! komórki z tą konfiguracją, `aura-cell serve` otwiera pakiet tylko przy skrócie własnej
//! konfiguracji, a strażnik sprawdza, że działa dokładnie na niej. Liczy go każdy, kto zna kopertę
//! z SDL (`x deploy`, nadawca, axmx), bez znajomości pól strażnika: skrót obejmuje tylko podane
//! zmienne, bez wartości domyślnych, bo wartości domyślne wiąże pomiar kodu strażnika (w TEE
//! mierzony obraz). Strażnik odrzuca każdą zmienną z tymi przedrostkami, której nie zna.
//!
//! Skrót niczego nie pomija po cichu: zmienna z rodziny [`OWN_PREFIXES`] jest w skrócie, na liście
//! swojego strażnika ([`GuardOf::outside`]) z powodem albo jest odmową ([`GuardConfigError`]).
//! Zmiennych bez tych przedrostków strażnik i łącznik nie czytają. Tę samą listę ma pakiet Go i wspólny
//! wektor.
//!
//! Każda stoi w kopercie najwyżej raz: przy dwóch wartościach nie wiadomo, którą czyta strażnik, a którą
//! ten, kto sprawdza kopertę. Powtórzenia szuka ten, kto ma kopertę jako listę: manifest, nadawca
//! i provider. Strażnik liczy skrót ze zmiennych swojego procesu, w których każda nazwa ma już jedną
//! wartość, tę samą, na której działa.
//!
//! Skrót: SHA-256([`GUARD_CONFIG_TAG`] ‖ CBOR mapy nazwa → wartość), mapa w kodowaniu
//! deterministycznym (RFC 8949, 4.2.1): klucze i wartości to teksty, klucze rosnąco po bajtach
//! kodowania, nagłówki najkrótsze.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

/// Znacznik skrótu jawnej konfiguracji strażnika.
pub const GUARD_CONFIG_TAG: &[u8] = b"aura-cell/v1/guard-config";

/// Przedrostki zmiennych jawnej konfiguracji strażnika i łącznika.
pub const GUARD_CONFIG_PREFIXES: [&str; 4] = [
    "AURA_CONNECTOR_",
    "AURA_GUARD_",
    "KOREA_CALLER_",
    "KOREA_SERVER_",
];

/// Rodziny nazw, z których skrót zna każdą zmienną: obejmuje ją, ma na liście [`GuardOf::outside`]
/// albo odmawia.
pub const OWN_PREFIXES: [&str; 2] = ["AURA_", "KOREA_"];

/// Czyj strażnik ma konfigurację: każdy ma własną listę zmiennych poza skrótem, więc zmienna jednego
/// jest u drugiego odmową.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardOf {
    /// Komórki poufnej.
    Cell,
    /// Wspólnej usługi na miejscu u providera (FW-327).
    Shared,
}

impl GuardOf {
    /// Zmienne poza skrótem i powód każdej, rosnąco po nazwie.
    pub const fn outside(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Cell => &OUTSIDE_A_CELL,
            Self::Shared => &OUTSIDE_A_SHARED_SERVICE,
        }
    }
}

const OUTSIDE_A_CELL: [(&str, &str); 17] = [
    (
        "AURA_CELL_CONNECTOR_SOCKET",
        "read only by a build for tests",
    ),
    ("AURA_CELL_CONNECTOR_USER", "read only by a build for tests"),
    (
        "AURA_CELL_DEV",
        "where the cell takes its report from: the sender reads it from the report",
    ),
    (
        "AURA_CELL_GUARD_MEMORY",
        "the limit of memory the guard plans its own bounds from: a wrong one only stops the guard, which the provider can do anyway",
    ),
    ("AURA_CELL_GUARD_PORT", "read only by a build for tests"),
    ("AURA_CELL_GUARD_USER", "read only by a build for tests"),
    ("AURA_CELL_KEYS_SOCKET", "read only by a build for tests"),
    ("AURA_CELL_LEASE", "the binding names the lease itself"),
    (
        "AURA_CELL_MANIFEST_SERVICE",
        "the binding names the service of the manifest itself",
    ),
    (
        "AURA_CELL_MOUNT_CONFIGFS",
        "only whether the cell mounts the file system the kernel gives the report through: the report itself is signed by the hardware",
    ),
    (
        "AURA_CELL_NODE",
        "only where the cell checks the network policy of its pod: the network belongs to the provider, who can change it anyway",
    ),
    ("AURA_CELL_POD_PROBES", "read only by a build for tests"),
    ("AURA_CELL_PORT", "read only by a build for tests"),
    ("AURA_CELL_PROBE_PORT", "read only by a build for tests"),
    ("AURA_CELL_PROGRAM_USER", "read only by a build for tests"),
    ("AURA_CELL_RESOLVER", "read only by a build for tests"),
    ("AURA_CELL_SOCKET", "read only by a build for tests"),
];

const OUTSIDE_A_SHARED_SERVICE: [(&str, &str); 6] = [
    (
        "AURA_SHARED_ADDRESS",
        "the binding names the address itself",
    ),
    (
        "AURA_SHARED_LEDGER_SOCKET",
        "a path on the machine of the provider",
    ),
    (
        "AURA_SHARED_MEMORY",
        "the limit of memory the guard plans its own bounds from: a wrong one only stops the guard, which the provider can do anyway",
    ),
    ("AURA_SHARED_PLACE", "the binding names the place itself"),
    (
        "AURA_SHARED_SEALING_KEY",
        "the binding names the sealing key itself",
    ),
    (
        "AURA_SHARED_STATE_KEY_FILE",
        "a path on the machine of the provider",
    ),
];

/// Zmienna z rodziny [`OWN_PREFIXES`], z którą skrót nie mówi, na czym działa strażnik.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GuardConfigError {
    /// Skrót jej nie zna: zmieniłaby strażnika albo łącznik, a skrót nie.
    #[error(
        "{0} is neither in the hash of the configuration of the guard nor on the list of variables outside it"
    )]
    NotInTheHash(String),
    /// Stoi więcej niż raz, choćby z tą samą wartością.
    #[error("{0} is given more than once")]
    Repeated(String),
}

/// Jawna konfiguracja strażnika: podane zmienne z przedrostkami [`GUARD_CONFIG_PREFIXES`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardConfig {
    variables: BTreeMap<String, String>,
}

impl GuardConfig {
    /// Konfiguracja ze zmiennych `pairs` (np. środowiska procesu albo koperty z SDL): bierze te
    /// z przedrostkami [`GUARD_CONFIG_PREFIXES`].
    ///
    /// # Errors
    ///
    /// [`GuardConfigError`] z nazwą pierwszej zmiennej z rodziny [`OWN_PREFIXES`], której nie ma ani
    /// w skrócie, ani na liście `guard`, albo która stoi drugi raz.
    pub fn from_pairs<K, V>(
        guard: GuardOf,
        pairs: impl IntoIterator<Item = (K, V)>,
    ) -> Result<Self, GuardConfigError>
    where
        K: Into<String>,
        V: Into<String>,
    {
        let among =
            |prefixes: &[&str], name: &str| prefixes.iter().any(|prefix| name.starts_with(prefix));
        let mut seen = BTreeSet::new();
        let mut variables = BTreeMap::new();
        for (name, value) in pairs {
            let name = name.into();
            if !among(&OWN_PREFIXES, &name) {
                continue;
            }
            let hashed = among(&GUARD_CONFIG_PREFIXES, &name);
            if !hashed && !guard.outside().iter().any(|(known, _)| *known == name) {
                return Err(GuardConfigError::NotInTheHash(name));
            }
            if !seen.insert(name.clone()) {
                return Err(GuardConfigError::Repeated(name));
            }
            if hashed {
                variables.insert(name, value.into());
            }
        }
        Ok(Self { variables })
    }

    /// Wartość zmiennej `name`, jeśli obejmuje ją skrót; zmiennej spoza skrótu tu nie ma, także tej
    /// z listy [`GuardOf::outside`].
    pub fn get(&self, name: &str) -> Option<&str> {
        self.variables.get(name).map(String::as_str)
    }

    /// Zmienne konfiguracji rosnąco po nazwie.
    pub fn variables(&self) -> impl Iterator<Item = (&str, &str)> {
        self.variables
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }

    /// Kanoniczne bajty konfiguracji: CBOR mapy nazwa → wartość.
    pub fn encode(&self) -> Vec<u8> {
        let mut entries: Vec<(Vec<u8>, Vec<u8>)> = self
            .variables
            .iter()
            .map(|(name, value)| (text(name), text(value)))
            .collect();
        entries.sort_by(|(a, _), (b, _)| a.cmp(b));

        let mut out = Vec::new();
        head(&mut out, 5, entries.len() as u64);
        for (name, value) in entries {
            out.extend_from_slice(&name);
            out.extend_from_slice(&value);
        }
        out
    }

    /// Skrót konfiguracji: SHA-256([`GUARD_CONFIG_TAG`] ‖ [`GuardConfig::encode`]).
    pub fn hash(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(GUARD_CONFIG_TAG);
        hash.update(self.encode());
        hash.finalize().into()
    }
}

/// Tekst CBOR z najkrótszym nagłówkiem.
fn text(value: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 9);
    head(&mut out, 3, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
    out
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
