//! Jawna konfiguracja strażnika komórki (FW-306, M3 przeglądu planu K17 S3): zmienne kopert
//! `aura_guard`, `korea_server` i `korea_caller`, które komórka podaje strażnikowi, i ich skrót.
//!
//! Skrót wiąże pakiet sekretów (`secrets::Terms::config`): nadawca pieczętuje sekrety tylko dla
//! komórki z tą konfiguracją, `aura-cell serve` otwiera pakiet tylko przy skrócie własnej
//! konfiguracji, a strażnik sprawdza, że działa dokładnie na niej. Liczy go każdy, kto zna kopertę
//! z SDL (`x deploy`, nadawca, axmx), bez znajomości pól strażnika: skrót obejmuje tylko podane
//! zmienne, bez wartości domyślnych, bo wartości domyślne wiąże pomiar kodu strażnika (w TEE
//! mierzony obraz). Strażnik odrzuca każdą zmienną z tymi przedrostkami, której nie zna, więc nic
//! poza skrótem nie zmienia jego zachowania.
//!
//! Skrót: SHA-256([`GUARD_CONFIG_TAG`] ‖ CBOR mapy nazwa → wartość), mapa w kodowaniu
//! deterministycznym (RFC 8949, 4.2.1): klucze i wartości to teksty, klucze rosnąco po bajtach
//! kodowania, nagłówki najkrótsze.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

/// Znacznik skrótu jawnej konfiguracji strażnika.
pub const GUARD_CONFIG_TAG: &[u8] = b"aura-cell/v1/guard-config";

/// Przedrostki zmiennych jawnej konfiguracji strażnika.
pub const GUARD_CONFIG_PREFIXES: [&str; 3] = ["AURA_GUARD_", "KOREA_SERVER_", "KOREA_CALLER_"];

/// Jawna konfiguracja strażnika: podane zmienne z przedrostkami [`GUARD_CONFIG_PREFIXES`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardConfig {
    variables: BTreeMap<String, String>,
}

impl GuardConfig {
    /// Konfiguracja ze zmiennych `pairs` (np. środowiska procesu albo koperty z SDL): bierze te
    /// z przedrostkami [`GUARD_CONFIG_PREFIXES`], resztę pomija.
    pub fn from_pairs<K, V>(pairs: impl IntoIterator<Item = (K, V)>) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        let variables = pairs
            .into_iter()
            .map(|(name, value)| (name.into(), value.into()))
            .filter(|(name, _)| {
                GUARD_CONFIG_PREFIXES
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
            })
            .collect();
        Self { variables }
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
